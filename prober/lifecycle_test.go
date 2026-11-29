// Copyright The Prometheus Authors
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
// http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package prober

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/common/promslog"

	"github.com/prometheus/blackbox_exporter/config"
)

func TestLifecycleRejectsAfterClose(t *testing.T) {
	l := NewLifecycle()
	release, ok := l.Begin()
	if !ok {
		t.Fatal("Begin rejected a probe before Close")
	}
	release()

	l.Close()
	if _, ok := l.Begin(); ok {
		t.Fatal("Begin admitted a probe after Close")
	}
	// Begin must stay closed after every Close/release sequence.
	l.Close()
	if _, ok := l.Begin(); ok {
		t.Fatal("second Close reopened the lifecycle")
	}
}

func TestLifecycleReleaseIsIdempotent(t *testing.T) {
	l := NewLifecycle()
	release, ok := l.Begin()
	if !ok {
		t.Fatal("Begin rejected a probe")
	}
	release()
	// A double release must not panic with a negative WaitGroup counter.
	release()

	l.Close()
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if err := l.Wait(ctx); err != nil {
		t.Fatalf("Wait error = %v", err)
	}
}

func TestLifecycleWaitForRunningProbes(t *testing.T) {
	l := NewLifecycle()
	release, ok := l.Begin()
	if !ok {
		t.Fatal("Begin rejected a probe")
	}

	waited := make(chan error, 1)
	go func() {
		waited <- l.Shutdown(context.Background())
	}()

	// Shutdown waits for the probe that was admitted before it.
	select {
	case err := <-waited:
		t.Fatalf("Shutdown returned before the probe finished: %v", err)
	case <-time.After(50 * time.Millisecond):
	}

	release()
	select {
	case err := <-waited:
		if err != nil {
			t.Fatalf("Shutdown error = %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Shutdown did not return after the probe finished")
	}
}

func TestLifecycleWaitHonorsContext(t *testing.T) {
	l := NewLifecycle()
	release, ok := l.Begin()
	if !ok {
		t.Fatal("Begin rejected a probe")
	}
	defer release()

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	if err := l.Shutdown(ctx); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("Shutdown error = %v; want %v", err, context.DeadlineExceeded)
	}
	// A later Shutdown still waits for the probe.
	done := make(chan error, 1)
	go func() {
		done <- l.Shutdown(context.Background())
	}()
	select {
	case <-done:
		t.Fatal("second Shutdown returned before the probe finished")
	case <-time.After(20 * time.Millisecond):
	}
	release()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("second Shutdown error = %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("second Shutdown did not return")
	}
}

func TestHandlerRejectsProbeWhenLifecycleClosed(t *testing.T) {
	lifecycle := NewLifecycle()
	lifecycle.Close()

	req := httptest.NewRequest(http.MethodGet, "/probe?target=example.com&module=http_2xx", nil)
	rr := httptest.NewRecorder()
	Handler(rr, req, c, promslog.NewNopLogger(), &ResultHistory{MaxResults: 1}, 0.5, nil, nil, &promslog.Config{}, WithLifecycle(lifecycle))

	if rr.Code != http.StatusServiceUnavailable {
		t.Fatalf("status = %d; want %d", rr.Code, http.StatusServiceUnavailable)
	}
}

func TestHandlerWaitsForProbeOnShutdown(t *testing.T) {
	lifecycle := NewLifecycle()
	probed := make(chan struct{})
	release := make(chan struct{})
	originalProber := Probers["http"]
	Probers["http"] = func(context.Context, string, config.Module, *prometheus.Registry, *slog.Logger) bool {
		close(probed)
		<-release
		return false
	}
	t.Cleanup(func() {
		Probers["http"] = originalProber
	})

	req := httptest.NewRequest(http.MethodGet, "/probe?target=example.com&module=http_2xx", nil)
	rr := httptest.NewRecorder()
	done := make(chan struct{})
	go func() {
		Handler(rr, req, c, promslog.NewNopLogger(), &ResultHistory{MaxResults: 1}, 0.5, nil, nil, &promslog.Config{}, WithLifecycle(lifecycle))
		close(done)
	}()

	select {
	case <-probed:
	case <-time.After(5 * time.Second):
		t.Fatal("probe did not start")
	}

	shutdownDone := make(chan error, 1)
	go func() {
		shutdownDone <- lifecycle.Shutdown(context.Background())
	}()
	select {
	case <-shutdownDone:
		t.Fatal("Shutdown returned while a probe was running")
	case <-time.After(50 * time.Millisecond):
	}

	// New probes are rejected during the drain.
	rejected := httptest.NewRecorder()
	Handler(rejected, httptest.NewRequest(http.MethodGet, "/probe?target=example.com&module=http_2xx", nil), c, promslog.NewNopLogger(), &ResultHistory{MaxResults: 1}, 0.5, nil, nil, &promslog.Config{}, WithLifecycle(lifecycle))
	if rejected.Code != http.StatusServiceUnavailable {
		t.Fatalf("status during drain = %d; want %d", rejected.Code, http.StatusServiceUnavailable)
	}

	close(release)
	select {
	case err := <-shutdownDone:
		if err != nil {
			t.Fatalf("Shutdown error = %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Shutdown did not return after the probe finished")
	}
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("handler did not return")
	}
}
