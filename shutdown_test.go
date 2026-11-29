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

package main

import (
	"context"
	"net"
	"net/http"
	"testing"
	"time"

	"github.com/prometheus/common/promslog"

	"github.com/prometheus/blackbox_exporter/prober"
)

// TestShutdownWaitsForInFlightProbe checks that shutdown waits for a probe
// that is already running and rejects probes that start during the drain.
func TestShutdownWaitsForInFlightProbe(t *testing.T) {
	lifecycle := prober.NewLifecycle()
	started := make(chan struct{})
	release := make(chan struct{})

	// A handler that holds an admitted probe open, like an in-flight scrape.
	handlerDone := make(chan struct{})
	srv := &http.Server{Handler: http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		done, ok := lifecycle.Begin()
		if !ok {
			t.Error("probe was rejected before shutdown started")
			return
		}
		defer done()
		close(started)
		<-release
	})}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		_ = srv.Serve(ln)
		close(handlerDone)
	}()
	t.Cleanup(func() { _ = srv.Close() })

	go func() {
		resp, err := http.Get("http://" + ln.Addr().String())
		if err == nil {
			resp.Body.Close()
		}
	}()
	select {
	case <-started:
	case <-time.After(5 * time.Second):
		t.Fatal("probe did not start")
	}

	shutdownDone := make(chan struct{})
	go func() {
		shutdown(srv, lifecycle, 5*time.Second, time.Second, promslog.NewNopLogger())
		close(shutdownDone)
	}()

	// The waiting probe must not block shutdown forever.
	select {
	case <-shutdownDone:
		t.Fatal("shutdown returned before the in-flight probe completed")
	case <-time.After(100 * time.Millisecond):
	}

	// Once draining, new probes are refused.
	if releaseFn, ok := lifecycle.Begin(); ok {
		releaseFn()
		t.Fatal("a new probe was admitted during shutdown")
	}

	// Let the in-flight probe finish; release is the channel closed below.
	close(release)
	select {
	case <-shutdownDone:
	case <-time.After(5 * time.Second):
		t.Fatal("shutdown did not return after the probe finished")
	}
}

// TestShutdownDoesNotHang checks that shutdown returns even when a probe
// outlives the drain, rather than waiting for it indefinitely.
func TestShutdownDoesNotHang(t *testing.T) {
	lifecycle := prober.NewLifecycle()
	release, ok := lifecycle.Begin()
	if !ok {
		t.Fatal("Begin rejected a probe")
	}
	defer release()

	srv := &http.Server{}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	drain := make(chan struct{})
	go func() {
		// A zero timeout for the drain makes Shutdown fail immediately, then
		// the teardown wait is bounded as well.
		shutdown(srv, lifecycle, 0, 20*time.Millisecond, promslog.NewNopLogger())
		close(drain)
	}()

	select {
	case <-drain:
	case <-ctx.Done():
		t.Fatal("shutdown hung while a probe outlived the drain")
	}
}
