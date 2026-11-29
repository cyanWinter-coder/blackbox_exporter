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
	"sync"
)

// Lifecycle gates probe execution so the exporter can shut down without
// cutting probes that are already running. Once Close is called no new probe
// is admitted, while probes admitted earlier keep running and are waited for
// by Wait or Shutdown.
//
// A zero value is ready to use. All methods are safe for concurrent use.
type Lifecycle struct {
	mu       sync.Mutex
	closed   bool
	active   sync.WaitGroup
	waitOnce sync.Once
	waitDone chan struct{}
}

// NewLifecycle returns an open Lifecycle.
func NewLifecycle() *Lifecycle {
	return &Lifecycle{}
}

// Begin admits a probe. It returns a release function and whether the probe
// may run; it returns false once the lifecycle has been closed, so a probe
// that starts during shutdown is rejected instead of racing the drain. The
// release function must be called when the probe finishes and is safe to call
// more than once, so a deferred release cannot panic during unwinding.
func (l *Lifecycle) Begin() (release func(), ok bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.closed {
		return func() {}, false
	}
	l.active.Add(1)
	var once sync.Once
	return func() {
		once.Do(l.active.Done)
	}, true
}

// Close stops admitting new probes. Probes already running are not affected.
// Close is idempotent.
func (l *Lifecycle) Close() {
	l.mu.Lock()
	l.closed = true
	l.mu.Unlock()
}

// Wait blocks until every admitted probe has been released or ctx is done. It
// returns ctx.Err() in the latter case; the probes keep running until they
// finish on their own. Wait must be called after Close to avoid racing new
// admissions.
func (l *Lifecycle) Wait(ctx context.Context) error {
	l.waitOnce.Do(func() {
		l.waitDone = make(chan struct{})
		go func() {
			l.active.Wait()
			close(l.waitDone)
		}()
	})

	select {
	case <-l.waitDone:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// Shutdown closes the lifecycle and waits for running probes to finish. It is
// idempotent and honors ctx.
func (l *Lifecycle) Shutdown(ctx context.Context) error {
	l.Close()
	return l.Wait(ctx)
}
