// Copyright 2026 The Prometheus Authors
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
	"io"
	"log/slog"
	"strings"
	"sync"
	"sync/atomic"
)

// probeCommitSeq is the single commit-sequence source shared by every
// prober in this package — the gRPC and WebSocket probers included. Every
// attempt of the dial -> protocol check -> response pipeline (including
// replays and the fresh attempt that follows a legacy-protocol rollback)
// draws its sequence number here, so a result carrying an older number is
// always recognizable and can only be discarded.
var probeCommitSeq atomic.Uint64

// probeCoordinator owns the visible outcome of one probe call. Outcomes of
// the dial -> protocol check -> response pipeline are staged in a
// transaction and published by a single atomic commit, so intermediate
// states are never exposed to callers. Only the newest staged transaction
// may commit, and a committed transaction is applied exactly once no matter
// how often the commit is replayed.
type probeCoordinator struct {
	logger *slog.Logger

	mu          sync.Mutex
	latest      uint64 // newest staged sequence number
	committed   uint64 // sequence number of the visible result
	canceled    bool
	diagnostics []string
}

func newProbeCoordinator(logger *slog.Logger) *probeCoordinator {
	return &probeCoordinator{logger: logger}
}

// begin opens a new transaction for the next attempt. It returns nil when
// the coordinator has been canceled or the context is done: after
// cancellation no further work is dispatched.
func (c *probeCoordinator) begin(ctx context.Context) *probeTxn {
	if ctx.Err() != nil {
		c.Cancel()
		return nil
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.canceled {
		return nil
	}
	seq := probeCommitSeq.Add(1)
	c.latest = seq
	return &probeTxn{coord: c, seq: seq}
}

// Cancel stops the coordinator: begin returns nil from now on and pending
// transactions can no longer commit. Cancel is idempotent.
func (c *probeCoordinator) Cancel() {
	c.mu.Lock()
	c.canceled = true
	c.mu.Unlock()
}

// probeTxn is one attempt of the dial -> protocol check -> response
// pipeline. Its staged result becomes visible only through Commit, and the
// handles it acquired are released through Close.
type probeTxn struct {
	coord *probeCoordinator
	seq   uint64

	mu      sync.Mutex
	settled bool // committed or rolled back
	closed  bool
	closers []io.Closer
}

// Seq returns the commit sequence number of the transaction.
func (t *probeTxn) Seq() uint64 {
	return t.seq
}

// Commit atomically publishes the staged result by running apply, and
// reports whether apply ran. A commit is applied at most once: replaying it
// is a no-op, and a transaction whose sequence number is older than the
// coordinator's newest staged transaction — or that commits after
// cancellation — is discarded.
func (t *probeTxn) Commit(apply func()) bool {
	t.mu.Lock()
	if t.settled {
		t.mu.Unlock()
		return false
	}
	t.settled = true
	t.mu.Unlock()

	c := t.coord
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.canceled || t.seq != c.latest || t.seq <= c.committed {
		return false
	}
	apply()
	c.committed = t.seq
	return true
}

// Rollback abandons the transaction: nothing it staged becomes visible and
// the coordinator keeps showing the last complete commit. The diagnostic
// record is retained on the coordinator and logged, and every handle the
// transaction acquired is released.
func (t *probeTxn) Rollback(reason string, attrs ...any) {
	t.mu.Lock()
	if t.settled {
		t.mu.Unlock()
		return
	}
	t.settled = true
	t.mu.Unlock()

	_ = t.Close()

	c := t.coord
	attrs = append([]any{"seq", t.seq, "reason", reason}, attrs...)
	c.mu.Lock()
	c.diagnostics = append(c.diagnostics, reason)
	c.mu.Unlock()
	c.logger.Debug("probe transaction rolled back", attrs...)
}

// Track registers a handle to be released by Close. If the transaction is
// already closed the handle is closed immediately, so no handle leaks.
func (t *probeTxn) Track(cl io.Closer) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.closed {
		_ = cl.Close()
		return
	}
	t.closers = append(t.closers, cl)
}

// Close releases every tracked handle. It is safe to call multiple times;
// only the first call closes the handles.
func (t *probeTxn) Close() error {
	t.mu.Lock()
	if t.closed {
		t.mu.Unlock()
		return nil
	}
	t.closed = true
	closers := t.closers
	t.closers = nil
	t.mu.Unlock()

	var err error
	for _, cl := range closers {
		if cerr := cl.Close(); cerr != nil && err == nil {
			err = cerr
		}
	}
	return err
}

// isLegacyProtocolError reports whether err indicates that the peer answered
// the gRPC dial with a legacy (non-gRPC, pre-HTTP/2) protocol exchange —
// e.g. a plain HTTP/1.1 response where an HTTP/2 preface was expected.
func isLegacyProtocolError(err error) bool {
	if err == nil {
		return false
	}
	msg := err.Error()
	for _, needle := range []string{
		"error reading server preface",
		"unexpected HTTP status code received from server",
		"received unexpected content-type",
	} {
		if strings.Contains(msg, needle) {
			return true
		}
	}
	return false
}
