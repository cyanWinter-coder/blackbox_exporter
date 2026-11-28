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
	"errors"
	"sync/atomic"
	"testing"

	"github.com/prometheus/common/promslog"
)

func TestProbeTxnSharedCommitSequence(t *testing.T) {
	// The gRPC and WebSocket probers draw commit sequence numbers from the
	// same source, so numbers are unique and monotonic across probers.
	logger := promslog.NewNopLogger()
	c1 := newProbeCoordinator(logger)
	c2 := newProbeCoordinator(logger)

	t1 := c1.begin(context.Background())
	t2 := c2.begin(context.Background())
	t3 := c1.begin(context.Background())
	if t1 == nil || t2 == nil || t3 == nil {
		t.Fatal("expected transactions, got nil")
	}
	seqs := map[uint64]bool{t1.Seq(): true, t2.Seq(): true, t3.Seq(): true}
	if len(seqs) != 3 {
		t.Fatalf("expected unique sequence numbers, got %d, %d, %d", t1.Seq(), t2.Seq(), t3.Seq())
	}
	if !(t1.Seq() < t3.Seq()) {
		t.Fatalf("expected monotonic sequence numbers, got %d then %d", t1.Seq(), t3.Seq())
	}
}

func TestProbeTxnAtomicCommitAndStaleDiscard(t *testing.T) {
	logger := promslog.NewNopLogger()
	coord := newProbeCoordinator(logger)

	var visible int

	stale := coord.begin(context.Background())
	latest := coord.begin(context.Background())

	// The older sequence number can only be discarded.
	if stale.Commit(func() { visible = 1 }) {
		t.Fatal("stale transaction must not commit")
	}
	if visible != 0 {
		t.Fatalf("stale commit leaked intermediate state: %d", visible)
	}

	// The newest transaction commits atomically.
	if !latest.Commit(func() { visible = 2 }) {
		t.Fatal("latest transaction failed to commit")
	}
	if visible != 2 {
		t.Fatalf("expected committed value 2, got %d", visible)
	}
}

func TestProbeTxnCommitReplay(t *testing.T) {
	logger := promslog.NewNopLogger()
	coord := newProbeCoordinator(logger)
	txn := coord.begin(context.Background())

	var applies int
	apply := func() { applies++ }

	if !txn.Commit(apply) {
		t.Fatal("first commit did not apply")
	}
	// Replaying the same operation must not produce a second visible result.
	if txn.Commit(apply) {
		t.Fatal("replayed commit applied again")
	}
	if applies != 1 {
		t.Fatalf("expected exactly one visible result, got %d", applies)
	}
}

func TestProbeTxnRollbackRestoresLastCommitAndKeepsDiagnostics(t *testing.T) {
	logger := promslog.NewNopLogger()
	coord := newProbeCoordinator(logger)

	var visible int

	first := coord.begin(context.Background())
	if !first.Commit(func() { visible = 1 }) {
		t.Fatal("first commit did not apply")
	}

	// A transaction hitting legacy protocol negotiation is rolled back:
	// the last complete commit stays visible and diagnostics are retained.
	second := coord.begin(context.Background())
	second.Rollback("legacy protocol negotiation", "status_code", 200)
	if visible != 1 {
		t.Fatalf("rollback changed visible state: %d", visible)
	}
	if len(coord.diagnostics) != 1 || coord.diagnostics[0] != "legacy protocol negotiation" {
		t.Fatalf("diagnostics not retained: %v", coord.diagnostics)
	}
	if second.Commit(func() { visible = 2 }) {
		t.Fatal("rolled-back transaction must not commit")
	}

	// The retry after the rollback commits under a fresh sequence number.
	third := coord.begin(context.Background())
	if !third.Commit(func() { visible = 3 }) {
		t.Fatal("retry after rollback failed to commit")
	}
	if visible != 3 {
		t.Fatalf("expected committed value 3, got %d", visible)
	}
}

func TestProbeTxnCancelStopsDispatch(t *testing.T) {
	logger := promslog.NewNopLogger()
	coord := newProbeCoordinator(logger)

	txn := coord.begin(context.Background())
	if txn == nil {
		t.Fatal("expected transaction, got nil")
	}

	coord.Cancel()

	// After cancellation no further work is dispatched...
	if next := coord.begin(context.Background()); next != nil {
		t.Fatal("begin after cancel must return nil")
	}
	// ...and pending transactions can no longer commit.
	if txn.Commit(func() { t.Fatal("commit after cancel must not apply") }) {
		t.Fatal("commit after cancel must be discarded")
	}

	// A canceled context cancels the coordinator on begin.
	coord2 := newProbeCoordinator(logger)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if got := coord2.begin(ctx); got != nil {
		t.Fatal("begin with canceled context must return nil")
	}
}

type countingCloser struct{ closes *atomic.Int32 }

func (c countingCloser) Close() error {
	c.closes.Add(1)
	return nil
}

func TestProbeTxnCloseIdempotent(t *testing.T) {
	logger := promslog.NewNopLogger()
	coord := newProbeCoordinator(logger)
	txn := coord.begin(context.Background())

	var closes atomic.Int32
	txn.Track(countingCloser{&closes})

	if err := txn.Close(); err != nil {
		t.Fatalf("close failed: %v", err)
	}
	// Close must be repeatable without closing handles twice.
	if err := txn.Close(); err != nil {
		t.Fatalf("second close failed: %v", err)
	}
	if got := closes.Load(); got != 1 {
		t.Fatalf("expected handle to be closed exactly once, got %d", got)
	}

	// Handles tracked after close are released immediately, not leaked.
	txn.Track(countingCloser{&closes})
	if got := closes.Load(); got != 2 {
		t.Fatalf("expected late-tracked handle to be closed immediately, got %d closes", got)
	}
}

func TestProbeTxnRollbackReleasesHandles(t *testing.T) {
	logger := promslog.NewNopLogger()
	coord := newProbeCoordinator(logger)
	txn := coord.begin(context.Background())

	var closes atomic.Int32
	txn.Track(countingCloser{&closes})
	txn.Rollback("legacy protocol negotiation")

	if got := closes.Load(); got != 1 {
		t.Fatalf("expected rollback to release handles, got %d closes", got)
	}
}

func TestIsLegacyProtocolError(t *testing.T) {
	legacy := []error{
		errors.New(`rpc error: code = Unavailable desc = connection error: desc = "transport: error reading server preface: http2: frame too large"`),
		errors.New(`rpc error: code = Unavailable desc = unexpected HTTP status code received from server: 404 (Not Found); transport: received unexpected content-type "text/html"`),
		errors.New(`rpc error: code = Unavailable desc = transport: received unexpected content-type "text/plain; charset=utf-8"`),
	}
	for _, err := range legacy {
		if !isLegacyProtocolError(err) {
			t.Errorf("expected legacy protocol error: %v", err)
		}
	}

	nonLegacy := []error{
		nil,
		errors.New("rpc error: code = NotFound desc = unknown service"),
		errors.New("context deadline exceeded"),
	}
	for _, err := range nonLegacy {
		if isLegacyProtocolError(err) {
			t.Errorf("unexpected legacy protocol error: %v", err)
		}
	}
}
