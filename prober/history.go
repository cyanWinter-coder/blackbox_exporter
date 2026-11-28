// Copyright 2017 The Prometheus Authors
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
	"cmp"
	"slices"
	"sync"
)

// Result contains the result of the execution of a probe
type Result struct {
	ID          int64
	ModuleName  string
	Target      string
	DebugOutput string
	Success     bool
}

// ResultHistory contains two history slices: `results` contains most recent `maxResults` results.
// After they expire out of `results`, failures will be saved in `preservedFailedResults`. This
// ensures that we are always able to see debug information about recent failures.
type ResultHistory struct {
	mu                     sync.Mutex
	nextID                 int64
	results                []*Result
	preservedFailedResults []*Result
	committed              map[int64]struct{}
	MaxResults             uint
}

// Add a result to the history.
func (rh *ResultHistory) Add(moduleName, target, debugOutput string, success bool) {
	rh.Commit(rh.Reserve(), moduleName, target, debugOutput, success)
}

// Reserve allocates the ID under which the next result will be committed.
// Reserving the ID before the probe runs and committing against it afterwards
// ties the recorded history entry to that exact probe execution.
func (rh *ResultHistory) Reserve() int64 {
	rh.mu.Lock()
	defer rh.mu.Unlock()

	id := rh.nextID
	rh.nextID++
	return id
}

// Commit stores the result for an ID previously obtained from Reserve and
// reports whether the result was recorded. Committing the same ID more than
// once is a no-op, so a probe whose completion is signaled repeatedly cannot
// duplicate its entry. An ID whose retention window has already passed — the
// result would have expired from both slices even if committed on time — is
// dropped instead of committed.
func (rh *ResultHistory) Commit(id int64, moduleName, target, debugOutput string, success bool) bool {
	rh.mu.Lock()
	defer rh.mu.Unlock()

	// A result is certainly no longer readable once both retention windows
	// (`results` and `preservedFailedResults`) have moved past its ID.
	expiredBefore := rh.nextID - int64(2*rh.MaxResults)
	if id < 0 || id >= rh.nextID || id < expiredBefore {
		// Unknown ID, or a late result that has already expired: drop it.
		return false
	}
	if rh.committed == nil {
		rh.committed = make(map[int64]struct{})
	}
	if _, ok := rh.committed[id]; ok {
		// Repeated completion of the same probe: the commit is idempotent.
		return false
	}
	rh.committed[id] = struct{}{}
	// Forget IDs that can no longer be committed to keep the set bounded.
	for committedID := range rh.committed {
		if committedID < expiredBefore {
			delete(rh.committed, committedID)
		}
	}

	r := &Result{
		ID:          id,
		ModuleName:  moduleName,
		Target:      target,
		DebugOutput: debugOutput,
		Success:     success,
	}

	// Results are committed in ID order in the common case, but a probe that
	// finishes out of order must not break the oldest-first ordering the
	// eviction below relies on.
	idx, _ := slices.BinarySearchFunc(rh.results, r.ID, func(e *Result, id int64) int {
		return cmp.Compare(e.ID, id)
	})
	rh.results = slices.Insert(rh.results, idx, r)

	if uint(len(rh.results)) > rh.MaxResults {
		// If we are about to remove a failure, add it to the failed result history, then
		// remove the oldest failed result, if needed.
		if !rh.results[0].Success {
			rh.preservedFailedResults = append(rh.preservedFailedResults, rh.results[0])
			if uint(len(rh.preservedFailedResults)) > rh.MaxResults {
				preservedFailedResults := make([]*Result, len(rh.preservedFailedResults)-1)
				copy(preservedFailedResults, rh.preservedFailedResults[1:])
				rh.preservedFailedResults = preservedFailedResults
			}
		}
		results := make([]*Result, len(rh.results)-1)
		copy(results, rh.results[1:])
		rh.results = results
	}
	return true
}

// List returns a list of all results.
func (rh *ResultHistory) List() []*Result {
	rh.mu.Lock()
	defer rh.mu.Unlock()

	// Results in each slice are disjoint. Concatenate them into a freshly
	// allocated slice: appending onto rh.preservedFailedResults directly
	// could write into its spare capacity and let later commits overwrite
	// entries a previous caller of List is still reading.
	results := make([]*Result, 0, len(rh.preservedFailedResults)+len(rh.results))
	results = append(results, rh.preservedFailedResults...)
	results = append(results, rh.results...)
	return results
}

// GetByID returns a given result by id.
func (rh *ResultHistory) GetByID(id int64) *Result {
	rh.mu.Lock()
	defer rh.mu.Unlock()

	for _, r := range rh.preservedFailedResults {
		if r.ID == id {
			return r
		}
	}
	for _, r := range rh.results {
		if r.ID == id {
			return r
		}
	}

	return nil
}

// GetByTargetAndModule returns a given result by target url, optionally filtered by a module name.
func (rh *ResultHistory) GetByTargetAndModule(target, module string) *Result {
	rh.mu.Lock()
	defer rh.mu.Unlock()

	for _, r := range rh.preservedFailedResults {
		if r.Target == target && (module == "" || module == r.ModuleName) {
			return r
		}
	}
	for _, r := range rh.results {
		if r.Target == target && (module == "" || module == r.ModuleName) {
			return r
		}
	}

	return nil
}
