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
	"fmt"
	"testing"
)

func TestHistoryKeepsLatestResults(t *testing.T) {
	history := &ResultHistory{MaxResults: 3}
	for i := range 4 {
		history.Add("module", "target", fmt.Sprintf("result %d", i), true)
	}

	savedResults := history.List()
	for i := range savedResults {
		if savedResults[i].DebugOutput != fmt.Sprintf("result %d", i+1) {
			t.Errorf("History contained the wrong result at index %d", i)
		}
	}
}

func FillHistoryWithMaxSuccesses(h *ResultHistory) {
	for i := uint(0); i < h.MaxResults; i++ {
		h.Add("module", "target", fmt.Sprintf("result %d", h.nextID), true)
	}
}

func FillHistoryWithMaxPreservedFailures(h *ResultHistory) {
	for i := uint(0); i < h.MaxResults; i++ {
		h.Add("module", "target", fmt.Sprintf("result %d", h.nextID), false)
	}
}

func TestHistoryPreservesExpiredFailedResults(t *testing.T) {
	history := &ResultHistory{MaxResults: 3}

	// Success are expired, no failures are expired
	FillHistoryWithMaxSuccesses(history)
	FillHistoryWithMaxPreservedFailures(history)
	savedResults := history.List()
	for i := uint(0); i < uint(len(savedResults)); i++ {
		expectedDebugOutput := fmt.Sprintf("result %d", i+history.MaxResults)
		if savedResults[i].DebugOutput != expectedDebugOutput {
			t.Errorf("History contained the wrong result at index %d. Expected: %s, Actual: %s", i, expectedDebugOutput, savedResults[i].DebugOutput)
		}
	}

	// Failures are expired, should all be preserved
	FillHistoryWithMaxPreservedFailures(history)
	savedResults = history.List()
	for i := uint(0); i < uint(len(savedResults)); i++ {
		expectedDebugOutput := fmt.Sprintf("result %d", i+history.MaxResults)
		if savedResults[i].DebugOutput != expectedDebugOutput {
			t.Errorf("History contained the wrong result at index %d. Expected: %s, Actual: %s", i, expectedDebugOutput, savedResults[i].DebugOutput)
		}
	}

	// New expired failures are preserved, new success are not expired
	FillHistoryWithMaxPreservedFailures(history)
	FillHistoryWithMaxSuccesses(history)
	savedResults = history.List()
	for i := uint(0); i < uint(len(savedResults)); i++ {
		expectedDebugOutput := fmt.Sprintf("result %d", i+history.MaxResults*3)
		if savedResults[i].DebugOutput != expectedDebugOutput {
			t.Errorf("History contained the wrong result at index %d. Expected: %s, Actual: %s", i, expectedDebugOutput, savedResults[i].DebugOutput)
		}
	}
}

func TestHistoryGetByID(t *testing.T) {
	history := &ResultHistory{MaxResults: 2}

	history.Add("module", "target-0", fmt.Sprintf("result %d", history.nextID), true)
	history.Add("module", "target-1", fmt.Sprintf("result %d", history.nextID), false)

	// Get a Result object for a target that exists
	resultTrue := history.GetByID(0)
	if resultTrue == nil {
		t.Errorf("Error finding the result in history by id for id: 1")
	} else {
		if resultTrue.ID != 0 {
			t.Errorf("Error finding the result in history by id: expected \"%d\" and got \"%d\"", 0, resultTrue.ID)
		}
	}

	resultFalse := history.GetByID(1)
	if resultFalse == nil {
		t.Errorf("Error finding the result in history by id for id: 1")
	} else {
		if resultFalse.ID != 1 {
			t.Errorf("Error finding the result in history by id: expected \"%d\" and got \"%d\"", 1, resultFalse.ID)
		}
	}

	// Get a Result object for a target that doesn't exist
	if history.GetByID(5) != nil {
		t.Errorf("Error finding the result in history by id for id: 5")
	}
}

func TestHistoryGetByTarget(t *testing.T) {
	history := &ResultHistory{MaxResults: 3}

	history.Add("module-0", "target-0", fmt.Sprintf("result %d", history.nextID), true)
	history.Add("module-1", "target-1", fmt.Sprintf("result %d", history.nextID), false)
	history.Add("module-0", "target-1", fmt.Sprintf("result %d", history.nextID), false)

	// Get a Result object for a target that exists
	resultTrue := history.GetByTargetAndModule("target-0", "")
	if resultTrue == nil {
		t.Errorf("Error finding the result in history by target for target-0")
	} else {
		if resultTrue.Target != "target-0" {
			t.Errorf("Error finding the result in history by target for target: expected \"%s\" and got \"%s\"", "target-0", resultTrue.Target)
		}
	}

	// Get a result object for a non-unique target (same target via multiple modules)
	// should return the match that was first inserted
	resultFalse := history.GetByTargetAndModule("target-1", "")
	if resultFalse == nil {
		t.Errorf("Error finding the result in history by target for target-1")
	} else {
		if resultFalse.Target != "target-1" {
			t.Errorf("Error finding the result in history by target for target: expected \"%s\" and got \"%s\"", "target-1", resultFalse.Target)
		}
		if resultFalse.ModuleName != "module-1" {
			t.Errorf("Error finding the result in history by target for target: expected \"%s\" and got \"%s\"", "module-1", resultFalse.ModuleName)
		}
	}

	// Get a result object for a non-unique target (same target via multiple modules)
	// should return the match that was first inserted
	alternateHistory := &ResultHistory{MaxResults: 3}
	alternateHistory.Add("module-0", "target-0", fmt.Sprintf("result %d", alternateHistory.nextID), true)
	alternateHistory.Add("module-0", "target-1", fmt.Sprintf("result %d", alternateHistory.nextID), false)
	alternateHistory.Add("module-1", "target-1", fmt.Sprintf("result %d", alternateHistory.nextID), false)
	resultFalse = alternateHistory.GetByTargetAndModule("target-1", "")
	if resultFalse == nil {
		t.Errorf("Error finding the result in history by target for target-1")
	} else {
		if resultFalse.Target != "target-1" {
			t.Errorf("Error finding the result in history by target for target: expected \"%s\" and got \"%s\"", "target-1", resultFalse.Target)
		}
		if resultFalse.ModuleName != "module-0" {
			t.Errorf("Error finding the result in history by target for target: expected \"%s\" and got \"%s\"", "module-1", resultFalse.ModuleName)
		}
	}
}

func TestHistoryCommitIsIdempotent(t *testing.T) {
	history := &ResultHistory{MaxResults: 2}

	id := history.Reserve()
	if !history.Commit(id, "module", "target", "result", true) {
		t.Fatal("First commit of a reserved ID was not recorded")
	}
	if history.Commit(id, "module", "target", "duplicate", false) {
		t.Fatal("Repeated commit of the same ID was recorded")
	}

	savedResults := history.List()
	if len(savedResults) != 1 {
		t.Fatalf("Expected exactly 1 result after repeated commits, got %d", len(savedResults))
	}
	if savedResults[0].DebugOutput != "result" {
		t.Errorf("Repeated commit overwrote the first result: %s", savedResults[0].DebugOutput)
	}
}

func TestHistoryCommitDropsExpiredResults(t *testing.T) {
	history := &ResultHistory{MaxResults: 2}

	// Reserve an ID, then let both retention windows move past it.
	id := history.Reserve()
	for i := range 5 {
		history.Add("module", "target", fmt.Sprintf("result %d", i), true)
	}

	if history.Commit(id, "module", "target", "late result", false) {
		t.Fatal("Late result was committed although its retention window had expired")
	}
	for _, r := range history.List() {
		if r.DebugOutput == "late result" {
			t.Fatal("Expired late result found in history")
		}
	}
}

func TestHistoryCommitRejectsUnreservedID(t *testing.T) {
	history := &ResultHistory{MaxResults: 2}

	if history.Commit(42, "module", "target", "result", true) {
		t.Error("Commit of an unreserved ID was recorded")
	}
	if history.Commit(-1, "module", "target", "result", true) {
		t.Error("Commit of a negative ID was recorded")
	}
	if len(history.List()) != 0 {
		t.Error("Rejected commits left entries in the history")
	}
}

func TestHistoryCommitOutOfOrderKeepsOrdering(t *testing.T) {
	history := &ResultHistory{MaxResults: 5}

	first := history.Reserve()
	second := history.Reserve()
	// The second probe finishes before the first one.
	history.Commit(second, "module", "target", "second", true)
	history.Commit(first, "module", "target", "first", true)

	savedResults := history.List()
	if len(savedResults) != 2 {
		t.Fatalf("Expected 2 results, got %d", len(savedResults))
	}
	if savedResults[0].ID != first || savedResults[1].ID != second {
		t.Errorf("Out-of-order commits corrupted result ordering: got IDs %d, %d", savedResults[0].ID, savedResults[1].ID)
	}
}

func TestHistoryListDoesNotShareInternalState(t *testing.T) {
	history := &ResultHistory{MaxResults: 10}
	// Give the preserved failures slice spare capacity: appending the recent
	// results onto it must not write into that shared backing array.
	history.preservedFailedResults = make([]*Result, 1, 4)
	history.preservedFailedResults[0] = &Result{ID: 0, DebugOutput: "preserved"}
	history.results = []*Result{{ID: 1, DebugOutput: "recent"}}

	savedResults := history.List()
	if len(savedResults) != 2 || savedResults[1].DebugOutput != "recent" {
		t.Fatalf("List returned unexpected results: %v", savedResults)
	}

	// A later commit growing preservedFailedResults must not overwrite what
	// the previous List call returned.
	history.preservedFailedResults = append(history.preservedFailedResults, &Result{ID: 2, DebugOutput: "new preserved"})
	if savedResults[1].DebugOutput != "recent" {
		t.Errorf("Previously listed result was mutated by a later commit: %s", savedResults[1].DebugOutput)
	}
}

func TestHistoryGetByTargetAndModule(t *testing.T) {
	history := &ResultHistory{MaxResults: 3}

	history.Add("module-0", "target-0", fmt.Sprintf("result %d", history.nextID), true)
	history.Add("module-1", "target-1", fmt.Sprintf("result %d", history.nextID), false)
	history.Add("module-0", "target-1", fmt.Sprintf("result %d", history.nextID), false)

	// Get a result by existing target and non-matching module
	if history.GetByTargetAndModule("target-1", "module-5") != nil {
		t.Errorf("Incorrectly found a result in history by target for [target-1,module-5]")
	}

	// Get a result by existing target and matching module
	if result := history.GetByTargetAndModule("target-1", "module-1"); result == nil {
		t.Errorf("Incorrectly found no result in history by target for [target-1,module-1]")
	} else {
		if result.Target != "target-1" {
			t.Errorf("Error finding the result in history by target and module for target: expected \"%s\" and got \"%s\"", "target-1", result.Target)
		}
		if result.ModuleName != "module-1" {
			t.Errorf("Error finding the result in history by target and module for target: expected \"%s\" and got \"%s\"", "module-1", result.ModuleName)
		}
	}
}
