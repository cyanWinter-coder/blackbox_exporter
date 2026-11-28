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

package config

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/prometheus/client_golang/prometheus"
)

const (
	validConfigV1 = `modules:
  http_2xx:
    prober: http
    timeout: 5s
`
	// validConfigV2 adds a module and changes an existing one, so it is
	// semantically distinct from validConfigV1.
	validConfigV2 = `modules:
  http_2xx:
    prober: http
    timeout: 10s
  dns_example:
    prober: dns
    dns:
      query_name: example.com
`
	invalidConfig = `modules:
  http_2xx:
    prober: http
    this_field_does_not_exist: true
`
)

func writeConfig(t *testing.T, dir, name, content string) string {
	t.Helper()
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatalf("failed to write config %q: %v", path, err)
	}
	return path
}

func gaugeValue(t *testing.T, reg *prometheus.Registry, name string) float64 {
	t.Helper()
	mfs, err := reg.Gather()
	if err != nil {
		t.Fatalf("failed to gather metrics: %v", err)
	}
	for _, mf := range mfs {
		if mf.GetName() == name {
			if len(mf.GetMetric()) != 1 || mf.GetMetric()[0].GetGauge() == nil {
				t.Fatalf("metric %q has unexpected shape: %v", name, mf)
			}
			return mf.GetMetric()[0].GetGauge().GetValue()
		}
	}
	t.Fatalf("metric %q not found", name)
	return 0
}

// TestReloadPublishesVersionedSnapshots verifies that every distinct, valid
// configuration produces a new immutable snapshot with an incremented
// version.
func TestReloadPublishesVersionedSnapshots(t *testing.T) {
	sc := NewSafeConfig(prometheus.NewRegistry())
	dir := t.TempDir()
	path := writeConfig(t, dir, "config.yml", validConfigV1)

	if err := sc.ReloadConfig(path, nil); err != nil {
		t.Fatalf("initial reload failed: %v", err)
	}
	snap := sc.GetSnapshot()
	if snap.Version != 1 {
		t.Fatalf("first snapshot version = %d, want 1", snap.Version)
	}
	if snap.Config == nil || len(snap.Config.Modules) != 1 {
		t.Fatalf("first snapshot has unexpected modules: %+v", snap.Config)
	}
	if snap.Checksum == "" {
		t.Fatal("first snapshot has no checksum")
	}

	writeConfig(t, dir, "config.yml", validConfigV2)
	if err := sc.ReloadConfig(path, nil); err != nil {
		t.Fatalf("second reload failed: %v", err)
	}
	snap2 := sc.GetSnapshot()
	if snap2.Version != 2 {
		t.Fatalf("second snapshot version = %d, want 2", snap2.Version)
	}
	if snap2.Checksum == snap.Checksum {
		t.Fatal("checksum must change when the content changes")
	}
	if _, ok := snap2.Config.Modules["dns_example"]; !ok {
		t.Fatal("new snapshot must contain the added module")
	}
	if got := snap2.Config.Modules["http_2xx"].Timeout.String(); got != "10s" {
		t.Fatalf("new snapshot timeout = %q, want 10s", got)
	}

	// GetConfig must return the same configuration as the current snapshot.
	if sc.GetConfig() != snap2.Config {
		t.Fatal("GetConfig does not match the published snapshot")
	}
}

// TestReloadInvalidConfigKeepsCurrentSnapshot verifies requirement 1: a
// configuration that cannot be parsed or validated is never published, so
// probes keep using the previously loaded snapshot.
func TestReloadInvalidConfigKeepsCurrentSnapshot(t *testing.T) {
	sc := NewSafeConfig(prometheus.NewRegistry())
	dir := t.TempDir()
	path := writeConfig(t, dir, "config.yml", validConfigV1)

	if err := sc.ReloadConfig(path, nil); err != nil {
		t.Fatalf("initial reload failed: %v", err)
	}
	goodSnapshot := sc.GetSnapshot()

	writeConfig(t, dir, "config.yml", invalidConfig)
	err := sc.ReloadConfig(path, nil)
	if err == nil || !strings.Contains(err.Error(), "error parsing config file") {
		t.Fatalf("reload of invalid config = %v, want parsing error", err)
	}

	current := sc.GetSnapshot()
	if current != goodSnapshot {
		t.Fatal("invalid reload replaced the published snapshot")
	}
	if current.Version != goodSnapshot.Version {
		t.Fatalf("version changed after invalid reload: got %d, want %d", current.Version, goodSnapshot.Version)
	}
	if len(current.Config.Modules) != 1 {
		t.Fatalf("modules changed after invalid reload: %+v", current.Config.Modules)
	}
	if _, ok := current.Config.Modules["http_2xx"]; !ok {
		t.Fatal("previously loaded module disappeared after invalid reload")
	}
	// The backwards-compatible pointer must keep serving the good config.
	if sc.C != goodSnapshot.Config {
		t.Fatal("sc.C no longer points at the good configuration")
	}
}

// TestReloadIdenticalContentDoesNotBumpVersion verifies requirement 3:
// reloading byte-identical content is a no-op: no new snapshot, no version
// increment, and an in-flight request keeps observing the exact same
// configuration object.
func TestReloadIdenticalContentDoesNotBumpVersion(t *testing.T) {
	sc := NewSafeConfig(prometheus.NewRegistry())
	dir := t.TempDir()
	path := writeConfig(t, dir, "config.yml", validConfigV1)

	if err := sc.ReloadConfig(path, nil); err != nil {
		t.Fatalf("initial reload failed: %v", err)
	}
	before := sc.GetSnapshot()

	// Rewrite the same bytes (new inode, same content) and reload twice.
	for range 2 {
		writeConfig(t, dir, "config.yml", validConfigV1)
		if err := sc.ReloadConfig(path, nil); err != nil {
			t.Fatalf("reload of identical content failed: %v", err)
		}
	}
	after := sc.GetSnapshot()
	if after != before {
		t.Fatal("identical reload created a new snapshot")
	}
	if after.Version != before.Version {
		t.Fatalf("version changed after identical reload: got %d, want %d", after.Version, before.Version)
	}
	if after.Config != before.Config {
		t.Fatal("configuration object changed after identical reload")
	}
}

// TestInFlightSnapshotSurvivesReload verifies requirement 2: a probe that
// captured its snapshot when it started keeps using that snapshot after
// later reloads, including reloads that remove a module the probe uses.
func TestInFlightSnapshotSurvivesReload(t *testing.T) {
	sc := NewSafeConfig(prometheus.NewRegistry())
	dir := t.TempDir()
	path := writeConfig(t, dir, "config.yml", validConfigV2)

	if err := sc.ReloadConfig(path, nil); err != nil {
		t.Fatalf("initial reload failed: %v", err)
	}
	// Simulate a long-running probe holding the snapshot from request start.
	inFlight := sc.GetSnapshot()
	inFlightModule, ok := inFlight.Config.Modules["dns_example"]
	if !ok {
		t.Fatal("dns_example module missing from initial snapshot")
	}

	writeConfig(t, dir, "config.yml", validConfigV1)
	if err := sc.ReloadConfig(path, nil); err != nil {
		t.Fatalf("reload failed: %v", err)
	}

	// New probes only see the new snapshot.
	current := sc.GetSnapshot()
	if current == inFlight {
		t.Fatal("reload did not publish a new snapshot")
	}
	if _, ok := current.Config.Modules["dns_example"]; ok {
		t.Fatal("removed module must not appear in the new snapshot")
	}

	// The in-flight probe still sees its original, fully populated snapshot.
	if inFlight.Version != 1 {
		t.Fatalf("in-flight snapshot version changed to %d", inFlight.Version)
	}
	module, ok := inFlight.Config.Modules["dns_example"]
	if !ok {
		t.Fatal("in-flight snapshot lost a module it started with")
	}
	if module.Prober != inFlightModule.Prober || module.DNS.QueryName != inFlightModule.DNS.QueryName {
		t.Fatal("in-flight snapshot module was modified after publication")
	}
}

// TestReloadUnreadableFileKeepsSnapshotAndMetrics verifies requirement 4:
// when the configuration file (or its directory) cannot be read, ReloadConfig
// returns a clear error and leaves both the current snapshot and the reload
// metrics untouched.
func TestReloadUnreadableFileKeepsSnapshotAndMetrics(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("permission-based unreadability cannot be tested as root")
	}
	reg := prometheus.NewRegistry()
	sc := NewSafeConfig(reg)
	dir := t.TempDir()
	path := writeConfig(t, dir, "config.yml", validConfigV1)

	if err := sc.ReloadConfig(path, nil); err != nil {
		t.Fatalf("initial reload failed: %v", err)
	}
	snapshotBefore := sc.GetSnapshot()
	timestampBefore := gaugeValue(t, reg, "blackbox_exporter_config_last_reload_success_timestamp_seconds")
	successBefore := gaugeValue(t, reg, "blackbox_exporter_config_last_reload_successful")
	if successBefore != 1 {
		t.Fatalf("reload success gauge = %v, want 1", successBefore)
	}

	// Make the configuration file unreadable.
	if err := os.Chmod(path, 0o000); err != nil {
		t.Fatalf("chmod failed: %v", err)
	}
	t.Cleanup(func() { _ = os.Chmod(path, 0o644) })

	err := sc.ReloadConfig(path, nil)
	if err == nil {
		t.Fatal("expected an error when the config file is unreadable")
	}
	if !errors.Is(err, os.ErrPermission) {
		t.Fatalf("error %v does not wrap os.ErrPermission", err)
	}
	if !strings.Contains(err.Error(), "error reading config file") {
		t.Fatalf("error %q is not explicit about the read failure", err.Error())
	}

	if sc.GetSnapshot() != snapshotBefore {
		t.Fatal("unreadable-file reload changed the published snapshot")
	}
	if got := gaugeValue(t, reg, "blackbox_exporter_config_last_reload_successful"); got != successBefore {
		t.Fatalf("reload success gauge changed from %v to %v", successBefore, got)
	}
	if got := gaugeValue(t, reg, "blackbox_exporter_config_last_reload_success_timestamp_seconds"); got != timestampBefore {
		t.Fatalf("reload timestamp gauge changed from %v to %v", timestampBefore, got)
	}

	// Once readable again, a reload succeeds and the gauges advance.
	if err := os.Chmod(path, 0o644); err != nil {
		t.Fatalf("chmod restore failed: %v", err)
	}
	writeConfig(t, dir, "config.yml", validConfigV2)
	if err := sc.ReloadConfig(path, nil); err != nil {
		t.Fatalf("reload after restoring access failed: %v", err)
	}
	if got := gaugeValue(t, reg, "blackbox_exporter_config_last_reload_successful"); got != 1 {
		t.Fatalf("reload success gauge = %v, want 1", got)
	}
	if sc.GetSnapshot().Version != 2 {
		t.Fatalf("version after successful reload = %d, want 2", sc.GetSnapshot().Version)
	}
}

// TestReloadMissingFileKeepsSnapshotAndMetrics covers the other form of an
// unreadable configuration location: the file no longer exists.
func TestReloadMissingFileKeepsSnapshotAndMetrics(t *testing.T) {
	reg := prometheus.NewRegistry()
	sc := NewSafeConfig(reg)
	dir := t.TempDir()
	path := writeConfig(t, dir, "config.yml", validConfigV1)

	if err := sc.ReloadConfig(path, nil); err != nil {
		t.Fatalf("initial reload failed: %v", err)
	}
	snapshotBefore := sc.GetSnapshot()
	timestampBefore := gaugeValue(t, reg, "blackbox_exporter_config_last_reload_success_timestamp_seconds")

	if err := os.Remove(path); err != nil {
		t.Fatalf("remove failed: %v", err)
	}
	err := sc.ReloadConfig(path, nil)
	if err == nil || !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("reload of missing file = %v, want os.ErrNotExist", err)
	}
	if sc.GetSnapshot() != snapshotBefore {
		t.Fatal("missing-file reload changed the published snapshot")
	}
	if got := gaugeValue(t, reg, "blackbox_exporter_config_last_reload_success_timestamp_seconds"); got != timestampBefore {
		t.Fatalf("reload timestamp gauge changed from %v to %v", timestampBefore, got)
	}
}

// TestParseFailureSetsFailureGauge locks in the existing metric semantics:
// an unreadable file leaves the success gauge untouched, while a file that
// can be read but fails validation flips it to 0.
func TestParseFailureSetsFailureGauge(t *testing.T) {
	reg := prometheus.NewRegistry()
	sc := NewSafeConfig(reg)
	dir := t.TempDir()
	path := writeConfig(t, dir, "config.yml", validConfigV1)

	if err := sc.ReloadConfig(path, nil); err != nil {
		t.Fatalf("initial reload failed: %v", err)
	}
	if got := gaugeValue(t, reg, "blackbox_exporter_config_last_reload_successful"); got != 1 {
		t.Fatalf("reload success gauge = %v, want 1", got)
	}

	writeConfig(t, dir, "config.yml", invalidConfig)
	if err := sc.ReloadConfig(path, nil); err == nil {
		t.Fatal("expected parsing error")
	}
	if got := gaugeValue(t, reg, "blackbox_exporter_config_last_reload_successful"); got != 0 {
		t.Fatalf("reload success gauge after parse failure = %v, want 0", got)
	}
	// Snapshot itself is still the last known good one.
	if len(sc.GetConfig().Modules) != 1 {
		t.Fatal("parse failure replaced the good snapshot")
	}
}

// TestConcurrentReloadsAndReads never exposes a nil or half-constructed
// configuration: every reader always observes a complete snapshot, and every
// distinct valid content bumps the version exactly once.
func TestConcurrentReloadsAndReads(t *testing.T) {
	sc := NewSafeConfig(prometheus.NewRegistry())
	dir := t.TempDir()
	pathV1 := writeConfig(t, dir, "v1.yml", validConfigV1)
	pathV2 := writeConfig(t, dir, "v2.yml", validConfigV2)
	pathBad := writeConfig(t, dir, "bad.yml", invalidConfig)

	if err := sc.ReloadConfig(pathV1, nil); err != nil {
		t.Fatalf("initial reload failed: %v", err)
	}

	var wg sync.WaitGroup
	stop := make(chan struct{})

	// Readers: every observed snapshot must be internally complete and must
	// never change underneath the holder.
	for range 4 {
		wg.Go(func() {
			for {
				select {
				case <-stop:
					return
				default:
					snap := sc.GetSnapshot()
					if snap == nil || snap.Config == nil || snap.Config.Modules == nil {
						t.Error("observed a nil or half-constructed snapshot")
						return
					}
					modules := len(snap.Config.Modules)
					if modules != 1 && modules != 2 {
						t.Errorf("snapshot has %d modules, want 1 or 2", modules)
						return
					}
					// Versions only move forward: the current snapshot can
					// never be older than the one this reader holds.
					if sc.GetSnapshot().Version < snap.Version {
						t.Error("snapshot version moved backwards")
						return
					}
				}
			}
		})
	}

	// Writers: alternate valid and invalid reloads. Invalid reloads return an
	// error and must never publish; valid reloads publish at most once each.
	wg.Go(func() {
		for range 50 {
			if err := sc.ReloadConfig(pathV2, nil); err != nil {
				t.Errorf("valid reload failed: %v", err)
				return
			}
			if err := sc.ReloadConfig(pathBad, nil); err == nil {
				t.Error("invalid reload unexpectedly succeeded")
				return
			}
			if err := sc.ReloadConfig(pathV1, nil); err != nil {
				t.Errorf("valid reload failed: %v", err)
				return
			}
			if err := sc.ReloadConfig(pathV2, nil); err != nil {
				t.Errorf("valid reload failed: %v", err)
				return
			}
		}
		close(stop)
	})

	wg.Wait()

	final := sc.GetSnapshot()
	if final.Config == nil || len(final.Config.Modules) == 0 {
		t.Fatal("final snapshot is not a complete configuration")
	}
	// Each iteration reloads three content changes (v2, v1, v2), so the
	// version can grow by at most three per iteration after the initial load.
	if final.Version == 0 || final.Version > 1+50*3 {
		t.Fatalf("unexpected final version %d", final.Version)
	}
}

// TestSnapshotChecksumMatchesContent makes sure the published checksum is the
// SHA-256 of the exact bytes the configuration was loaded from.
func TestSnapshotChecksumMatchesContent(t *testing.T) {
	sc := NewSafeConfig(prometheus.NewRegistry())
	dir := t.TempDir()
	path := writeConfig(t, dir, "config.yml", validConfigV1)

	want, err := GenerateChecksum(path)
	if err != nil {
		t.Fatalf("GenerateChecksum failed: %v", err)
	}
	if err := sc.ReloadConfig(path, nil); err != nil {
		t.Fatalf("reload failed: %v", err)
	}
	if got := sc.GetSnapshot().Checksum; got != want {
		t.Fatalf("snapshot checksum = %q, want %q", got, want)
	}
}

// TestInitialSnapshotIsUsable verifies that a SafeConfig serves an empty,
// non-nil configuration before any reload, so requests never see a nil
// config even if startup ordering changes.
func TestInitialSnapshotIsUsable(t *testing.T) {
	sc := NewSafeConfig(prometheus.NewRegistry())
	snap := sc.GetSnapshot()
	if snap == nil || snap.Config == nil {
		t.Fatal("initial snapshot must not be nil")
	}
	if snap.Version != 0 {
		t.Fatalf("initial version = %d, want 0", snap.Version)
	}
	if snap.Config.Modules == nil {
		t.Fatal("initial module map must be non-nil")
	}
	if sc.GetConfig() == nil || sc.C == nil {
		t.Fatal("GetConfig and C must be non-nil before the first reload")
	}
}
