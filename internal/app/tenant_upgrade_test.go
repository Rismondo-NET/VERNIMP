package app

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/instancelock"
	"github.com/Rismondo-NET/VERNIMP/internal/tenancy"
)

func TestSplitStopLineage(t *testing.T) {
	old := splitStop{Version: "0.1.37", ID: "stop_fixture", Files: []stoppedDatabase{{Instance: "a"}, {Instance: "b"}}}
	raw, err := json.Marshal(old)
	splitCheck(t, err)
	if bytes.Contains(raw, []byte("Upgrades")) || !old.lineage("0.1.37") || old.lineage("0.1.36") || old.lineage("") {
		t.Fatal("stop without upgrades changed meaning")
	}
	from := old.digest()
	pkg := sha256.Sum256([]byte("fixture package"))
	next := old.upgraded(from, "0.1.38", pkg)
	if next.upgraded(from, "0.1.38", pkg).ID != next.ID || old.upgraded(from, "0.1.39", pkg).ID == next.ID ||
		old.upgraded(from, "0.1.38", sha256.Sum256(nil)).ID == next.ID || next.digest() == from {
		t.Fatal("successor is not bound to its inputs")
	}
	if old.Version != "0.1.37" || old.Upgrades != nil || &old.Files[0] == &next.Files[0] {
		t.Fatal("upgrade changed the spent stop")
	}
	if !next.lineage("0.1.37") || next.lineage("0.1.38") || next.origin() != "0.1.37" {
		t.Fatal("valid lineage rejected")
	}
	third := next.upgraded(next.digest(), "0.2.0", pkg)
	if !third.lineage("0.1.37") || len(third.Upgrades) != 2 || len(next.Upgrades) != 1 {
		t.Fatal("second upgrade lost its lineage")
	}
	// An older program ignores the field and fails the canonical comparison.
	raw, err = json.Marshal(next)
	splitCheck(t, err)
	var legacy struct {
		splitRuntimeStore
		First   splitStartExpectation
		Version string
		ID      string
		Files   []stoppedDatabase
	}
	splitCheck(t, json.Unmarshal(raw, &legacy))
	if again, _ := json.Marshal(legacy); bytes.Equal(again, raw) {
		t.Fatal("upgraded stop readable without its lineage")
	}
	forge := func(edit func(*splitStop)) {
		t.Helper()
		s := third
		s.Upgrades = append([]splitUpgrade(nil), third.Upgrades...)
		edit(&s)
		if s.lineage("0.1.37") {
			t.Fatal("forged lineage accepted")
		}
	}
	forge(func(s *splitStop) { s.Version = "0.3.0" })
	forge(func(s *splitStop) { s.Upgrades[1].FromVersion = "0.1.37" })
	forge(func(s *splitStop) { s.Upgrades[0].ToVersion, s.Upgrades[1].FromVersion = "0.1.36", "0.1.36" })
	forge(func(s *splitStop) { s.Upgrades[1].ToVersion, s.Version = "0.1.38", "0.1.38" })
	forge(func(s *splitStop) { s.Upgrades[1].ToVersion, s.Version = "0.2.0-rc.1", "0.2.0-rc.1" })
	forge(func(s *splitStop) { s.Upgrades[1].From = s.Upgrades[0].From })
	forge(func(s *splitStop) { s.Upgrades[0].From = [32]byte{} })
	forge(func(s *splitStop) { s.Upgrades[1].Package = [32]byte{} })
	forge(func(s *splitStop) { s.Upgrades = s.Upgrades[1:] })
	for _, pair := range [][2]string{{"0.1.37", "0.1.37"}, {"0.1.37", "0.1.36"}, {"0.1.37", "0.1.38-rc.1"},
		{"0.1.37", "v0.1.38"}, {"0.1.37", "0.1.038"}, {"0.1.37-dev.0", "0.1.38"}, {"", "0.1.38"}} {
		if stableUpgrade(pair[0], pair[1]) {
			t.Fatalf("accepted %s -> %s", pair[0], pair[1])
		}
	}
	if !stableUpgrade("0.1.37", "0.1.38") || !stableUpgrade("0.9.9", "0.10.0") || !stableUpgrade("0.1.37", "1.0.0") {
		t.Fatal("stable upgrade rejected")
	}
}

// checkTenantUpgrade runs on the real closed conversion generation. It
// changes the version twice, with a supervised run and stop in between, and
// returns the launch and version the caller must start next.
func checkTenantUpgrade(t *testing.T, l TenantLaunch, cfg Config, opt Options) (TenantLaunch, string) {
	t.Helper()
	ctx := t.Context()
	clk := opt.Clock
	yes := func() bool { return true }
	reject := func(err error) {
		t.Helper()
		if !errors.Is(err, tenancy.ErrUnavailable) {
			t.Fatal("expected upgrade operation to fail closed")
		}
	}
	refuse := func(got [32]byte, err error) {
		t.Helper()
		reject(err)
		if got != [32]byte{} {
			t.Fatal("refusal returned a digest")
		}
	}
	unspent := func(launch TenantLaunch) {
		t.Helper()
		splitCheck(t, launch.CheckRestart(ctx, cfg, clk))
	}
	pkg := sha256.Sum256([]byte("fixture package 0.1.38"))
	const target = "0.1.38"
	oldName := filepath.Join(l.Records, stopRecordName(l.Previous))
	oldRaw, err := os.ReadFile(oldName)
	splitCheck(t, err)

	// Nothing is spent on invalid input, a lost lock or changed files.
	for _, bad := range []string{l.Version, "0.1.36", "0.1.38-rc.1", "v0.1.38", "0.1.038", ""} {
		refuse(l.UpgradeStopped(ctx, cfg, clk, bad, pkg, yes))
	}
	refuse(l.UpgradeStopped(ctx, cfg, clk, target, [32]byte{}, yes))
	refuse(l.UpgradeStopped(ctx, cfg, clk, target, pkg, nil))
	refuse(l.UpgradeStopped(ctx, cfg, clk, target, pkg, func() bool { return false }))
	stale := l
	stale.Previous[0] ^= 1
	refuse(stale.UpgradeStopped(ctx, cfg, clk, target, pkg, yes))
	first := l
	first.First = l.State
	refuse(first.UpgradeStopped(ctx, cfg, clk, target, pkg, yes))
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	refuse(l.UpgradeStopped(cancelled, cfg, clk, target, pkg, yes))
	lock, err := instancelock.AcquireOffline(cfg.Database+".lock", nil)
	splitCheck(t, err)
	refuse(l.UpgradeStopped(ctx, cfg, clk, target, pkg, yes))
	splitCheck(t, lock.Release())
	data, err := os.ReadFile(cfg.Database)
	splitCheck(t, err)
	data[len(data)-1] ^= 1
	splitCheck(t, os.WriteFile(cfg.Database, data, 0600))
	refuse(l.UpgradeStopped(ctx, cfg, clk, target, pkg, yes))
	data[len(data)-1] ^= 1
	splitCheck(t, os.WriteFile(cfg.Database, data, 0600))
	refuse(l.UpgradedStop(ctx, cfg, clk, target, pkg))
	unspent(l)
	export := t.TempDir()
	splitCheck(t, os.Chmod(export, 0700))
	splitCheck(t, l.ExportStopped(ctx, cfg, clk, export, yes))
	reject(l.CheckUpgradeForwardOnly(ctx, cfg, clk, target, pkg, yes))
	refuse(l.CommitTenantUpgrade(ctx, cfg, clk, target, pkg, t.TempDir(), yes))
	splitCheck(t, l.RollbackTenantSchema(ctx, cfg, clk, target, pkg, yes))
	unspent(l)

	// Lose the lock right before consumption. The record may remain, the
	// old stop stays pending, and a retry reuses the identical record.
	records := func() int {
		t.Helper()
		names, err := filepath.Glob(filepath.Join(l.Records, "stop-*.json"))
		splitCheck(t, err)
		return len(names)
	}
	before := records()
	calls := 0
	refuse(l.UpgradeStopped(ctx, cfg, clk, target, pkg, func() bool { calls++; return calls < 2 }))
	if calls < 2 || records() != before+1 {
		t.Fatal("guard not rechecked between record and consumption")
	}
	unspent(l)
	// Simulate an interruption between consumption and publication.
	slot, dir, err := l.storage(cfg).open(ctx)
	splitCheck(t, err)
	splitCheck(t, slot.Consume(ctx, l.Previous))
	slot.Key.Zero()
	splitCheck(t, dir.Close())
	refuse(l.UpgradeStopped(ctx, cfg, clk, target, pkg, yes))
	refuse(l.UpgradedStop(ctx, cfg, clk, target, pkg))
	reject(l.CheckRestart(ctx, cfg, clk))
	refuse(l.CompleteUpgrade(ctx, cfg, clk, target, pkg, func() bool { return false }))
	refuse(l.CompleteUpgrade(ctx, cfg, clk, target, sha256.Sum256(nil), yes))
	refuse(l.CompleteUpgrade(ctx, cfg, clk, "0.1.39", pkg, yes))
	refuse(stale.CompleteUpgrade(ctx, cfg, clk, target, pkg, yes))
	splitCheck(t, os.WriteFile(cfg.Database+"-wal", nil, 0600))
	refuse(l.CompleteUpgrade(ctx, cfg, clk, target, pkg, yes))
	splitCheck(t, os.Remove(cfg.Database+"-wal"))
	data[len(data)-1] ^= 1
	splitCheck(t, os.WriteFile(cfg.Database, data, 0600))
	refuse(l.CompleteUpgrade(ctx, cfg, clk, target, pkg, yes))
	data[len(data)-1] ^= 1
	splitCheck(t, os.WriteFile(cfg.Database, data, 0600))
	written, err := filepath.Glob(filepath.Join(l.Records, "stop-*.json"))
	splitCheck(t, err)
	var successor string
	for _, name := range written {
		raw, err := os.ReadFile(name)
		splitCheck(t, err)
		if bytes.Contains(raw, []byte(`"Upgrades"`)) {
			successor = name
		}
	}
	if successor == "" {
		t.Fatal("successor record missing before consumption")
	}
	splitCheck(t, os.Rename(successor, successor+".held"))
	reject(l.CheckUpgradeForwardOnly(ctx, cfg, clk, target, pkg, yes))
	refuse(l.CompleteUpgrade(ctx, cfg, clk, target, pkg, yes))
	splitCheck(t, os.Rename(successor+".held", successor))
	reject(l.CheckRestart(ctx, cfg, clk))
	reject(l.RollbackTenantSchema(ctx, cfg, clk, target, pkg, yes))
	reject(l.CheckUpgradeForwardOnly(ctx, cfg, clk, target, sha256.Sum256(nil), yes))
	splitCheck(t, l.CheckUpgradeForwardOnly(ctx, cfg, clk, target, pkg, yes))
	refuse(l.UpgradedStop(ctx, cfg, clk, target, pkg))
	next, err := l.CommitTenantUpgrade(ctx, cfg, clk, target, pkg, export, yes)
	splitCheck(t, err)
	if records() != before+1 || filepath.Join(l.Records, stopRecordName(next)) != successor {
		t.Fatal("completion did not publish the record written before consumption")
	}
	refuse(l.CompleteUpgrade(ctx, cfg, clk, target, pkg, yes))
	if next == [32]byte{} || next == l.Previous {
		t.Fatal("no successor")
	}
	// A lost response is reconciled by readback, never by a second effect.
	again, err := l.UpgradeStopped(ctx, cfg, clk, target, pkg, yes)
	splitCheck(t, err)
	recovered, err := l.UpgradedStop(ctx, cfg, clk, target, pkg)
	splitCheck(t, err)
	if again != next || recovered != next {
		t.Fatal("successor not stable after readback")
	}
	splitCheck(t, l.CheckUpgradedStop(ctx, cfg, clk, target, pkg, next))
	wrong := next
	wrong[0] ^= 1
	reject(l.CheckUpgradedStop(ctx, cfg, clk, target, pkg, wrong))
	reject(l.CheckUpgradedStop(ctx, cfg, clk, "0.1.39", pkg, next))
	reject(l.CheckUpgradedStop(ctx, cfg, clk, target, sha256.Sum256(nil), next))
	reject(stale.CheckUpgradedStop(ctx, cfg, clk, target, pkg, next))
	// The spent stop cannot start, nor feed a different upgrade.
	reject(l.CheckRestart(ctx, cfg, clk))
	refuse(l.UpgradeStopped(ctx, cfg, clk, "0.1.39", pkg, yes))
	refuse(l.UpgradeStopped(ctx, cfg, clk, target, sha256.Sum256(nil), yes))
	if got, err := l.open(ctx, cfg, opt); got != nil || err == nil {
		t.Fatal("spent stop started the old version")
	}
	if raw, err := os.ReadFile(oldName); err != nil || !bytes.Equal(raw, oldRaw) {
		t.Fatal("old stop record changed")
	}
	upgraded := l
	upgraded.Version, upgraded.Previous = target, next
	splitCheck(t, l.CheckUpgradeForwardOnly(ctx, cfg, clk, target, pkg, yes))
	splitCheck(t, upgraded.CheckUpgradeResult(ctx, cfg, clk, l.Version, pkg))
	reject(upgraded.CheckUpgradeResult(ctx, cfg, clk, l.Version, sha256.Sum256(nil)))
	splitCheck(t, upgraded.CheckLaunch(ctx, cfg, clk, target))
	if upgraded.CheckLaunch(ctx, cfg, clk, l.Version) == nil {
		t.Fatal("old program accepted the upgraded stop")
	}
	// A downgrade from the successor is refused before any effect.
	refuse(upgraded.UpgradeStopped(ctx, cfg, clk, l.Version, pkg, yes))
	splitCheck(t, upgraded.CheckRestart(ctx, cfg, clk))

	// Run and stop under the new version, recover a live checkpoint, then
	// upgrade again from a stop that the new runtime wrote itself.
	v2 := opt
	v2.Version = target
	upgraded = checkLiveCheckpoint(t, upgraded, cfg, v2)
	if upgraded.Previous == next {
		t.Fatal("new version did not replace its start")
	}
	a, err := upgraded.open(ctx, cfg, v2)
	splitCheck(t, err)
	stop, err := upgraded.storage(cfg).stop(ctx, a)
	splitCheck(t, err)
	if stop.Version != target || len(stop.Upgrades) != 1 || stop.Upgrades[0].From != l.Previous || stop.Upgrades[0].Package != pkg {
		t.Fatal("later stop lost the upgrade lineage")
	}
	splitCheck(t, upgraded.CheckStop(ctx, cfg, clk, stop.digest()))
	upgraded.Previous = stop.digest()
	splitCheck(t, upgraded.CheckRestart(ctx, cfg, clk))
	pkg3 := sha256.Sum256([]byte("fixture package 0.2.0"))
	before = records()
	calls = 0
	refuse(upgraded.UpgradeStopped(ctx, cfg, clk, "0.2.0", pkg3, func() bool { calls++; return calls < 2 }))
	if records() != before+1 {
		t.Fatal("guard not rechecked between record and consumption")
	}
	splitCheck(t, upgraded.CheckRestart(ctx, cfg, clk))
	refuse(upgraded.CompleteUpgrade(ctx, cfg, clk, "0.2.0", pkg3, yes))
	copy3 := t.TempDir()
	splitCheck(t, os.Chmod(copy3, 0700))
	splitCheck(t, upgraded.ExportStopped(ctx, cfg, clk, copy3, yes))
	third, err := upgraded.CommitTenantUpgrade(ctx, cfg, clk, "0.2.0", pkg3, copy3, yes)
	splitCheck(t, err)
	if records() != before+1 {
		t.Fatal("retry did not reuse the identical record")
	}
	refuse(upgraded.CompleteUpgrade(ctx, cfg, clk, "0.2.0", pkg3, yes))
	splitCheck(t, upgraded.CheckUpgradedStop(ctx, cfg, clk, "0.2.0", pkg3, third))
	reject(upgraded.CheckRestart(ctx, cfg, clk))
	final := upgraded
	final.Version, final.Previous = "0.2.0", third
	splitCheck(t, final.CheckLaunch(ctx, cfg, clk, "0.2.0"))
	return final, "0.2.0"
}
