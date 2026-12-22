package app

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/instancelock"
	"github.com/Rismondo-NET/VERNIMP/internal/tenancy"
)

// Reuse the real closed conversion generation. The normal startup that
// follows this check proves that no stop receipt or enrollment was spent.
func checkStoppedRepair(t *testing.T, l TenantLaunch, cfg Config, clk clock.Clock, stop splitStop) {
	t.Helper()
	ctx := t.Context()
	private := func() string {
		dir := t.TempDir()
		splitCheck(t, os.Chmod(dir, 0700))
		return dir
	}
	dir := private()
	yes := func() bool { return true }
	no := func() bool { return false }
	reject := func(err error) {
		t.Helper()
		if !errors.Is(err, tenancy.ErrUnavailable) {
			t.Fatal("expected stopped operation to fail closed")
		}
	}
	repair := func() error { return l.RepairStopped(ctx, cfg, clk, dir, yes) }
	stale := l
	stale.Previous[0] ^= 1
	reject(l.ExportStopped(ctx, cfg, clk, dir, no))
	reject(l.ExportStopped(ctx, cfg, clk, l.Records, yes))
	reject(stale.ExportStopped(ctx, cfg, clk, dir, yes))
	lock, err := instancelock.AcquireOffline(cfg.Database+".lock", nil)
	splitCheck(t, err)
	reject(l.ExportStopped(ctx, cfg, clk, dir, yes))
	splitCheck(t, lock.Release())
	partial := private()
	scope, cancel := context.WithCancel(ctx)
	defer cancel()
	reject(l.ExportStopped(scope, cfg, clk, partial, func() bool {
		if _, err := os.Lstat(filepath.Join(partial, "platform.db")); err == nil {
			cancel()
		}
		return true
	}))
	if scope.Err() == nil {
		t.Fatal("did not reach first file")
	}
	if _, err := os.Lstat(filepath.Join(partial, stoppedCopyMarker)); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("cancelled export marked complete")
	}
	splitCheck(t, l.ExportStopped(ctx, cfg, clk, dir, yes))
	reject(l.ExportStopped(ctx, cfg, clk, dir, yes))
	// The read-only revalidation accepts only the complete, unchanged copy.
	splitCheck(t, l.CheckStoppedCopy(ctx, cfg, clk, dir, yes))
	reject(l.CheckStoppedCopy(ctx, cfg, clk, dir, no))
	reject(stale.CheckStoppedCopy(ctx, cfg, clk, dir, yes))
	reject(l.CheckStoppedCopy(ctx, cfg, clk, private(), yes))
	reject(l.CheckStoppedCopy(ctx, cfg, clk, partial, yes))
	copied := filepath.Join(dir, "tenant-"+stop.Files[1].Role.TenantID+".db")
	saved, err := os.ReadFile(copied)
	splitCheck(t, err)
	saved[len(saved)-1] ^= 1
	splitCheck(t, os.WriteFile(copied, saved, 0600))
	reject(l.CheckStoppedCopy(ctx, cfg, clk, dir, yes))
	reject(l.CheckUpgradeSource(ctx, cfg, clk, dir, yes))
	saved[len(saved)-1] ^= 1
	splitCheck(t, os.WriteFile(copied, saved, 0600))
	splitCheck(t, l.CheckStoppedCopy(ctx, cfg, clk, dir, yes))
	// The schema-independent source check compares originals with the copy.
	splitCheck(t, l.CheckUpgradeSource(ctx, cfg, clk, dir, yes))
	reject(l.CheckUpgradeSource(ctx, cfg, clk, dir, no))
	reject(stale.CheckUpgradeSource(ctx, cfg, clk, dir, yes))
	reject(l.CheckUpgradeSource(ctx, cfg, clk, partial, yes))
	original, err := os.ReadFile(cfg.Database + ".audit-anchor")
	splitCheck(t, err)
	original[0] ^= 1
	splitCheck(t, os.WriteFile(cfg.Database+".audit-anchor", original, 0600))
	reject(l.CheckUpgradeSource(ctx, cfg, clk, dir, yes))
	original[0] ^= 1
	splitCheck(t, os.WriteFile(cfg.Database+".audit-anchor", original, 0600))
	splitCheck(t, os.WriteFile(cfg.Database+"-wal", nil, 0600))
	reject(l.CheckUpgradeSource(ctx, cfg, clk, dir, yes))
	splitCheck(t, os.Remove(cfg.Database+"-wal"))
	splitCheck(t, l.CheckUpgradeSource(ctx, cfg, clk, dir, yes))
	reject(repair())
	files, err := os.ReadDir(dir)
	splitCheck(t, err)
	if len(files) != 2*len(stop.Files)+1 {
		t.Fatal("incomplete export")
	}
	path := cfg.Database
	anchor := path + ".audit-anchor"
	member := filepath.Join(dir, "tenant-"+stop.Files[1].Role.TenantID+".db")
	move := func(path string) { t.Helper(); splitCheck(t, os.Rename(path, path+".held")) }
	undo := func(path string) { t.Helper(); splitCheck(t, os.Rename(path+".held", path)) }
	missing := func(path string) {
		t.Helper()
		if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
			t.Fatal("published despite refusal")
		}
	}
	corrupt := func(path string) {
		t.Helper()
		move(path)
		splitCheck(t, os.WriteFile(path, []byte("other"), 0600))
		reject(repair())
		if b, e := os.ReadFile(path); e != nil || string(b) != "other" {
			t.Fatal("existing data overwritten")
		}
		splitCheck(t, os.Remove(path))
		undo(path)
	}
	corrupt(path)
	move(path)
	reject(stale.RepairStopped(ctx, cfg, clk, dir, yes))
	reject(l.RepairStopped(ctx, cfg, clk, dir, no))
	reject(l.CheckRestart(ctx, cfg, clk))
	reject(l.ExportStopped(ctx, cfg, clk, private(), yes))
	move(anchor)
	reject(repair())
	undo(anchor)
	corrupt(anchor)
	for _, suffix := range []string{"-shm", "-wal", "-journal", ".erasures"} {
		splitCheck(t, os.WriteFile(path+suffix, nil, 0600))
		if suffix == ".erasures" {
			// An empty ledger beside the gap is found when the pair is checked.
			splitCheck(t, os.Remove(path+suffix))
			splitCheck(t, os.Mkdir(path+suffix, 0700))
		}
		reject(repair())
		splitCheck(t, os.Remove(path+suffix))
	}
	foreign := filepath.Join(dir, "unexpected")
	splitCheck(t, os.WriteFile(foreign, []byte{1}, 0600))
	reject(repair())
	splitCheck(t, os.Remove(foreign))
	linked := filepath.Join(private(), "other")
	splitCheck(t, os.Link(member, linked))
	reject(repair())
	splitCheck(t, os.Remove(linked))
	for _, name := range []string{"platform.db", "platform.db.audit-anchor", stoppedCopyMarker, filepath.Base(member)} {
		saved := filepath.Join(dir, name)
		data, err := os.ReadFile(saved)
		splitCheck(t, err)
		data[0] ^= 1
		splitCheck(t, os.WriteFile(saved, data, 0600))
		reject(repair())
		data[0] ^= 1
		splitCheck(t, os.WriteFile(saved, data, 0600))
	}
	missing(path)
	splitCheck(t, repair())
	splitCheck(t, os.WriteFile(path+".erasures", nil, 0600))
	reject(l.CheckRestart(ctx, cfg, clk))
	splitCheck(t, os.Remove(path+".erasures"))
	splitCheck(t, l.CheckRestart(ctx, cfg, clk))
	reject(repair())
	// Lose the guard after publication. An error is not proof of no effect.
	move(anchor)
	reject(l.RepairStopped(ctx, cfg, clk, dir, func() bool {
		_, err := os.Lstat(anchor)
		return errors.Is(err, os.ErrNotExist)
	}))
	splitCheck(t, l.CheckRestart(ctx, cfg, clk))
	for _, suffix := range []string{"", ".audit-anchor"} {
		name := stop.platformPath() + suffix
		move(name)
		splitCheck(t, repair())
		splitCheck(t, l.CheckRestart(ctx, cfg, clk))
	}
	// A late competing publisher keeps its file.
	root, err := os.OpenRoot(private())
	splitCheck(t, err)
	for _, name := range []string{"new", "existing"} {
		splitCheck(t, root.WriteFile(name, []byte(name), 0600))
	}
	if publishStoppedCopy(root, "new", "existing") {
		t.Fatal("replaced existing destination")
	}
	if got, err := root.ReadFile("existing"); err != nil || string(got) != "existing" {
		t.Fatal("lost competing publication")
	}
	splitCheck(t, root.Close())
	checkMissingSet(t, l, cfg, clk, stop, dir)
}

func checkMissingSet(t *testing.T, l TenantLaunch, cfg Config, clk clock.Clock, stop splitStop, dir string) {
	t.Helper()
	ctx := t.Context()
	yes := func() bool { return true }
	repair := func() error { return l.RepairMissingStopped(ctx, cfg, clk, dir, yes) }
	reject := func(err error) {
		t.Helper()
		if !errors.Is(err, tenancy.ErrUnavailable) {
			t.Fatal("expected set repair to fail closed")
		}
	}
	reject(repair())
	var paths []string
	for i := range stop.Files {
		path, err := stop.path(i)
		splitCheck(t, err)
		paths = append(paths, path, path+".audit-anchor")
	}
	missing := func(names []string) {
		t.Helper()
		for _, path := range names {
			if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
				t.Fatal("unexpected repair publication")
			}
		}
	}
	for _, path := range paths {
		splitCheck(t, os.Rename(path, path+".preserved"))
	}
	splitCheck(t, os.WriteFile(paths[0], []byte("damaged"), 0600))
	reject(repair())
	missing(paths[1:])
	if data, err := os.ReadFile(paths[0]); err != nil || string(data) != "damaged" {
		t.Fatal("damaged survivor replaced")
	}
	splitCheck(t, os.Remove(paths[0]))
	reject(l.RepairStopped(ctx, cfg, clk, dir, yes))
	stale := l
	stale.Previous[0] ^= 1
	reject(stale.RepairMissingStopped(ctx, cfg, clk, dir, yes))
	wal := paths[0] + "-wal"
	splitCheck(t, os.WriteFile(wal, nil, 0600))
	reject(repair())
	splitCheck(t, os.Remove(wal))
	member := filepath.Join(dir, "platform.db")
	splitCheck(t, os.Rename(member, member+".saved"))
	reject(repair())
	splitCheck(t, os.Rename(member+".saved", member))
	// The platform is published last. A bad platform copy must prevent
	// even the first tenant anchor from being published.
	original, err := os.ReadFile(member)
	splitCheck(t, err)
	original[0] ^= 1
	splitCheck(t, os.WriteFile(member, original, 0600))
	reject(repair())
	original[0] ^= 1
	splitCheck(t, os.WriteFile(member, original, 0600))
	missing(paths)

	// Losing the supervisor guard after the first publication must leave
	// all other destinations absent. The partial set cannot start.
	last := paths[len(paths)-1]
	reject(l.RepairMissingStopped(ctx, cfg, clk, dir, func() bool {
		_, err := os.Lstat(last)
		return errors.Is(err, os.ErrNotExist)
	}))
	published, err := os.Lstat(last)
	splitCheck(t, err)
	missing(paths[:len(paths)-1])
	reject(l.CheckRestart(ctx, cfg, clk))
	splitCheck(t, repair())
	after, err := os.Lstat(last)
	splitCheck(t, err)
	if !os.SameFile(published, after) {
		t.Fatal("partial publication overwritten")
	}
	splitCheck(t, l.CheckRestart(ctx, cfg, clk))
	reject(repair())
}
