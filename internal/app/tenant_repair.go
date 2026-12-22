package app

import (
	"context"
	"os"
	"path/filepath"

	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/erasure"
	"github.com/Rismondo-NET/VERNIMP/internal/instancelock"
	"github.com/Rismondo-NET/VERNIMP/internal/keystore"
	"github.com/Rismondo-NET/VERNIMP/internal/tenancy"
)

type stoppedOperation uint8

const (
	exportStop stoppedOperation = iota + 1
	repairOne
	repairMissing
	checkCopy
	checkSource
)

// ExportStopped makes a cold copy for the current unspent generation only.
// The supervisor must hold its independent lock, protect the directory trees
// from replacement, and recheck the ready claim and mounts in guard. A partial
// copy must remain private. Never distribute it with the installation key.
func (l TenantLaunch) ExportStopped(ctx context.Context, cfg Config, clk clock.Clock, dir string, guard func() bool) error {
	return l.copyStopped(ctx, cfg, clk, dir, guard, exportStop)
}

// CheckStoppedCopy rereads a complete export of the current unspent stop
// after the same full restart check. It writes nothing and spends nothing.
func (l TenantLaunch) CheckStoppedCopy(ctx context.Context, cfg Config, clk clock.Clock, dir string, guard func() bool) error {
	return l.copyStopped(ctx, cfg, clk, dir, guard, checkCopy)
}

// CheckUpgradeSource is for a target program that cannot inspect the old
// schema. It applies every external binding of CheckStoppedCopy and pins all
// original files and anchors to the unspent stop, but replaces the database
// inspection with a full comparison against a cold copy. Only an export made
// by the old program with its complete check gives that copy any meaning.
func (l TenantLaunch) CheckUpgradeSource(ctx context.Context, cfg Config, clk clock.Clock, dir string, guard func() bool) error {
	return l.copyStopped(ctx, cfg, clk, dir, guard, checkSource)
}

// RepairStopped supplies exactly one absent file. Neither operation consumes,
// replaces or regenerates authority. An error may follow publication. Inspect
// the files and run the independent startup check before any further action.
func (l TenantLaunch) RepairStopped(ctx context.Context, cfg Config, clk clock.Clock, dir string, guard func() bool) error {
	return l.copyStopped(ctx, cfg, clk, dir, guard, repairOne)
}

// RepairMissingStopped supplies all absent databases and anchors from one
// authenticated stop. Publication is exclusive per file, not atomic as a set.
// The service must stay fenced until a fresh independent restart check passes.
func (l TenantLaunch) RepairMissingStopped(ctx context.Context, cfg Config, clk clock.Clock, dir string, guard func() bool) error {
	return l.copyStopped(ctx, cfg, clk, dir, guard, repairMissing)
}

func (l TenantLaunch) copyStopped(ctx context.Context, cfg Config, clk clock.Clock, dir string, guard func() bool, op stoppedOperation) (err error) {
	if op != exportStop && op != repairOne && op != repairMissing && op != checkCopy && op != checkSource {
		return tenancy.ErrUnavailable
	}
	if ctx == nil || ctx.Err() != nil || clk == nil || guard == nil || l.First != "" || !l.validFor(cfg, l.Version) || !guard() {
		return tenancy.ErrUnavailable
	}
	storage := l.storage(cfg)
	var pin splitFlipPath
	if !pin.pinDir(dir) || !storage.Origin.separateSlot(dir) || !separateSplitDirectory(dir, l.Records, l.External) {
		return tenancy.ErrUnavailable
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return tenancy.ErrUnavailable
	}
	defer func() {
		if root.Close() != nil || ctx.Err() != nil {
			err = tenancy.ErrUnavailable
		}
	}()
	current := func() bool {
		return ctx.Err() == nil && guard() && ctx.Err() == nil && stoppedCopyDir(root, pin)
	}
	if !current() {
		return tenancy.ErrUnavailable
	}
	slot, records, err := storage.open(ctx)
	if err != nil {
		return tenancy.ErrUnavailable
	}
	defer slot.Key.Zero()
	record, readErr := storage.serviceRecord().read(records, l.Previous)
	if records.Close() != nil || readErr != nil || record.Version != l.Version || record.First.Plan == "" || len(record.Files) < 2 || record.digest() != l.Previous {
		return tenancy.ErrUnavailable
	}
	var lockPins []splitFlipPath
	confirmed := func() bool {
		if !current() {
			return false
		}
		for _, p := range lockPins {
			named, err := os.Lstat(p.path)
			if err != nil || !named.Mode().IsRegular() || !os.SameFile(named, p.file) {
				return false
			}
			f, err := os.Open(p.path)
			if err != nil {
				return false
			}
			st, e := f.Stat()
			same := e == nil && os.SameFile(st, p.file) && instancelock.OfflineFileMatches(p.path, f)
			if f.Close() != nil || !same {
				return false
			}
		}
		pending, e := slot.Pending(ctx)
		return e == nil && pending == l.Previous
	}
	if !confirmed() {
		return tenancy.ErrUnavailable
	}
	pair, err := record.lockStopped()
	if err != nil {
		return tenancy.ErrUnavailable
	}
	defer func() {
		if pair.release() != nil || ctx.Err() != nil {
			err = tenancy.ErrUnavailable
		}
	}()
	// Retain the identity of every lock name through publication, including
	// the conversion stage lock that shares the original restart lock set.
	var stage splitFlipPath
	if !stage.pinFile(filepath.Join(filepath.Dir(cfg.Database), splitStageDir, "platform.db.lock")) {
		return tenancy.ErrUnavailable
	}
	lockPins = append(lockPins, stage)
	files := make([]stoppedCopyFile, 0, 3*len(record.Files))
	var without []string
	for i, item := range record.Files {
		path, e := record.path(i)
		if e != nil {
			return tenancy.ErrUnavailable
		}
		var lock splitFlipPath
		if !lock.pinFile(path + ".lock") {
			return tenancy.ErrUnavailable
		}
		lockPins = append(lockPins, lock)
		name := "platform.db"
		if i != 0 {
			name = "tenant-" + item.Role.TenantID + ".db"
		}
		files = append(files, stoppedCopyFile{path, name, item.Main, path}, stoppedCopyFile{path + ".audit-anchor", name + ".audit-anchor", item.Anchor, path})
		if item.Ledger == (erasure.State{}) {
			without = append(without, path)
		} else {
			files = append(files, stoppedCopyFile{path + erasure.Suffix, name + erasure.Suffix, item.Ledger.Hash, path})
		}
	}
	copy := stoppedCopy{root: root, dir: dir, digest: l.Previous, files: files, without: without, guard: current}
	keys := &keystore.Keystore{Vault: slot.Key, Clock: clk}
	// Export requires the complete restart check before copying. Repair cannot
	// open SQLite until every byte, including all absent files, is authenticated.
	if !confirmed() {
		return tenancy.ErrUnavailable
	}
	if (op == repairOne || op == repairMissing) && !copy.repair(ctx, confirmed, op == repairMissing) {
		return tenancy.ErrUnavailable
	}
	if record.captureStopped(pair) != nil || op != checkSource && !record.verifyStopped(ctx, pair, keys) ||
		!record.unchanged(pair) || !confirmed() {
		return tenancy.ErrUnavailable
	}
	if op == exportStop && !copy.export(ctx, func() bool { return record.unchanged(pair) && confirmed() }) {
		return tenancy.ErrUnavailable
	}
	if (op == checkCopy || op == checkSource) && (!copy.check(ctx) || !record.unchanged(pair) || !confirmed()) {
		return tenancy.ErrUnavailable
	}
	// Reopen the original independent storage. A replaced credential, receipt
	// or history must fail even if the cached key and pinned files still work.
	again, records, err := storage.open(ctx)
	if err != nil {
		return tenancy.ErrUnavailable
	}
	defer again.Key.Zero()
	reloaded, e := storage.serviceRecord().read(records, l.Previous)
	if records.Close() != nil || e != nil || reloaded.digest() != l.Previous {
		return tenancy.ErrUnavailable
	}
	pending, e := again.Pending(ctx)
	if e != nil || pending != l.Previous || !record.unchanged(pair) || !confirmed() {
		return tenancy.ErrUnavailable
	}
	if op == exportStop {
		return writeCopyReceipt(ctx, l.Records, again.Key, copyReceipt{Storage: storage.binding(), Stop: l.Previous, Copied: clk.Now()})
	}
	return nil
}

func stoppedCopyDir(root *os.Root, pin splitFlipPath) bool {
	path, err := filepath.EvalSymlinks(pin.path)
	if err != nil || path != pin.path {
		return false
	}
	opened, err := root.Stat(".")
	if err != nil || !os.SameFile(opened, pin.file) {
		return false
	}
	st, err := os.Lstat(pin.path)
	return err == nil && privateFlipDir(st) && os.SameFile(st, pin.file)
}
