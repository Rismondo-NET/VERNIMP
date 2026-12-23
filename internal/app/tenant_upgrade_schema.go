package app

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"runtime"

	"github.com/Rismondo-NET/VERNIMP/internal/backup"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/erasure"
	"github.com/Rismondo-NET/VERNIMP/internal/schemaswap"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/tenancy"
)

// The original proposed digest binds the source, target version, archive,
// complete inventory and external enrollment. A schema migration changes
// only the main file hashes. Pin them before the first exchange so recovery
// never accepts a mixture of files by taking new hashes after a crash.
func schemaReceipt(attempt [32]byte) string {
	return "schema-" + hex.EncodeToString(attempt[:]) + ".receipt"
}

func (u *tenantUpgrade) readSchema() error {
	attempt := u.want
	name := schemaReceipt(attempt)
	st, err := u.dir.Lstat(name)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil || !stopFileMode(st.Mode(), runtime.GOOS == "windows") || st.Size() != 96 {
		return tenancy.ErrUnavailable
	}
	f, err := u.dir.Open(name)
	if err != nil {
		return tenancy.ErrUnavailable
	}
	var raw [96]byte
	info, e := f.Stat()
	_, readErr := io.ReadFull(f, raw[:])
	if errors.Join(e, readErr, f.Close()) != nil || !os.SameFile(info, st) || info.Size() != int64(len(raw)) {
		return tenancy.ErrUnavailable
	}
	sum := [32]byte(raw[:32])
	stage := [32]byte(raw[32:64])
	mac, err := u.slot.Key.MAC("tenant-schema-v1", append(attempt[:], raw[:64]...))
	if err != nil || stage == [32]byte{} || !hmac.Equal(mac, raw[64:]) {
		return tenancy.ErrUnavailable
	}
	got, err := u.records.read(u.dir, sum)
	if err != nil || len(got.Files) != len(u.old.Files) {
		return tenancy.ErrUnavailable
	}
	for i, item := range got.Files {
		if item.Main == [32]byte{} || item.Main == u.old.Files[i].Main {
			return tenancy.ErrUnavailable
		}
		u.next.Files[i].Main = item.Main
	}
	if u.next.digest() != sum {
		return tenancy.ErrUnavailable
	}
	u.schema = stage
	u.want = sum
	return nil
}

func (u *tenantUpgrade) pinSchema(ctx context.Context, members []schemaswap.Member, stage [32]byte, guard func() bool) error {
	attempt := u.want
	original, err := stopDirectoryInfo(u.dir)
	if err != nil {
		return tenancy.ErrUnavailable
	}
	for i, m := range members {
		p := schemaswap.StagePath(m.Path, stage)
		info, e := os.Lstat(p)
		if e != nil || !noStoppedSidecars(p) || !erasure.Missing(p) || ctx.Err() != nil {
			return tenancy.ErrUnavailable
		}
		sum, e := boundedClosedHash(p, info, info.Size())
		if e != nil || sum == m.Before || sum == [32]byte{} {
			return tenancy.ErrUnavailable
		}
		u.next.Files[i].Main = sum
	}
	digest := u.next.digest()
	if written, e := writeStopRecord(u.dir, u.next); e != nil || written != digest {
		if _, e := u.records.read(u.dir, digest); e != nil {
			return tenancy.ErrUnavailable
		}
	}
	if !u.records.confirmLocal(original, digest) || !guard() {
		return tenancy.ErrUnavailable
	}
	body := append(digest[:], stage[:]...)
	mac, e := u.slot.Key.MAC("tenant-schema-v1", append(attempt[:], body...))
	if e != nil || len(mac) != 32 {
		return tenancy.ErrUnavailable
	}
	// If power fails during the write, the original set is still intact.
	// A partial file must never look like an exchange already started.
	name := schemaReceipt(attempt)
	pending := name + "." + hex.EncodeToString(stage[:]) + ".pending"
	f, e := u.dir.OpenFile(pending, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if e != nil {
		return tenancy.ErrUnavailable
	}
	n, werr := f.Write(append(body, mac...))
	if errors.Join(werr, f.Sync(), f.Close()) != nil || n != 96 || !guard() ||
		!publishStoppedCopy(u.dir, pending, name) || !syncStopDirectory(u.dir) || u.readSchema() != nil ||
		u.schema != stage || u.want != digest || !u.records.confirmLocal(original, digest) {
		return tenancy.ErrUnavailable
	}
	return nil
}

// The old program exported and verified the stopped set under the exclusive
// supervisor claim. The target checks that same unspent set before staging.
// No service can start while any member is being exchanged.
func (l TenantLaunch) changeSchema(ctx context.Context, cfg Config, clk clock.Clock, target string, pkg [32]byte, dir string, guard func() bool, rollback bool) (err error) {
	if guard == nil || !l.upgradeArgs(ctx, cfg, clk, target, pkg) || !guard() {
		return tenancy.ErrUnavailable
	}
	u, e := l.openUpgrade(ctx, cfg, target, pkg)
	if e != nil {
		return tenancy.ErrUnavailable
	}
	defer func() {
		if !u.close() || !guard() || ctx.Err() != nil {
			err = tenancy.ErrUnavailable
		}
	}()
	current := func() bool {
		pending, e := u.slot.Pending(ctx)
		return e == nil && pending == l.Previous && ctx.Err() == nil && guard()
	}
	if !current() {
		return tenancy.ErrUnavailable
	}
	if u.schema == [32]byte{} && !rollback && l.CheckUpgradeSource(ctx, cfg, clk, dir, current) != nil {
		return tenancy.ErrUnavailable
	}
	pair, e := u.old.lockStopped()
	if e != nil {
		return tenancy.ErrUnavailable
	}
	defer func() {
		if pair.release() != nil {
			err = tenancy.ErrUnavailable
		}
	}()
	members := make([]schemaswap.Member, len(u.old.Files))
	for i, item := range u.old.Files {
		p, e := u.old.path(i)
		if e != nil || !noStoppedSidecars(p) || !readStoppedCopy(ctx, p+".audit-anchor", item.Anchor, false, io.Discard) {
			return tenancy.ErrUnavailable
		}
		members[i] = schemaswap.Member{Path: p, Before: item.Main}
	}
	if u.schema == [32]byte{} {
		if u.old.captureStopped(pair) != nil || !u.old.unchanged(pair) || !current() {
			return tenancy.ErrUnavailable
		}
		if rollback {
			return nil
		}
		schema, e := backup.TenantSourceSchema(ctx, members[0].Path)
		latest, x := store.LatestSchemaVersion()
		if e != nil || x != nil || schema > latest {
			return tenancy.ErrUnavailable
		}
		if schema == latest {
			for _, m := range members[1:] {
				if v, err := backup.TenantSourceSchema(ctx, m.Path); err != nil || v != latest {
					return tenancy.ErrUnavailable
				}
			}
			return nil
		}
		// Before publication, only disposable copies may have changed.
		// Never reuse a partially migrated copy or delete an unknown file.
		// Once published, the authenticated receipt fixes the exact paths.
		var stage [32]byte
		if _, err := rand.Read(stage[:]); err != nil || schemaswap.Prepare(ctx, members, stage, current) != nil {
			return tenancy.ErrUnavailable
		}
		cells := make(map[string]string, len(members)-1)
		for i, m := range members[1:] {
			cells[u.old.Files[i+1].Role.TenantID] = schemaswap.StagePath(m.Path, stage)
		}
		if !current() || backup.UpgradeTenantCopies(ctx, schemaswap.StagePath(members[0].Path, stage), cells) != nil ||
			!u.old.unchanged(pair) || !current() || u.pinSchema(ctx, members, stage, current) != nil {
			return tenancy.ErrUnavailable
		}
	}
	for i := range members {
		members[i].After = u.next.Files[i].Main
	}
	if rollback {
		if schemaswap.Rollback(ctx, members, u.schema, current) != nil || u.old.captureStopped(pair) != nil || !u.old.unchanged(pair) || !current() {
			return tenancy.ErrUnavailable
		}
		return nil
	}
	if schemaswap.Apply(ctx, members, u.schema, current) != nil || u.next.captureStopped(pair) != nil || !u.next.unchanged(pair) || !current() {
		return tenancy.ErrUnavailable
	}
	return nil
}

// CommitTenantUpgrade is called by the target program under the durable
// upgrade claim. Determine the outcome of an earlier invocation before
// attempting any new effect. Never re-run a migration after publication.
func (l TenantLaunch) CommitTenantUpgrade(ctx context.Context, cfg Config, clk clock.Clock, target string, pkg [32]byte, dir string, guard func() bool) ([32]byte, error) {
	var zero [32]byte
	if guard == nil || !l.upgradeArgs(ctx, cfg, clk, target, pkg) || !guard() {
		return zero, tenancy.ErrUnavailable
	}
	u, e := l.openUpgrade(ctx, cfg, target, pkg)
	if e != nil {
		return zero, tenancy.ErrUnavailable
	}
	pending, perr := u.slot.Pending(ctx)
	gap := perr != nil && u.slot.CheckPrevious(ctx, l.Previous) == nil
	if !u.close() || !guard() {
		return zero, tenancy.ErrUnavailable
	}
	if gap {
		return l.CompleteUpgrade(ctx, cfg, clk, target, pkg, guard)
	}
	if perr != nil || pending != l.Previous || l.changeSchema(ctx, cfg, clk, target, pkg, dir, guard, false) != nil {
		return zero, tenancy.ErrUnavailable
	}
	return l.UpgradeStopped(ctx, cfg, clk, target, pkg, guard)
}

// RollbackTenantSchema only exchanges exact predecessor images while their
// stop is still pending. It cannot grant a start. The old program checks
// its own schema, clean stop and cold copy before the claim can be cancelled.
func (l TenantLaunch) RollbackTenantSchema(ctx context.Context, cfg Config, clk clock.Clock, target string, pkg [32]byte, guard func() bool) error {
	return l.changeSchema(ctx, cfg, clk, target, pkg, "", guard, true)
}

// CheckUpgradeResult is for a lost installer response after ready was
// published. A later stop, even on the same release, is not that response.
func (l TenantLaunch) CheckUpgradeResult(ctx context.Context, cfg Config, clk clock.Clock, from string, pkg [32]byte) error {
	if ctx == nil || ctx.Err() != nil || !l.validFor(cfg, l.Version) || !stableUpgrade(from, l.Version) || l.First != "" {
		return tenancy.ErrUnavailable
	}
	s := l.storage(cfg)
	slot, dir, e := s.open(ctx)
	if e != nil {
		return tenancy.ErrUnavailable
	}
	defer slot.Key.Zero()
	stop, e := s.serviceRecord().read(dir, l.Previous)
	if dir.Close() != nil || e != nil || len(stop.Upgrades) == 0 {
		return tenancy.ErrUnavailable
	}
	link := stop.Upgrades[len(stop.Upgrades)-1]
	if link.FromVersion != from || link.ToVersion != l.Version || link.Package != pkg {
		return tenancy.ErrUnavailable
	}
	old := l
	old.Version, old.Previous = from, link.From
	return old.CheckUpgradedStop(ctx, cfg, clk, l.Version, pkg, l.Previous)
}
