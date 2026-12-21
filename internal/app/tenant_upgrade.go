package app

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"os"
	"slices"

	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/keystore"
	"github.com/Rismondo-NET/VERNIMP/internal/splitrecovery"
	"github.com/Rismondo-NET/VERNIMP/internal/tenancy"
	"github.com/Rismondo-NET/VERNIMP/internal/updates"
)

// splitUpgrade binds one offline version change to the exact stop it spent
// and to the package the independent supervisor approved for the target.
// The databases, heads, anchors and plan of that stop carry over unchanged.
type splitUpgrade struct {
	From                   [32]byte
	FromVersion, ToVersion string
	Package                [32]byte
}

// lineage accepts only an unbroken, strictly increasing chain of stable
// releases from the conversion plan's version to the stop's own version.
// Without upgrades this is the original equality with the plan.
func (s splitStop) lineage(plan string) bool {
	if len(s.Upgrades) == 0 {
		return plan != "" && s.Version == plan
	}
	from := plan
	seen := make(map[[32]byte]bool, len(s.Upgrades))
	for _, u := range s.Upgrades {
		if u.From == [32]byte{} || u.Package == [32]byte{} || seen[u.From] || u.FromVersion != from ||
			!stableUpgrade(u.FromVersion, u.ToVersion) {
			return false
		}
		seen[u.From] = true
		from = u.ToVersion
	}
	return from == s.Version
}

// origin is the plan version this stop claims. verifyStopped proves it.
func (s splitStop) origin() string {
	if len(s.Upgrades) > 0 {
		return s.Upgrades[0].FromVersion
	}
	return s.Version
}

func stableUpgrade(from, to string) bool {
	return updates.ValidVersion(from) && updates.ValidVersion(to) && updates.Newer(to, from)
}

// upgraded derives the successor deterministically from the spent stop, so
// the supervisor can confirm it after a lost response without a new effect.
func (s splitStop) upgraded(from [32]byte, target string, pkg [32]byte) splitStop {
	next := s
	next.Files = slices.Clone(s.Files)
	next.Upgrades = append(slices.Clone(s.Upgrades), splitUpgrade{From: from, FromVersion: s.Version, ToVersion: target, Package: pkg})
	next.Version = target
	body := append([]byte("VERNIMP supervised upgrade v1\n"), from[:]...)
	body = binary.BigEndian.AppendUint32(body, uint32(len(target)))
	body = append(append(body, target...), pkg[:]...)
	sum := sha256.Sum256(body)
	next.ID = "stop_" + hex.EncodeToString(sum[:12])
	return next
}

type tenantUpgrade struct {
	slot      splitrecovery.RuntimeSlot
	dir       *os.Root
	records   splitRuntimeStore
	old, next splitStop
	want      [32]byte
	schema    [32]byte
}

func (l TenantLaunch) upgradeArgs(ctx context.Context, cfg Config, clk clock.Clock, target string, pkg [32]byte) bool {
	return ctx != nil && ctx.Err() == nil && clk != nil && l.First == "" && l.Previous != [32]byte{} &&
		pkg != [32]byte{} && l.validFor(cfg, l.Version) && stableUpgrade(l.Version, target)
}

// openUpgrade reads the trusted old stop by its supervisor digest and
// derives the only successor this target and package can have.
func (l TenantLaunch) openUpgrade(ctx context.Context, cfg Config, target string, pkg [32]byte) (*tenantUpgrade, error) {
	storage := l.storage(cfg)
	slot, dir, err := storage.open(ctx)
	if err != nil {
		return nil, tenancy.ErrUnavailable
	}
	u := &tenantUpgrade{slot: slot, dir: dir, records: storage.serviceRecord()}
	old, err := u.records.read(dir, l.Previous)
	if err != nil || old.Version != l.Version || old.ID == "" || old.First.Plan == "" || len(old.Files) < 2 || old.digest() != l.Previous {
		u.close()
		return nil, tenancy.ErrUnavailable
	}
	u.old = old
	u.next = old.upgraded(l.Previous, target, pkg)
	u.want = u.next.digest()
	if u.want == [32]byte{} || u.want == l.Previous || u.readSchema() != nil {
		u.close()
		return nil, tenancy.ErrUnavailable
	}
	return u, nil
}

func (u *tenantUpgrade) close() bool {
	u.slot.Key.Zero()
	return u.dir.Close() == nil
}

// UpgradeStopped changes the version of the last clean, unspent stop of
// this launch without opening a writer or a listener. The verified target
// program calls it under the supervisor's exclusive lock; guard rechecks that
// lock and the approved package before each external effect. The old stop is
// verified in full first, so a changed schema fails before anything is spent.
//
// The successor keeps every file, head and anchor and adds the upgrade to
// its lineage. A repeated call after a lost response returns the same digest
// without a new effect. A failure between consuming the old stop and
// publishing the successor leaves the service locked: no stop is pending and
// nothing here completes that gap automatically.
func (l TenantLaunch) UpgradeStopped(ctx context.Context, cfg Config, clk clock.Clock, target string, pkg [32]byte, guard func() bool) (next [32]byte, err error) {
	var zero [32]byte
	if guard == nil || !l.upgradeArgs(ctx, cfg, clk, target, pkg) || !guard() {
		return zero, tenancy.ErrUnavailable
	}
	u, err := l.openUpgrade(ctx, cfg, target, pkg)
	if err != nil {
		return zero, tenancy.ErrUnavailable
	}
	defer func() {
		if !u.close() || ctx.Err() != nil || !guard() {
			next, err = zero, tenancy.ErrUnavailable
		}
	}()
	pending, err := u.slot.Pending(ctx)
	if err == nil && pending == u.want {
		if l.checkUpgraded(ctx, clk, u) != nil {
			return zero, tenancy.ErrUnavailable
		}
		return u.want, nil
	}
	if err != nil || pending != l.Previous {
		return zero, tenancy.ErrUnavailable
	}
	pair, err := u.next.acquireStopped()
	if err != nil {
		return zero, tenancy.ErrUnavailable
	}
	defer func() {
		if pair.release() != nil {
			next, err = zero, tenancy.ErrUnavailable
		}
	}()
	keys := &keystore.Keystore{Vault: u.slot.Key, Clock: clk}
	if !u.next.verifyStopped(ctx, pair, keys) || !u.next.unchanged(pair) || !u.next.lineage(u.old.origin()) {
		return zero, tenancy.ErrUnavailable
	}
	original, err := stopDirectoryInfo(u.dir)
	if err != nil {
		return zero, tenancy.ErrUnavailable
	}
	// An earlier attempt may have written the identical record before it
	// stopped short of consumption. The digest pins its exact bytes.
	if written, e := writeStopRecord(u.dir, u.next); e != nil || written != u.want {
		if _, e := u.records.read(u.dir, u.want); e != nil {
			return zero, tenancy.ErrUnavailable
		}
	}
	current := func() bool {
		if ctx.Err() != nil || !guard() || !u.next.unchanged(pair) {
			return false
		}
		got, e := u.slot.Pending(ctx)
		return e == nil && got == l.Previous
	}
	if !u.records.confirmLocal(original, u.want) || !current() || u.slot.Consume(ctx, l.Previous) != nil {
		return zero, tenancy.ErrUnavailable
	}
	if ctx.Err() != nil || !guard() || !u.next.unchanged(pair) ||
		u.slot.Publish(ctx, l.Previous, u.want) != nil || u.slot.CheckPendingAfter(ctx, l.Previous, u.want) != nil ||
		!u.records.confirmLocal(original, u.want) || !u.next.unchanged(pair) {
		return zero, tenancy.ErrUnavailable
	}
	return u.want, nil
}

// CheckUpgradedStop confirms that next is exactly the successor that
// UpgradeStopped derives for this launch, target and package, that it is
// pending immediately after the old stop, and that every file still verifies.
// It writes and spends nothing.
func (l TenantLaunch) CheckUpgradedStop(ctx context.Context, cfg Config, clk clock.Clock, target string, pkg, next [32]byte) (err error) {
	if next == [32]byte{} || !l.upgradeArgs(ctx, cfg, clk, target, pkg) {
		return tenancy.ErrUnavailable
	}
	u, err := l.openUpgrade(ctx, cfg, target, pkg)
	if err != nil {
		return tenancy.ErrUnavailable
	}
	defer func() {
		if !u.close() || ctx.Err() != nil {
			err = tenancy.ErrUnavailable
		}
	}()
	if u.want != next {
		return tenancy.ErrUnavailable
	}
	return l.checkUpgraded(ctx, clk, u)
}

// UpgradedStop is the read-only recovery for a lost or interrupted upgrade
// response: it returns the successor only if it is the pending stop right
// after the old one and verifies in full. It never completes an upgrade.
func (l TenantLaunch) UpgradedStop(ctx context.Context, cfg Config, clk clock.Clock, target string, pkg [32]byte) (next [32]byte, err error) {
	var zero [32]byte
	if !l.upgradeArgs(ctx, cfg, clk, target, pkg) {
		return zero, tenancy.ErrUnavailable
	}
	u, err := l.openUpgrade(ctx, cfg, target, pkg)
	if err != nil {
		return zero, tenancy.ErrUnavailable
	}
	defer func() {
		if !u.close() || ctx.Err() != nil {
			next, err = zero, tenancy.ErrUnavailable
		}
	}()
	if l.checkUpgraded(ctx, clk, u) != nil {
		return zero, tenancy.ErrUnavailable
	}
	return u.want, nil
}

func (l TenantLaunch) checkUpgraded(ctx context.Context, clk clock.Clock, u *tenantUpgrade) (err error) {
	if u.slot.CheckPendingAfter(ctx, l.Previous, u.want) != nil {
		return tenancy.ErrUnavailable
	}
	record, err := u.records.read(u.dir, u.want)
	if err != nil || record.digest() != u.want || record.Version != u.next.Version || !record.lineage(u.old.origin()) {
		return tenancy.ErrUnavailable
	}
	pair, err := record.acquireStopped()
	if err != nil {
		return tenancy.ErrUnavailable
	}
	defer func() {
		if pair.release() != nil || ctx.Err() != nil {
			err = tenancy.ErrUnavailable
		}
	}()
	if !record.verifyStopped(ctx, pair, &keystore.Keystore{Vault: u.slot.Key, Clock: clk}) || !record.unchanged(pair) ||
		u.slot.CheckPendingAfter(ctx, l.Previous, u.want) != nil {
		return tenancy.ErrUnavailable
	}
	return nil
}

// CompleteUpgrade closes the gap left when UpgradeStopped consumed the old
// stop but did not publish the successor. The runtime slot cannot tell who
// consumed the stop, so guard carries the supervisor's unique authority: it
// must confirm, under the same exclusive lock, that its durable upgrade intent
// for exactly this old claim, target and package precedes the gap and that no
// start was claimed since. The code adds its own evidence: nothing pending,
// the old stop is the last consumed one, the derived successor record exists
// byte for byte, no live receipt of a run from the old stop, and every file
// still matches the old stop under its locks after a full check. Publication
// refuses a digest the slot has seen, so this can succeed at most once.
func (l TenantLaunch) CompleteUpgrade(ctx context.Context, cfg Config, clk clock.Clock, target string, pkg [32]byte, guard func() bool) (next [32]byte, err error) {
	return l.completeUpgrade(ctx, cfg, clk, target, pkg, guard, true)
}

// CheckUpgradeForwardOnly proves that this exact operation has already
// consumed the predecessor. It never publishes or spends a stop.
func (l TenantLaunch) CheckUpgradeForwardOnly(ctx context.Context, cfg Config, clk clock.Clock, target string, pkg [32]byte, guard func() bool) error {
	if guard == nil || !guard() {
		return tenancy.ErrUnavailable
	}
	if _, err := l.UpgradedStop(ctx, cfg, clk, target, pkg); err == nil && guard() {
		return nil
	}
	_, err := l.completeUpgrade(ctx, cfg, clk, target, pkg, guard, false)
	return err
}

func (l TenantLaunch) completeUpgrade(ctx context.Context, cfg Config, clk clock.Clock, target string, pkg [32]byte, guard func() bool, publish bool) (next [32]byte, err error) {
	var zero [32]byte
	if guard == nil || !l.upgradeArgs(ctx, cfg, clk, target, pkg) || !guard() {
		return zero, tenancy.ErrUnavailable
	}
	u, err := l.openUpgrade(ctx, cfg, target, pkg)
	if err != nil {
		return zero, tenancy.ErrUnavailable
	}
	defer func() {
		if !u.close() || ctx.Err() != nil || !guard() {
			next, err = zero, tenancy.ErrUnavailable
		}
	}()
	gap := func() bool {
		_, e := u.slot.Pending(ctx)
		return e != nil && u.slot.CheckPrevious(ctx, l.Previous) == nil && ctx.Err() == nil
	}
	if !gap() {
		return zero, tenancy.ErrUnavailable
	}
	if _, e := u.records.read(u.dir, u.want); e != nil {
		return zero, tenancy.ErrUnavailable
	}
	receipt, e := splitrecovery.NewLiveReceipt(u.records.Records, u.slot.Key, u.records.binding(), l.Previous)
	if e != nil || receipt.CheckEmpty(ctx) != nil {
		return zero, tenancy.ErrUnavailable
	}
	pair, err := u.next.acquireStopped()
	if err != nil {
		return zero, tenancy.ErrUnavailable
	}
	defer func() {
		if pair.release() != nil {
			next, err = zero, tenancy.ErrUnavailable
		}
	}()
	keys := &keystore.Keystore{Vault: u.slot.Key, Clock: clk}
	if !u.next.verifyStopped(ctx, pair, keys) || !u.next.unchanged(pair) || !u.next.lineage(u.old.origin()) {
		return zero, tenancy.ErrUnavailable
	}
	original, err := stopDirectoryInfo(u.dir)
	if err != nil || !u.records.confirmLocal(original, u.want) || !gap() || !guard() || !u.next.unchanged(pair) {
		return zero, tenancy.ErrUnavailable
	}
	if !publish {
		return zero, nil
	}
	if u.slot.Publish(ctx, l.Previous, u.want) != nil || u.slot.CheckPendingAfter(ctx, l.Previous, u.want) != nil ||
		!u.records.confirmLocal(original, u.want) || !u.next.unchanged(pair) {
		return zero, tenancy.ErrUnavailable
	}
	return u.want, nil
}
