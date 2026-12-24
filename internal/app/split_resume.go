package app

import (
	"context"
	"database/sql"
	"os"
	"path/filepath"
	"slices"

	"github.com/Rismondo-NET/VERNIMP/internal/approval"
	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/cellpath"
	"github.com/Rismondo-NET/VERNIMP/internal/instancelock"
	"github.com/Rismondo-NET/VERNIMP/internal/keystore"
	"github.com/Rismondo-NET/VERNIMP/internal/splitrecovery"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/tenancy"
)

// The independent supervisor supplies the trusted digest before inspection
// and consumes it atomically, durably and exactly once before any writer.
// Neither value may come from the restored installation. No CLI binding.
func (s splitStop) resume(ctx context.Context, cfg Config, opt Options, trusted [32]byte, consume func([32]byte) error) (*App, error) {
	s.Files = slices.Clone(s.Files)
	if ctx == nil || ctx.Err() != nil || consume == nil || trusted == [32]byte{} || trusted != s.digest() ||
		!opt.Split || opt.ManagedUpdates || opt.initial != nil || opt.Clock == nil || opt.Version != s.Version ||
		cfg.Database != s.Origin.Original || cfg.KEKFile != s.Origin.KeyFile || (cfg.KEKVersion != 0 && cfg.KEKVersion != 1) ||
		len(s.Files) < 2 || s.ID == "" || s.First.Plan == "" || s.Origin.Installation == "" {
		return nil, tenancy.ErrUnavailable
	}
	pair, err := s.acquireStopped()
	if err != nil {
		return nil, tenancy.ErrUnavailable
	}
	transferred := false
	defer func() {
		if !transferred {
			_ = pair.release()
		}
	}()
	pair.beforeWriters = func(keys *keystore.Keystore) error {
		if !s.verifyStopped(ctx, pair, keys) || ctx.Err() != nil || consume(trusted) != nil || ctx.Err() != nil || !s.unchanged(pair) {
			return tenancy.ErrUnavailable
		}
		pair.runtimeParent = trusted
		return nil
	}
	next := &App{Config: cfg, Log: opt.Log, initialPair: pair}
	if next.start(ctx, opt) != nil {
		return nil, tenancy.ErrUnavailable
	}
	if ctx.Err() != nil {
		_ = next.release()
		return nil, tenancy.ErrUnavailable
	}
	transferred = true
	return next, nil
}

func (s splitStop) path(i int) (string, error) {
	if i == 0 {
		return s.platformPath(), nil
	}
	return cellpath.CellPath(s.Origin.Original, store.Tenant{ID: s.Files[i].Role.TenantID, Generation: 1, Default: i == 1})
}

func (s splitStop) acquireStopped() (*splitStartPair, error) {
	pair, err := s.lockStopped()
	if err != nil {
		return nil, err
	}
	if err := s.captureStopped(pair); err != nil {
		_ = pair.release()
		return nil, err
	}
	return pair, nil
}

// lockStopped binds the stopped inventory before any files are opened.
// Repair may need to supply a missing file. Startup still requires an exact
// capture of every database and anchor under these same locks.
func (s splitStop) lockStopped() (*splitStartPair, error) {
	if len(s.Files) < 2 {
		return nil, tenancy.ErrUnavailable
	}
	locks, err := s.Origin.lockPair()
	if err != nil {
		return nil, err
	}
	pair := &splitStartPair{locks: locks, first: s.First, origin: s.Origin, storage: s.splitRuntimeStore, activationHash: s.First.Platform.Hash,
		version: s.Version, upgrades: slices.Clone(s.Upgrades), tenant: s.Files[1].Role.TenantID, expected: splitStartExpectation{
			Plan: s.First.Plan, Platform: s.Files[0].Head, Cell: s.Files[1].Head},
		files: make(map[string]os.FileInfo), added: make(map[string]*reloadCell)}
	ok := false
	defer func() {
		if !ok {
			_ = pair.release()
		}
	}()
	seen := make(map[string]bool)
	for i, item := range s.Files {
		path, err := s.path(i)
		if err != nil || item.Instance == "" || seen[item.Instance] || i < 2 && item.Suspended {
			return nil, tenancy.ErrUnavailable
		}
		seen[item.Instance] = true
		if i == 0 {
			if item.Role != (store.DatabaseRole{Role: "platform"}) || item.Instance != s.Origin.Installation {
				return nil, tenancy.ErrUnavailable
			}
		} else if item.Role != (store.DatabaseRole{Role: "tenant", TenantID: item.Role.TenantID, PlatformInstanceID: s.Origin.Installation}) {
			return nil, tenancy.ErrUnavailable
		}
		if i >= 2 {
			if item.Role.TenantID == pair.tenant || i > 2 && item.Role.TenantID <= s.Files[i-1].Role.TenantID {
				return nil, tenancy.ErrUnavailable
			}
			lock, err := instancelock.AcquireOffline(path+".lock", nil)
			if err != nil {
				return nil, err
			}
			pair.added[path] = &reloadCell{role: item.Role, lock: lock, head: item.Head, created: item.Created, active: !item.Suspended}
			if !lock.MatchesOffline(path + ".lock") {
				return nil, tenancy.ErrUnavailable
			}
		}
	}
	ok = true
	return pair, nil
}

func (s splitStop) captureStopped(pair *splitStartPair) error {
	for i, item := range s.Files {
		path, err := s.path(i)
		if err != nil {
			return err
		}
		pin := pair.added[path]
		if i < 2 {
			pin = &reloadCell{}
		}
		if pin == nil || !noStoppedSidecars(path) || pin.capture(path) != nil || !item.holds(pin) {
			return tenancy.ErrUnavailable
		}
		if i < 2 {
			pair.files[path] = pin.file
		}
	}
	return nil
}

func (s splitStop) unchanged(pair *splitStartPair) bool {
	for i, item := range s.Files {
		path, err := s.path(i)
		var pin reloadCell
		if err != nil || i >= 2 && !pair.added[path].lock.MatchesOffline(path+".lock") ||
			!noStoppedSidecars(path) || pin.capture(path) != nil || !pair.matches(path, pin.file) || !item.holds(&pin) {
			return false
		}
	}
	return true
}

// Read only standalone files whose full contents were pinned after an
// observed checkpoint. No writable sidecars or migration on this path.
func (s splitStop) verifyStopped(ctx context.Context, pair *splitStartPair, keys *keystore.Keystore) (ok bool) {
	ref, err := splitrecovery.ReadRestartRef(ctx, filepath.Join(s.Origin.State, "restart"), keys.Vault, s.Origin.Installation)
	if err != nil || ref.Digest != s.First.Plan || !s.lineage(ref.Plan.ServerVersion) {
		return false
	}
	w, err := splitrecovery.ReadFlipWitness(ctx, s.Origin.Attempt, keys.Vault, ref)
	if err != nil || w.Ref.Prepared.Intent.TenantID != pair.tenant ||
		splitrecovery.CheckProposedHeads(ctx, filepath.Join(s.Origin.State, "reserved"), keys.Vault, w, s.First.Platform, s.First.Cell) != nil {
		return false
	}
	if pair.restored, err = s.restored(keys.Vault); err != nil {
		return false
	}
	platform, err := store.OpenSnapshot(ctx, s.platformPath())
	if err != nil {
		return false
	}
	defer func() { ok = platform.Close() == nil && ok }()
	if !s.Files[0].inspect(ctx, platform, keys, pair.restored, s.First.Platform, nil) ||
		!splitPlatformReady(ctx, platform.SQL(), pair.activationHash) || verifySplitPlatformPairs(ctx, platform, keys) != nil {
		return false
	}
	rows, err := store.ListTenants(ctx, platform.SQL())
	if err != nil || !pair.matchesRegistry(s.Origin.Original, rows) {
		return false
	}
	for i := 1; i < len(s.Files); i++ {
		item := s.Files[i]
		path, err := s.path(i)
		if err != nil {
			return false
		}
		id := item.Role.TenantID
		row, err := store.GetTenant(ctx, platform.SQL(), id)
		if err != nil || row.Generation != 1 || row.Default != (i == 1) ||
			(item.Suspended && !closedState(row.State)) || (!item.Suspended && row.State != "active") {
			return false
		}
		if held, err := tenantChainHeld(ctx, platform.SQL(), id); err != nil || held {
			return false
		}
		if networks, err := store.LoadTenantNetworks(ctx, platform.SQL(), id); err != nil || networks.Unrestricted() != row.Default {
			return false
		}
		var terminal func(*sql.Tx) bool
		var previous audit.Head
		if row.Default {
			previous = s.First.Cell
			terminal = func(tx *sql.Tx) bool { return item.terminal(ctx, tx, keys, w) }
		} else if pin := pair.added[path]; pin == nil || !pin.hasCreation(ctx, platform.SQL()) || !pin.matchesState(ctx, platform.SQL()) {
			return false
		}
		ring, err := keys.LoadTenantVault(ctx, platform, id)
		if err != nil {
			return false
		}
		cell, err := store.OpenSnapshot(ctx, path)
		if err != nil {
			ring.Zero()
			return false
		}
		valid := item.inspect(ctx, cell, &keystore.Keystore{Vault: ring, Clock: keys.Clock}, pair.restored, previous, terminal)
		valid = valid && audit.CheckTenantHead(ctx, platform.SQL(), id, cell.SQL()) == nil
		valid = valid && audit.CheckTenantStateReceipts(ctx, platform.SQL(), cell.SQL(), id, row.Generation) == nil
		ring.Zero()
		if cell.Close() != nil || !valid {
			return false
		}
	}
	return ctx.Err() == nil && s.unchanged(pair)
}

func (item stoppedDatabase) inspect(ctx context.Context, db *store.DB, keys *keystore.Keystore, restored *restoredSet, previous audit.Head, terminal func(*sql.Tx) bool) bool {
	if held, err := (&App{Cell: &tenancy.Cell{DB: db}}).chainAlertOpen(ctx); err != nil || held {
		return false
	}
	if terminal == nil && requireNoSplitAttempt(ctx, db, false) != nil {
		return false
	}
	return db.Tx(ctx, func(tx *sql.Tx) error {
		view := inspectSplitDatabase(ctx, tx, db.Path(), keys)
		if !view.Verified || view.Role != item.Role || view.InstanceID != item.Instance {
			return tenancy.ErrUnavailable
		}
		if held, err := restored.blocks(ctx, tx, item.hold()); err != nil || held {
			return tenancy.ErrUnavailable
		}
		// Work that a suspension cut off keeps its true state in a tenant that
		// nobody opens. Its engine reads it back after the reactivation.
		if item.Role.Role == "tenant" && !item.Suspended && !handoffWorkSafe(ctx, tx, true) {
			return tenancy.ErrUnavailable
		}
		head, err := splitSnapshotHead(ctx, tx)
		if err != nil || head != item.Head || audit.CheckSnapshot(ctx, tx, head.Seq, head.Hash) != nil {
			return tenancy.ErrUnavailable
		}
		if previous != (audit.Head{}) && audit.CheckSnapshot(ctx, tx, previous.Seq, previous.Hash) != nil {
			return tenancy.ErrUnavailable
		}
		if !stoppedAnchor(ctx, tx, db.Path(), head) || terminal != nil && !terminal(tx) {
			return tenancy.ErrUnavailable
		}
		if ledger, ok := item.stoppedLedger(ctx, tx, db.Path(), keys); !ok || ledger != item.Ledger {
			return tenancy.ErrUnavailable
		}
		var ok bool
		if tx.QueryRowContext(ctx, `SELECT (SELECT count(*)=1 AND min(integrity_check)='ok' FROM pragma_integrity_check)
			AND NOT EXISTS(SELECT 1 FROM pragma_foreign_key_check)`).Scan(&ok) != nil || !ok {
			return tenancy.ErrUnavailable
		}
		return ctx.Err()
	}) == nil
}

func (item stoppedDatabase) terminal(ctx context.Context, tx *sql.Tx, keys *keystore.Keystore, w splitrecovery.FlipWitness) bool {
	ref := w.Ref
	i := ref.Prepared.Intent
	if i.CellInstanceID != item.Instance || i.InstallationID != item.Role.PlatformInstanceID || i.TenantID != item.Role.TenantID {
		return false
	}
	if class, err := store.ClassifySplitRestart(ctx, tx, item.Role, item.Instance); err != nil || class != store.SplitRestartTerminal {
		return false
	}
	source := splitPreviewSource{installation: i.InstallationID, keys: keys}
	order := approval.SplitOrderRef{IntentRef: i.IntentRef, Digest: ref.Digest, ChainHead: i.ChainHead}
	row, err := source.authenticatedRegister(ctx, tx, order, "completed", item.Head)
	if err != nil || row.orderSHA256 != ref.OrderSHA256 || row.order.Intent != i || row.phase.AdmittedMS != w.AdmittedMS || row.phase.Revision != 4 {
		return false
	}
	tag, err := approval.SealSplitPhase(keys.Vault, row.order, row.phase)
	if err != nil {
		return false
	}
	defer tag.Zero()
	terminal := store.SplitTerminal{AttemptID: i.AttemptID, InstallationID: i.InstallationID, ApprovalID: i.ApprovalID,
		Role: item.Role, InstanceID: item.Instance, To: "completed", AdmittedMS: w.AdmittedMS, PreviousMS: w.ChangedMS, NextMS: row.phase.ChangedMS}
	return store.CheckSplitTerminal(ctx, tx, terminal, tag.Reveal()) == nil && audit.CheckSnapshot(ctx, tx, w.FlipHead.Seq, w.FlipHead.Hash) == nil
}
