package updater

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/app"
	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/instancelock"
	"github.com/Rismondo-NET/VERNIMP/internal/keystore"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/dbfixture"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

type offlineSetLab struct {
	offlineUpdateSet
	platform, dir, active, suspended string
	proof                            updateSetProof
	paths                            map[string]string
}

func newOfflineSetLab(t *testing.T, later bool) offlineSetLab {
	t.Helper()
	ctx, data := t.Context(), t.TempDir()
	clk := clock.NewFake(time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC))
	h := offlineUpdateSet{cfg: app.Config{Database: filepath.Join(data, "original.db"), KEKVersion: 1},
		t:   transaction{ID: store.NewID("update"), Instance: store.NewID("inst"), Version: "0.1.37", Action: actionBackup},
		clk: clk, installation: receiptVault(t), openExisting: store.OpenExisting}
	l := offlineSetLab{offlineUpdateSet: h, platform: filepath.Join(data, platformFile), dir: filepath.Join(data, h.t.ID),
		active: store.NewID("tenant"), suspended: store.NewID("tenant"), paths: map[string]string{}}
	l.proof = updateSetProof{t: h.t, dir: l.dir, cells: map[string]updateCellIdentity{}, installation: h.installation, clk: clk}
	must(t, os.Mkdir(l.dir, 0700))
	member := func(path, instance string, role store.DatabaseRole, v *vault.Vault) *store.DB {
		must(t, os.MkdirAll(filepath.Dir(path), 0700))
		dbfixture.Seed(t, path)
		db, err := store.Open(ctx, path)
		must(t, err)
		t.Cleanup(func() { _ = db.Close() })
		must(t, (&keystore.Keystore{Clock: clk, Vault: v}).CheckKEK(ctx, db))
		must(t, store.CreateInstance(ctx, db.SQL(), instance, clk.Now()))
		must(t, store.SetDatabaseRole(ctx, db.SQL(), store.DatabaseRole{Role: "combined"}, role))
		aud := audit.New(db, clk)
		must(t, aud.Append(ctx, audit.Event{Actor: "system", Action: "instance.created", ObjectType: "instance", ObjectID: instance}))
		head, err := aud.Head(ctx)
		must(t, err)
		must(t, os.WriteFile(path+".audit-anchor", fmt.Appendf(nil, "%d %s %d\n", head.Seq, head.Hash, clk.Now().Unix()), 0600))
		return db
	}
	prep := store.DatabaseRole{Role: "platform", Preparing: true}
	platform := member(l.platform, h.t.Instance, prep, h.installation)
	defer platform.Close()
	must(t, store.SetDatabaseRole(ctx, platform.SQL(), prep, store.DatabaseRole{Role: "platform"}))
	schema, err := store.SchemaVersion(ctx, platform.SQL())
	must(t, err)
	ks := keystore.Keystore{Clock: clk, Vault: h.installation}
	for _, id := range []string{l.active, l.suspended, store.NewID("tenant")} {
		must(t, store.CreateTenant(ctx, platform.SQL(), store.Tenant{ID: id, Name: id, Default: id == l.active, Created: clk.Now(), SchemaVersion: schema}))
		if id != l.active && id != l.suspended {
			must(t, store.ChangeTenantState(ctx, platform.SQL(), id, "active", "suspended", clk.Now()))
			must(t, store.ChangeTenantState(ctx, platform.SQL(), id, "suspended", "deleting", clk.Now()))
			must(t, platform.Tx(ctx, func(tx *sql.Tx) error { return store.TombstoneTenant(ctx, tx, id, clk.Now().Add(31*24*time.Hour)) }))
			continue
		}
		must(t, ks.CreateTenantKey(ctx, platform, id))
		v, err := ks.LoadTenantVault(ctx, platform, id)
		must(t, err)
		defer v.Zero()
		role := store.DatabaseRole{Role: "tenant", TenantID: id, PlatformInstanceID: h.t.Instance}
		generation := 1
		if id == l.suspended {
			generation = 3
			must(t, store.ChangeTenantState(ctx, platform.SQL(), id, "active", "suspended", clk.Now()))
		} else if later {
			generation = 2
			must(t, member(h.cfg.Database, store.NewID("inst"), role, v).Close())
		}
		path := h.cfg.Database
		if generation > 1 {
			must(t, platform.Tx(ctx, func(tx *sql.Tx) error { return store.PublishTenantGeneration(ctx, tx, id, 1, generation, schema) }))
			path = filepath.Join(data, "tenants", id, fmt.Sprint(generation), "cell.db")
		}
		instance := store.NewID("inst")
		must(t, member(path, instance, role, v).Close())
		l.proof.cells[id] = updateCellIdentity{instance: instance, generation: generation}
		l.paths[id] = path
	}
	return l
}

func (l offlineSetLab) sets(t *testing.T) []store.BackupSet {
	t.Helper()
	db, err := store.OpenReadOnly(t.Context(), l.platform)
	must(t, err)
	defer db.Close()
	sets, err := store.ListBackupSets(t.Context(), db.SQL())
	must(t, err)
	return sets
}

func (l offlineSetLab) assertOne(t *testing.T) {
	t.Helper()
	ctx := t.Context()
	if sets := l.sets(t); len(sets) != 1 || sets[0].State != "complete" {
		t.Fatal("expected one completed update set")
	}
	must(t, l.proof.check(ctx))
	for _, path := range []string{l.platform, l.paths[l.active], l.paths[l.suspended]} {
		if auditCount(t, ctx, path, "update.backup_created") != 1 || auditCount(t, ctx, path, "update.rollback_restored") != 0 {
			t.Fatal("wrong number of source backup or restore events")
		}
	}
	archives := 0
	for _, name := range tree(t, l.dir) {
		if strings.HasSuffix(name, ".vbackup") {
			archives++
		}
	}
	if archives != 3 || slices.Contains(capabilities(), CapabilityDatabaseSets) {
		t.Fatal("unexpected archive count or capability")
	}
}

func TestOfflineUpdateSetLocksAndReentry(t *testing.T) {
	limitRollback(t)
	l := newOfflineSetLab(t, true)
	ctx := t.Context()
	paths := []string{l.cfg.Database, l.platform, l.paths[l.active], l.paths[l.suspended]}
	for _, path := range append(slices.Clone(paths), l.platform+".backup-set") {
		lock, err := instancelock.AcquireOffline(path+".lock", nil)
		must(t, err)
		err = l.backup(ctx)
		must(t, lock.Release())
		if err == nil || strings.Contains(err.Error(), path) || len(l.sets(t)) != 0 || len(tree(t, l.dir)) != 0 {
			t.Fatal("started a backup despite lock contention or disclosed path")
		}
	}
	checkLocks := func() {
		for _, path := range paths {
			lock, err := instancelock.AcquireOffline(path+".lock", nil)
			if !errors.Is(err, instancelock.ErrHeld) {
				_ = lock.Release()
				t.Fatal("not all sources locked")
			}
		}
	}
	opened := 0
	l.openExisting = func(ctx context.Context, path string) (*store.DB, error) {
		checkLocks()
		if path == l.cfg.Database {
			t.Fatal("retired default opened for writing")
		}
		opened++
		return store.OpenExisting(ctx, path)
	}
	staged := false
	stop := onMoves(l.dir, func(string) error { checkLocks(); staged = true; return nil })
	defer stop()
	must(t, l.backup(ctx))
	if !staged || opened != 3 || auditCount(t, ctx, l.cfg.Database, "update.backup_created") != 0 {
		t.Fatal("wrong source set or receipt missing")
	}
	before := receiptFiles(t, l.dir)
	l.progress = func(string) { t.Fatal("terminal retry started new work") }
	must(t, l.backup(ctx))
	if !maps.Equal(before, receiptFiles(t, l.dir)) {
		t.Fatal("retry changed the original archives")
	}
	l.assertOne(t)
	// A valid receipt alone cannot authorize a backup retry after a change
	// to the source plan that leaves IDs, generations and instances intact.
	db, err := store.OpenExisting(ctx, l.platform)
	must(t, err)
	must(t, store.ChangeTenantState(ctx, db.SQL(), l.suspended, "suspended", "active", l.clk.Now()))
	must(t, db.Close())
	if !errors.Is(l.backup(ctx), errOfflineSetUnconfirmed) || !maps.Equal(before, receiptFiles(t, l.dir)) {
		t.Fatal("accepted a different state under the original transaction")
	}
	for _, path := range paths {
		lock, err := instancelock.AcquireOffline(path+".lock", nil)
		must(t, err)
		must(t, lock.Release())
	}
}

func TestOfflineUpdateSetLostReceipt(t *testing.T) {
	limitRollback(t)
	l := newOfflineSetLab(t, false)
	ctx := t.Context()
	stop := onMoves(l.dir, func(string) error { return errRenameCrash })
	err := l.backup(ctx)
	stop()
	if !errors.Is(err, errSetReceipt) || !errors.Is(l.proof.check(ctx), errSetReceipt) {
		t.Fatal("interruption not observed before receipt completion")
	}
	if sets := l.sets(t); len(sets) != 1 || sets[0].State != "complete" {
		t.Fatal("lost the committed set")
	}
	before := receiptFiles(t, l.dir)
	l.progress = func(string) { t.Fatal("lost reply started a second backup") }
	wrong := l.offlineUpdateSet
	wrong.t.Version = "0.1.38"
	if wrong.backup(ctx) == nil || !maps.Equal(before, receiptFiles(t, l.dir)) {
		t.Fatal("changed plan adopted the completed set")
	}
	early := l.offlineUpdateSet
	early.clk = clock.NewFake(l.clk.Now().Add(-time.Hour))
	if !errors.Is(early.backup(ctx), errOfflineSetUnconfirmed) || !maps.Equal(before, receiptFiles(t, l.dir)) {
		t.Fatal("failed rehearsal did not preserve the committed set as unconfirmed")
	}
	must(t, l.backup(ctx))
	after := receiptFiles(t, l.dir)
	delete(after, updateSetReceiptFile)
	if !maps.Equal(before, after) {
		t.Fatal("replaced evidence after uncertain completion")
	}
	l.assertOne(t)
	must(t, os.WriteFile(filepath.Join(l.dir, updateSetReceiptFile), []byte("damaged"), 0600))
	before = receiptFiles(t, l.dir)
	if !errors.Is(l.backup(ctx), errSetReceipt) || !maps.Equal(before, receiptFiles(t, l.dir)) {
		t.Fatal("damaged receipt repaired or accepted")
	}
}

func TestOfflineUpdateSetUnknownPublication(t *testing.T) {
	limitRollback(t)
	l := newOfflineSetLab(t, true)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	l.progress = func(step string) {
		if strings.HasPrefix(step, "Verified archive published:") {
			cancel()
		}
	}
	if !errors.Is(l.backup(ctx), context.Canceled) {
		t.Fatal("lost cancellation after link")
	}
	sets := l.sets(t)
	if len(sets) != 1 || sets[0].State != "pending" {
		t.Fatal("expected unresolved publication")
	}
	l.progress = nil
	foreign := l.offlineUpdateSet
	foreign.t.ID = store.NewID("update")
	foreignDir := filepath.Join(filepath.Dir(l.dir), foreign.t.ID)
	must(t, os.Mkdir(foreignDir, 0700))
	if !errors.Is(foreign.backup(t.Context()), errOfflineSetUnconfirmed) || len(tree(t, foreignDir)) != 0 || !slices.Equal(sets, l.sets(t)) {
		t.Fatal("foreign request adopted or abandoned a pending set")
	}
	var archive string
	for _, name := range tree(t, l.dir) {
		if strings.HasSuffix(name, ".vbackup") {
			archive = filepath.Join(l.dir, name)
		}
	}
	if archive == "" {
		t.Fatal("no linked archive")
	}
	before, _, err := fileDigest(archive)
	must(t, err)
	must(t, os.Rename(archive, archive+".away"))
	held := receiptFiles(t, l.dir)
	if !errors.Is(l.backup(t.Context()), errOfflineSetUnconfirmed) || !maps.Equal(held, receiptFiles(t, l.dir)) {
		t.Fatal("missing publication triggered a replacement")
	}
	bad, err := os.ReadFile(archive + ".away")
	must(t, err)
	bad[len(bad)-1] ^= 1
	must(t, os.WriteFile(archive, bad, 0600))
	held = receiptFiles(t, l.dir)
	if !errors.Is(l.backup(t.Context()), errOfflineSetUnconfirmed) || !maps.Equal(held, receiptFiles(t, l.dir)) {
		t.Fatal("accepted or replaced damaged publication of identical size")
	}
	must(t, os.Rename(archive, archive+".changed"))
	must(t, os.Rename(archive+".away", archive))
	must(t, l.backup(t.Context()))
	after, _, err := fileDigest(archive)
	must(t, err)
	if before != after || l.sets(t)[0].ID != sets[0].ID {
		t.Fatal("repeated an ambiguous publication")
	}
	l.assertOne(t)
}

func TestOfflineUpdateSetRefusesDrift(t *testing.T) {
	limitRollback(t)
	l := newOfflineSetLab(t, true)
	ctx := t.Context()
	first, err := l.inventory(ctx)
	must(t, err)
	for _, change := range []func(*offlineCell){
		func(c *offlineCell) { c.generation++ }, func(c *offlineCell) { c.instance = store.NewID("inst") },
		func(c *offlineCell) { c.state = "deleting" }, func(c *offlineCell) { c.isDefault = !c.isDefault },
	} {
		stale := slices.Clone(first)
		change(&stale[0])
		if !errors.Is(l.locked(ctx, l.dir, l.platform, stale), errSetMismatch) {
			t.Fatal("accepted stale inventory")
		}
	}
	l.openExisting = func(ctx context.Context, path string) (*store.DB, error) {
		db, err := store.OpenExisting(ctx, path)
		if err == nil && path == l.platform {
			must(t, store.ChangeTenantState(ctx, db.SQL(), l.suspended, "suspended", "active", l.clk.Now()))
		}
		return db, err
	}
	if !errors.Is(l.backup(ctx), errSetMismatch) || len(l.sets(t)) != 0 || len(tree(t, l.dir)) != 0 {
		t.Fatal("started work after state changed during binding")
	}
}

func TestOfflineUpdateSetRejectsInconsistentInputs(t *testing.T) {
	limitRollback(t)
	l := newOfflineSetLab(t, true)
	ctx := t.Context()
	other := receiptVault(t)
	for name, change := range map[string]func(*offlineUpdateSet){
		"opener": func(h *offlineUpdateSet) { h.openExisting = nil },
		"failure": func(h *offlineUpdateSet) {
			h.openExisting = func(context.Context, string) (*store.DB, error) { return nil, errors.New("not for output") }
		},
		"path": func(h *offlineUpdateSet) {
			h.openExisting = func(ctx context.Context, _ string) (*store.DB, error) { return store.OpenExisting(ctx, l.cfg.Database) }
		},
		"clock":        func(h *offlineUpdateSet) { h.clk = nil },
		"key":          func(h *offlineUpdateSet) { h.installation = other },
		"key version":  func(h *offlineUpdateSet) { h.cfg.KEKVersion++ },
		"installation": func(h *offlineUpdateSet) { h.t.Instance = store.NewID("inst") },
		"action":       func(h *offlineUpdateSet) { h.t.Action = actionRestore },
		"archive":      func(h *offlineUpdateSet) { h.t.Archive = setReceiptFile },
		"version":      func(h *offlineUpdateSet) { h.t.Version = "" },
		"ID":           func(h *offlineUpdateSet) { h.t.ID = "../outside" },
	} {
		h := l.offlineUpdateSet
		change(&h)
		if err := h.backup(ctx); err == nil || strings.Contains(err.Error(), "not for output") || strings.Contains(err.Error(), l.t.ID) {
			t.Fatalf("accepted or disclosed %s", name)
		}
	}
	for _, path := range []string{l.paths[l.suspended], l.paths[l.active], l.cfg.Database, l.platform} {
		must(t, os.Rename(path, path+".away"))
		if !errors.Is(l.backup(ctx), errSetMismatch) {
			t.Fatal("missing source accepted")
		}
		must(t, os.Rename(path+".away", path))
	}
	for _, file := range []string{setPlanFile, setReceiptFile, "before.vbackup", updateSetReceiptFile, "unmatched.vset"} {
		path := filepath.Join(l.dir, file)
		must(t, os.WriteFile(path, []byte("unmatched"), 0600))
		if !errors.Is(l.backup(ctx), errSetReceipt) {
			t.Fatal("adopted conflicting transaction files")
		}
		must(t, os.Remove(path))
	}
	if len(l.sets(t)) != 0 || len(tree(t, l.dir)) != 0 {
		t.Fatal("failed preflight left a set or output")
	}
}
