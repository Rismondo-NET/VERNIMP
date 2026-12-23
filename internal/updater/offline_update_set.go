package updater

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"

	"github.com/Rismondo-NET/VERNIMP/internal/app"
	"github.com/Rismondo-NET/VERNIMP/internal/backup"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/instancelock"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

// Separate from RunHelper: the maintenance owner must keep the installation
// offline across attempts, supply a private <data>/<request> directory and
// lend the installation vault. This helper takes the configured lock itself.
// Only a reviewed owner may supply an existing-only, non-migrating opener;
// there is deliberately no production binding or default.
type offlineUpdateSet struct {
	cfg          app.Config
	t            transaction
	clk          clock.Clock
	installation *vault.Vault
	openExisting func(context.Context, string) (*store.DB, error)
	progress     backup.Step
}

// The archive code can have committed a journal row, a member or even the
// complete set before returning an error. Never claim "nothing was changed".
var errOfflineSetUnconfirmed = errors.New("the offline update backup could not be confirmed; reconcile the same transaction before proceeding")

type offlineCell struct {
	id, path, instance, state string
	generation, schema        int
	isDefault                 bool
}

// Keep the registry facts which the per-file v1 setPlan cannot represent.
// The original default identifies the tenant even after generation one. It
// is not a substitute for the generation currently named by the registry.
func (h offlineUpdateSet) inventory(ctx context.Context) ([]offlineCell, error) {
	own, err := readFile(ctx, h.cfg.Database, false)
	if err != nil || !linkedDefault(own, h.t.Instance) || own.instance == "" || own.instance == h.t.Instance {
		return nil, errSetMismatch
	}
	data := filepath.Dir(h.cfg.Database)
	platform, err := readFile(ctx, filepath.Join(data, platformFile), true)
	if err != nil || platform.role != (store.DatabaseRole{Role: platformMember}) || platform.instance != h.t.Instance {
		return nil, errSetMismatch
	}
	latest, err := store.LatestSchemaVersion()
	if err != nil {
		return nil, errSetMismatch
	}
	seen := map[string]bool{h.t.Instance: true}
	var cells []offlineCell
	var found bool
	// ListTenants orders by ID, also the lock order for all current cells.
	for _, row := range platform.tenants {
		if row.State == "deleted" {
			continue
		}
		if (row.State != "active" && row.State != "suspended" && row.State != "deleting") || row.SchemaVersion != latest ||
			row.Default != (row.ID == own.role.TenantID) || (row.Default && found) {
			return nil, errSetMismatch
		}
		found = found || row.Default
		rel, err := setCellPath(h.cfg.Database, row)
		if err != nil {
			return nil, errSetMismatch
		}
		path := filepath.Join(data, filepath.FromSlash(rel))
		cell, err := readFile(ctx, path, false)
		want := store.DatabaseRole{Role: "tenant", TenantID: row.ID, PlatformInstanceID: h.t.Instance}
		if err != nil || cell.role != want || cell.instance == "" || seen[cell.instance] {
			return nil, errSetMismatch
		}
		seen[cell.instance] = true
		cells = append(cells, offlineCell{id: row.ID, path: path, instance: cell.instance, state: row.State,
			generation: row.Generation, schema: row.SchemaVersion, isDefault: row.Default})
	}
	if !found {
		return nil, errSetMismatch
	}
	return cells, nil
}

// backup never dispatches a combined backup, prunes, starts an update or
// returns a live restore destination. A failed attempt needs reconciliation,
// not another request ID. Keep raw database and filesystem errors private.
func (h offlineUpdateSet) backup(ctx context.Context) (result error) {
	if err := ctx.Err(); err != nil {
		return err
	}
	base := h.cfg.Database
	data := filepath.Dir(base)
	if h.t.Action != actionBackup || h.t.Archive != "" || !jobID.MatchString(h.t.ID) || !validVersionName(h.t.Version) ||
		h.t.Instance == "" || h.installation == nil || h.installation.CurrentVersion() != max(h.cfg.KEKVersion, 1) ||
		h.clk == nil || h.openExisting == nil || !filepath.IsAbs(base) || filepath.Clean(base) != base || filepath.Base(base) == platformFile {
		return errSetMismatch
	}
	dir := filepath.Join(data, h.t.ID)
	st, err := os.Lstat(dir)
	if err != nil || !st.IsDir() || (runtime.GOOS != "windows" && st.Mode().Perm()&0077 != 0) {
		return errSetMismatch
	}
	var locks []*instancelock.Lock
	defer func() {
		for i := len(locks) - 1; i >= 0; i-- {
			if locks[i].Release() != nil && result == nil {
				result = errSetMismatch
			}
		}
		if ctx.Err() != nil {
			result = ctx.Err()
		}
	}()
	lock := func(path string) error {
		l, err := instancelock.AcquireOffline(path+".lock", nil)
		if errors.Is(err, instancelock.ErrHeld) {
			return instancelock.ErrHeld
		}
		if err != nil {
			return errSetMismatch
		}
		locks = append(locks, l)
		return nil
	}
	if err := lock(base); err != nil {
		return err
	}
	platform := filepath.Join(data, platformFile)
	if err := lock(platform); err != nil {
		return err
	}
	first, err := h.inventory(ctx)
	if err != nil {
		return err
	}
	for _, c := range first {
		if c.path != base {
			if err := lock(c.path); err != nil {
				return err
			}
		}
	}
	// The legacy archive error promises that nothing changed. A failed
	// rehearsal can follow a committed set, even on the first attempt.
	err = h.locked(ctx, dir, platform, first)
	if errors.Is(err, errSetArchive) {
		return errOfflineSetUnconfirmed
	}
	return err
}

func (h offlineUpdateSet) locked(ctx context.Context, dir, platform string, first []offlineCell) (result error) {
	cells, err := h.inventory(ctx)
	if err != nil || !slices.Equal(first, cells) {
		return errSetMismatch
	}
	p := updateSetProof{t: h.t, dir: dir, installation: h.installation, clk: h.clk, cells: map[string]updateCellIdentity{}}
	for _, c := range cells {
		p.cells[c.id] = updateCellIdentity{instance: c.instance, generation: c.generation}
	}
	if !p.valid() {
		return errSetReceipt
	}
	var dbs []*store.DB
	defer func() {
		for i := len(dbs) - 1; i >= 0; i-- {
			if dbs[i].Close() != nil && result == nil {
				result = errSetMismatch
			}
		}
	}()
	open := func(path string) (*store.DB, error) {
		db, err := h.openExisting(ctx, path)
		if db != nil {
			dbs = append(dbs, db)
		}
		if err != nil || db == nil || db.SQL() == nil || db.Path() != path {
			return nil, errSetMismatch
		}
		return db, nil
	}
	db, err := open(platform)
	if err != nil {
		return err
	}
	opts := backup.UpdateSetOptions{RequestID: h.t.ID, InstanceID: h.t.Instance, ServerVersion: h.t.Version,
		Platform: db, Installation: h.installation, Clock: h.clk, Out: dir, Cells: map[string]backup.UpdateCell{}, Progress: h.progress}
	for _, c := range cells {
		cell, err := open(c.path)
		if err != nil {
			return err
		}
		opts.Cells[c.id] = backup.UpdateCell{DB: cell, InstanceID: c.instance, Generation: c.generation}
	}
	if again, err := h.inventory(ctx); err != nil || !slices.Equal(cells, again) {
		return errSetMismatch
	}
	existing, err := checkUpdateAttempt(ctx, db.SQL(), p)
	if err != nil {
		return err
	}
	// CreateUpdateSet verifies the exact plan (including state and wrapped
	// keys) even on terminal readback. Never fall back to a fresh request.
	set, err := backup.CreateUpdateSet(ctx, opts)
	if err != nil {
		return errOfflineSetUnconfirmed
	}
	if again, err := h.inventory(ctx); err != nil || !slices.Equal(cells, again) {
		return errOfflineSetUnconfirmed
	}
	if existing {
		// The journal must still agree with the final receipt, not just the
		// same request ID. record must never repair a damaged receipt.
		got, err := p.read(filepath.Join(dir, updateSetReceiptFile), updateSetReceiptPurpose, nil)
		if err != nil || got.ID != set.ID || got.ManifestSHA256 != set.ManifestSHA256 ||
			got.PlatformPublication != set.PlatformPublication || !slices.Equal(got.Members, set.Members) {
			return errSetReceipt
		}
		if err := p.check(ctx); err != nil {
			return err
		}
		if syncDir(dir) != nil {
			return errSetReceipt
		}
		return nil
	}
	return p.record(ctx, set)
}

// A lost terminal reply is read back by CreateUpdateSet. With a pending
// member it ordinarily retries a missing link. For updates, refuse any
// uncertain publication without its exact file instead. These are negative
// gates only: the backup package verifies every MAC, plan and archive digest.
func checkUpdateAttempt(ctx context.Context, q store.Querier, p updateSetProof) (bool, error) {
	sum := sha256.Sum256([]byte(p.t.ID))
	id := "set_update_" + hex.EncodeToString(sum[:])
	prior, err := store.GetBackupSet(ctx, q, id)
	if errors.Is(err, store.ErrNotFound) {
		entries, err := os.ReadDir(p.dir)
		if err != nil || len(entries) != 0 {
			return false, errSetReceipt
		}
		return false, nil
	}
	if err != nil || (prior.State != "pending" && prior.State != "complete") {
		return false, errSetArchive
	}
	_, err = os.Lstat(filepath.Join(p.dir, updateSetReceiptFile))
	if err == nil {
		if prior.State != "complete" {
			return false, errSetReceipt
		}
		return true, nil
	}
	if !errors.Is(err, fs.ErrNotExist) {
		return false, errSetReceipt
	}
	if prior.State == "complete" {
		return false, nil
	}
	members, err := store.ListBackupSetMembers(ctx, q, id)
	if err != nil || len(members) != len(p.cells)+1 {
		return false, errSetMismatch
	}
	for _, m := range members {
		if m.State == "success" {
			continue
		}
		if m.State != "pending" {
			return false, errSetArchive
		}
		instance, name := p.t.Instance, platformMember
		if m.Target != platformMember {
			cell, ok := p.cells[m.Target]
			if !ok {
				return false, errSetMismatch
			}
			instance, name = cell.instance, tenantMemberName(m.Target)
		}
		if !pendingPublicationKnown(ctx, q, m, filepath.Join(p.dir, name), instance) {
			return false, errSetArchive
		}
	}
	return false, nil
}

func pendingPublicationKnown(ctx context.Context, q store.Querier, m store.BackupSetMember, dir, instance string) bool {
	raw, err := store.LastBackupIntent(ctx, q, m.SetID, "publish", m.Target)
	missing := errors.Is(err, store.ErrNotFound)
	if err != nil && !missing {
		return false
	}
	st, err := os.Lstat(dir)
	if errors.Is(err, fs.ErrNotExist) {
		return missing
	}
	if err != nil || !st.IsDir() {
		return false
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return false
	}
	if missing {
		return len(entries) == 0
	}
	var intent struct{ Record backup.Record }
	if json.Unmarshal([]byte(raw), &intent) != nil || backup.ArchiveBasename(intent.Record.Name, instance) == "" {
		return false
	}
	for _, e := range entries {
		if strings.HasSuffix(e.Name(), ".vbackup") && e.Name() != intent.Record.Name {
			return false
		}
	}
	file, err := os.Lstat(filepath.Join(dir, intent.Record.Name))
	return err == nil && file.Mode().IsRegular() && file.Size() == intent.Record.SizeBytes
}
