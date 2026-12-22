package app

import (
	"context"
	"database/sql"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"runtime"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/backup"
	"github.com/Rismondo-NET/VERNIMP/internal/cellpath"
	"github.com/Rismondo-NET/VERNIMP/internal/instancelock"
	"github.com/Rismondo-NET/VERNIMP/internal/keystore"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/tenancy"
)

// Match the updater's opaque store.NewID format, not the more permissive
// component names accepted when opening existing test installations.
var newTenantID = regexp.MustCompile(`^[a-z]{1,16}_[0-9a-f]{24}$`)

// prepareTenant runs on the split root inside the platform transaction that
// inserted row. Return any error to DB.Tx. Only its commit publishes the row
// and wrapped key; only a restart admits the cell. A crash or rollback can
// strand an unregistered directory. Never adopt, overwrite or remove it here:
// check the registry after an uncertain commit and use a fresh ID on retry.
func (a *App) prepareTenant(ctx context.Context, tx *sql.Tx, row store.Tenant) error {
	if a.splitCells == nil || a.chainAlert.Load() || tx == nil || !newTenantID.MatchString(row.ID) || row.Default ||
		(row.Generation != 0 && row.Generation != 1) || (row.State != "" && row.State != "active") {
		return tenancy.ErrUnavailable
	}
	p := a.Platform
	role, err := store.GetDatabaseRole(ctx, tx)
	if err != nil || role != (store.DatabaseRole{Role: "platform"}) || !ownsPlatformTx(ctx, tx, p.DB.Path()) {
		return tenancy.ErrUnavailable
	}
	if held, err := backup.Quarantined(ctx, tx); err != nil || held {
		return tenancy.ErrUnavailable
	}
	if held, err := tenantChainHeld(ctx, tx, row.ID); err != nil || held {
		return tenancy.ErrUnavailable
	}
	instance, _, err := store.GetInstance(ctx, tx)
	if err != nil || instance == "" {
		return tenancy.ErrUnavailable
	}
	latest, err := store.LatestSchemaVersion()
	if err != nil || row.SchemaVersion != latest {
		return tenancy.ErrUnavailable
	}
	// CreateTenant permits an omitted generation and state. Use the actual
	// registry values for the file layout and refuse a stale or different row.
	current, err := store.GetTenant(ctx, tx, row.ID)
	if err != nil || current.Default || current.Generation != 1 || current.State != "active" || current.SchemaVersion != latest ||
		current.Name != row.Name || store.Ms(current.Created) != store.Ms(row.Created) || !current.StateSince.Equal(current.Created) {
		return tenancy.ErrUnavailable
	}
	// The creation may have assigned networks in this same transaction.
	if networks, err := store.LoadTenantNetworks(ctx, tx, row.ID); err != nil || networks.Unrestricted() {
		return tenancy.ErrUnavailable
	}
	if proved, err := p.Keys.ProveKEK(ctx, tx); err != nil || !proved {
		return tenancy.ErrUnavailable
	}
	ring, err := p.Keys.CreateTenantVaultTx(ctx, tx, row.ID)
	if err != nil {
		return tenancy.ErrUnavailable
	}
	defer ring.Zero()
	path, err := reserveTenantCell(p.DB.Path(), current)
	if err != nil {
		return tenancy.ErrUnavailable
	}
	keys := &keystore.Keystore{Vault: ring, Clock: p.Keys.Clock}
	link := store.DatabaseRole{Role: "tenant", TenantID: row.ID, PlatformInstanceID: instance}
	var pin *reloadCell
	if a.initialPair != nil {
		pin = &reloadCell{role: link}
		// CreateTenant records the correlated event before preparation in
		// this same transaction. Only its committed copy can publish the pin.
		pin.created, err = splitSnapshotHead(ctx, tx)
		if err != nil || !pin.hasCreation(ctx, tx) {
			return tenancy.ErrUnavailable
		}
	}
	if err := initializeTenantCell(ctx, path, link, keys, pin); err != nil {
		return tenancy.ErrUnavailable
	}
	// Flush the new directory entries bottom-up after closing the database.
	// Windows cannot sync directory handles; startup still checks every file.
	if runtime.GOOS != "windows" {
		generation := filepath.Dir(path)
		tenant := filepath.Dir(generation)
		for _, dir := range []string{generation, tenant, filepath.Dir(tenant), filepath.Dir(p.DB.Path())} {
			f, err := os.Open(dir)
			if err != nil || errors.Join(f.Sync(), f.Close()) != nil {
				return tenancy.ErrUnavailable
			}
		}
	}
	if pin != nil {
		a.initialPair.pending.Store(path, pin)
	}
	return nil
}

// A copy of a platform can have the same installation key and instance ID.
// Never create files under this root for a transaction on that copy.
func ownsPlatformTx(ctx context.Context, tx *sql.Tx, path string) bool {
	var main string
	if err := tx.QueryRowContext(ctx, `SELECT file FROM pragma_database_list WHERE name='main'`).Scan(&main); err != nil {
		return false
	}
	want, err := os.Lstat(path)
	if err != nil || !want.Mode().IsRegular() {
		return false
	}
	got, err := os.Lstat(main)
	return err == nil && os.SameFile(want, got)
}

// The data directory is service-controlled. Only the shared parent may
// already exist. An existing ID is a collision even if it looks empty.
func reserveTenantCell(platform string, row store.Tenant) (string, error) {
	root := filepath.Join(filepath.Dir(platform), "tenants")
	if err := os.Mkdir(root, 0o700); err != nil && !errors.Is(err, os.ErrExist) {
		return "", err
	}
	info, err := os.Lstat(root)
	if err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 || (runtime.GOOS != "windows" && info.Mode().Perm()&0o022 != 0) {
		return "", tenancy.ErrUnavailable
	}
	dir := filepath.Join(root, row.ID)
	if err := os.Mkdir(dir, 0o700); err != nil {
		return "", err
	}
	if err := os.Mkdir(filepath.Join(dir, "1"), 0o700); err != nil {
		return "", err
	}
	path, err := cellpath.CellPath(platform, row)
	if err != nil {
		return "", tenancy.ErrUnavailable
	}
	return path, nil
}

// Use migrations, not a template or another cell. No service, worker,
// notification observer or registry binding is constructed during preparation.
func initializeTenantCell(ctx context.Context, path string, link store.DatabaseRole, keys *keystore.Keystore, pin *reloadCell) (err error) {
	lock, err := instancelock.AcquireOffline(path+".lock", nil)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, lock.Release()) }()
	for _, name := range []string{path, path + ".audit-anchor"} {
		f, err := os.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if err != nil {
			return err
		}
		if err := f.Close(); err != nil {
			return err
		}
	}
	db, err := store.Open(ctx, path)
	if err != nil {
		return err
	}
	defer func() {
		err = errors.Join(err, db.Close())
		if err == nil && pin != nil {
			err = pin.capture(path)
		}
	}()
	if err := keys.CheckKEK(ctx, db); err != nil {
		return err
	}
	journal := audit.New(db, keys.Clock)
	if err := db.Tx(ctx, func(tx *sql.Tx) error {
		if err := store.SetDatabaseRole(ctx, tx, store.DatabaseRole{Role: "combined"}, link); err != nil {
			return err
		}
		id := store.NewID("inst")
		if err := store.CreateInstance(ctx, tx, id, keys.Clock.Now()); err != nil {
			return err
		}
		return journal.AppendTx(audit.WithoutActingTeam(ctx), tx, audit.Event{
			Actor: "system", Action: "tenant.created", ObjectType: "tenant", ObjectID: link.TenantID,
			Detail: map[string]any{"instanceId": id, "correlationId": link.TenantID},
		})
	}); err != nil {
		return err
	}
	cell := &App{Config: Config{Database: path}, Cell: &tenancy.Cell{DB: db, Keys: keys, Audit: journal}}
	if pin != nil {
		pin.head, err = journal.Head(ctx)
		if err != nil || pin.head.Seq != 1 || pin.head.Rows != 1 {
			return tenancy.ErrUnavailable
		}
	}
	return cell.writeAnchor(ctx)
}
