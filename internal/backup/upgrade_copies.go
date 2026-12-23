package backup

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/Rismondo-NET/VERNIMP/internal/erasure"
	"github.com/Rismondo-NET/VERNIMP/internal/instancelock"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// minimumUpgradeSchema is the oldest split-capable schema that an offline copy
// may be upgraded from. Older installations go through a combined restore.
const minimumUpgradeSchema = 103

const upgradeRefused = "backup_upgrade_refused"

// UpgradeTenantCopies migrates the platform database and every tenant cell of
// one installation to this release's schema. All paths name separate offline
// copies that the caller has already authenticated and holds exclusively under
// the supervisor lock; cells is keyed by tenant ID and must list every tenant
// the registry does not record as deleted (default and suspended included).
//
// Every source is verified read-only before the first write: embedded schema
// history (one shared history, at least minimumUpgradeSchema), schema objects,
// integrity and foreign keys, roles, instance links and the complete registry.
// An identical current schema is a no-op. Otherwise each copy is migrated with
// the store's own migrations, the registry records the new schema for each
// tenant at its unchanged generation, the WAL is truncated and closed, and the
// result is verified again from the closed files. The audit chain is never
// written. A failure can leave the copies partly migrated: the caller discards
// them. Publishing, renaming and recovery belong to the caller.
func UpgradeTenantCopies(ctx context.Context, platform string, cells map[string]string) error {
	return upgradeCopies(ctx, platform, cells, minimumUpgradeSchema)
}

// TenantSourceSchema verifies the embedded schema history and integrity of an
// unchanged, closed database without writing to it and returns its schema
// version. It refuses links, sidecars and versions this release cannot upgrade.
func TenantSourceSchema(ctx context.Context, path string) (int, error) {
	return sourceSchema(ctx, path, minimumUpgradeSchema)
}

func sourceSchema(ctx context.Context, path string, minimum int) (int, error) {
	latest, err := store.LatestSchemaVersion()
	if err != nil {
		return 0, err
	}
	// This is the stopped original. A tenant can have a ledger of deleted
	// keys, whose exact bytes the stop record and its verification cover.
	file, err := checkCopyFile(path, true)
	if err != nil {
		return 0, err
	}
	state, err := inspectCopy(ctx, path, minimum, latest)
	if err != nil {
		return 0, err
	}
	if state.version == latest && !state.complete {
		return 0, refuse("incomplete current schema", nil)
	}
	if err := file.recheck(); err != nil {
		return 0, err
	}
	return state.version, ctx.Err()
}

func upgradeCopies(ctx context.Context, platform string, cells map[string]string, minimum int) error {
	latest, err := store.LatestSchemaVersion()
	if err != nil {
		return err
	}
	ids := slices.Sorted(maps.Keys(cells))
	files := make([]copyFile, 0, len(ids)+1)
	keys := map[string]bool{}
	for _, path := range append([]string{platform}, pathsOf(cells, ids)...) {
		key := strings.ToUpper(path)
		if keys[key] {
			return refuse("the same file was named twice", nil)
		}
		keys[key] = true
		f, err := checkCopyFile(path, false)
		if err != nil {
			return err
		}
		for _, other := range files {
			if os.SameFile(other.info, f.info) {
				return refuse("the same file was named twice", nil)
			}
		}
		files = append(files, f)
	}
	for _, id := range ids {
		if id == "" || strings.TrimSpace(id) != id || strings.EqualFold(id, platformTarget) {
			return refuse("a tenant ID is invalid", nil)
		}
	}

	// Read every source before writing to any of them.
	states := make([]copyState, len(files))
	for i, f := range files {
		if states[i], err = inspectCopy(ctx, f.path, minimum, latest); err != nil {
			return err
		}
	}
	plat := states[0]
	if err := checkPlatform(plat, ids, states[1:]); err != nil {
		return err
	}
	if plat.complete && plat.version == latest {
		for _, f := range files {
			if err := f.recheck(); err != nil {
				return err
			}
		}
		return ctx.Err()
	}

	// Cells first: the platform records the new schema only after every cell
	// has been migrated and closed.
	for i := len(files) - 1; i >= 0; i-- {
		var registry []store.Tenant
		if i == 0 {
			registry = plat.tenants
		}
		if err := migrateCopy(ctx, files[i].path, registry, latest); err != nil {
			return err
		}
	}

	// Verify the closed results independently of the migration handles.
	for i, f := range files {
		if err := f.recheck(); err != nil {
			return err
		}
		after, err := inspectCopy(ctx, f.path, latest, latest)
		if err != nil {
			return err
		}
		before := states[i]
		if !after.complete || after.role != before.role || after.instance != before.instance || after.audit != before.audit {
			return refuse("an upgraded copy does not match its source", nil)
		}
		if i == 0 && !slices.Equal(after.tenants, recorded(before.tenants, latest)) {
			return refuse("the upgraded registry does not match its source", nil)
		}
	}
	return ctx.Err()
}

func pathsOf(cells map[string]string, ids []string) []string {
	paths := make([]string, len(ids))
	for i, id := range ids {
		paths[i] = cells[id]
	}
	return paths
}

// checkPlatform matches roles, instance links, shared history and the
// registry. cells is in the order of ids.
func checkPlatform(plat copyState, ids []string, cells []copyState) error {
	if plat.role != (store.DatabaseRole{Role: platformTarget}) || plat.instance == "" {
		return refuse("the platform copy does not have the platform role", nil)
	}
	instances := map[string]bool{plat.instance: true}
	for i, c := range cells {
		if c.role != (store.DatabaseRole{Role: "tenant", TenantID: ids[i], PlatformInstanceID: plat.instance}) {
			return refuse("a tenant copy is not linked to this tenant and platform", nil)
		}
		if c.instance == "" || instances[c.instance] {
			return refuse("a tenant copy repeats an instance", nil)
		}
		instances[c.instance] = true
		if c.version != plat.version || c.complete != plat.complete || !maps.Equal(c.history, plat.history) {
			return refuse("the copies do not share one migration history", nil)
		}
	}
	live := map[string]bool{}
	defaults := 0
	for _, t := range plat.tenants {
		if t.State == "deleted" {
			continue
		}
		live[t.ID] = true
		if t.Default {
			defaults++
		}
		if t.SchemaVersion != plat.version || t.Generation < 1 {
			return refuse("the registry does not record the copies' schema", nil)
		}
	}
	if defaults != 1 || len(live) != len(ids) {
		return refuse("the copies do not match the tenant registry", nil)
	}
	for _, id := range ids {
		if !live[id] {
			return refuse("the copies do not match the tenant registry", nil)
		}
	}
	return nil
}

// recorded is the registry expected after the upgrade: each tenant that is
// not deleted records the new schema at its unchanged generation.
func recorded(tenants []store.Tenant, schema int) []store.Tenant {
	out := slices.Clone(tenants)
	for i := range out {
		if out[i].State != "deleted" {
			out[i].SchemaVersion = schema
		}
	}
	return out
}

func migrateCopy(ctx context.Context, path string, registry []store.Tenant, latest int) error {
	db, err := store.OpenUpgrading(ctx, path)
	if err != nil {
		return wrap("backup_schema_invalid", "a copy could not be migrated", err)
	}
	err = func() error {
		version, err := store.SchemaVersion(ctx, db.SQL())
		if err != nil || version != latest {
			return wrap("backup_schema_invalid", "a copy did not reach this release's schema", err)
		}
		for _, t := range registry {
			if t.State == "deleted" {
				continue
			}
			if err := store.RecordTenantSchema(ctx, db.SQL(), t.ID, t.Generation, latest); err != nil {
				return refuse("the registry could not record the new schema", err)
			}
		}
		var result [3]int
		if err := db.SQL().QueryRowContext(ctx, `PRAGMA main.wal_checkpoint(TRUNCATE)`).Scan(&result[0], &result[1], &result[2]); err != nil || result != [3]int{} {
			return refuse("a migrated copy could not be checkpointed", err)
		}
		return nil
	}()
	if cerr := db.Close(); cerr != nil && err == nil {
		err = refuse("a migrated copy could not be closed", cerr)
	}
	return err
}

type copyState struct {
	history  map[int]string
	version  int
	complete bool
	role     store.DatabaseRole
	instance string
	audit    [32]byte
	tenants  []store.Tenant
}

// inspectCopy reads a closed copy without sidecars as an immutable snapshot.
func inspectCopy(ctx context.Context, path string, minimum, latest int) (copyState, error) {
	db, err := store.OpenSnapshot(ctx, path)
	if err != nil {
		return copyState{}, refuse("a copy could not be opened", err)
	}
	s, err := readCopy(ctx, db.SQL(), minimum, latest)
	return s, errors.Join(err, db.Close())
}

func readCopy(ctx context.Context, q store.Querier, minimum, latest int) (copyState, error) {
	var s copyState
	var err error
	if s.history, s.version, err = readHistory(ctx, q); err != nil {
		return s, err
	}
	if s.version < minimum || s.version > latest {
		return s, wrap("backup_schema_invalid", "a copy has a schema this release cannot upgrade", nil)
	}
	if err := verifySchema(ctx, q, s.version, true); err != nil {
		return s, err
	}
	s.complete = verifySchema(ctx, q, s.version, false) == nil
	if err := checkIntegrity(ctx, q); err != nil {
		return s, err
	}
	if s.role, err = store.GetDatabaseRole(ctx, q); err != nil {
		return s, refuse("a copy has no database role", err)
	}
	if s.instance, _, err = store.GetInstance(ctx, q); err != nil {
		return s, refuse("a copy has no instance", err)
	}
	if s.audit, err = auditDigest(ctx, q); err != nil {
		return s, err
	}
	if s.role.Role == platformTarget {
		if s.tenants, err = store.ListTenants(ctx, q); err != nil {
			return s, refuse("the tenant registry is unreadable", err)
		}
	}
	return s, ctx.Err()
}

func readHistory(ctx context.Context, q store.Querier) (map[int]string, int, error) {
	rows, err := q.QueryContext(ctx, `SELECT version,name FROM schema_migrations ORDER BY version`)
	if err != nil {
		return nil, 0, wrap("backup_schema_invalid", "the migration history is unreadable", err)
	}
	defer rows.Close()
	history := map[int]string{}
	version := 0
	for rows.Next() {
		var n int
		var name string
		if err := rows.Scan(&n, &name); err != nil {
			return nil, 0, wrap("backup_schema_invalid", "the migration history is unreadable", err)
		}
		history[n] = name
		version = max(version, n)
	}
	if err := rows.Err(); err != nil {
		return nil, 0, wrap("backup_schema_invalid", "the migration history is unreadable", err)
	}
	return history, version, nil
}

// The schema objects were matched to the embedded reference first, so no
// table can shadow these pragmas.
func checkIntegrity(ctx context.Context, q store.Querier) error {
	var ok bool
	err := q.QueryRowContext(ctx, `SELECT (SELECT count(*)=1 AND min(integrity_check)='ok' FROM pragma_integrity_check)
		AND NOT EXISTS(SELECT 1 FROM pragma_foreign_key_check)`).Scan(&ok)
	if err != nil || !ok {
		return refuse("a copy failed its integrity or foreign key check", err)
	}
	return nil
}

// auditDigest binds the complete stored chain. Chain verification against
// its anchor is the caller's; this step only proves the chain was not written.
func auditDigest(ctx context.Context, q store.Querier) ([32]byte, error) {
	rows, err := q.QueryContext(ctx, `SELECT seq,prev_hash,hash FROM audit_log ORDER BY seq`)
	if err != nil {
		return [32]byte{}, refuse("the audit chain is unreadable", err)
	}
	defer rows.Close()
	h := sha256.New()
	for rows.Next() {
		var seq int64
		var prev, hash string
		if err := rows.Scan(&seq, &prev, &hash); err != nil {
			return [32]byte{}, refuse("the audit chain is unreadable", err)
		}
		h.Write(binary.LittleEndian.AppendUint64(nil, uint64(seq)))
		for _, field := range []string{prev, hash} {
			h.Write(binary.LittleEndian.AppendUint64(nil, uint64(len(field))))
			h.Write([]byte(field))
		}
	}
	if err := rows.Err(); err != nil {
		return [32]byte{}, refuse("the audit chain is unreadable", err)
	}
	return [32]byte(h.Sum(nil)), nil
}

// copyFile is a database copy checked while no SQLite handle is open on it:
// closing another descriptor would drop SQLite's POSIX locks on Linux.
type copyFile struct {
	path   string
	info   os.FileInfo
	ledger bool // a ledger of deleted keys can stand next to it
}

func checkCopyFile(path string, ledger bool) (copyFile, error) {
	if path == "" || !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return copyFile{}, refuse("a copy path is not absolute and clean", nil)
	}
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Size() == 0 {
		return copyFile{}, refuse("a copy is missing or not a regular file", nil)
	}
	f, err := os.Open(path)
	if err != nil {
		return copyFile{}, refuse("a copy could not be opened", nil)
	}
	opened, statErr := f.Stat()
	single := statErr == nil && os.SameFile(info, opened) && instancelock.OfflineFileMatches(path, f)
	if f.Close() != nil || !single {
		return copyFile{}, refuse("a copy is linked, replaced or below a link", nil)
	}
	if !ledger && !erasure.Missing(path) {
		return copyFile{}, refuse("a copy has a sidecar", nil)
	}
	for _, suffix := range []string{"-wal", "-shm", "-journal"} {
		if _, err := os.Lstat(path + suffix); !errors.Is(err, os.ErrNotExist) {
			return copyFile{}, refuse("a copy has a sidecar", nil)
		}
	}
	return copyFile{path: path, info: info, ledger: ledger}, nil
}

func (c copyFile) recheck() error {
	now, err := checkCopyFile(c.path, c.ledger)
	if err != nil {
		return err
	}
	if !os.SameFile(c.info, now.info) {
		return refuse("a copy was replaced", nil)
	}
	return nil
}

// Messages never carry a path; the inner error stays for diagnosis only.
func refuse(message string, err error) error {
	return wrap(upgradeRefused, message, err)
}
