package store

import (
	"context"
	"database/sql"
	"errors"
	"time"
)

// DatabaseRole belongs to this file. A tenant link is checked against the
// platform by the opener, never inferred from a file name or a missing row.
type DatabaseRole struct {
	Role, TenantID, PlatformInstanceID string
	Preparing                          bool
}

func GetDatabaseRole(ctx context.Context, q Querier) (DatabaseRole, error) {
	var r DatabaseRole
	err := q.QueryRowContext(ctx, `SELECT role,coalesce(tenant_id,''),coalesce(platform_instance_id,''),preparing
		FROM database_role WHERE singleton=1`).Scan(&r.Role, &r.TenantID, &r.PlatformInstanceID, &r.Preparing)
	return r, notFound(err)
}

// SetDatabaseRole compares the entire previous link. Only the split, platform
// activation and standalone export transitions are defined.
func SetDatabaseRole(ctx context.Context, q Querier, old, next DatabaseRole) error {
	switch {
	case old.Role == "combined" && (next.Role == "tenant" || next.Role == "platform" && next.Preparing):
	case old.Role == "platform" && old.Preparing && next.Role == "platform" && !next.Preparing:
	case old.Role == "tenant" && next.Role == "combined":
	default:
		return ErrConflict
	}
	return platformChange(q.ExecContext(ctx, `UPDATE database_role SET role=?,tenant_id=nullif(?,''),platform_instance_id=nullif(?,''),preparing=?
		WHERE singleton=1 AND role=? AND tenant_id IS nullif(?,'') AND platform_instance_id IS nullif(?,'') AND preparing=?`,
		next.Role, next.TenantID, next.PlatformInstanceID, next.Preparing, old.Role, old.TenantID, old.PlatformInstanceID, old.Preparing))
}

// platformChange is for a single conditional write. Missing or stale intent
// must not look like a successful transition.
func platformChange(result sql.Result, err error) error {
	if err != nil {
		return mapUnique(err)
	}
	n, err := result.RowsAffected()
	if err == nil && n != 1 {
		return ErrConflict
	}
	return err
}

type platformRow interface{ Scan(...any) error }

func platformList[T any](ctx context.Context, q Querier, scan func(platformRow) (T, error), query string, args ...any) ([]T, error) {
	rows, err := q.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []T
	for rows.Next() {
		v, err := scan(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, rows.Err()
}

type Tenant struct {
	ID, Name, State           string
	Default                   bool
	Generation, SchemaVersion int
	Created, StateSince       time.Time
	// Zero is unconfigured (no automatic pruning), including after deletion.
	BackupRetentionDays int
}

// CreateTenant starts at generation 1. A restore publishes a new generation,
// never a new registry identity for the same tenant.
func CreateTenant(ctx context.Context, q Querier, t Tenant) error {
	if (t.State != "" && t.State != "active") || (t.Generation != 0 && t.Generation != 1) {
		return ErrConflict
	}
	return platformChange(q.ExecContext(ctx, `INSERT INTO tenants(id,name,is_default,state,generation,schema_version,created_ms,state_ms,backup_retention_days)
		VALUES(?,?,?,'active',1,?,?,?,nullif(?,0))`, t.ID, t.Name, t.Default, t.SchemaVersion, Ms(t.Created), Ms(t.Created), t.BackupRetentionDays))
}

const tenantCols = `id,coalesce(name,''),is_default,state,generation,schema_version,created_ms,state_ms,coalesce(backup_retention_days,0)`

func scanTenant(r platformRow) (Tenant, error) {
	var t Tenant
	var created, since int64
	err := r.Scan(&t.ID, &t.Name, &t.Default, &t.State, &t.Generation, &t.SchemaVersion, &created, &since, &t.BackupRetentionDays)
	t.Created, t.StateSince = T(created), T(since)
	return t, notFound(err)
}

func GetTenant(ctx context.Context, q Querier, id string) (Tenant, error) {
	return scanTenant(q.QueryRowContext(ctx, `SELECT `+tenantCols+` FROM tenants WHERE id=?`, id))
}

// ListTenants includes tombstones for archive retention.
func ListTenants(ctx context.Context, q Querier) ([]Tenant, error) {
	return platformList(ctx, q, scanTenant, `SELECT `+tenantCols+` FROM tenants ORDER BY id`)
}

// ChangeTenantRetention also accepts a deleted tenant: its archives follow the
// retention until none is left.
func ChangeTenantRetention(ctx context.Context, tx *sql.Tx, id string, previous, next int) error {
	if previous < 0 || next < 0 || previous == next {
		return ErrConflict
	}
	return platformChange(tx.ExecContext(ctx, `UPDATE tenants SET backup_retention_days=nullif(?,0)
		WHERE id=? AND coalesce(backup_retention_days,0)=?`, next, id, previous))
}

func SetTenantRetention(ctx context.Context, q Querier, id string, days int) error {
	return platformChange(q.ExecContext(ctx, `UPDATE tenants SET backup_retention_days=nullif(?,0) WHERE id=?`, days, id))
}

// PublishTenantGeneration runs in the same transaction as the route rebuild.
func PublishTenantGeneration(ctx context.Context, tx *sql.Tx, id string, previous, next, schema int) error {
	return platformChange(tx.ExecContext(ctx, `UPDATE tenants SET generation=?,schema_version=?
		WHERE id=? AND generation=? AND generation<? AND state IN ('active','suspended')`, next, schema, id, previous, next))
}

func RecordTenantSchema(ctx context.Context, q Querier, id string, generation, schema int) error {
	return platformChange(q.ExecContext(ctx, `UPDATE tenants SET schema_version=? WHERE id=? AND generation=? AND state<>'deleted'`, schema, id, generation))
}

func ChangeTenantState(ctx context.Context, q Querier, id, from, to string, now time.Time) error {
	switch {
	case from == "active" && to == "suspended":
	case from == "suspended" && (to == "active" || to == "deleting"):
	case from == "deleting" && to == "suspended":
	default:
		return ErrConflict
	}
	// A clock that was corrected must not refuse a change. The time only grows.
	return platformChange(q.ExecContext(ctx, `UPDATE tenants SET state=?,state_ms=max(state_ms,?) WHERE id=? AND state=?`, to, Ms(now), id, from))
}

// TombstoneTenant is the registry part of an approved deletion whose wait is
// over. The caller must roll back the transaction on error. A deletion that
// waited goes on as TenantErasing until its files are gone. Archive membership and policy stay,
// and so do the device claims: no other tenant may take over a device because
// the tenant that managed it is gone.
func TombstoneTenant(ctx context.Context, tx *sql.Tx, id string, now time.Time) error {
	if err := platformChange(tx.ExecContext(ctx, `UPDATE tenants SET state='deleted',name=NULL,state_ms=max(state_ms,?)
		WHERE id=? AND is_default=0 AND state='deleting'
		AND NOT EXISTS(SELECT 1 FROM sessions WHERE active_tenant_id=tenants.id)`, Ms(now), id)); err != nil {
		return err
	}
	directory, err := GetTenantLDAPSignIn(ctx, tx, id)
	if err == nil {
		if _, err := tx.ExecContext(ctx, `DELETE FROM platform_verified_groups WHERE user_id IN (SELECT id FROM users WHERE idp_tenant=?)`, directory.Realm()); err != nil {
			return err
		}
		err = DeleteLDAPSignIn(ctx, tx, id)
	}
	if err != nil && !errors.Is(err, ErrNotFound) {
		return err
	}
	for _, statement := range []string{
		`DELETE FROM tenant_keys WHERE tenant_id=?`, `DELETE FROM tenant_members WHERE tenant_id=?`,
		`DELETE FROM tenant_role_mappings WHERE tenant_id=?`, `DELETE FROM tenant_routes WHERE tenant_id=?`,
		`DELETE FROM tenant_networks WHERE tenant_id=?`,
		`UPDATE tenant_transitions SET kind='erasing',due_ms=NULL WHERE tenant_id=?`,
		`DELETE FROM console_permits WHERE tenant_id=?`, `DELETE FROM console_keys WHERE tenant_id=?`, `DELETE FROM listener_names WHERE tenant_id=?`,
	} {
		if _, err := tx.ExecContext(ctx, statement, id); err != nil {
			return err
		}
	}
	return nil
}

// RenameTenant compares the displayed spelling exactly, even though the unique
// name constraint is case insensitive. A stale page must not overwrite a rename.
func RenameTenant(ctx context.Context, tx *sql.Tx, id, previous, next string) error {
	return platformChange(tx.ExecContext(ctx, `UPDATE tenants SET name=? WHERE id=? AND name COLLATE BINARY=? AND state IN ('active','suspended')`, next, id, previous))
}
