package store

import (
	"context"
	"database/sql"
	"errors"
	"time"
)

// DefaultTenantDeletionDays is the wait before a deletion is final when the
// provider has not chosen another.
const DefaultTenantDeletionDays = 30

const (
	TenantSuspending = "suspending"
	TenantDeleting   = "deleting"
	// TenantErasing is a tenant that the registry has erased and whose files
	// are not all removed yet.
	TenantErasing = "erasing"
)

// TenantTransition is a change that needs time. Due is set while a deletion
// waits.
type TenantTransition struct {
	TenantID, Kind, Actor string
	Started, Due          time.Time
}

func scanTenantTransition(r platformRow) (TenantTransition, error) {
	var t TenantTransition
	var started int64
	var due sql.NullInt64
	err := r.Scan(&t.TenantID, &t.Kind, &t.Actor, &started, &due)
	t.Started = T(started)
	if due.Valid {
		t.Due = T(due.Int64)
	}
	return t, notFound(err)
}

func GetTenantTransition(ctx context.Context, q Querier, id string) (TenantTransition, error) {
	return scanTenantTransition(q.QueryRowContext(ctx, `SELECT tenant_id,kind,actor,started_ms,due_ms FROM tenant_transitions WHERE tenant_id=?`, id))
}

func ListTenantTransitions(ctx context.Context, q Querier) ([]TenantTransition, error) {
	return platformList(ctx, q, scanTenantTransition, `SELECT tenant_id,kind,actor,started_ms,due_ms FROM tenant_transitions ORDER BY tenant_id`)
}

// TenantSuspendingNow says that a tenant takes no new work although its
// registry row is still active.
func TenantSuspendingNow(ctx context.Context, q Querier, id string) (bool, error) {
	var held bool
	err := q.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM tenant_transitions WHERE tenant_id=? AND kind='suspending')`, id).Scan(&held)
	return held, err
}

// BeginTenantTransition records a change that takes time. The registry row
// must be in the state the change starts from: active for a suspension,
// deleting (set in the same transaction) for a deletion.
func BeginTenantTransition(ctx context.Context, tx *sql.Tx, t TenantTransition) error {
	from, due := "active", any(nil)
	if t.Kind == TenantDeleting {
		if t.Due.Before(t.Started) {
			return ErrConflict
		}
		from, due = "deleting", Ms(t.Due)
	}
	return platformChange(tx.ExecContext(ctx, `INSERT INTO tenant_transitions(tenant_id,kind,actor,started_ms,due_ms)
		SELECT id,?,?,?,? FROM tenants WHERE id=? AND is_default=0 AND state=?`, t.Kind, t.Actor, Ms(t.Started), due, t.TenantID, from))
}

func EndTenantTransition(ctx context.Context, tx *sql.Tx, id, kind string) error {
	return platformChange(tx.ExecContext(ctx, `DELETE FROM tenant_transitions WHERE tenant_id=? AND kind=?`, id, kind))
}

// TenantDeletionDays is the wait that the next deletion gets. A deletion that
// has begun keeps its date.
func TenantDeletionDays(ctx context.Context, q Querier) (int, error) {
	var days int
	err := q.QueryRowContext(ctx, `SELECT wait_days FROM tenant_deletion_policy WHERE singleton=1`).Scan(&days)
	if errors.Is(err, sql.ErrNoRows) {
		return DefaultTenantDeletionDays, nil
	}
	return days, err
}

func SetTenantDeletionDays(ctx context.Context, tx *sql.Tx, previous, next int) error {
	current, err := TenantDeletionDays(ctx, tx)
	if err != nil {
		return err
	}
	if current != previous || next == previous || next < 1 || next > 3650 {
		return ErrConflict
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO tenant_deletion_policy(singleton,wait_days) VALUES(1,?)
		ON CONFLICT(singleton) DO UPDATE SET wait_days=excluded.wait_days`, next)
	return err
}

// TenantCertificates counts what a tenant has in use and when the first of
// them ends. A certificate counts once, by its newest version.
type TenantCertificates struct {
	Count, OpenAlerts int
	NextExpiry        time.Time
	Expired, Due      int // of Count: past its end, and inside its renewal window
}

// automaticShare is the part of a certificate's lifetime, in percent, that is
// left when automatic timing renews it.
const automaticShare = 33

// CountTenantCertificates reads one tenant's own database. Due follows the
// renewal time of the certificate or the tenant; the exact time of a renewal,
// for example one that the authority suggests, is the engine's.
func CountTenantCertificates(ctx context.Context, q Querier, now time.Time) (TenantCertificates, error) {
	var c TenantCertificates
	var next sql.NullInt64
	err := q.QueryRowContext(ctx, `WITH newest AS (
			SELECT c.renew_before_days AS days,c.paused,v.not_before_ms AS starts,v.not_after_ms AS ends,
				coalesce((SELECT renewal_share FROM policy WHERE id=1),?2) AS share
			FROM certificates c JOIN versions v ON v.rowid=(SELECT rowid FROM versions WHERE certificate_id=c.id ORDER BY created_ms DESC,rowid DESC LIMIT 1)
			WHERE c.archived=0)
		SELECT count(*),min(ends),coalesce(sum(ends<=?1),0),
			coalesce(sum(ends>?1 AND paused=0 AND ends-CASE WHEN days>0 THEN days*86400000 ELSE (ends-starts)*share/100 END<=?1),0),
			(SELECT count(*) FROM alerts WHERE state='open') FROM newest`, Ms(now), automaticShare).Scan(&c.Count, &next, &c.Expired, &c.Due, &c.OpenAlerts)
	if next.Valid {
		c.NextExpiry = T(next.Int64)
	}
	return c, err
}

// TenantWork is what a tenant has begun and not finished, in kinds and counts.
// It has no field for a name or an address.
type TenantWork struct {
	Waiting int // jobs that go on by themselves later
	// Unconfirmed jobs have asked another system for something and do not know
	// the outcome yet. They read it back before they repeat anything.
	Unconfirmed int
}

// CountTenantWork reads one tenant's own database. A job is counted once: an
// unknown outcome matters more than waiting.
func CountTenantWork(ctx context.Context, q Querier) (w TenantWork, err error) {
	err = q.QueryRowContext(ctx, `SELECT coalesce(sum(NOT open),0),coalesce(sum(open),0) FROM (
		SELECT EXISTS(SELECT 1 FROM steps s WHERE s.job_id=j.id AND s.state IN ('intended','unknown')) AS open
		FROM jobs j WHERE j.state IN ('queued','running'))`).Scan(&w.Waiting, &w.Unconfirmed)
	return w, err
}

// EnterableTenants are the tenants that take sessions now: active and not
// being suspended.
func EnterableTenants(ctx context.Context, q Querier) ([]Tenant, error) {
	return platformList(ctx, q, scanTenant, `SELECT `+tenantCols+` FROM tenants WHERE state='active'
		AND NOT EXISTS(SELECT 1 FROM tenant_transitions WHERE tenant_id=tenants.id AND kind='suspending') ORDER BY id`)
}

// TenantObjects is what a tenant holds beside its certificates.
type TenantObjects struct {
	Hosts       int // with an agent
	Targets     int // that certificates are delivered to
	Connections int
	Authorities int // CAs of its own that issue certificates
	Enrollment  int // ACME, SCEP and EST profiles that others order from
}

// CountTenantObjects reads one tenant's own database.
func CountTenantObjects(ctx context.Context, q Querier) (o TenantObjects, err error) {
	err = q.QueryRowContext(ctx, `SELECT
		(SELECT count(*) FROM worker_hosts WHERE state IN ('active','pending')),
		(SELECT count(*) FROM active_consumers),
		(SELECT count(*) FROM connection_profiles),
		(SELECT count(DISTINCT ca_profile_id) FROM issuing_ca_generations),
		(SELECT count(*) FROM acmes_profiles)+(SELECT count(*) FROM scep_profiles)`).Scan(&o.Hosts, &o.Targets, &o.Connections, &o.Authorities, &o.Enrollment)
	return o, err
}

// TenantArchive sums up the backup archives of one tenant that VERNIMP has
// written and not removed. Copies made outside the service are not known, and
// those of an update are not counted: the updater removes them.
type TenantArchive struct {
	Count int
	Bytes int64
	Last  time.Time
}

// TenantArchives reads the sizes that were journaled before each archive was
// published.
func TenantArchives(ctx context.Context, q Querier) (map[string]TenantArchive, error) {
	rows, err := q.QueryContext(ctx, `SELECT m.target,count(*),coalesce(sum((SELECT json_extract(p.detail,'$.Record.sizeBytes') FROM journal p
			WHERE p.job_id='backup-set:'||m.set_id AND p.step='publish' AND p.idempotency_key=m.target AND p.event='intent' ORDER BY p.id DESC LIMIT 1)),0),max(m.finished_ms)
		FROM backup_set_members m WHERE m.tenant_id IS NOT NULL AND m.state='success' AND m.set_id NOT GLOB 'set_update_*'
		AND NOT EXISTS(SELECT 1 FROM journal d WHERE d.job_id='backup-set:'||m.set_id AND d.step='prune' AND d.idempotency_key=m.target AND d.event='intent')
		GROUP BY m.target`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make(map[string]TenantArchive)
	for rows.Next() {
		var id string
		var a TenantArchive
		var last sql.NullInt64
		if err := rows.Scan(&id, &a.Count, &a.Bytes, &last); err != nil {
			return nil, err
		}
		a.Last = FromNullMs(last)
		out[id] = a
	}
	return out, rows.Err()
}

// TenantAdministrators names who administers each tenant: accounts, and groups
// or app roles of a directory.
type TenantAdministrators struct{ Accounts, Groups []string }

// ListTenantAdministrators leaves out the platform administrators, who may
// enter every tenant.
func ListTenantAdministrators(ctx context.Context, q Querier) (map[string]TenantAdministrators, error) {
	rows, err := q.QueryContext(ctx, `SELECT m.tenant_id,0,coalesce(nullif(u.display_name,''),u.username) AS name FROM tenant_members m JOIN users u ON u.id=m.user_id
			WHERE m.tenant_id IS NOT NULL AND m.role='admin' AND u.disabled=0 AND u.retired=0
		UNION ALL SELECT tenant_id,1,display_name FROM tenant_role_mappings WHERE tenant_id IS NOT NULL AND role='admin' ORDER BY 1,2,3`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make(map[string]TenantAdministrators)
	for rows.Next() {
		var id, name string
		var group bool
		if err := rows.Scan(&id, &group, &name); err != nil {
			return nil, err
		}
		a := out[id]
		if group {
			a.Groups = append(a.Groups, name)
		} else {
			a.Accounts = append(a.Accounts, name)
		}
		out[id] = a
	}
	return out, rows.Err()
}

// TenantTitle selects the name of a tenant for a person. A deleted tenant has
// none in the registry; the platform history keeps it.
const TenantTitle = `coalesce(tenants.name,(SELECT json_extract(detail,'$.name')||' (deleted)' FROM audit_log
	WHERE action='tenant.deleted' AND object_type='tenant' AND object_id=tenants.id ORDER BY seq DESC LIMIT 1),'')`

// TenantTitles has the name of every tenant, also of the deleted ones.
func TenantTitles(ctx context.Context, q Querier) (map[string]string, error) {
	rows, err := q.QueryContext(ctx, `SELECT id,`+TenantTitle+` FROM tenants`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make(map[string]string)
	for rows.Next() {
		var id, name string
		if err := rows.Scan(&id, &name); err != nil {
			return nil, err
		}
		out[id] = name
	}
	return out, rows.Err()
}

// PlatformEntry is one time a platform administrator entered a tenant.
type PlatformEntry struct {
	UserID, Name string
	At           time.Time
}

// PlatformEntries has the last entries of platform administrators into one
// tenant, the newest first. Older entries have no mark of their own, so the
// present membership decides about them.
func PlatformEntries(ctx context.Context, q Querier, tenant string, limit int) ([]PlatformEntry, error) {
	rows, err := q.QueryContext(ctx, `SELECT a.actor,coalesce(nullif(u.display_name,''),u.username,a.actor),a.ts_ms
		FROM audit_log a LEFT JOIN users u ON u.id=a.actor
		WHERE a.object_type='tenant' AND a.object_id=? AND a.outcome='ok' AND a.action IN ('session.tenant_entered','session.tenant_switched')
		AND (json_extract(a.detail,'$.platformAdministrator')=1 OR EXISTS(SELECT 1 FROM tenant_members m WHERE m.user_id=a.actor AND m.tenant_id IS NULL AND m.role='admin'))
		ORDER BY a.seq DESC LIMIT ?`, tenant, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []PlatformEntry
	for rows.Next() {
		var e PlatformEntry
		var at int64
		if err := rows.Scan(&e.UserID, &e.Name, &at); err != nil {
			return nil, err
		}
		e.At = T(at)
		out = append(out, e)
	}
	return out, rows.Err()
}
