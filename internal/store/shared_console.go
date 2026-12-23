package store

import (
	"context"
	"database/sql"
	"strings"
	"time"
)

// ConsolePermit lets a certificate of a tenant reach the console, or its key
// another target, through one binding. See migration 0135.
type ConsolePermit struct {
	TenantID, BindingID, CertificateID string
	ConsoleName                        string // empty for another target of a console certificate
	GrantedBy                          string
	Granted                            time.Time
}

// ConsolePermits lists the permits of a tenant.
func ConsolePermits(ctx context.Context, q Querier, tenant string) ([]ConsolePermit, error) {
	rows, err := q.QueryContext(ctx, `SELECT tenant_id,binding_id,certificate_id,console_name,granted_by,granted_ms FROM console_permits
		WHERE tenant_id=? ORDER BY console_name,binding_id`, tenant)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []ConsolePermit
	for rows.Next() {
		var p ConsolePermit
		var at int64
		if err := rows.Scan(&p.TenantID, &p.BindingID, &p.CertificateID, &p.ConsoleName, &p.GrantedBy, &at); err != nil {
			return nil, err
		}
		p.Granted = T(at)
		out = append(out, p)
	}
	return out, rows.Err()
}

// PutConsolePermit stores a permit and reports whether it was new. One that
// exists keeps who granted it.
func PutConsolePermit(ctx context.Context, tx *sql.Tx, p ConsolePermit) (bool, error) {
	res, err := tx.ExecContext(ctx, `INSERT INTO console_permits(tenant_id,binding_id,certificate_id,console_name,granted_by,granted_ms) VALUES(?,?,?,?,?,?)
		ON CONFLICT(tenant_id,binding_id) DO NOTHING`, p.TenantID, p.BindingID, p.CertificateID, p.ConsoleName, p.GrantedBy, Ms(p.Granted))
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n > 0, err
}

// DeleteConsolePermit ends the permit of a binding.
func DeleteConsolePermit(ctx context.Context, tx *sql.Tx, tenant, binding string) error {
	_, err := tx.ExecContext(ctx, `DELETE FROM console_permits WHERE tenant_id=? AND binding_id=?`, tenant, binding)
	return err
}

// ConsoleKey is a key the console was served with.
type ConsoleKey struct {
	TenantID, Fingerprint, KeySHA256 string
	NotAfter, First                  time.Time
}

// PutConsoleKey remembers a key and forgets those whose certificate ended.
func PutConsoleKey(ctx context.Context, tx *sql.Tx, k ConsoleKey) error {
	if _, err := tx.ExecContext(ctx, `DELETE FROM console_keys WHERE not_after_ms<=?`, Ms(k.First)); err != nil {
		return err
	}
	_, err := tx.ExecContext(ctx, `INSERT INTO console_keys(tenant_id,fingerprint,key_sha256,not_after_ms,first_ms) VALUES(?,?,?,?,?)
		ON CONFLICT(tenant_id,fingerprint) DO NOTHING`, k.TenantID, k.Fingerprint, k.KeySHA256, Ms(k.NotAfter), Ms(k.First))
	return err
}

// ConsoleKeyHeld reports whether the console was served with this key and its
// certificate is still valid.
func ConsoleKeyHeld(ctx context.Context, q Querier, tenant, keySHA256 string, now time.Time) (held bool, err error) {
	err = q.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM console_keys WHERE tenant_id=? AND key_sha256=? AND not_after_ms>?)`, tenant, keySHA256, Ms(now)).Scan(&held)
	return held, err
}

// ConsoleServed reports whether the console was served with this version and it
// is still remembered.
func ConsoleServed(ctx context.Context, q Querier, tenant, fingerprint string) (served bool, err error) {
	err = q.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM console_keys WHERE tenant_id=? AND fingerprint=?)`, tenant, fingerprint).Scan(&served)
	return served, err
}

// SharedConsoleAdopted reports whether existing uses were taken over.
func SharedConsoleAdopted(ctx context.Context, q Querier) (done bool, err error) {
	err = q.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM shared_console_adoption)`).Scan(&done)
	return done, err
}

// SetSharedConsoleAdopted records that existing uses were taken over.
func SetSharedConsoleAdopted(ctx context.Context, tx *sql.Tx, now time.Time) error {
	_, err := tx.ExecContext(ctx, `INSERT INTO shared_console_adoption(singleton,adopted_ms) VALUES(1,?)`, Ms(now))
	return err
}

// States of a name for the validation listeners.
const (
	ListenerNameWaiting = "waiting"
	ListenerNameAllowed = "allowed"
	ListenerNameRefused = "refused"
)

// ListenerName is a name, or a domain with every name below it, that a tenant
// may or wants to have checked by the validation listeners of the server. See
// migration 0135.
type ListenerName struct {
	TenantID, Name string
	Subdomains     bool
	State          string
	Claims         []string // who else had the name when it was allowed
	DecidedBy      string   // an account, or the part of the server that decided
	Changed        time.Time
}

// ListListenerNames lists the names of the tenants that exist, those that wait
// for a decision first.
func ListListenerNames(ctx context.Context, q Querier) ([]ListenerName, error) {
	rows, err := q.QueryContext(ctx, `SELECT tenant_id,name,subdomains,state,claims,decided_by,changed_ms FROM listener_names
		WHERE tenant_id IN (SELECT id FROM tenants WHERE state<>'deleted') ORDER BY state<>'waiting',subdomains DESC,name,tenant_id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []ListenerName
	for rows.Next() {
		var n ListenerName
		var claims string
		var at int64
		if err := rows.Scan(&n.TenantID, &n.Name, &n.Subdomains, &n.State, &claims, &n.DecidedBy, &at); err != nil {
			return nil, err
		}
		n.Claims, n.Changed = strings.Fields(claims), T(at)
		out = append(out, n)
	}
	return out, rows.Err()
}

// PutListenerName stores the latest decision about a name.
func PutListenerName(ctx context.Context, tx *sql.Tx, n ListenerName) error {
	_, err := tx.ExecContext(ctx, `INSERT INTO listener_names(tenant_id,name,subdomains,state,claims,decided_by,changed_ms) VALUES(?,?,?,?,?,?,?)
		ON CONFLICT(tenant_id,name,subdomains) DO UPDATE SET state=excluded.state,claims=excluded.claims,decided_by=excluded.decided_by,changed_ms=excluded.changed_ms`,
		n.TenantID, n.Name, n.Subdomains, n.State, strings.Join(n.Claims, " "), n.DecidedBy, Ms(n.Changed))
	return err
}

// DeleteListenerName forgets a name. It waits again when somebody asks for it.
func DeleteListenerName(ctx context.Context, tx *sql.Tx, n ListenerName) error {
	_, err := tx.ExecContext(ctx, `DELETE FROM listener_names WHERE tenant_id=? AND name=? AND subdomains=?`, n.TenantID, n.Name, n.Subdomains)
	return err
}

// JobRequester returns who last asked for a job: the account that submitted or
// retried it, or the name of the part of the server that did.
func JobRequester(ctx context.Context, q Querier, job string) (string, error) {
	var actor string
	err := q.QueryRowContext(ctx, `SELECT actor FROM audit_log WHERE object_id=? AND action IN ('job.submitted','job.retried') ORDER BY seq DESC LIMIT 1`, job).Scan(&actor)
	return actor, notFound(err)
}
