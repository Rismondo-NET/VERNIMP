package backup

import (
	"context"
	"database/sql"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/cause"
)

// suspendRestoredWorkers runs on the original snapshot schema. An open alert
// carries the suspension forward through migration 0008 for older backups.
func suspendRestoredWorkers(ctx context.Context, tx *sql.Tx, aud *audit.Writer, at int64) error {
	var hasWorkers, hasSuspension bool
	if err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE type='table' AND name='worker_hosts')`).Scan(&hasWorkers); err != nil || !hasWorkers {
		return err
	}
	if err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM pragma_table_info('worker_hosts') WHERE name='suspension_reason')`).Scan(&hasSuspension); err != nil {
		return err
	}
	rows, err := tx.QueryContext(ctx, `SELECT id FROM worker_hosts WHERE state='active' ORDER BY id`)
	if err != nil {
		return err
	}
	var hosts []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			return err
		}
		hosts = append(hosts, id)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	for _, id := range hosts {
		if err := aud.RaiseAlert(ctx, tx, "worker_host", id, cause.HostSuspended, cause.Sentence(cause.Cause{Code: cause.HostSuspended}, false)); err != nil {
			return err
		}
	}
	if hasSuspension {
		if _, err := tx.ExecContext(ctx, `UPDATE worker_hosts SET suspension_reason=? WHERE state='active'`, cause.HostSuspended); err != nil {
			return err
		}
	}
	// What the backup says about delivery is not what the operators decided
	// since: a host may have been withdrawn from delivery after the backup was
	// made. Every restored host starts in inspect; delivery is switched on again
	// by an administrator, with the approval that production needs. A backup
	// from before the mode existed gets its mode from migration 0011, and
	// Reinstate sets inspect again for it.
	var hasMode bool
	if err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM pragma_table_info('worker_hosts') WHERE name='mode')`).Scan(&hasMode); err != nil {
		return err
	}
	if hasMode {
		if _, err := tx.ExecContext(ctx, `UPDATE worker_hosts SET mode='inspect'`); err != nil {
			return err
		}
	}
	// A snapshot must never bring back a code revoked after the backup.
	var hasBulk bool
	if err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE type='table' AND name='worker_bulk_codes')`).Scan(&hasBulk); err != nil {
		return err
	}
	if hasBulk {
		result, err := tx.ExecContext(ctx, `UPDATE worker_bulk_codes SET digest=NULL, revoked_ms=? WHERE revoked_ms IS NULL`, at)
		if err != nil {
			return err
		}
		n, err := result.RowsAffected()
		if err != nil {
			return err
		}
		if n > 0 {
			if err := aud.AppendTx(ctx, tx, audit.Event{Actor: "restore", Action: "worker.bulk_codes_revoked", ObjectType: "system", ObjectID: "restore", Detail: map[string]any{"count": n}}); err != nil {
				return err
			}
		}
	}
	for _, stmt := range []string{
		`DELETE FROM worker_enrolments`,
		`UPDATE worker_hosts SET state='revoked',csr=X'' WHERE state='pending'`,
		`UPDATE worker_hosts SET receipt_digest=NULL WHERE receipt_digest IS NOT NULL`,
		`UPDATE worker_operations SET state='unknown',artifact_digest=NULL,password_secret_id=NULL WHERE state IN ('offered','leased')`,
		`DELETE FROM secrets WHERE purpose='worker-pfx-password' AND NOT EXISTS (SELECT 1 FROM worker_operations WHERE password_secret_id=secrets.id)`,
	} {
		if _, err := tx.ExecContext(ctx, stmt); err != nil {
			return err
		}
	}
	return nil
}
