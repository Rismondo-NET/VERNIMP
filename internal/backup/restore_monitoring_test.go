package backup

import (
	"crypto/rand"
	"errors"
	"path/filepath"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

func TestRollbackRevokesMetricsAndKeepsHeartbeat(t *testing.T) {
	limitBackup(t)
	f := newFixture(t, "")
	q := f.db.SQL()
	var digest [32]byte
	_, err := rand.Read(digest[:])
	must(t, err)
	_, err = q.ExecContext(f.ctx, `UPDATE metrics_access SET token_hash=? WHERE id=1`, digest[:])
	must(t, err)
	_, err = q.ExecContext(f.ctx, `UPDATE heartbeat_settings SET enabled=1,url_secret_id=(SELECT id FROM secrets LIMIT 1),interval_minutes=9 WHERE id=1`)
	must(t, err)
	_, archive := f.pack(t)
	dst := filepath.Join(t.TempDir(), "rollback.db")
	_, err = RestoreUpdate(f.ctx, RestoreOptions{Database: dst, From: archive, KEKFile: f.keyPath, Clock: f.clk}, f.id, "test")
	must(t, err)
	restored, err := store.OpenSnapshot(f.ctx, dst)
	must(t, err)
	defer restored.Close()
	var enabled, tokenPresent bool
	var interval, revoked, reset, rolledBack int
	must(t, restored.SQL().QueryRowContext(f.ctx, `SELECT enabled,interval_minutes FROM heartbeat_settings`).Scan(&enabled, &interval))
	must(t, restored.SQL().QueryRowContext(f.ctx, `SELECT token_hash IS NOT NULL FROM metrics_access`).Scan(&tokenPresent))
	must(t, restored.SQL().QueryRowContext(f.ctx, `SELECT count(*) FROM audit_log WHERE action='metrics.token_revoked' AND actor='system:update'`).Scan(&revoked))
	must(t, restored.SQL().QueryRowContext(f.ctx, `SELECT count(*) FROM audit_log WHERE action='heartbeat.reset_after_restore'`).Scan(&reset))
	must(t, restored.SQL().QueryRowContext(f.ctx, `SELECT count(*) FROM audit_log WHERE action='update.rollback_restored'`).Scan(&rolledBack))
	if !enabled || interval != 9 || tokenPresent || revoked != 1 || reset != 0 || rolledBack != 1 {
		t.Fatal("rollback lost heartbeat configuration or failed to revoke and audit metrics access")
	}
}

// An archive from before the windows of places restores as it was. The start
// after it migrates, and every place then follows its system.
func TestRestoreArchiveBeforePlaceWindows(t *testing.T) {
	limitBackup(t)
	f := newFixtureAt(t, "", 170)
	_, archive, _ := f.make(t, 0)
	dst := filepath.Join(t.TempDir(), "restored.db")
	_, err := Restore(f.ctx, RestoreOptions{Database: dst, From: archive, KEKFile: f.keyPath, Clock: f.clk})
	must(t, err)
	snapshot, err := store.OpenSnapshot(f.ctx, dst)
	must(t, err)
	version, err := store.SchemaVersion(f.ctx, snapshot.SQL())
	must(t, errors.Join(err, snapshot.Close()))
	if version != 170 {
		t.Fatalf("the restore changed the schema to %d", version)
	}
	db, err := store.Open(f.ctx, dst)
	must(t, err)
	defer db.Close()
	own, err := store.PairWindows(f.ctx, db.SQL())
	must(t, err)
	if len(own) != 0 {
		t.Fatalf("windows out of nowhere: %v", own)
	}
}

func TestRestoreArchiveBeforeMonitoringMigration(t *testing.T) {
	limitBackup(t)
	f := newFixtureAt(t, "", 33)
	_, archive, _ := f.make(t, 0)
	dst := filepath.Join(t.TempDir(), "restored.db")
	_, err := Restore(f.ctx, RestoreOptions{Database: dst, From: archive, KEKFile: f.keyPath, Clock: f.clk})
	must(t, err)
	db, err := store.Open(f.ctx, dst)
	must(t, err)
	defer db.Close()
	var enabled, tokenPresent, names bool
	must(t, db.SQL().QueryRowContext(f.ctx, `SELECT enabled FROM heartbeat_settings`).Scan(&enabled))
	must(t, db.SQL().QueryRowContext(f.ctx, `SELECT token_hash IS NOT NULL,include_certificate_names FROM metrics_access`).Scan(&tokenPresent, &names))
	if enabled || tokenPresent || names {
		t.Fatal("old archive acquired monitoring permissions")
	}
}
