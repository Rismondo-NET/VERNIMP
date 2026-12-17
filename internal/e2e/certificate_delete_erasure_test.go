package e2e_test

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/backup"
	"github.com/Rismondo-NET/VERNIMP/internal/erasure"
	"github.com/Rismondo-NET/VERNIMP/internal/lifecycle"
)

// certificateSecrets lists the keys the certificate's versions and orders
// refer to.
func (w *world) certificateSecrets() []string {
	w.t.Helper()
	rows, err := w.app.DB.SQL().QueryContext(w.ctx, `SELECT key_secret_id FROM versions WHERE certificate_id=?1 AND key_secret_id<>''
		UNION SELECT key_secret_id FROM acme_orders WHERE certificate_id=?1 AND key_secret_id<>''`, w.certID)
	backupOK(w.t, err)
	defer rows.Close()
	var out []string
	for rows.Next() {
		var id string
		backupOK(w.t, rows.Scan(&id))
		out = append(out, id)
	}
	backupOK(w.t, rows.Err())
	return out
}

func (w *world) secretsPresent(ids []string) int {
	w.t.Helper()
	n := 0
	for _, id := range ids {
		n += w.count(`SELECT count(*) FROM secrets WHERE id=?`, id)
	}
	return n
}

// Delete permanently, then restore a backup made before the deletion on a new
// host, with the newer ledger put next to the database first: the keys stay
// deleted and the history says why.
func TestDeletedKeysStayDeletedWhenAnOlderBackupIsRestored(t *testing.T) {
	w, c, path := deliveredThenArchived(t)
	secrets := w.certificateSecrets()
	if len(secrets) == 0 {
		t.Fatal("fixture: no keys")
	}
	_, older := w.copyBackup()
	c.must(204, "POST", path+"/deletion", deletionBody(c, path))
	if w.secretsPresent(secrets) != 0 {
		t.Fatal("keys left after the deletion")
	}
	ledger, err := os.ReadFile(w.cfg.Database + erasure.Suffix)
	backupOK(t, err)

	w.close()
	key, err := os.ReadFile(w.cfg.KEKFile)
	backupOK(t, err)
	dir := t.TempDir()
	w.cfg.Database = filepath.Join(dir, "restored.sqlite")
	w.cfg.KEKFile = filepath.Join(dir, "key")
	backupOK(t, os.WriteFile(w.cfg.KEKFile, key, 0o600))
	backupOK(t, os.WriteFile(w.cfg.Database+erasure.Suffix, ledger, 0o600))
	_, err = (&lifecycle.Service{}).As(lifecycle.Actor{ID: "cli", Role: authz.Admin}).Restore(w.ctx, backup.RestoreOptions{
		Database: w.cfg.Database, KEKFile: w.cfg.KEKFile, From: older, Clock: w.clk})
	backupOK(t, err)
	w.open()

	if w.secretsPresent(secrets) != 0 {
		t.Fatal("the restore brought a deleted key back")
	}
	if n := w.auditActions()[erasure.ActionReapplied]; n != len(secrets) {
		t.Fatalf("%d keys recorded as deleted again, want %d", n, len(secrets))
	}
	if n := w.count(`SELECT count(*) FROM alerts WHERE condition=? AND state='open'`, backup.ConditionErasuresUnknown); n != 0 {
		t.Fatal("a newer ledger was supplied, yet later deletions are called unknown")
	}
	c = w.admin()
	w.expect(c.must(200, "GET", "/api/v1/audit/verify", nil), "ok", true)
	// The restored certificate is archived and has no keys; it reads, its
	// keys cannot be downloaded, and after the restore is acknowledged the
	// deletion completes.
	got := c.must(200, "GET", path, nil)
	if got["deleted"] != nil || len(objects(got["versions"])) == 0 {
		t.Fatalf("restored certificate: %v", got)
	}
	c.must(200, "GET", "/api/v1/certificates?include=archived", nil)
	version := objects(got["versions"])[0]["id"].(string)
	if status, _ := c.do("POST", path+"/versions/"+version+"/bundle", map[string]any{"format": "key", "typedName": "lab wildcard", "password": adminPassword}, nil); status == 200 || status >= 500 {
		t.Fatalf("key download of an erased key answered %d", status)
	}
	c.must(200, "POST", path+"/versions/"+version+"/bundle", map[string]any{"format": "certificate"})
	c.must(204, "POST", "/api/v1/restore/acknowledge", map[string]any{"inventoryReviewed": true})
	plan := c.must(200, "GET", path+"/deletion", nil)
	if plan["keys"] != float64(0) {
		t.Fatalf("plan after the restore: %v", plan)
	}
	c.must(204, "POST", path+"/deletion", deletionBody(c, path))
	w.expect(c.must(200, "GET", path, nil), "deleted", true)
	w.expect(c.must(200, "GET", "/api/v1/audit/verify", nil), "ok", true)
}

func checkErasureAlert(c *client, condition string) {
	c.w.t.Helper()
	a := openAlertFor(c, erasure.AlertObjectID, condition)
	raw, err := json.Marshal(a)
	backupOK(c.w.t, err)
	path, err := json.Marshal(c.w.cfg.Database)
	backupOK(c.w.t, err)
	if a == nil || bytes.Contains(raw, path[1:len(path)-1]) {
		c.w.t.Fatal("missing erasure alert or database path in alert response")
	}
}

// Without a newer ledger, an older backup brings deleted keys back; the
// restored server says so until the restore is acknowledged.
func TestRestoreWithoutNewerLedgerWarnsAboutLaterDeletions(t *testing.T) {
	w, c, path := deliveredThenArchived(t)
	_, older := w.copyBackup()
	c.must(204, "POST", path+"/deletion", deletionBody(c, path))
	w.restoreFrom(older)
	if n := w.count(`SELECT count(*) FROM alerts WHERE condition=? AND state='open'`, backup.ConditionErasuresUnknown); n != 1 {
		t.Fatalf("%d warnings", n)
	}
	c = w.admin()
	checkErasureAlert(c, backup.ConditionErasuresUnknown)
	c.must(204, "POST", "/api/v1/restore/acknowledge", map[string]any{"inventoryReviewed": true})
	if n := w.count(`SELECT count(*) FROM alerts WHERE condition=? AND state='open'`, backup.ConditionErasuresUnknown); n != 0 {
		t.Fatal("acknowledging the restore did not close the warning")
	}
}

func TestDeleteCertificateDegradedStartupAndRepair(t *testing.T) {
	w, c, path := deliveredThenArchived(t)
	secrets := w.certificateSecrets()
	if len(secrets) == 0 {
		t.Fatal("fixture: no keys")
	}
	ledger := w.cfg.Database + erasure.Suffix
	// Interrupt the transaction and its immediate replay, then damage the
	// record while the service is stopped. Only the intact copy can authorize
	// completion of the interrupted deletion.
	w.exec(`CREATE TRIGGER crash BEFORE INSERT ON audit_log WHEN NEW.action IN ('key.erased','key.erasure_reapplied') BEGIN SELECT RAISE(ABORT,'crash'); END`)
	c.must(500, "POST", path+"/deletion", deletionBody(c, path))
	w.exec(`DROP TRIGGER crash`)
	w.close()
	intact, err := os.ReadFile(ledger)
	backupOK(t, err)
	backupOK(t, os.WriteFile(ledger, []byte("damaged\n"), 0o600))
	w.open()
	c = w.admin()
	c.must(409, "POST", path+"/deletion", deletionBody(c, path))
	checkErasureAlert(c, erasure.ConditionInvalid)
	openAlerts := func() int {
		return w.count(`SELECT count(*) FROM alerts WHERE condition=? AND state='open'`, erasure.ConditionInvalid)
	}
	if w.secretsPresent(secrets) != len(secrets) || openAlerts() != 1 {
		t.Fatal("expected unchanged keys and one alert after degraded startup and refusal")
	}
	w.close()
	backupOK(t, os.WriteFile(ledger, intact, 0o600))
	w.open()
	if w.secretsPresent(secrets) != 0 || openAlerts() != 0 || w.auditActions()[erasure.ActionReapplied] != len(secrets) {
		t.Fatal("expected completed intents and a closed alert after repair")
	}
	c = w.admin()
	c.must(204, "POST", path+"/deletion", deletionBody(c, path))
	w.expect(c.must(200, "GET", "/api/v1/audit/verify", nil), "ok", true)
}

// The process stops between the durable intent and the commit of a real
// deletion. The next start deletes the keys; the certificate stays archived
// and the console still reads it; deleting it again completes.
func TestDeletionInterruptedAfterIntentIsCompletedAtStart(t *testing.T) {
	w, c, path := deliveredThenArchived(t)
	secrets := w.certificateSecrets()
	body := deletionBody(c, path)
	// Neither the deletion nor its immediate completion can commit.
	w.exec(`CREATE TRIGGER crash BEFORE INSERT ON audit_log WHEN NEW.action IN ('key.erased','key.erasure_reapplied') BEGIN SELECT RAISE(ABORT,'crash'); END`)
	c.must(500, "POST", path+"/deletion", body)
	w.exec(`DROP TRIGGER crash`)
	if w.secretsPresent(secrets) != len(secrets) {
		t.Fatal("keys went without a committed record")
	}
	w.restart()
	if w.secretsPresent(secrets) != 0 {
		t.Fatal("the start did not complete the recorded deletion")
	}
	c = w.admin()
	got := c.must(200, "GET", path, nil)
	if got["deleted"] != nil || got["archived"] != true || len(objects(got["versions"])) == 0 {
		t.Fatalf("certificate after the start: %v", got)
	}
	c.must(200, "GET", "/api/v1/certificates?include=archived", nil)
	c.must(200, "GET", "/api/v1/reports/certificates", nil)
	c.must(204, "POST", path+"/deletion", deletionBody(c, path))
	w.expect(c.must(200, "GET", path, nil), "deleted", true)
	w.expect(c.must(200, "GET", "/api/v1/audit/verify", nil), "ok", true)
	if n := w.auditActions()[erasure.ActionReapplied]; n != len(secrets) {
		t.Fatalf("%d completions recorded, want %d", n, len(secrets))
	}
}

// A release up to 0.1.36 knows no ledger. Rolled back by such a release, the
// database is again the one from before the deletion and holds the keys,
// while the ledger stays next to it untouched. The next start of a release
// that knows the ledger deletes the keys again before anything uses them.
func TestStartAfterRollbackByAnOlderReleaseDeletesTheKeysAgain(t *testing.T) {
	w, c, path := deliveredThenArchived(t)
	secrets := w.certificateSecrets()
	_, older := w.copyBackup()
	c.must(204, "POST", path+"/deletion", deletionBody(c, path))
	ledger, err := os.ReadFile(w.cfg.Database + erasure.Suffix)
	backupOK(t, err)
	// The database from before the deletion, as an older release puts it
	// back; it does not look at the ledger.
	w.restoreFrom(older)
	if w.secretsPresent(secrets) != len(secrets) {
		t.Fatal("fixture: the older database should hold the keys")
	}
	w.close()
	backupOK(t, os.WriteFile(w.cfg.Database+erasure.Suffix, ledger, 0o600))
	w.open()
	if w.secretsPresent(secrets) != 0 {
		t.Fatal("the start did not delete the keys again")
	}
	if n := w.auditActions()[erasure.ActionReapplied]; n != len(secrets) {
		t.Fatalf("%d keys recorded as deleted again, want %d", n, len(secrets))
	}
	w.expect(w.admin().must(200, "GET", "/api/v1/audit/verify", nil), "ok", true)
}
