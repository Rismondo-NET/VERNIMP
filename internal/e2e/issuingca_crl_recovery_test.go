package e2e_test

import (
	"bytes"
	"database/sql"
	"io"
	"log/slog"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/app"
	"github.com/Rismondo-NET/VERNIMP/internal/backup"
	"github.com/Rismondo-NET/VERNIMP/internal/logging"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

func TestIssuingCRLRefreshBacksOffAndParks(t *testing.T) {
	w := newWorld(t)
	caID := id(w, w.admin().must(201, "POST", issuingCAsPath,
		map[string]any{"name": "CRL backoff root", "environment": "lab"}))
	generation := caID + "-g1"
	g, _, _ := issuingGeneration(w, generation)
	key, err := store.GetSecret(w.ctx, w.app.DB.SQL(), g.KeySecretID)
	backupOK(t, err)
	_, err = w.app.DB.SQL().ExecContext(w.ctx, `UPDATE secrets SET ciphertext=zeroblob(length(ciphertext)) WHERE id=?`, g.KeySecretID)
	backupOK(t, err)
	w.clk.Set(g.CRLRefresh)
	if err := w.app.Service.Schedule(w.ctx); err == nil {
		t.Fatal("wanted a failure from the first refresh")
	}
	w.restart()
	if err := w.app.Service.Schedule(w.ctx); err != nil {
		t.Fatalf("the restored retry schedule must suppress an immediate second refresh: %v", err)
	}
	for attempt := 1; attempt <= 5; attempt++ {
		var count int
		var retry sql.NullInt64
		backupOK(t, w.app.DB.SQL().QueryRowContext(w.ctx, `SELECT attempts,next_retry_ms
			FROM issuing_ca_crl_failures WHERE key_secret_id=?`, g.KeySecretID).Scan(&count, &retry))
		if count != attempt {
			t.Fatalf("wanted %d signing attempts, got %d", attempt, count)
		}
		if attempt == 5 {
			if retry.Valid {
				t.Fatal("refresh must park after five failed attempts")
			}
			break
		}
		wait := store.FromNullMs(retry).Sub(w.clk.Now())
		base := 30 * time.Second << (attempt - 1)
		if !retry.Valid || wait < base-time.Millisecond || wait > base+base/4 {
			t.Fatalf("attempt %d has an invalid backoff: %s", attempt, wait)
		}
		w.clk.Set(store.FromNullMs(retry))
		if err := w.app.Service.Schedule(w.ctx); err == nil {
			t.Fatal("wanted another failed refresh after its backoff")
		}
	}
	_, err = w.app.DB.SQL().ExecContext(w.ctx, `UPDATE secrets SET ciphertext=? WHERE id=?`, key.Sealed.Ciphertext, g.KeySecretID)
	backupOK(t, err)
	w.clk.Advance(time.Hour)
	w.drive()
	same, _, _ := issuingGeneration(w, generation)
	if !bytes.Equal(same.CRLDER, g.CRLDER) {
		t.Fatal("a parked refresh retried without an operator")
	}
	checkCRLAlert(w, caID, "crl_publication_failed", "open", "parked")
	w.admin().must(202, "POST", issuingCAsPath+"/"+caID+"/retry-crl", nil)
	w.drive()
	updated, _, _ := issuingGeneration(w, generation)
	if updated.CRLNumber <= g.CRLNumber {
		t.Fatal("the operator retry did not publish a new CRL")
	}
	checkCRLAlert(w, caID, "crl_publication_failed", "closed", "")
}

func TestIssuingCRLQuarantineWarnsAtOverlapAndDefersPublication(t *testing.T) {
	w := newWorld(t)
	w.close()
	w.cfg.Listen = "127.0.0.1:0"
	backupOK(t, app.Init(w.ctx, w.cfg, app.InitOptions{Stdout: io.Discard,
		Log: logging.New(w.logs, slog.LevelDebug), Clock: w.clk, Version: "test", Euid: func() int { return 1000 }}))
	w.open()
	caID := id(w, w.admin().must(201, "POST", issuingCAsPath,
		map[string]any{"name": "CRL quarantine root", "environment": "lab"}))
	g, _, _ := issuingGeneration(w, caID+"-g1")
	_, archive := w.copyBackup()
	w.close()
	w.cfg.Database = filepath.Join(t.TempDir(), "quarantined.sqlite")
	_, err := backup.Restore(w.ctx, backup.RestoreOptions{Database: w.cfg.Database, KEKFile: w.cfg.KEKFile, From: archive, Clock: w.clk})
	backupOK(t, err)
	w.open()
	const condition = "issuing_ca_crl_restore_hold"
	w.clk.Set(g.CRLRefresh.Add(-time.Second))
	w.drive()
	for _, alert := range w.openAlerts() {
		if alert == condition {
			t.Fatal("the quarantine warning opened before the CRL overlap")
		}
	}
	w.clk.Set(g.CRLRefresh)
	w.drive()
	same, _, _ := issuingGeneration(w, caID+"-g1")
	if !bytes.Equal(same.CRLDER, g.CRLDER) {
		t.Fatal("restore quarantine permitted a new CRL")
	}
	checkCRLAlert(w, caID, condition, "open", "Acknowledge the restore")
	w.admin().must(409, "POST", issuingCAsPath+"/"+caID+"/retry-crl", nil)
	w.admin().must(204, "POST", "/api/v1/restore/acknowledge", map[string]any{"inventoryReviewed": true, "revocationsReconciled": true})
	w.drive()
	updated, _, _ := issuingGeneration(w, caID+"-g1")
	if updated.CRLNumber <= g.CRLNumber {
		t.Fatal("CRL refresh did not resume after acknowledgement")
	}
	checkCRLAlert(w, caID, condition, "closed", "")
}

func checkCRLAlert(w *world, caID, condition, state, message string) {
	w.t.Helper()
	count := 0
	for _, row := range objects(w.get("/api/v1/alerts")["alerts"]) {
		if row["objectId"] == caID && row["condition"] == condition {
			count++
			w.expect(row, "state", state)
			if !strings.Contains(row["message"].(string), message) {
				w.t.Errorf("alert omits %q: %v", message, row)
			}
		}
	}
	if count != 1 {
		w.t.Errorf("wanted one %s alert, got %d", condition, count)
	}
}
