package e2e_test

import (
	"bytes"
	"io"
	"log/slog"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/app"
	"github.com/Rismondo-NET/VERNIMP/internal/backup"
	"github.com/Rismondo-NET/VERNIMP/internal/logging"
)

func TestIssuingRestoreFromBeforeRevocationAdvancesCRLNumber(t *testing.T) {
	w := newWorld(t)
	w.close()
	w.cfg.Listen = "127.0.0.1:0"
	backupOK(t, app.Init(w.ctx, w.cfg, app.InitOptions{Stdout: io.Discard,
		Log: logging.New(w.logs, slog.LevelDebug), Clock: w.clk, Version: "test", Euid: func() int { return 1000 }}))
	w.open()
	caID := id(w, w.admin().must(201, "POST", issuingCAsPath,
		map[string]any{"name": "Older backup test CA", "environment": "lab"}))
	version, _ := issueFromCA(w, caID, "Leaf in older backup")
	_, _, archived := issuingGeneration(w, caID+"-g1")
	backupTime := w.clk.Now()
	_, archive := w.copyBackup()
	w.clk.Set(backupTime.Add(6 * 24 * time.Hour))
	revokeDeliveryLeaf(w, caID, version)
	w.drive()
	_, _, published := issuingGeneration(w, caID+"-g1")
	if len(published.RevokedCertificateEntries) != 1 {
		t.Fatal("wanted a revocation on the CRL published after the snapshot")
	}
	w.close()
	// Restore on a clock that trails the publication lost in this snapshot.
	w.clk.StepBack(w.clk.Now().Sub(backupTime.Add(4 * 24 * time.Hour)))
	w.cfg.Database = filepath.Join(t.TempDir(), "older.sqlite")
	var progress []string
	manifest, err := backup.Restore(w.ctx, backup.RestoreOptions{Database: w.cfg.Database, KEKFile: w.cfg.KEKFile, From: archive, Clock: w.clk,
		Progress: func(message string) { progress = append(progress, message) }})
	backupOK(t, err)
	w.open()
	stamp := manifest.CreatedAt.UTC().Format(time.RFC3339Nano)
	w.expect(w.get("/api/v1/backup-status"), "restoredBackupAt", stamp)
	words := strings.Join(progress, " ")
	if !strings.Contains(words, stamp) || !strings.Contains(words, "Revocations and leaf issuance after that time are unknown") {
		t.Errorf("restore progress omitted the backup boundary or unknown changes: %v", progress)
	}
	const acknowledge = "/api/v1/restore/acknowledge"
	w.expect(w.get("/api/v1/backup-status"), "revocationReconciliationRequired", true)
	c := w.admin()
	c.must(400, "POST", acknowledge, map[string]any{"inventoryReviewed": true})
	c.must(400, "POST", acknowledge, map[string]any{"revocationsReconciled": true})
	path := issuingCAsPath + "/" + caID + "/revocations"
	body := w.revocationBody(version, 1)
	reconcile := with(body, "restoreRevocation", true)
	c.must(409, "POST", path, body)
	c.must(400, "POST", path, with(reconcile, "typedName", "Different certificate"))
	c.must(201, "POST", "/api/v1/users", confirmed(map[string]any{"username": "restore-viewer", "password": userPassword, "role": "viewer"}))
	viewer := w.newClient()
	viewer.signIn("restore-viewer", userPassword)
	viewer.must(403, "POST", path, reconcile)
	w.expect(c.must(202, "POST", path, reconcile), "crlStatus", "pending")
	c.must(409, "POST", path, with(reconcile, "reasonCode", 4))
	w.close()
	w.open()
	w.drive()
	c = w.admin()
	w.expect(c.must(202, "POST", path, reconcile), "crlStatus", "pending")
	_, _, held := issuingGeneration(w, caID+"-g1")
	if !bytes.Equal(held.Raw, archived.Raw) {
		t.Fatal("recording a revocation must not publish a CRL during quarantine")
	}
	c.must(400, "POST", acknowledge, map[string]any{"inventoryReviewed": true, "revocationsReconciled": false})
	c.must(204, "POST", acknowledge, map[string]any{"inventoryReviewed": true, "revocationsReconciled": true})
	w.expect(w.get("/api/v1/backup-status"), "revocationReconciliationRequired", false)
	c.must(409, "POST", path, reconcile)
	w.drive()
	generation, _, restored := issuingGeneration(w, caID+"-g1")
	if restored.Number.Cmp(published.Number) <= 0 {
		t.Errorf("new CRL number %v must exceed the earlier published number %v", restored.Number, published.Number)
	}
	entries := restored.RevokedCertificateEntries
	if len(entries) != 1 || entries[0].SerialNumber.Cmp(published.RevokedCertificateEntries[0].SerialNumber) != 0 || entries[0].ReasonCode != 1 {
		t.Fatal("the first CRL after restore must include the reconciled serial and reason")
	}
	const margin = 7 * 24 * 60 * 60
	want := max(archived.Number.Int64()+1, restored.ThisUpdate.Unix()) + margin
	if restored.Number.Int64() != want {
		t.Errorf("first CRL after restore is %s, wanted %d including the skew margin", restored.Number, want)
	}
	w.expect(c.must(200, "POST", path, body), "crlStatus", "published")
	var records, acknowledgements int
	backupOK(t, w.app.DB.SQL().QueryRowContext(w.ctx, `SELECT
		count(*) FILTER (WHERE action='version.revocation_recorded' AND json_extract(detail,'$.restore_revocation')=1),
		count(*) FILTER (WHERE action='backup.restore_acknowledged' AND json_extract(detail,'$.revocations_reconciled')=1)
		FROM audit_log`).Scan(&records, &acknowledgements))
	if records != 1 || acknowledgements != 1 {
		t.Fatalf("want one audit entry for each recovery step, got %d revocations and %d acknowledgements", records, acknowledgements)
	}
	w.clk.Set(generation.CRLRefresh)
	w.drive()
	_, _, next := issuingGeneration(w, caID+"-g1")
	if next.Number.Int64() != restored.Number.Int64()+1 || len(next.RevokedCertificateEntries) != 1 {
		t.Errorf("second CRL should carry the re-recorded revocation and advance by one, got number %s and %d entries",
			next.Number, len(next.RevokedCertificateEntries))
	}
}
