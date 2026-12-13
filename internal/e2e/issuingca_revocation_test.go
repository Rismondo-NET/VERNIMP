package e2e_test

import (
	"bytes"
	"crypto/x509"
	"errors"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/app"
	"github.com/Rismondo-NET/VERNIMP/internal/backup"
	"github.com/Rismondo-NET/VERNIMP/internal/logging"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

func issuingGeneration(w *world, id string) (store.IssuingCAGeneration, *x509.Certificate, *x509.RevocationList) {
	w.t.Helper()
	g, err := store.GetIssuingCAGeneration(w.ctx, w.app.DB.SQL(), id)
	backupOK(w.t, err)
	cert, err := x509.ParseCertificate(g.CertDER)
	backupOK(w.t, err)
	crl, err := x509.ParseRevocationList(g.CRLDER)
	backupOK(w.t, err)
	backupOK(w.t, crl.CheckSignatureFrom(cert))
	if !bytes.Equal(crl.RawIssuer, cert.RawSubject) {
		w.t.Fatal("CRL issuer must be the generation that signed the leaf")
	}
	return g, cert, crl
}

func exerciseIssuingRevocationRoutes(w *world, caID string) {
	v, _ := issueFromCA(w, caID, "Leaf to revoke")
	c := w.admin()
	path := issuingCAsPath + "/" + caID + "/revocations"
	c.must(400, "POST", path, map[string]any{"versionId": v.ID, "reasonCode": 4})
	c.must(400, "POST", path, with(w.revocationBody(v, 4), "typedName", "Another certificate"))
	c.must(202, "POST", path, w.revocationBody(v, 4))
	c.must(200, "GET", path, nil)
}

func TestIssuingRevocationSurvivesRestartAndStaysInItsGeneration(t *testing.T) {
	w := newWorld(t)
	w.configure(options{noBinding: true})
	c := w.admin()
	caID := id(w, c.must(201, "POST", issuingCAsPath, map[string]any{"name": "Revocation test CA", "environment": "lab"}))
	v, leaf := issueFromCA(w, caID, "First leaf")
	w.certID = v.CertificateID
	w.bind(nil)
	path := issuingCAsPath + "/" + caID
	c.must(200, "POST", path+"/renewal", map[string]any{"expectedGeneration": 1, "reuseKey": true})
	_, secondLeaf := issueFromCA(w, caID, "Second leaf")
	if bytes.Equal(leaf.RawIssuer, secondLeaf.RawIssuer) {
		t.Fatal("same-key generations must have distinct CRL issuers")
	}
	c = w.admin()
	revoke := w.revocationBody(v, 1)
	c.must(400, "POST", path+"/revocations", map[string]any{"versionId": v.ID, "reasonCode": 1})
	c.must(400, "POST", path+"/revocations", with(revoke, "typedName", "Another certificate"))
	w.expect(c.must(202, "POST", path+"/revocations", revoke), "crlStatus", "pending")
	w.expect(c.must(202, "POST", path+"/revocations", revoke), "crlStatus", "pending")
	c.must(409, "POST", path+"/revocations", w.revocationBody(v, 4))
	_, _, oldCRL := issuingGeneration(w, caID+"-g1")
	if len(oldCRL.RevokedCertificateEntries) != 0 {
		t.Fatal("the isolated revocation request must leave durable pending work for the scheduler")
	}
	w.restart()
	c = w.admin()
	c.must(409, "POST", "/api/v1/consumers/"+w.consumerID+"/redeploy", map[string]any{"versionNumber": 1, "bindingId": w.bindingID})
	w.drive()
	published := objects(w.get(path + "/revocations")["revocations"])
	if len(published) != 1 {
		t.Fatalf("want one revocation, got %v", published)
	}
	w.expect(published[0], "crlStatus", "published")
	w.expect(published[0], "generation", float64(1))
	_, issuer, list := issuingGeneration(w, caID+"-g1")
	entries := list.RevokedCertificateEntries
	if leaf.CheckSignatureFrom(issuer) != nil || len(entries) != 1 || entries[0].SerialNumber.Cmp(leaf.SerialNumber) != 0 ||
		entries[0].ReasonCode != 1 || list.Number.Cmp(oldCRL.Number) <= 0 {
		t.Fatal("the signing generation's new CRL must include the revoked serial and reason")
	}
	_, _, other := issuingGeneration(w, caID+"-g2")
	if len(other.RevokedCertificateEntries) != 0 {
		t.Fatal("revocation crossed the generation boundary")
	}
}

func TestIssuingProductionRevocationRequiresNamedVersionApproval(t *testing.T) {
	checkProductionRevocationApproval(t, false)
}

func TestIssuingProductionRevocationRestoreRequiresNamedVersionApproval(t *testing.T) {
	checkProductionRevocationApproval(t, true)
}

func checkProductionRevocationApproval(t *testing.T, restoring bool) {
	t.Helper()
	w := newWorld(t)
	c := w.admin()
	caID := id(w, c.must(201, "POST", issuingCAsPath, map[string]any{"name": "Production revocation test", "environment": "production"}))
	path := issuingCAsPath + "/" + caID
	input, _ := approveRootActivation(w, c, caID, map[string]any{})
	c.must(200, "POST", path+"/activate", input)
	certID := id(w, c.must(201, "POST", "/api/v1/certificates", map[string]any{
		"name": "Lab leaf under production CA", "caProfileId": caID, "names": []string{"svc.lab.example.test"},
		"keyPolicy": "ecdsa-p256",
	}))
	w.markLegacyLabCertificate(certID)
	w.approve(c, map[string]any{"kind": "single_use", "action": "issue",
		"objects": []map[string]any{{"type": "certificate", "id": certID}}})
	c.must(202, "POST", "/api/v1/certificates/"+certID+"/issue", nil)
	w.drive()
	v, err := store.LatestVersion(w.ctx, w.app.DB.SQL(), certID)
	backupOK(t, err)
	body := w.revocationBody(v, 4)
	if restoring {
		backupOK(t, w.app.Audit.RaiseAlert(w.ctx, w.app.DB.SQL(), "system", "restore", backup.ConditionRestored, "restored"))
		c.must(409, "POST", path+"/revocations", body)
		body["restoreRevocation"] = true
	}
	c.must(403, "POST", path+"/revocations", body)
	w.approve(c, map[string]any{"kind": "single_use", "action": "ca_revoke",
		"objects": []map[string]any{{"type": "certificate", "id": certID}}})
	c.must(403, "POST", path+"/revocations", body)
	c.must(200, "POST", "/api/v1/approvals/preview", map[string]any{"action": "ca_revoke", "caProfileId": caID, "versionId": v.ID})
	approval := w.approve(c, map[string]any{"kind": "single_use", "action": "ca_revoke",
		"objects": []map[string]any{{"type": "version", "id": v.ID}}})
	c.must(400, "POST", path+"/revocations", with(body, "reasonCode", 8))
	c.must(202, "POST", path+"/revocations", body)
	c.must(202, "POST", path+"/revocations", body)
	var state string
	if err := w.app.DB.SQL().QueryRowContext(w.ctx, `SELECT state FROM approvals WHERE id=?`, approval["id"]).Scan(&state); err != nil || state != "used" {
		t.Fatalf("valid revocation did not spend the named approval: %s (%v)", state, err)
	}
}

func TestIssuingCAKeyAndRevocationSurviveBackupAndRestore(t *testing.T) {
	w := newWorld(t)
	w.close()
	w.cfg.Listen = "127.0.0.1:0"
	backupOK(t, app.Init(w.ctx, w.cfg, app.InitOptions{Stdout: io.Discard, Log: logging.New(w.logs, slog.LevelDebug), Clock: w.clk, Version: "test", Euid: func() int { return 1000 }}))
	w.open()
	caID := id(w, w.admin().must(201, "POST", issuingCAsPath, map[string]any{"name": "CA for restore test", "environment": "lab"}))
	v, leaf := issueFromCA(w, caID, "Leaf before backup")
	path := issuingCAsPath + "/" + caID
	w.admin().must(202, "POST", path+"/revocations", w.revocationBody(v, 5))
	g, issuer, _ := issuingGeneration(w, caID+"-g1")
	sealed, err := store.GetSecret(w.ctx, w.app.DB.SQL(), g.KeySecretID)
	backupOK(t, err)
	_, archive := w.copyBackup()

	// A readable KEK check still exists in this snapshot. Only the CA key is unusable.
	_, err = w.app.DB.SQL().ExecContext(w.ctx, `UPDATE secrets SET ciphertext=zeroblob(length(ciphertext)) WHERE id=?`, g.KeySecretID)
	backupOK(t, err)
	w.clk.Advance(time.Second)
	_, damaged := w.copyBackup()
	refusedPath := filepath.Join(t.TempDir(), "refused.sqlite")
	_, err = backup.Restore(w.ctx, backup.RestoreOptions{Database: refusedPath, KEKFile: w.cfg.KEKFile, From: damaged, Clock: w.clk})
	if err == nil || !strings.Contains(err.Error(), "issuing CA key") {
		t.Fatalf("restore must refuse an unreadable issuing CA key: %v", err)
	}
	if _, err := os.Stat(refusedPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("refused restore installed a database: %v", err)
	}

	w.close()
	w.cfg.Database = filepath.Join(t.TempDir(), "restored.sqlite")
	_, err = backup.Restore(w.ctx, backup.RestoreOptions{Database: w.cfg.Database, KEKFile: w.cfg.KEKFile, From: archive, Clock: w.clk})
	backupOK(t, err)
	w.open()
	restored, err := store.GetSecret(w.ctx, w.app.DB.SQL(), g.KeySecretID)
	backupOK(t, err)
	if !bytes.Equal(restored.Sealed.Ciphertext, sealed.Sealed.Ciphertext) || !bytes.Equal(restored.Sealed.WrappedDEK, sealed.Sealed.WrappedDEK) {
		t.Fatal("restore changed the vault-held issuing CA key")
	}
	w.admin().must(204, "POST", "/api/v1/restore/acknowledge", map[string]any{"inventoryReviewed": true, "revocationsReconciled": true})
	w.drive()
	_, _, crl := issuingGeneration(w, caID+"-g1")
	backupOK(t, crl.CheckSignatureFrom(issuer))
	if len(crl.RevokedCertificateEntries) != 1 || crl.RevokedCertificateEntries[0].SerialNumber.Cmp(leaf.SerialNumber) != 0 {
		t.Fatal("restored revocation did not reach the restored CRL")
	}
	_, newLeaf := issueFromCA(w, caID, "Leaf after restore")
	backupOK(t, newLeaf.CheckSignatureFrom(issuer))
}
