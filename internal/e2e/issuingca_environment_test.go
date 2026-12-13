package e2e_test

import (
	"strings"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/engine"
	"github.com/Rismondo-NET/VERNIMP/internal/pki"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

func TestIssuingRootDefaultsToProduction(t *testing.T) {
	w := newWorld(t)
	c := w.admin()
	caID := id(w, c.must(201, "POST", issuingCAsPath, map[string]any{"name": "Default root"}))
	info := c.must(200, "GET", issuingCAsPath+"/"+caID, nil)
	w.expect(info, "environment", "production")
	w.expect(info, "status", "pending_activation")
}

func TestIssuingSubordinateUnknownAnchorNeedsProductionApproval(t *testing.T) {
	w := newWorld(t)
	c := w.admin()
	caID, csr := createSubordinate(w, c, "lab")
	root, inter := newTestCAChain(w, 2)
	cert := signTestCertificate(t, signedSubordinateTemplate(w, csr), inter.cert, inter.key, csr.PublicKey)
	path := issuingCAsPath + "/" + caID
	bundle := uploadBundle(cert, inter.cert, root.cert)
	c.must(403, "PUT", path+"/signed-certificate", bundle)
	approveIssuingCA(w, c, caID, bundle)
	w.expect(c.must(200, "PUT", path+"/signed-certificate", bundle), "environment", "production")
	certID := id(w, c.must(201, "POST", "/api/v1/certificates", map[string]any{
		"name": "Lab label under an unknown anchor", "caProfileId": caID, "names": []string{"svc.lab.example.test"},
	}))
	w.markLegacyLabCertificate(certID)
	c.must(403, "POST", "/api/v1/certificates/"+certID+"/issue", nil)
}

func TestIssuingSubordinateRechecksItsConfiguredAnchorBeforeIssueAndDelivery(t *testing.T) {
	w := newWorld(t)
	w.configure(options{noBinding: true})
	c := w.admin()
	caID, csr := createSubordinate(w, c, "staging")
	root, inter := newTestCAChain(w, 2)
	w.cfg.IssuingCAAnchors.Lab = []string{pki.SPKIFingerprint(root.cert)}
	w.restart()
	c = w.admin()
	cert := signTestCertificate(t, signedSubordinateTemplate(w, csr), inter.cert, inter.key, csr.PublicKey)
	upload := issuingCAsPath + "/" + caID + "/signed-certificate"
	bundle := uploadBundle(cert, inter.cert, root.cert)
	c.must(403, "PUT", upload, bundle)
	approveIssuingCA(w, c, caID, bundle)
	w.expect(c.must(200, "PUT", upload, bundle), "environment", "lab")
	v, _ := issueFromCA(w, caID, "Leaf under configured lab anchor")
	w.certID = v.CertificateID
	w.bind(nil)
	job := w.admin().must(202, "POST", "/api/v1/consumers/"+w.consumerID+"/redeploy", map[string]any{"versionNumber": 1, "bindingId": w.bindingID})
	before := len(w.dev.Writes())
	w.cfg.IssuingCAAnchors.Lab = nil
	w.restart()
	w.admin().must(403, "POST", "/api/v1/certificates/"+v.CertificateID+"/force-renew", nil)
	w.drive()
	done, err := w.app.Engine.Job(w.ctx, job["jobId"].(string))
	if err != nil || done.State != engine.JobFailed || !strings.Contains(done.LastError, "subordinate CA trust anchors") || len(w.dev.Writes()) != before {
		t.Fatalf("delivery used an untrusted anchor: %s (%v)\n%s", done.LastError, err, w.jobs())
	}
}

func TestIssuingSubordinateRecognisesALocalStagingRoot(t *testing.T) {
	w := newWorld(t)
	c := w.admin()
	rootID := id(w, c.must(201, "POST", issuingCAsPath, map[string]any{
		"name": "Local staging root", "environment": "staging", "pathLength": 1,
	}))
	g, root, _ := issuingGeneration(w, rootID+"-g1")
	row, err := store.GetSecret(w.ctx, w.app.DB.SQL(), g.KeySecretID)
	backupOK(t, err)
	secret, err := w.app.Keys.Get(w.ctx, w.app.DB.SQL(), g.KeySecretID, row.ObjectID, row.Purpose)
	backupOK(t, err)
	defer secret.Zero()
	key, err := pki.ParsePKCS8(secret)
	backupOK(t, err)
	caID, csr := createSubordinate(w, c, "lab")
	cert := signTestCertificate(t, signedSubordinateTemplate(w, csr), root, key, csr.PublicKey)
	upload := issuingCAsPath + "/" + caID + "/signed-certificate"
	c.must(403, "PUT", upload, uploadBundle(cert, root))
	approveIssuingCA(w, c, caID, uploadBundle(cert, root))
	w.expect(c.must(200, "PUT", upload, uploadBundle(cert, root)), "environment", "staging")
}

func TestIssuingSubordinateAnchorMismatchRequiresProductionRevocationApproval(t *testing.T) {
	w := newWorld(t)
	root, inter := newTestCAChain(w, 2)
	w.cfg.IssuingCAAnchors.Lab = []string{pki.SPKIFingerprint(root.cert)}
	w.restart()
	c := w.admin()
	caID, csr := createSubordinate(w, c, "lab")
	cert := signTestCertificate(t, signedSubordinateTemplate(w, csr), inter.cert, inter.key, csr.PublicKey)
	path := issuingCAsPath + "/" + caID
	bundle := uploadBundle(cert, inter.cert, root.cert)
	approveIssuingCA(w, c, caID, bundle)
	w.expect(c.must(200, "PUT", path+"/signed-certificate", bundle), "environment", "lab")
	v, _ := issueFromCA(w, caID, "Leaf to revoke after anchor removal")
	w.cfg.IssuingCAAnchors.Lab = nil
	w.restart()
	w.drive()
	checkAlert := func(want string) {
		t.Helper()
		for _, row := range objects(w.get("/api/v1/alerts")["alerts"]) {
			if row["objectId"] == caID && row["condition"] == "issuing_ca_trust_changed" {
				w.expect(row, "state", want)
				return
			}
		}
		t.Errorf("missing CA profile alert for changed trust anchors")
	}
	checkAlert("open")
	c = w.admin()
	need := c.must(200, "POST", "/api/v1/approvals/preview", map[string]any{"action": "ca_revoke", "caProfileId": caID, "versionId": v.ID})
	w.expect(need, "production", true)
	w.expect(need, "required", "single_use")
	body := w.revocationBody(v, 1)
	c.must(403, "POST", path+"/revocations", body)
	w.approve(c, map[string]any{"kind": "single_use", "action": "ca_revoke", "objects": []map[string]any{{"type": "version", "id": v.ID}}})
	c.must(202, "POST", path+"/revocations", body)
	w.drive()
	_, _, list := issuingGeneration(w, caID+"-g1")
	if len(list.RevokedCertificateEntries) != 1 {
		t.Fatal("approved revocation did not reach the CRL")
	}
	w.cfg.IssuingCAAnchors.Lab = []string{pki.SPKIFingerprint(root.cert)}
	w.restart()
	w.drive()
	checkAlert("closed")
}

func approveIssuingCA(w *world, c *client, caID string, signed map[string]any) map[string]any {
	w.t.Helper()
	need := c.must(200, "POST", "/api/v1/approvals/preview", map[string]any{
		"action": "ca_activate", "caProfileId": caID, "signedCa": signed,
	})
	return w.approve(c, map[string]any{"kind": "single_use", "action": "ca_activate", "objects": need["named"]})
}

func approveRootActivation(w *world, c *client, caID string, options map[string]any) (map[string]any, map[string]any) {
	w.t.Helper()
	prepared := c.must(200, "POST", issuingCAsPath+"/"+caID+"/prepare-activation", options)
	need := c.must(200, "POST", "/api/v1/approvals/preview", map[string]any{
		"action": "ca_activate", "caProfileId": caID, "caFingerprint": prepared["fingerprint"],
	})
	approved := w.approve(c, map[string]any{"kind": "single_use", "action": "ca_activate", "objects": need["named"]})
	return map[string]any{"fingerprint": prepared["fingerprint"]}, approved
}
