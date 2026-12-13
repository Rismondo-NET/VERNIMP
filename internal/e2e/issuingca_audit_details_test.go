package e2e_test

import (
	"crypto/x509"
	"encoding/json"
	"fmt"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/pki"
)

func TestIssuingActivationAuditIdentifiesCertificateAndTrust(t *testing.T) {
	w := newWorld(t)
	c := w.admin()
	assert := func(id string, generation int, root *x509.Certificate, environment string) {
		t.Helper()
		_, cert, _ := issuingGeneration(w, fmt.Sprintf("%s-g%d", id, generation))
		if root == nil {
			root = cert
		}
		var raw string
		err := w.app.DB.SQL().QueryRowContext(w.ctx, `SELECT detail FROM audit_log
			WHERE action='issuing_ca.activated' AND object_type='ca_profile' AND object_id=?
			ORDER BY seq DESC LIMIT 1`, id).Scan(&raw)
		if err != nil {
			t.Errorf("missing activation event for generation %d: %v", generation, err)
			return
		}
		var detail map[string]any
		backupOK(t, json.Unmarshal([]byte(raw), &detail))
		w.expect(detail, "generation", float64(generation))
		w.expect(detail, "fingerprint", pki.Fingerprint(cert))
		w.expect(detail, "root_spki_sha256", pki.SPKIFingerprint(root))
		w.expect(detail, "environment", environment)
	}

	localID := id(w, c.must(201, "POST", issuingCAsPath,
		map[string]any{"name": "Local audit root", "environment": "lab"}))
	assert(localID, 1, nil, "lab")
	c.must(200, "POST", issuingCAsPath+"/"+localID+"/renewal", map[string]any{"expectedGeneration": 1})
	assert(localID, 2, nil, "lab")

	productionID := id(w, c.must(201, "POST", issuingCAsPath, map[string]any{"name": "Production audit root"}))
	input, _ := approveRootActivation(w, c, productionID, map[string]any{})
	c.must(200, "POST", issuingCAsPath+"/"+productionID+"/activate", input)
	assert(productionID, 1, nil, "production")

	subordinateID, csr := createSubordinate(w, c, "lab")
	root, inter := newTestCAChain(w, 2)
	w.cfg.IssuingCAAnchors.Staging = []string{pki.SPKIFingerprint(root.cert)}
	w.restart()
	c = w.admin()
	signed := signTestCertificate(t, signedSubordinateTemplate(w, csr), inter.cert, inter.key, csr.PublicKey)
	bundle := uploadBundle(signed, inter.cert, root.cert)
	approveIssuingCA(w, c, subordinateID, bundle)
	c.must(200, "PUT", issuingCAsPath+"/"+subordinateID+"/signed-certificate", bundle)
	assert(subordinateID, 1, root.cert, "staging")
	w.expect(w.get("/api/v1/audit/verify"), "ok", true)
}
