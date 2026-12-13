package e2e_test

import "testing"

func TestIssuingActivationApprovalCannotBeSpentOnAnotherCertificate(t *testing.T) {
	w := newWorld(t)
	c := w.admin()
	caID, csr := createSubordinate(w, c, "lab")
	root, inter := newTestCAChain(w, 2)
	options := signedSubordinateTemplate(w, csr)
	first := signTestCertificate(t, options, inter.cert, inter.key, csr.PublicKey)
	options.SerialNumber.SetInt64(17)
	second := signTestCertificate(t, options, inter.cert, inter.key, csr.PublicKey)
	path := issuingCAsPath + "/" + caID
	c.must(400, "POST", "/api/v1/approvals", map[string]any{"kind": "single_use", "action": "ca_activate",
		"objects": []map[string]any{{"type": "ca_profile", "id": caID}}, "password": adminPassword})
	approveIssuingCA(w, c, caID, uploadBundle(first, inter.cert, root.cert))
	c.must(403, "PUT", path+"/signed-certificate", uploadBundle(second, inter.cert, root.cert))
	c.must(200, "PUT", path+"/signed-certificate", uploadBundle(first, inter.cert, root.cert))
}
