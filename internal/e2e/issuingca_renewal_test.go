package e2e_test

import (
	"bytes"
	"context"
	"crypto/x509"
	"io"
	"net"
	"net/http"
	"slices"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/pki"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

func issueFromCA(w *world, caID, name string) (store.Version, *x509.Certificate) {
	w.t.Helper()
	c := w.admin()
	certID := id(w, c.must(201, "POST", "/api/v1/certificates", map[string]any{
		"name": name, "caProfileId": caID, "names": []string{"svc.lab.example.test"}, "keyPolicy": "ecdsa-p256",
	}))
	c.must(202, "POST", "/api/v1/certificates/"+certID+"/issue", nil)
	w.drive()
	v, err := store.LatestVersion(w.ctx, w.app.DB.SQL(), certID)
	if err != nil {
		w.t.Fatalf("issue through CA: %v\n%s", err, w.jobs())
	}
	bundle, err := pki.ParseBundle([]byte(v.LeafPEM))
	if err != nil {
		w.t.Fatal(err)
	}
	// Keep the first leaf as evidence while the scheduler advances across expiry.
	c.must(204, "PUT", "/api/v1/certificates/"+certID+"/paused", map[string]any{"paused": true})
	return v, bundle.Leaf
}

func TestIssuingSubordinateRenewsWithTheSameOrANewKey(t *testing.T) {
	w := newWorldWith(t, worldOptions{noCA: true, noDev: true})
	c := w.admin()
	caID, csr := createSubordinate(w, c, "lab")
	root, intermediate := newTestCAChain(w, 2)
	otherRoot, otherIntermediate := newTestCAChain(w, 2)
	w.cfg.IssuingCAAnchors.Lab = []string{pki.SPKIFingerprint(root.cert), pki.SPKIFingerprint(otherRoot.cert)}
	w.restart()
	c = w.admin()
	first := signTestCertificate(t, signedSubordinateTemplate(w, csr), intermediate.cert, intermediate.key, csr.PublicKey)
	path := issuingCAsPath + "/" + caID
	firstBundle := uploadBundle(first, intermediate.cert, root.cert)
	approveIssuingCA(w, c, caID, firstBundle)
	c.must(200, "PUT", path+"/signed-certificate", firstBundle)
	_, firstLeaf := issueFromCA(w, caID, "First generation leaf")
	generation := func(n string) store.IssuingCAGeneration {
		t.Helper()
		g, err := store.GetIssuingCAGeneration(w.ctx, w.app.DB.SQL(), caID+"-g"+n)
		if err != nil {
			t.Fatal(err)
		}
		return g
	}
	gen1 := generation("1")
	firstCRLNumber := gen1.CRLNumber
	if !slices.Equal(firstLeaf.CRLDistributionPoints, []string{gen1.CRLURL}) ||
		!slices.Equal(firstLeaf.IssuingCertificateURL, []string{gen1.IssuerURL}) {
		t.Fatal("first leaf publication URLs disagree with generation 1")
	}

	const crlURL = "http://pki.example.test/gen2.crl"
	const issuerURL = "http://pki.example.test/gen2.crt"
	info := c.must(200, "POST", path+"/renewal", map[string]any{
		"expectedGeneration": 1, "reuseKey": true, "crlUrl": crlURL, "issuerUrl": issuerURL,
	})
	w.expect(info, "activeGeneration", float64(1))
	w.expect(info, "pendingGeneration", float64(2))
	c.must(409, "POST", path+"/renewal", map[string]any{"expectedGeneration": 1})
	same := downloadIssuingCSR(w, c, path)
	if !bytes.Equal(same.RawSubjectPublicKeyInfo, csr.RawSubjectPublicKeyInfo) {
		t.Fatal("same-key request changed the CA key")
	}
	// Retrying the first upload during preparation must leave the renewal pending.
	w.expect(c.must(200, "PUT", path+"/signed-certificate", firstBundle), "pendingGeneration", float64(2))
	next := signedSubordinateTemplate(w, same)
	next.SerialNumber.SetInt64(4)
	second := signTestCertificate(t, next, intermediate.cert, intermediate.key, same.PublicKey)
	approveIssuingCA(w, c, caID, uploadBundle(second, intermediate.cert, root.cert))
	w.expect(c.must(200, "PUT", path+"/signed-certificate", uploadBundle(second, intermediate.cert, root.cert)), "activeGeneration", float64(2))
	gen1, gen2 := generation("1"), generation("2")
	if gen1.KeySecretID != gen2.KeySecretID || gen2.CRLNumber != gen1.CRLNumber ||
		gen2.CRLNumber != max(firstCRLNumber+1, gen2.CRLThis.Unix()) {
		t.Fatal("same-key renewal must preserve one sealed key and CRL sequence")
	}
	_, secondLeaf := issueFromCA(w, caID, "Second generation leaf")
	if !slices.Equal(secondLeaf.CRLDistributionPoints, []string{crlURL}) ||
		!slices.Equal(secondLeaf.IssuingCertificateURL, []string{issuerURL}) {
		t.Fatal("second leaf must contain the new publication URLs")
	}

	c.must(409, "POST", path+"/renewal", map[string]any{"expectedGeneration": 2, "crlUrl": crlURL, "issuerUrl": issuerURL})
	c.must(200, "POST", path+"/renewal", map[string]any{"expectedGeneration": 2})
	fresh := downloadIssuingCSR(w, c, path)
	if bytes.Equal(fresh.RawSubjectPublicKeyInfo, same.RawSubjectPublicKeyInfo) {
		t.Fatal("new-key request reused the CA key")
	}
	c.must(409, "PUT", path+"/signed-certificate", firstBundle)
	last := signedSubordinateTemplate(w, fresh)
	last.SerialNumber.SetInt64(5)
	third := signTestCertificate(t, last, otherIntermediate.cert, otherIntermediate.key, fresh.PublicKey)
	approveIssuingCA(w, c, caID, uploadBundle(third, otherIntermediate.cert, otherRoot.cert))
	info = c.must(200, "PUT", path+"/signed-certificate", uploadBundle(third, otherIntermediate.cert, otherRoot.cert))
	w.expect(info, "activeGeneration", float64(3))
	gen3 := generation("3")
	if gen3.KeySecretID == gen2.KeySecretID || gen3.CRLNumber != gen3.CRLThis.Unix() {
		t.Fatal("new-key renewal needs its own sealed key and CRL sequence")
	}
	list := objects(info["generations"])
	if len(list) != 3 || !slices.ContainsFunc(list, func(g map[string]any) bool {
		return g["generation"] == float64(2) && g["crlUrl"] == crlURL && g["issuerUrl"] == issuerURL &&
			g["crlPath"] == "/pki/"+caID+"-g2.crl" && g["certificatePath"] == "/pki/"+caID+"-g2.crt" &&
			g["lastLeafExpiresAt"] != nil
	}) {
		t.Fatalf("historical custom URL inventory: %v", list)
	}
	profile, err := store.GetCAProfile(w.ctx, w.app.DB.SQL(), caID)
	if err != nil {
		t.Fatal(err)
	}
	roots, err := pki.ParseCertificatesPEM([]byte(profile.IssuerRootsPEM))
	if err != nil || len(roots) != 2 {
		t.Fatalf("rotation to a different root must retain both trust anchors: %v", err)
	}
	_, thirdLeaf := issueFromCA(w, caID, "Third generation leaf")
	for i, entry := range []struct {
		leaf   *x509.Certificate
		issuer *x509.Certificate
		gen    store.IssuingCAGeneration
	}{{firstLeaf, first, gen1}, {secondLeaf, second, gen2}, {thirdLeaf, third, gen3}} {
		crl, err := x509.ParseRevocationList(entry.gen.CRLDER)
		if err != nil || crl.CheckSignatureFrom(entry.issuer) != nil || entry.leaf.CheckSignatureFrom(entry.issuer) != nil {
			t.Fatalf("generation %d leaf or CRL signature failed: %v", i+1, err)
		}
	}
	w.clk.Advance(4 * 24 * time.Hour)
	w.drive()
	if first, second, third := generation("1"), generation("2"), generation("3"); first.CRLNumber != second.CRLNumber ||
		second.CRLNumber <= gen2.CRLNumber || third.CRLNumber <= gen3.CRLNumber {
		t.Fatalf("scheduled refresh must advance each live issuing key's sequence once, got %d, %d, %d", first.CRLNumber, second.CRLNumber, third.CRLNumber)
	}
}

func TestIssuingRootRotationKeepsOldArtifactsThroughLeafExpiry(t *testing.T) {
	w := newWorldWith(t, worldOptions{noCA: true, noDev: true})
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	w.cfg.PublicURL = "https://" + listener.Addr().String()
	w.restart()
	c := w.admin()
	caID := id(w, c.must(201, "POST", issuingCAsPath, map[string]any{
		"name": "Rotating lab root", "environment": "lab", "leafValidityDays": 10, "crlValidityDays": 2,
	}))
	first, _ := issueFromCA(w, caID, "Leaf under former root")
	w.clk.Set(first.NotBefore.Add(time.Hour))
	path := issuingCAsPath + "/" + caID
	c = w.admin()
	w.expect(c.must(200, "POST", path+"/renewal", map[string]any{"expectedGeneration": 1}), "activeGeneration", float64(2))
	c.must(409, "POST", path+"/renewal", map[string]any{"expectedGeneration": 1})
	w.clk.Set(first.NotBefore.Add(25 * time.Hour))
	w.drive()
	oldID := caID + "-g1"
	old, err := store.GetIssuingCAGeneration(w.ctx, w.app.DB.SQL(), oldID)
	if err != nil || old.CRLNumber != old.CRLThis.Unix() || !old.CRLThis.After(first.NotBefore.Add(24*time.Hour)) {
		t.Fatalf("the old issuer must continue refreshing its CRL while its leaf is valid: %d (%v)", old.CRLNumber, err)
	}
	w.clk.Set(first.NotAfter.Add(time.Second))
	w.drive()
	newRead, err := store.GetIssuingCAGeneration(w.ctx, w.app.DB.SQL(), oldID)
	if err != nil || newRead.CRLNumber != old.CRLNumber {
		t.Fatalf("the old issuer refreshed a CRL after all its leaves expired: %v", err)
	}

	ctx, stop := context.WithCancel(w.ctx)
	done := make(chan error, 1)
	go func() { done <- w.app.Run(ctx, listener) }()
	defer func() {
		stop()
		if err := <-done; err != nil {
			t.Errorf("stop server: %v", err)
		}
	}()
	client := &http.Client{Timeout: 10 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	fetch := func(file string, want int) []byte {
		t.Helper()
		resp, err := client.Get("http://" + listener.Addr().String() + "/pki/" + file)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		body, err := io.ReadAll(resp.Body)
		if err != nil || resp.StatusCode != want {
			t.Fatalf("GET %s: %d (%v), want %d", file, resp.StatusCode, err, want)
		}
		return body
	}
	if !bytes.Equal(fetch(oldID+".crl", 200), old.CRLDER) || !bytes.Equal(fetch(oldID+".crt", 200), old.CertDER) {
		t.Fatal("publication must retain the old issuer and its last CRL")
	}
	w.clk.Set(first.NotAfter.Add(48*time.Hour - 11*time.Second))
	response, err := client.Head("http://" + listener.Addr().String() + "/pki/" + oldID + ".crt")
	backupOK(t, err)
	response.Body.Close()
	if age := response.Header.Get("Cache-Control"); response.StatusCode != 200 || age != "public, max-age=11" {
		t.Errorf("retired CA certificate must stop caching at serve-until: HTTP %d, %q", response.StatusCode, age)
	}
	w.clk.Set(first.NotAfter.Add(48 * time.Hour))
	fetch(oldID+".crl", 404)
	fetch(oldID+".crt", 404)
	fetch(caID+"-g2.crl", 200)
}

func TestIssuingRootRotationRequiresProductionApproval(t *testing.T) {
	w := newWorldWith(t, worldOptions{noCA: true, noDev: true})
	c := w.admin()
	caID := id(w, c.must(201, "POST", issuingCAsPath, map[string]any{"name": "Production rotation test", "environment": "production"}))
	path := issuingCAsPath + "/" + caID
	first, _ := approveRootActivation(w, c, caID, map[string]any{})
	c.must(200, "POST", path+"/activate", first)
	in := map[string]any{"expectedGeneration": 1, "reuseKey": true}
	c.must(403, "POST", path+"/renewal", in)
	renewal, _ := approveRootActivation(w, c, caID, in)
	in["fingerprint"] = renewal["fingerprint"]
	c.must(409, "POST", path+"/renewal", map[string]any{"expectedGeneration": 1, "fingerprint": in["fingerprint"]})
	c.must(409, "POST", path+"/renewal", map[string]any{"expectedGeneration": 1, "reuseKey": true,
		"fingerprint": in["fingerprint"], "crlUrl": "http://pki.example.test/altered.crl"})
	w.expect(c.must(200, "POST", path+"/renewal", in), "activeGeneration", float64(2))
	c.must(403, "POST", path+"/renewal", map[string]any{"expectedGeneration": 2})
}
