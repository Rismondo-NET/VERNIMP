package e2e_test

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/pki"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

type testCA struct {
	cert *x509.Certificate
	key  crypto.Signer
}

func testSigningKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func signTestCertificate(t *testing.T, template, parent *x509.Certificate, key crypto.Signer, public crypto.PublicKey) *x509.Certificate {
	t.Helper()
	der, err := x509.CreateCertificate(rand.Reader, template, parent, public, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return cert
}

func newTestCAChain(w *world, rootPathLength int) (root, intermediate testCA) {
	w.t.Helper()
	return newTestCAChainAt(w.t, w.clk.Now(), rootPathLength)
}

func newTestCAChainAt(t *testing.T, now time.Time, rootPathLength int) (root, intermediate testCA) {
	t.Helper()
	newCA := func(name string, serial int64, path int, parent testCA) testCA {
		out := testCA{key: testSigningKey(t)}
		template := &x509.Certificate{SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: name},
			NotBefore: now.Add(-time.Hour), NotAfter: now.Add(365 * 24 * time.Hour),
			IsCA: true, BasicConstraintsValid: true, MaxPathLen: path, MaxPathLenZero: path == 0,
			KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign}
		if parent.cert == nil {
			parent = testCA{template, out.key}
		}
		out.cert = signTestCertificate(t, template, parent.cert, parent.key, out.key.Public())
		return out
	}
	root = newCA("Offline lab root", 1, rootPathLength, testCA{})
	intermediate = newCA("Lab intermediate", 2, 1, root)
	return root, intermediate
}

func createSubordinate(w *world, c *client, environment string) (string, *x509.CertificateRequest) {
	w.t.Helper()
	caID := id(w, c.must(201, "POST", issuingCAsPath+"/subordinate", map[string]any{
		"name": "Lab subordinate", "subject": "Lab issuing CA", "environment": environment, "keyPolicy": "ecdsa-p384",
		"leafValidityDays": 30, "pathLength": 0, "permittedDNSDomains": []string{".lab.example.test"},
		"excludedDNSDomains": []string{"blocked.lab.example.test"},
	}))
	path := issuingCAsPath + "/" + caID
	w.expect(c.must(200, "GET", path, nil), "status", "waiting_for_signed_certificate")
	return caID, downloadIssuingCSR(w, c, path)
}

func downloadIssuingCSR(w *world, c *client, path string) *x509.CertificateRequest {
	w.t.Helper()
	c.must(200, "GET", path+"/csr", nil) // Verify the route and schema through the API harness.
	resp, err := c.http.Get(w.srv.URL + path + "/csr")
	if err != nil {
		w.t.Fatal(err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(resp.Body)
	if err != nil || resp.StatusCode != 200 {
		w.t.Fatalf("download CSR: HTTP %d (%v)", resp.StatusCode, err)
	}
	block, rest := pem.Decode(raw)
	if block == nil || block.Type != "CERTIFICATE REQUEST" || len(bytes.TrimSpace(rest)) != 0 {
		w.t.Fatal("CSR download must contain exactly one certificate request")
	}
	csr, err := x509.ParseCertificateRequest(block.Bytes)
	if err != nil || csr.CheckSignature() != nil {
		w.t.Fatalf("CSR parse or signature check failed: %v", err)
	}
	return csr
}

func signedSubordinateTemplate(w *world, csr *x509.CertificateRequest) *x509.Certificate {
	return &x509.Certificate{
		SerialNumber: big.NewInt(3), Subject: csr.Subject,
		NotBefore: w.clk.Now().Add(-time.Hour), NotAfter: w.clk.Now().Add(180 * 24 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, MaxPathLen: 0, MaxPathLenZero: true,
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign, PermittedDNSDomainsCritical: true,
		PermittedDNSDomains: []string{".lab.example.test"}, ExcludedDNSDomains: []string{"blocked.lab.example.test"},
	}
}

func uploadBundle(cert *x509.Certificate, parents ...*x509.Certificate) map[string]any {
	return map[string]any{"certificatePem": string(pki.EncodeCertificatesPEM(cert)), "chainPem": string(pki.EncodeCertificatesPEM(parents...))}
}

func exerciseIssuingSubordinateRoutes(w *world, c *client) {
	caID, csr := createSubordinate(w, c, "lab")
	root, _ := newTestCAChain(w, 1)
	subordinate := signTestCertificate(w.t, signedSubordinateTemplate(w, csr), root.cert, root.key, csr.PublicKey)
	approveIssuingCA(w, c, caID, uploadBundle(subordinate, root.cert))
	c.must(200, "PUT", issuingCAsPath+"/"+caID+"/signed-certificate", uploadBundle(subordinate, root.cert))
}

func TestIssuingSubordinateBuildsThroughAnIntermediate(t *testing.T) {
	w := newWorld(t)
	c := w.admin()
	caID, csr := createSubordinate(w, c, "lab")
	key, ok := csr.PublicKey.(*ecdsa.PublicKey)
	if !ok || key.Curve != elliptic.P384() || csr.Subject.CommonName != "Lab issuing CA" {
		t.Fatalf("CSR public key or subject differs from the requested values")
	}
	root, intermediate := newTestCAChain(w, 2)
	subordinate := signTestCertificate(t, signedSubordinateTemplate(w, csr), intermediate.cert, intermediate.key, csr.PublicKey)
	for _, oid := range []string{"2.5.29.15", "2.5.29.19", "2.5.29.30"} {
		var got, want []byte
		for _, ext := range csr.Extensions {
			if ext.Id.String() == oid {
				got = ext.Value
			}
		}
		for _, ext := range subordinate.Extensions {
			if ext.Id.String() == oid {
				want = ext.Value
			}
		}
		if len(want) == 0 || !bytes.Equal(got, want) {
			t.Errorf("CSR extension %s differs from the requested constraints", oid)
		}
	}
	path := issuingCAsPath + "/" + caID
	c.must(409, "POST", path+"/activate", nil) // A subordinate requires the signed certificate.
	w.cfg.IssuingCAAnchors.Lab = []string{pki.SPKIFingerprint(root.cert)}
	w.restart()
	c = w.admin()
	bundle := uploadBundle(subordinate, intermediate.cert, root.cert)
	c.must(403, "PUT", path+"/signed-certificate", bundle)
	approveIssuingCA(w, c, caID, bundle)
	w.expect(c.must(200, "PUT", path+"/signed-certificate", bundle), "status", "active")
	w.expect(c.must(200, "PUT", path+"/signed-certificate", bundle), "crlNumber", float64(w.clk.Now().Unix()))

	names := []string{"srv.lab.example.test"}
	certID := id(w, c.must(201, "POST", "/api/v1/certificates", map[string]any{
		"name": "Subordinate TLS leaf", "caProfileId": caID, "names": names, "keyPolicy": "ecdsa-p256",
	}))
	c.must(202, "POST", "/api/v1/certificates/"+certID+"/issue", nil)
	w.drive()
	v, err := store.LatestVersion(w.ctx, w.app.DB.SQL(), certID)
	if err != nil {
		t.Fatalf("issue through subordinate: %v\n%s", err, w.jobs())
	}
	leaf, err := pki.ParseBundle([]byte(v.LeafPEM + v.ChainPEM))
	if err != nil || len(leaf.Chain) != 2 || !leaf.Chain[0].Equal(subordinate) || !leaf.Chain[1].Equal(intermediate.cert) {
		t.Fatalf("delivered chain must contain the issuing CA and its intermediate: %v", err)
	}
	roots, intermediates := x509.NewCertPool(), x509.NewCertPool()
	roots.AddCert(root.cert)
	for _, parent := range leaf.Chain {
		intermediates.AddCert(parent)
	}
	chains, err := leaf.Leaf.Verify(x509.VerifyOptions{Roots: roots, Intermediates: intermediates, DNSName: names[0], CurrentTime: w.clk.Now()})
	if err != nil || len(chains) != 1 || len(chains[0]) != 4 {
		t.Fatalf("TLS leaf must verify up to the offline root through both subordinate CAs: %v", err)
	}
	g, err := store.ActiveIssuingCAGeneration(w.ctx, w.app.DB.SQL(), caID)
	if err != nil {
		t.Fatal(err)
	}
	crl, err := x509.ParseRevocationList(g.CRLDER)
	if err != nil || crl.CheckSignatureFrom(subordinate) != nil {
		t.Fatalf("CRL must be signed by the VERNIMP subordinate: %v", err)
	}
	// The addresses in the certificate lead to exactly these files, also when a
	// browser opens them over HTTPS.
	for address, want := range map[string][]byte{leaf.Leaf.IssuingCertificateURL[0]: subordinate.Raw, leaf.Leaf.CRLDistributionPoints[0]: g.CRLDER} {
		out := httptest.NewRecorder()
		w.app.API.Handler().ServeHTTP(out, httptest.NewRequest("GET", strings.Replace(address, "http://", "https://", 1), nil))
		if out.Code != http.StatusOK || !bytes.Equal(out.Body.Bytes(), want) {
			t.Fatalf("%s: %d with %d bytes, want %d", address, out.Code, out.Body.Len(), len(want))
		}
	}
}

func TestIssuingSubordinateRefusesInvalidUploads(t *testing.T) {
	w := newWorld(t)
	c := w.admin()
	caID, csr := createSubordinate(w, c, "lab")
	root, intermediate := newTestCAChain(w, 2)
	shortRoot, shortIntermediate := newTestCAChain(w, 1)
	longRoot, longIntermediate := newTestCAChain(w, 3)
	wrongKey := testSigningKey(t)
	for _, tc := range []struct {
		name, cause string
		change      func(*x509.Certificate)
	}{
		{name: "WrongKey", cause: "public key does not match the CSR"},
		{name: "NotCA", cause: "basic constraints", change: func(c *x509.Certificate) { c.IsCA = false; c.MaxPathLenZero = false }},
		{name: "MissingCertSign", cause: "keyCertSign", change: func(c *x509.Certificate) { c.KeyUsage = x509.KeyUsageCRLSign }},
		{name: "MissingCRLSign", cause: "cRLSign", change: func(c *x509.Certificate) { c.KeyUsage = x509.KeyUsageCertSign }},
		{name: "WrongSubject", cause: "subject", change: func(c *x509.Certificate) { c.Subject.CommonName = "Different CA" }},
		{name: "BroaderPathLength", cause: "requested path length", change: func(c *x509.Certificate) { c.MaxPathLen = 1 }},
		{name: "MissingPermitted", cause: "requested permitted DNS domains", change: func(c *x509.Certificate) { c.PermittedDNSDomains = nil }},
		{name: "MissingExcluded", cause: "requested excluded DNS domains", change: func(c *x509.Certificate) { c.ExcludedDNSDomains = nil }},
		{name: "ShortValidity", cause: "validity does not cover", change: func(c *x509.Certificate) { c.NotAfter = w.clk.Now().Add(24 * time.Hour) }},
		{name: "FutureValidity", cause: "outside its validity", change: func(c *x509.Certificate) { c.NotBefore = w.clk.Now().Add(time.Hour) }},
		{name: "BrokenChain", cause: "chain certificate"},
		{name: "RestrictedParent", cause: "parent path length"},
		{name: "MissingRoot", cause: "self-signed root"},
		{name: "RedundantRoot", cause: "verified path must use the supplied chain"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			parent, anchor := intermediate, root
			if tc.name == "RestrictedParent" {
				parent, anchor = shortIntermediate, shortRoot
			}
			if tc.name == "RedundantRoot" {
				parent, anchor = longIntermediate, longRoot
			}
			template := signedSubordinateTemplate(w, csr)
			if tc.change != nil {
				tc.change(template)
			}
			pub := csr.PublicKey
			if tc.name == "WrongKey" {
				pub = wrongKey.Public()
			}
			cert := signTestCertificate(t, template, parent.cert, parent.key, pub)
			chain := []*x509.Certificate{parent.cert, anchor.cert}
			if tc.name == "BrokenChain" {
				chain[0] = shortIntermediate.cert
			}
			if tc.name == "MissingRoot" {
				chain = chain[:1]
			}
			if tc.name == "RedundantRoot" {
				chain = append(chain, anchor.cert)
			}
			status, out := c.do(http.MethodPut, issuingCAsPath+"/"+caID+"/signed-certificate", uploadBundle(cert, chain...), nil)
			message, _ := out["error"].(string)
			if status != 400 || !strings.Contains(message, tc.cause) {
				t.Fatalf("status %d with error %q, want refusal mentioning %q", status, message, tc.cause)
			}
			if _, err := store.ActiveIssuingCAGeneration(w.ctx, w.app.DB.SQL(), caID); !errors.Is(err, store.ErrNotFound) {
				t.Fatalf("refused upload left an active generation: %v", err)
			}
		})
	}
	w.expect(c.must(200, "GET", issuingCAsPath+"/"+caID, nil), "status", "waiting_for_signed_certificate")
}

func TestIssuingSubordinateProductionUploadSpendsApprovalOnlyOnActivation(t *testing.T) {
	w := newWorld(t)
	c := w.admin()
	caID, csr := createSubordinate(w, c, "production")
	root, intermediate := newTestCAChain(w, 2)
	cert := signTestCertificate(t, signedSubordinateTemplate(w, csr), intermediate.cert, intermediate.key, csr.PublicKey)
	path := issuingCAsPath + "/" + caID + "/signed-certificate"
	bundle := uploadBundle(cert, intermediate.cert, root.cert)
	c.must(403, "PUT", path, bundle)
	approval := approveIssuingCA(w, c, caID, bundle)
	c.must(400, "PUT", path, uploadBundle(cert, root.cert))
	c.must(200, "PUT", path, bundle)
	c.must(200, "PUT", path, bundle)
	var state string
	if err := w.app.DB.SQL().QueryRowContext(w.ctx, `SELECT state FROM approvals WHERE id=?`, approval["id"]).Scan(&state); err != nil || state != "used" {
		t.Fatalf("the named approval was not spent with activation: %s (%v)", state, err)
	}
	replacement := signedSubordinateTemplate(w, csr)
	replacement.SerialNumber = big.NewInt(4)
	c.must(409, "PUT", path, uploadBundle(signTestCertificate(t, replacement, intermediate.cert, intermediate.key, csr.PublicKey), intermediate.cert, root.cert))
}
