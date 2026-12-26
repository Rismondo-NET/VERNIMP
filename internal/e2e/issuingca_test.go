package e2e_test

import (
	"bytes"
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/engine"
	"github.com/Rismondo-NET/VERNIMP/internal/pki"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

const issuingCAsPath = "/api/v1/issuing-cas"

func TestCACataloguePublicationOriginRequiresManage(t *testing.T) {
	w := newWorld(t)
	w.cfg.PublicURL = "https://127.0.0.1:8443"
	w.restart()
	const path = "/api/v1/ca-catalogue"
	admin := w.admin()
	w.expect(admin.must(200, "GET", path, nil), "publicationOrigin", "http://127.0.0.1:8443")
	for _, role := range []string{"viewer", "operator"} {
		if _, present := w.user(role).must(200, "GET", path, nil)["publicationOrigin"]; present {
			t.Errorf("the CA catalogue exposed the configured origin to %s", role)
		}
	}
	w.app.Service.IssuingCA.PublicationOrigin = ""
	w.expect(admin.must(200, "GET", path, nil), "publicationOrigin", "")
}

func TestIssuingRootDeliversAndPublishes(t *testing.T) {
	w := newWorld(t)
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	w.cfg.PublicURL = "https://" + listener.Addr().String()
	w.restart()
	w.configure(options{noBinding: true})
	admin := w.admin()
	caID := id(w, admin.must(201, "POST", issuingCAsPath, map[string]any{
		"name": "Lab issuing root", "environment": "lab",
		"allowedNamePatterns": []string{"*.lab.example.test"},
		"permittedDNSDomains": []string{".lab.example.test"},
	}))
	caPath := issuingCAsPath + "/" + caID
	status := admin.must(200, "GET", caPath, nil)
	w.expect(status, "status", "active")
	viewer := w.user("viewer")
	for _, file := range []struct {
		name, mediaType string
	}{
		{"1.crt", "application/pkix-cert"},
		{"1.crl", "application/pkix-crl"},
	} {
		path := caPath + "/publications/" + file.name
		viewer.must(200, "GET", path, nil)
		resp, err := viewer.http.Get(w.srv.URL + path)
		if err != nil {
			t.Fatal(err)
		}
		downloaded, err := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		base := caID + "-g1"
		ext := file.name[1:]
		published, _, _, readErr := store.IssuingCAPublication(w.ctx, w.app.DB.SQL(), base, ext == ".crl", w.clk.Now())
		if err != nil || readErr != nil || !bytes.Equal(downloaded, published) || resp.Header.Get("Content-Type") != file.mediaType ||
			resp.Header.Get("Content-Disposition") != `attachment; filename="`+base+ext+`"` {
			t.Fatalf("download of %s did not match the public file: %v %v %v", file.name, err, readErr, resp.Header)
		}
	}
	for _, file := range []string{"1.pem", "01.crl", "2.crt"} {
		viewer.must(404, "GET", caPath+"/publications/"+file, nil)
	}
	admin.must(400, "PUT", "/api/v1/ca-profiles/"+caID+"/eab", map[string]any{"eabKid": "test"})
	admin.must(400, "POST", "/api/v1/ca-profiles/"+caID+"/reset", nil)
	if !slices.ContainsFunc(objects(admin.must(200, "GET", "/api/v1/ca-profiles", nil)["caProfiles"]), func(p map[string]any) bool {
		return p["id"] == caID && p["source"] == "vernimp"
	}) {
		t.Fatal("issuing CA is missing from the CA profiles")
	}
	names := []string{"fw.lab.example.test", "vpn.lab.example.test"}
	w.certID = id(w, admin.must(201, "POST", "/api/v1/certificates", map[string]any{
		"name": "Lab issuing root leaf", "caProfileId": caID, "names": names, "environment": "lab",
		"keyPolicy": "ecdsa-p256", "renewBeforeDays": 10,
	}))
	w.bind(nil)
	issued := admin.must(202, "POST", "/api/v1/certificates/"+w.certID+"/issue", nil)["jobId"].(string)
	w.app.Engine.Crash = func(kind, step string, point engine.CrashPoint) bool {
		return kind == "issue" && step == "sign" && point == engine.BeforeOutcome
	}
	if _, err := w.step(); !errors.Is(err, engine.ErrCrashed) {
		t.Fatalf("want simulated crash before recording the outcome, got %v", err)
	}
	first, err := store.LatestVersion(w.ctx, w.app.DB.SQL(), w.certID)
	if err != nil {
		t.Fatalf("the version was not committed before interrupted outcome: %v", err)
	}
	w.restart()
	w.drive()
	job, err := w.app.Engine.Job(w.ctx, issued)
	if err != nil || job.State != engine.JobSucceeded || w.versionCount() != 1 {
		t.Fatalf("recovered issuance: %s, error %v, versions %d", job.State, err, w.versionCount())
	}
	w.expect(w.deployment(), "stage", "verified")
	if got := w.probe(w.dev.Port).ServedLeafFingerprint; got != first.Fingerprint {
		t.Fatalf("the FortiOS double served %s, want %s", got, first.Fingerprint)
	}
	leaf, err := pki.ParseBundle([]byte(first.LeafPEM))
	if err != nil {
		t.Fatal(err)
	}
	if leaf.Leaf.SerialNumber.Sign() <= 0 || leaf.Leaf.SerialNumber.BitLen() > 128 || !slices.Equal(leaf.Leaf.DNSNames, names) {
		t.Fatal("issued leaf serial or DNS names are wrong")
	}
	if len(leaf.Leaf.SubjectKeyId) == 0 || !leaf.Leaf.NotBefore.Equal(first.Received.Add(-5*time.Minute)) {
		t.Fatal("issued leaf must have a subject key ID and allow five minutes of clock skew")
	}
	base := "http://" + listener.Addr().String() + "/pki/" + caID + "-g1"
	if !slices.Equal(leaf.Leaf.CRLDistributionPoints, []string{base + ".crl"}) ||
		!slices.Equal(leaf.Leaf.IssuingCertificateURL, []string{base + ".crt"}) {
		t.Fatalf("wrong publication URLs: %v %v", leaf.Leaf.CRLDistributionPoints, leaf.Leaf.IssuingCertificateURL)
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
	client := &http.Client{Timeout: 10 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}}
	fetch := func(method, url string, status int, mediaType string) []byte {
		t.Helper()
		req, err := http.NewRequest(method, url, nil)
		if err != nil {
			t.Fatal(err)
		}
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		if resp.StatusCode != status || (mediaType != "" && resp.Header.Get("Content-Type") != mediaType) {
			t.Fatalf("%s %s: %d %v", method, url, resp.StatusCode, resp.Header)
		}
		if status == http.StatusOK {
			rawAge, found := strings.CutPrefix(resp.Header.Get("Cache-Control"), "public, max-age=")
			age, err := strconv.Atoi(rawAge)
			if !found || err != nil || age <= 0 ||
				(mediaType == "application/pkix-cert" && age != 86400) || (mediaType == "application/pkix-crl" && age > 7*86400) {
				t.Fatalf("%s cache lifetime: %q", url, resp.Header.Get("Cache-Control"))
			}
		}
		body, err := io.ReadAll(resp.Body)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(url, "/pki/") {
			sameOverHTTPS(t, w.app.API.Handler(), method, "https"+strings.TrimPrefix(url, "http"), resp, body)
		}
		return body
	}
	issuer, err := x509.ParseCertificate(fetch("GET", base+".crt", 200, "application/pkix-cert"))
	if err != nil || issuer.CheckSignatureFrom(issuer) != nil {
		t.Fatalf("published root is invalid: %v", err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(issuer)
	if _, err := leaf.Leaf.Verify(x509.VerifyOptions{Roots: roots, CurrentTime: w.clk.Now(), DNSName: names[0]}); err != nil {
		t.Fatalf("verify issued leaf: %v", err)
	}
	crl, err := x509.ParseRevocationList(fetch("GET", base+".crl", 200, "application/pkix-crl"))
	if err != nil || crl.CheckSignatureFrom(issuer) != nil {
		t.Fatalf("published CRL is invalid: %v", err)
	}
	if len(crl.RevokedCertificateEntries) != 0 || crl.NextUpdate.Sub(crl.ThisUpdate) != 7*24*time.Hour {
		t.Fatal("first CRL must be empty and valid for seven days")
	}
	if body := fetch("HEAD", base+".crl", 200, "application/pkix-crl"); len(body) != 0 {
		t.Fatal("HEAD returned a body")
	}
	fetch("POST", base+".crl", 405, "")
	fetch("GET", base+".pem", 404, "")
	fetch("GET", base+".crl/extra", 404, "")
	fetch("GET", "http://"+listener.Addr().String()+"/pki/"+caID+".crl", 404, "")
	fetch("GET", "http://"+listener.Addr().String()+"/api/v1/health", 308, "")
}

func TestIssuingRootActivationAndIssueRequireProductionApproval(t *testing.T) {
	w := newWorld(t)
	admin := w.admin()
	makeDraft := func(name string) string {
		return id(w, admin.must(201, "POST", issuingCAsPath, map[string]any{
			"name": name, "environment": "production",
			"crlUrl": "http://pki.example.test/" + name + ".crl", "issuerUrl": "http://pki.example.test/" + name + ".crt",
		}))
	}
	caID, otherID := makeDraft("Root1"), makeDraft("Root2")
	path := issuingCAsPath + "/" + caID
	w.expect(admin.must(200, "GET", path, nil), "status", "pending_activation")
	admin.must(403, "POST", path+"/activate", nil)
	if _, err := store.ActiveIssuingCAGeneration(w.ctx, w.app.DB.SQL(), caID); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("the production draft has a CA generation: %v", err)
	}
	input, _ := approveRootActivation(w, admin, caID, map[string]any{})
	admin.must(403, "POST", issuingCAsPath+"/"+otherID+"/activate", nil)
	admin.must(200, "POST", path+"/activate", input)
	admin.must(200, "POST", path+"/activate", input)
	w.expect(admin.must(200, "GET", path, nil), "status", "active")
	certID := id(w, admin.must(201, "POST", "/api/v1/certificates", map[string]any{
		"name": "Production CA test leaf", "caProfileId": caID, "names": []string{"srv.lab.example.test"},
	}))
	w.markLegacyLabCertificate(certID)
	admin.must(403, "POST", "/api/v1/certificates/"+certID+"/issue", nil)
	if _, err := store.LatestVersion(w.ctx, w.app.DB.SQL(), certID); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("unapproved issuance: %v", err)
	}
}

func TestIssuingRootRenewsAndRefreshesCRLsOnSchedule(t *testing.T) {
	w := newWorld(t)
	admin := w.admin()
	caID := id(w, admin.must(201, "POST", issuingCAsPath, map[string]any{
		"name": "Short lived root", "environment": "lab", "caValidityDays": 44, "leafValidityDays": 30,
		"ekuTemplate": "tls_both", "crlValidityDays": 8,
	}))
	certID := id(w, admin.must(201, "POST", "/api/v1/certificates", map[string]any{
		"name": "Short lived leaf", "caProfileId": caID, "names": []string{"svc.lab.example.test"},
		"keyPolicy": "ecdsa-p256", "renewBeforeDays": 7,
	}))
	admin.must(202, "POST", "/api/v1/certificates/"+certID+"/issue", nil)
	w.drive()
	start := w.clk.Now()
	w.clk.Set(start.Add(4*24*time.Hour - time.Second))
	w.drive()
	path := issuingCAsPath + "/" + caID
	w.expect(w.get(path), "crlNumber", float64(start.Unix()))
	w.clk.Set(start.Add(4 * 24 * time.Hour))
	w.drive()
	w.expect(w.get(path), "crlNumber", float64(w.clk.Now().Unix()))
	w.clk.Set(start.Add(24 * 24 * time.Hour))
	w.drive()
	if w.versionCount() != 2 {
		t.Fatalf("want two versions after scheduled renewal\n%s", w.jobs())
	}
	v, err := store.LatestVersion(w.ctx, w.app.DB.SQL(), certID)
	if err != nil {
		t.Fatal(err)
	}
	g, err := store.ActiveIssuingCAGeneration(w.ctx, w.app.DB.SQL(), caID)
	if err != nil {
		t.Fatal(err)
	}
	bundle, err := pki.ParseBundle([]byte(v.LeafPEM))
	if err != nil {
		t.Fatal(err)
	}
	if !v.NotAfter.Equal(g.NotAfter) || !slices.Equal(bundle.Leaf.ExtKeyUsage, []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth}) {
		t.Fatal("renewal must cap validity at the CA's expiry and preserve the TLS usages")
	}
}

func TestIssuingRootConstraintsRefuseBeforeSigning(t *testing.T) {
	w := newWorld(t)
	admin := w.admin()
	caID := id(w, admin.must(201, "POST", issuingCAsPath, map[string]any{
		"name": "Restricted root", "environment": "lab", "allowedNamePatterns": []string{"*.lab.example.test"},
		"permittedDNSDomains": []string{".lab.example.test"}, "excludedDNSDomains": []string{"blocked.lab.example.test"},
		"crlUrl": "http://pki.example.test/root.crl", "issuerUrl": "http://pki.example.test/root.crt",
	}))
	for i, name := range []string{"blocked.lab.example.test", "*.lab.example.test"} {
		body := map[string]any{"name": fmt.Sprintf("Restricted %d", i), "caProfileId": caID, "names": []string{name}}
		if refused := admin.must(400, "POST", "/api/v1/certificates", body); !strings.Contains(fmt.Sprint(refused["error"]), "Restricted root does not allow "+name+".") {
			t.Fatalf("the refusal does not name the CA and the name: %v", refused)
		}
		// The signature itself refuses a name that got there in another way.
		body["names"] = []string{fmt.Sprintf("fine%d.lab.example.test", i)}
		certID := id(w, admin.must(201, "POST", "/api/v1/certificates", body))
		jobID := admin.must(202, "POST", "/api/v1/certificates/"+certID+"/issue", nil)["jobId"].(string)
		if _, err := w.app.DB.SQL().Exec(`UPDATE certificates SET names=json_array(?),identity=NULL WHERE id=?`, name, certID); err != nil {
			t.Fatal(err)
		}
		w.drive()
		if _, err := store.LatestVersion(w.ctx, w.app.DB.SQL(), certID); !errors.Is(err, store.ErrNotFound) {
			t.Fatalf("restricted name %s reached signing: %v", name, err)
		}
		job, err := w.app.Engine.Job(w.ctx, jobID)
		if err != nil || !strings.Contains(job.LastError, "name constraint") {
			t.Fatalf("refusal for %s: %s (%v)", name, job.LastError, err)
		}
	}
}
