package e2e_test

import (
	"bytes"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"io"
	"math/big"
	"mime"
	"mime/multipart"
	"net"
	"net/http"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/pki"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/entradouble"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/notifydouble"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

func init() {
	registerEndpointChecks(afterSignOut, "monitor", func(w *world, _ *client) {
		exerciseMonitorWorkflow(w)
	})
}

func TestMonitorExpiryDigestIncludesUnmanagedServedCertificate(t *testing.T) {
	w := newWorldWith(t, worldOptions{loopback: true})
	admin := setScanAllowlist(w, "127.0.0.1/32")
	receiver := notifydouble.StartWebhook(t, w.clk.Now(), nil)
	channel := id(w, admin.must(201, "POST", channelPath, webhookInput("Monitor digest", receiver, "")))
	for _, rule := range objects(admin.must(200, "GET", rulePath, nil)["rules"]) {
		admin.must(204, "DELETE", rulePath+"/"+rule["id"].(string), nil)
	}
	due := m14DailyExpiryRule(t, admin, channel, false)
	cert := discoveryCertificate(t, w.clk.Now())
	listener := listenForDiscovery(t, cert, nil, nil)
	endpoint := admin.must(201, "POST", discoveryAPI+"/monitored-endpoints", map[string]any{
		"address": net.JoinHostPort("127.0.0.1", strconv.Itoa(listener.port)), "name": "Unmanaged printer",
	})
	w.drive()
	w.clk.Set(due)
	notifyTick(w)
	window := m14Digest(t, receiver, 0)
	if len(window.UpcomingExpiries) != 1 || window.UpcomingExpiries[0].Object.ID != endpoint["id"] ||
		window.UpcomingExpiries[0].Object.Type != "monitored_endpoint" ||
		!window.UpcomingExpiries[0].At.Equal(cert.Leaf.NotAfter) {
		t.Fatal("expiry digest omitted the certificate observed on a monitored endpoint")
	}
}

func TestMonitorClaimManualSigningExportAndDelivery(t *testing.T) {
	exerciseMonitorWorkflow(newWorldWith(t, worldOptions{loopback: true}))
}

func exerciseMonitorWorkflow(w *world) {
	t := w.t
	t.Helper()
	admin := setScanAllowlist(w, "127.0.0.1/32")
	original := discoveryCertificate(t, w.clk.Now())
	var served atomic.Pointer[tls.Certificate]
	served.Store(&original)
	listener := listenDiscoveryTLS(t, &tls.Config{GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
		return served.Load(), nil
	}}, nil)
	scanSettings := scanInput(listener.port, "127.0.0.1")
	scanSettings["name"] = "MONITOR loopback scan"
	scan := admin.must(201, "POST", discoveryAPI+"/scan-jobs", scanSettings)["id"].(string)
	scanJob := admin.must(202, "POST", discoveryAPI+"/scan-jobs/"+scan+"/run", nil)["id"].(string)
	w.drive()
	item := objects(admin.must(200, "GET", discoveryAPI+"/scan-runs/"+scanJob, nil)["items"])[0]
	sighting := item["sightingId"].(string)
	mon := admin.must(201, "POST", discoveryAPI+"/sightings/"+sighting+"/monitor",
		map[string]any{"name": "Manual TLS", "sni": "scan.example.test"})
	if mon["latest"] != nil || mon["sightingId"] != sighting {
		t.Fatal("claim copied old probe evidence or dropped the sighting")
	}
	monPath := discoveryAPI + "/monitored-endpoints/" + mon["id"].(string)
	admin.must(200, "GET", discoveryAPI+"/monitored-endpoints", nil)
	admin.must(201, "POST", discoveryAPI+"/monitored-endpoints", map[string]any{
		"address": mon["address"], "name": "Paused alternate SNI", "paused": true,
	})
	admin.must(200, "PUT", monPath, map[string]any{"address": mon["address"], "sni": "scan.example.test", "name": "Monitored loopback TLS"})
	admin.must(200, "GET", discoveryAPI+"/monitor-policy", nil)
	admin.must(200, "PUT", discoveryAPI+"/monitor-policy", map[string]any{"expiryDays": []int{45, 14, 7}})
	w.drive()
	first := admin.must(200, "GET", monPath, nil)["endpoint"].(map[string]any)["latest"].(map[string]any)
	if first["verified"] != false || first["fingerprint"] != pki.Fingerprint(original.Leaf) {
		t.Fatal("first live probe did not record the original certificate as unverified")
	}

	manual := admin.must(201, "POST", "/api/v1/certificates/manual",
		map[string]any{"name": "Signed by hand", "names": []string{"scan.example.test"}, "keyPolicy": "ecdsa-p256",
			"environment": "production", "endpointId": mon["id"], "subject": map[string]string{"organization": "Monitor Test"}})
	certID := manual["id"].(string)
	certPath := "/api/v1/certificates/" + certID
	manual = admin.must(200, "GET", certPath+"/manual", nil)
	requests := certPath + "/manual/requests"
	firstRequestID := manual["pending"].(map[string]any)["id"].(string)
	admin.must(204, "DELETE", requests+"/"+firstRequestID, nil)
	admin.must(404, "GET", requests+"/"+firstRequestID, nil)
	replacement := admin.must(200, "POST", requests, nil)["id"].(string)
	if replacement == firstRequestID {
		t.Fatal("regeneration reused the cancelled request")
	}
	request := requests + "/" + replacement
	admin.must(200, "GET", request, nil)
	csrBytes, _ := monitorBinary(t, admin, "GET", request, nil)
	block, _ := pem.Decode(csrBytes)
	if block == nil {
		t.Fatal("CSR download must contain a PEM request")
	}
	csr, err := x509.ParseCertificateRequest(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	if err := csr.CheckSignature(); err != nil {
		t.Fatal(err)
	}
	signed := signMonitorTestRequest(t, w.clk.Now(), csr)
	admin.must(400, "POST", request, map[string]string{"certificatePem": signed})
	v := admin.must(201, "POST", request, map[string]any{"certificatePem": signed, "acknowledgeUntrusted": true})
	versionID := v["id"].(string)
	trust := admin.must(200, "GET", certPath+"/manual", nil)["versionTrust"].(map[string]any)[versionID].(map[string]any)
	if trust["untrustedAcknowledged"] != true || trust["chainTrust"] != v["chainTrust"] ||
		(v["chainTrust"] != "untrusted" && v["chainTrust"] != "system_roots_unavailable") {
		t.Fatalf("the version is missing the upload trust result: %v", trust)
	}
	detail := admin.must(200, "GET", certPath, nil)
	if detail["currentVersion"] != float64(1) || detail["renewalSource"] != "manual" {
		t.Fatal("manual version is missing from the managed certificate view")
	}
	bundlePath := certPath + "/versions/" + versionID + "/bundle"
	const certificateName = "Signed by hand"
	admin.must(200, "POST", bundlePath, map[string]string{"format": "certificate"})
	admin.must(200, "POST", "/api/v1/approvals/preview", map[string]any{"action": "export_key", "certificateId": certID, "versionId": versionID})
	grant := func() {
		w.approve(admin, map[string]any{"kind": "single_use", "action": "export_key",
			"objects": []map[string]string{{"type": "certificate", "id": certID}, {"type": "version", "id": versionID}}})
	}
	w.singleUse(admin, "force_renew", [2]string{"certificate", certID})
	admin.must(400, "POST", approvals, map[string]any{"kind": "single_use", "action": "export_key",
		"objects": []map[string]string{{"type": "certificate", "id": certID}, {"type": "version", "id": versionID}}})
	grant()
	admin.must(400, "POST", bundlePath, map[string]string{"format": "pfx", "password": adminPassword})
	admin.must(400, "POST", bundlePath, map[string]string{"format": "pfx", "password": adminPassword, "typedName": "Another certificate"})
	admin.must(400, "POST", bundlePath, map[string]string{"format": "pfx", "typedName": certificateName})
	archive, mediaType := monitorBinary(t, admin, "POST", bundlePath, map[string]string{"format": "pfx", "password": adminPassword, "typedName": certificateName})
	key, bundle := readMonitorArchive(t, archive, mediaType)
	if pki.Fingerprint(bundle.Leaf) != v["fingerprint"] {
		t.Fatal("the approved bundle contains the wrong certificate")
	}
	admin.must(403, "POST", bundlePath, map[string]any{"format": "pfx", "password": adminPassword, "typedName": certificateName})

	// Upload and download alone cannot verify the endpoint.
	w.drive()
	before := admin.must(200, "GET", monPath, nil)["endpoint"].(map[string]any)["latest"].(map[string]any)
	if before["verified"] != false {
		t.Fatal("endpoint was verified before new certificate was served")
	}
	serving := tls.Certificate{Certificate: [][]byte{bundle.Leaf.Raw}, PrivateKey: key}
	for _, certificate := range bundle.Chain {
		serving.Certificate = append(serving.Certificate, certificate.Raw)
	}
	served.Store(&serving)
	admin.must(202, "POST", monPath+"/probe", nil)
	w.drive()
	observed := admin.must(200, "GET", monPath, nil)
	latest := observed["endpoint"].(map[string]any)["latest"].(map[string]any)
	if latest["verified"] != true || latest["fingerprint"] != v["fingerprint"] ||
		latest["facts"].(map[string]any)["chainResult"] != "untrusted" || len(objects(observed["history"])) != 2 {
		t.Fatal("live verification, separate trust or fingerprint history is missing")
	}

	directory := activateDirectory(w)
	external, _ := w.directorySignIn(directory, entradouble.Admin)
	external.must(400, "POST", bundlePath+"/reauth", map[string]string{"format": "pfx"})
	challenge := external.must(200, "POST", bundlePath+"/reauth", map[string]string{"format": "pfx", "typedName": certificateName})
	location, _ := external.comeBack(directory, challenge["url"].(string), entradouble.Admin)
	if flowOf(location) != challenge["reauthId"] {
		t.Fatal("key download re-authentication did not complete")
	}
	grant()
	external.must(403, "POST", bundlePath, map[string]any{"format": "key", "reauthId": challenge["reauthId"], "typedName": certificateName})
	data, mediaType := monitorBinary(t, external, "POST", bundlePath, map[string]any{"format": "pfx", "reauthId": challenge["reauthId"], "typedName": certificateName})
	_, downloaded := readMonitorArchive(t, data, mediaType)
	if pki.Fingerprint(downloaded.Leaf) != v["fingerprint"] {
		t.Fatal("directory-confirmed download contains the wrong certificate")
	}
	grant()
	external.must(400, "POST", bundlePath, map[string]string{"format": "pfx", "typedName": certificateName})
	external.must(403, "POST", bundlePath, map[string]any{"format": "pfx", "reauthId": challenge["reauthId"], "typedName": certificateName})
}

func monitorBinary(t *testing.T, c *client, method, path string, body any) ([]byte, string) {
	t.Helper()
	var content io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		content = bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(t.Context(), method, c.w.srv.URL+path, content)
	if err != nil {
		t.Fatal(err)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-CSRF-Token", c.csrf)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 || resp.Header.Get("Cache-Control") != "no-store" {
		t.Fatalf("download status = %d, no-store = %t", resp.StatusCode, resp.Header.Get("Cache-Control") == "no-store")
	}
	out, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return out, resp.Header.Get("Content-Type")
}

func signMonitorTestRequest(t *testing.T, now time.Time, csr *x509.CertificateRequest) string {
	t.Helper()
	signer, err := pki.GenerateKey(pki.ECDSAP256)
	if err != nil {
		t.Fatal(err)
	}
	root := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Untrusted loopback CA"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(365 * 24 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	rootDER, err := x509.CreateCertificate(rand.Reader, root, root, signer.Public(), signer)
	if err != nil {
		t.Fatal(err)
	}
	leaf := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: csr.Subject, DNSNames: csr.DNSNames,
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(80 * 24 * time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	leafDER, err := x509.CreateCertificate(rand.Reader, leaf, root, csr.PublicKey, signer)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leafDER})) +
		string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: rootDER}))
}

func readMonitorArchive(t *testing.T, archive []byte, contentType string) (any, pki.Bundle) {
	t.Helper()
	kind, parameters, err := mime.ParseMediaType(contentType)
	if err != nil || kind != "multipart/form-data" {
		t.Fatal("expected multipart generated PFX download")
	}
	form, err := multipart.NewReader(bytes.NewReader(archive), parameters["boundary"]).ReadForm(1 << 20)
	if err != nil {
		t.Fatal(err)
	}
	defer form.RemoveAll()
	if len(form.File["bundle"]) != 1 || len(form.Value["password"]) != 1 {
		t.Fatal("download must contain one PFX and one generated password")
	}
	f, err := form.File["bundle"][0].Open()
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	data, err := io.ReadAll(f)
	if err != nil {
		t.Fatal(err)
	}
	password := vault.SecretString(form.Value["password"][0])
	defer password.Zero()
	key, certs, err := pki.DecodePFX(data, password)
	if err != nil {
		t.Fatal("could not decode the downloaded PFX")
	}
	return key, certs
}
