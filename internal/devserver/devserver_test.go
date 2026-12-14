package devserver_test

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"io"
	"net/http"
	"net/http/cookiejar"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters"
	"github.com/Rismondo-NET/VERNIMP/internal/adapters/fortios"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/devserver"
	"github.com/Rismondo-NET/VERNIMP/internal/dnsprovider"
	"github.com/Rismondo-NET/VERNIMP/internal/dnsprovider/challtestsrv"
)

func options() devserver.Options {
	return devserver.Options{
		Adapters:      adapters.NewRegistry(fortios.New()),
		DNS:           dnsprovider.NewRegistry(challtestsrv.Definition()),
		AdapterType:   fortios.Type,
		DNSProviderID: challtestsrv.ID,
		StaticDir:     "../../web/static",
		BrandDir:      "../../web/brand",
	}
}

func TestRefusesAddressesThatAreNotLoopback(t *testing.T) {
	for _, address := range []string{"0.0.0.0:0", "192.168.203.37:8443", "10.0.0.1:1", "example.com:443", "localhost:8443", "[::]:0", ":8443", "no-port"} {
		if devserver.RequireLoopback(address) == nil {
			t.Errorf("%q was accepted", address)
		}
		opt := options()
		opt.Listen = address
		if _, err := devserver.Start(context.Background(), opt); err == nil {
			t.Errorf("Start listened on %q", address)
		}
		opt = options()
		opt.ControlListen = address
		if _, err := devserver.Start(context.Background(), opt); err == nil {
			t.Errorf("Start put its control port on %q", address)
		}
	}
	for _, address := range []string{"127.0.0.1:0", "127.5.5.5:8443", "[::1]:0"} {
		if err := devserver.RequireLoopback(address); err != nil {
			t.Errorf("%q refused: %v", address, err)
		}
	}
}

func TestNeedsBothRegistries(t *testing.T) {
	if _, err := devserver.Start(context.Background(), devserver.Options{}); err == nil {
		t.Fatal("started without registries")
	}
}

type session struct {
	t    *testing.T
	base string
	http *http.Client
	csrf string
}

func newSession(t *testing.T, info devserver.Info) *session {
	t.Helper()
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM([]byte(info.TLSCertPEM)) {
		t.Fatal("the console certificate is not in the info")
	}
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	return &session{t: t, base: info.URL, http: &http.Client{Jar: jar, Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}}}}
}

func (s *session) do(method, path string, body any) (int, map[string]any) {
	s.t.Helper()
	var reader io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			s.t.Fatal(err)
		}
		reader = bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(context.Background(), method, s.base+path, reader)
	if err != nil {
		s.t.Fatal(err)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if s.csrf != "" {
		req.Header.Set("X-CSRF-Token", s.csrf)
	}
	resp, err := s.http.Do(req)
	if err != nil {
		s.t.Fatalf("%s %s: %v", method, path, err)
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(resp.Body)
	if err != nil {
		s.t.Fatal(err)
	}
	var out map[string]any
	if len(data) > 0 {
		if err := json.Unmarshal(data, &out); err != nil {
			s.t.Fatalf("%s %s: not JSON: %.200s", method, path, data)
		}
	}
	return resp.StatusCode, out
}

func (s *session) must(want int, method, path string, body any) map[string]any {
	s.t.Helper()
	status, out := s.do(method, path, body)
	if status != want {
		s.t.Fatalf("%s %s: status %d, want %d: %v", method, path, status, want, out)
	}
	return out
}

func control(t *testing.T, info devserver.Info, method, path string) {
	t.Helper()
	req, err := http.NewRequestWithContext(context.Background(), method, info.ControlURL+path, nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("%s %s: %d", method, path, resp.StatusCode)
	}
}

func objects(v any) []map[string]any {
	list, _ := v.([]any)
	out := make([]map[string]any, 0, len(list))
	for _, e := range list {
		m, _ := e.(map[string]any)
		out = append(out, m)
	}
	return out
}

// waitFor polls until done returns true. The delay is real time because the
// server under test runs on the real clock.
func (s *session) waitFor(what string, done func() bool) {
	s.t.Helper()
	for range 900 {
		if done() {
			return
		}
		if err := clock.Real().Sleep(context.Background(), 100*time.Millisecond); err != nil {
			s.t.Fatal(err)
		}
	}
	s.t.Fatalf("gave up waiting for %s", what)
}

func (s *session) newest(path, key string) map[string]any {
	all := objects(s.must(200, "GET", path, nil)[key])
	if len(all) == 0 {
		return nil
	}
	return all[0]
}

// TestWholeFlowAndMisbehaviour is the proof that the development server is the
// real application on working doubles: a first administrator, a delivery that is
// verified on the wire, then a device that keeps serving the old certificate,
// which the server finds and rolls back, and a clean exit that leaves no files.
func TestWholeFlowAndMisbehaviour(t *testing.T) {
	srv, err := devserver.Start(context.Background(), options())
	if err != nil {
		t.Fatal(err)
	}
	closed := false
	defer func() {
		if !closed {
			srv.Close()
		}
	}()
	info := srv.Info
	for _, u := range []string{info.URL, info.ControlURL} {
		if !strings.HasPrefix(u, "https://127.0.0.1:") && !strings.HasPrefix(u, "http://127.0.0.1:") {
			t.Fatalf("not on loopback: %s", u)
		}
	}
	c := newSession(t, info)

	if status, _ := c.do("GET", "/api/v1/session", nil); status != 401 {
		t.Fatalf("an anonymous request got %d", status)
	}
	resp, err := c.http.Get(info.URL + "/")
	if err != nil {
		t.Fatal(err)
	}
	page, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != 200 || !bytes.Contains(page, []byte("VERNIMP")) {
		t.Fatalf("the console is not served: %d", resp.StatusCode)
	}

	const user, password = "admin", "development-password-1"
	c.must(201, "POST", "/api/v1/bootstrap", map[string]any{"token": info.BootstrapToken, "username": user, "password": password})
	if status, _ := c.do("POST", "/api/v1/bootstrap", map[string]any{"token": info.BootstrapToken, "username": "again", "password": password}); status != 403 {
		t.Fatalf("the bootstrap token worked twice: %d", status)
	}
	signedIn := c.must(200, "POST", "/api/v1/session", map[string]any{"username": user, "password": password})
	c.csrf, _ = signedIn["csrfToken"].(string)

	caID := c.must(201, "POST", "/api/v1/ca-profiles", map[string]any{"name": "lab ca", "directoryUrl": info.CA.DirectoryURL, "environment": "lab",
		"tlsRootsPem": info.CA.TLSRootsPEM, "issuerRootsPem": info.CA.IssuerRootPEM, "allowLoopback": true})["id"]
	dnsID := c.must(201, "POST", "/api/v1/dns-profiles", map[string]any{"name": "lab dns", "provider": info.DNSProviderID, "environment": "lab",
		"zones": []string{info.Zones}, "allowLoopback": true, "credential": map[string]any{"management_url": info.DNS.ManagementURL, "dns_address": info.DNS.DNSAddress}})["id"]
	connID := c.must(201, "POST", "/api/v1/connection-profiles", map[string]any{"name": "lab firewall", "adapter": info.AdapterType, "host": info.Device.Host,
		"port": info.Device.Port, "environment": "lab", "pins": []string{info.Device.Pin}, "token": info.Device.Token, "allowLoopback": true})["id"]
	certID := c.must(201, "POST", "/api/v1/certificates", map[string]any{"name": "lab wildcard", "names": []string{"*.lab." + info.Zones, "lab." + info.Zones},
		"caProfileId": caID, "dnsProfileId": dnsID, "environment": "lab", "keyPolicy": "ecdsa-p256"})["id"]
	consumerID := c.must(201, "POST", "/api/v1/consumers", map[string]any{"name": "lab firewall", "adapter": info.AdapterType, "connectionProfileId": connID, "environment": "lab"})["id"]
	// Pairing a certificate with a target that receives the private key needs a
	// single-use approval in every environment: ask what it has to name, then give it.
	need := c.must(200, "POST", "/api/v1/approvals/preview", map[string]any{"action": "pair", "certificateId": certID, "consumerId": consumerID, "bindingKind": fortios.KindAdminServerCert})
	c.must(201, "POST", "/api/v1/approvals", map[string]any{"password": password, "kind": "single_use", "action": "pair", "objects": need["named"]})
	c.must(201, "POST", "/api/v1/consumers/"+consumerID.(string)+"/bindings", map[string]any{"certificateId": certID, "kind": fortios.KindAdminServerCert,
		"endpoints": []map[string]any{{"host": info.Device.Host, "port": info.Device.Port, "sni": "fw.lab." + info.Zones}}})

	c.must(202, "POST", "/api/v1/certificates/"+certID.(string)+"/issue", nil)
	c.waitFor("the first version to be verified on the device", func() bool {
		d := c.newest("/api/v1/deployments", "deployments")
		return d != nil && d["stage"] == "verified" && d["state"] == "succeeded"
	})
	first := c.newest("/api/v1/deployments", "deployments")

	// The device keeps serving the old certificate after the bind.
	control(t, info, "POST", "/scenario/stale-listeners")
	c.must(202, "POST", "/api/v1/certificates/"+certID.(string)+"/force-renew", nil)
	c.waitFor("the failed check to be rolled back", func() bool {
		d := c.newest("/api/v1/deployments", "deployments")
		return d != nil && d["id"] != first["id"] && d["state"] == "rolled_back"
	})
	second := c.newest("/api/v1/deployments", "deployments")
	if cause, _ := second["cause"].(string); cause == "" {
		t.Errorf("the rolled back delivery has no cause: %v", second)
	}
	failure, _ := second["failure"].(map[string]any)
	if failure["code"] != "served_other_certificate" || failure["severity"] != "warning" {
		t.Errorf("a rollback whose restore was checked is a warning that names what was served: %v", second["failure"])
	}
	control(t, info, "POST", "/scenario/healthy")

	// Another device answers at the address: the delivery stops with nothing written, and says so.
	control(t, info, "POST", "/scenario/other-device")
	c.must(202, "POST", "/api/v1/certificates/"+certID.(string)+"/force-renew", nil)
	c.waitFor("the delivery to stop because another device answers", func() bool {
		d := c.newest("/api/v1/deployments", "deployments")
		f, _ := d["failure"].(map[string]any)
		return d != nil && d["id"] != second["id"] && f["code"] == "device_identity_changed"
	})
	other := c.newest("/api/v1/deployments", "deployments")
	if other["state"] == "succeeded" || other["state"] == "rolled_back" {
		t.Errorf("a delivery to another device ended %v", other["state"])
	}
	control(t, info, "POST", "/scenario/healthy")
	if got := fetchFaults(t, info); strings.Contains(got, "true") {
		t.Errorf("healthy left faults on: %s", got)
	}

	// A clean exit removes everything the server made.
	files := srv.Files()
	if len(files) == 0 {
		t.Fatal("the server reports no temporary directory")
	}
	srv.Close()
	closed = true
	for _, f := range files {
		if _, err := os.Stat(f); !os.IsNotExist(err) {
			t.Errorf("%s is still there after Close", f)
		}
	}
	if _, err := http.Get(info.ControlURL + "/info"); err == nil {
		t.Error("the control port still answers after Close")
	}
}

func TestUnknownScenarioIsRefused(t *testing.T) {
	srv, err := devserver.Start(context.Background(), options())
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	resp, err := http.Post(srv.Info.ControlURL+"/scenario/does-not-exist", "application/json", nil)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("status %d", resp.StatusCode)
	}
}

func optionsWithProductionStandIn() devserver.Options {
	opt := options()
	const id = "challtestsrv-production-standin"
	opt.DNS = dnsprovider.NewRegistry(challtestsrv.Definition(), devserver.ProductionStandIn(challtestsrv.Definition(), id, "Lab DNS server standing in for production"))
	opt.ProductionDNSProviderID = id
	return opt
}

// TestProductionObjectsNeedApprovals proves what the console's production check
// relies on: a DNS profile labelled production works on the loopback doubles
// through the stand-in provider, the real server still treats it as production
// (testing it needs a named approval, and a wrong password gives none), and the
// second device double is a different device.
func TestProductionObjectsNeedApprovals(t *testing.T) {
	srv, err := devserver.Start(context.Background(), optionsWithProductionStandIn())
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	info := srv.Info
	if info.Production.DNSProviderID == "" || info.Production.Device.Port == 0 || info.Production.Device.Port == info.Device.Port || info.Production.Device.Token == info.Device.Token {
		t.Fatalf("the production stand-ins are not separate doubles: %+v", info.Production)
	}
	c := newSession(t, info)
	const user, password = "admin", "development-password-1"
	c.must(201, "POST", "/api/v1/bootstrap", map[string]any{"token": info.BootstrapToken, "username": user, "password": password})
	signedIn := c.must(200, "POST", "/api/v1/session", map[string]any{"username": user, "password": password})
	c.csrf, _ = signedIn["csrfToken"].(string)

	credential := map[string]any{"management_url": info.DNS.ManagementURL, "dns_address": info.DNS.DNSAddress}
	// The lab-only provider is refused for production; the stand-in is not lab only.
	if status, _ := c.do("POST", "/api/v1/dns-profiles", map[string]any{"name": "lab-only as production", "provider": info.DNSProviderID, "environment": "production",
		"zones": []string{info.Zones}, "credential": credential}); status < 400 || status >= 500 {
		t.Fatalf("a lab-only provider was accepted for production: %d", status)
	}
	// Loopback is for lab profiles only, and that has not been relaxed.
	if status, _ := c.do("POST", "/api/v1/dns-profiles", map[string]any{"name": "loopback production", "provider": info.Production.DNSProviderID, "environment": "production",
		"zones": []string{info.Zones}, "credential": credential, "allowLoopback": true}); status < 400 || status >= 500 {
		t.Fatalf("a production profile was allowed to use loopback: %d", status)
	}
	id, _ := c.must(201, "POST", "/api/v1/dns-profiles", map[string]any{"name": "production dns", "provider": info.Production.DNSProviderID, "environment": "production",
		"zones": []string{info.Zones}, "credential": credential})["id"].(string)

	if status, out := c.do("POST", "/api/v1/dns-profiles/"+id+"/test", map[string]any{}); status < 400 || status >= 500 {
		t.Fatalf("a production DNS test ran without an approval: %d %v", status, out)
	}
	need := c.must(200, "POST", "/api/v1/approvals/preview", map[string]any{"action": "dns_test", "dnsProfileId": id})
	if need["production"] != true || need["required"] != "single_use" {
		t.Fatalf("the server does not treat the profile as production: %v", need)
	}
	if status, _ := c.do("POST", "/api/v1/approvals", map[string]any{"password": "not-the-password-1", "kind": "single_use", "action": "dns_test", "objects": need["named"]}); status != 403 {
		t.Fatalf("a wrong password gave an approval: %d", status)
	}
	c.must(201, "POST", "/api/v1/approvals", map[string]any{"password": password, "kind": "single_use", "action": "dns_test", "objects": need["named"]})
	result := c.must(200, "POST", "/api/v1/dns-profiles/"+id+"/test", map[string]any{})
	if result["ok"] != true || len(objects(result["steps"])) < 2 {
		t.Fatalf("the production DNS test did not pass step by step: %v", result)
	}
	// The approval was single-use: a second test needs another one.
	if status, _ := c.do("POST", "/api/v1/dns-profiles/"+id+"/test", map[string]any{}); status < 400 || status >= 500 {
		t.Fatalf("one approval allowed two tests: %d", status)
	}

	// The faults of the second device are its own.
	resp, err := http.Post(info.ControlURL+"/scenario/credential-rejected?device=production", "application/json", nil)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("scenario for the production device: %d", resp.StatusCode)
	}
	if got := fetchFaults(t, info); got != "{}" && !strings.Contains(got, `"Status":0`) {
		t.Errorf("the first device was given the production device's fault: %s", got)
	}
	resp, err = http.Post(info.ControlURL+"/scenario/healthy?device=elsewhere", "application/json", nil)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Errorf("an unknown device was accepted: %d", resp.StatusCode)
	}
}

func fetchFaults(t *testing.T, info devserver.Info) string {
	t.Helper()
	resp, err := http.Get(info.ControlURL + "/faults")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(string(raw))
}
