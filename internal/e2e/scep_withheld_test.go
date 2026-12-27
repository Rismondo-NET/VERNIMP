package e2e_test

import (
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	wire "github.com/smallstep/scep"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters/fortios"
	"github.com/Rismondo-NET/VERNIMP/internal/netguard"
	"github.com/Rismondo-NET/VERNIMP/internal/scep/intune"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/intunedouble"
)

// A certificate of a VERNIMP CA that a device identity profile withheld stays
// on the server. It is listed as withheld and can be revoked, but nobody can
// download or deliver it, and nothing counts it as the certificate of the
// device. Once it is the first one, once it follows a good one.
func TestAWithheldDeviceCertificateStaysOnTheServer(t *testing.T) {
	for name, first := range map[string]bool{"the first one": true, "a later one": false} {
		t.Run(name, func(t *testing.T) { exerciseWithheld(t, first) })
	}
}

func exerciseWithheld(t *testing.T, first bool) {
	const device = "0dc7b83d-1f2e-4a5b-9c8d-7e6f5a4b3c2d"
	w := newWorld(t)
	w.configure(options{noBinding: true})
	w.clk.StepBack(time.Hour) // the CMS library signs with the wall clock
	service := intunedouble.Start(t, w.clk)
	w.app.Service.Intune = &intune.Client{Guard: &netguard.Guard{}, Clock: w.clk, Test: service.Network()}
	enableSCEP(w)
	admin := w.admin()
	ca := id(w, admin.must(201, "POST", issuingCAsPath, map[string]any{"name": "Device CA", "environment": "lab", "ekuTemplate": "tls_client"}))
	made := admin.must(201, "POST", scepProfiles, map[string]any{"name": "Device sign-in", "kind": "device_identity", "caId": ca, "authorization": "intune",
		"names": map[string]any{"commonNames": []string{device}}, "intune": map[string]any{"tenantId": intunedouble.Tenant, "clientId": intunedouble.Client}})
	path := scepProfiles + "/" + made["id"].(string)
	service.Register(made["intuneCertificate"].(map[string]any)["pem"].(string))
	cn := strings.Replace(strings.TrimPrefix(admin.must(200, "GET", path+"/intune-script", nil)["subject"].(string), "CN="), "{{AAD_Device_ID}}", device, 1)
	enroll := func(challenge string) *x509.Certificate {
		t.Helper()
		service.Issue(challenge, cn)
		d := newSCEPDevice(w, made["url"].(string))
		got := d.ask(wire.PKCSReq, d.key, challenge, x509.CertificateRequest{Subject: pkix.Name{CommonName: cn}})
		if got.PKIStatus != wire.SUCCESS {
			t.Fatalf("answer = %v %v", got.PKIStatus, string(got.FailInfo))
		}
		w.clk.Advance(time.Minute)
		var leaf string
		if err := w.app.DB.SQL().QueryRowContext(w.ctx, "SELECT leaf_pem FROM versions ORDER BY rowid DESC LIMIT 1").Scan(&leaf); err != nil {
			t.Fatal(err)
		}
		block, _ := pem.Decode([]byte(leaf))
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			t.Fatal(err)
		}
		return cert
	}
	var good *x509.Certificate
	if !first {
		good = enroll("good")
	}
	held := enroll("held")
	renewals := "SELECT count(*) FROM notification_renewals"
	if want := map[bool]int{true: 0, false: 1}[first]; w.count(renewals) != want {
		t.Fatalf("%d renewals announced for an accepted certificate, want %d", w.count(renewals), want)
	}
	// What the server stores when its check refuses the certificate that the CA
	// signed, see withholdDeviceLeaf. A VERNIMP CA signs no such certificate.
	w.exec(`UPDATE scep_requests SET state='refused',fail_info='2',cause='device_id:certificate:usage',version_id=NULL WHERE rowid=(SELECT max(rowid) FROM scep_requests)`)

	certificate := scepHistory(admin, path)[0]["certificateId"].(string)
	page := "/api/v1/certificates/" + certificate
	detail := admin.must(200, "GET", page, nil)
	versions := objects(detail["versions"])
	current := float64(0)
	if !first {
		current = 1
	}
	if versions[0]["deviceCheck"] != "withheld" || detail["currentVersion"] != current || !first && versions[1]["deviceCheck"] != nil {
		t.Fatalf("current version %v, versions %v", detail["currentVersion"], versions)
	}
	version := versions[0]["id"].(string)
	for _, format := range []string{"certificate", "chain", "fullchain", "der", "pfx", "key"} {
		if status, out := admin.do("POST", page+"/versions/"+version+"/bundle", map[string]any{"format": format}, nil); status/100 == 2 || out["error"] == nil {
			t.Errorf("the withheld certificate can be downloaded as %s: %d", format, status)
		} else if (format == "der" || format == "certificate") && !strings.Contains(out["error"].(string), "not released") {
			t.Errorf("%s: %v", format, out["error"])
		}
	}

	// Nothing that leaves the server has the certificate or its fingerprint.
	private := []string{base64.StdEncoding.EncodeToString(held.Raw)[:60], versions[0]["fingerprint"].(string), held.SerialNumber.Text(16)}
	read := func(where string, header map[string]string) string {
		t.Helper()
		req, err := http.NewRequestWithContext(w.ctx, http.MethodGet, w.srv.URL+where, nil)
		if err != nil {
			t.Fatal(err)
		}
		for k, v := range header {
			req.Header.Set(k, v)
		}
		resp, err := admin.http.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		data, err := io.ReadAll(resp.Body)
		if err != nil || resp.StatusCode != http.StatusOK || len(data) == 0 {
			t.Fatalf("%s: %d, %v", where, resp.StatusCode, err)
		}
		return strings.ReplaceAll(string(data), "\n", "")
	}
	admin.must(200, "PUT", "/api/v1/settings/metrics", map[string]any{"includeCertificateNames": true})
	token := map[string]string{"Authorization": "Bearer " + admin.must(201, "POST", metricsTokenPath, nil)["token"].(string)}
	for _, where := range []string{"/api/v1/reports/certificates", "/api/v1/reports/certificates?format=csv", "/api/v1/reports/certificates?view=compliance&format=csv", "/api/v1/reports/expiry.ics",
		"/api/v1/discovery/managed", "/api/v1/certificates", path, path + "/requests", "/metrics"} {
		text := read(where, map[string]map[string]string{"/metrics": token}[where])
		for _, part := range private {
			if strings.Contains(text, part) {
				t.Errorf("%s has %s of the withheld certificate", where, part)
			}
		}
		if where == "/api/v1/reports/certificates" && (strings.Contains(text, held.NotAfter.Format(time.RFC3339)) ||
			!first && !strings.Contains(text, good.NotAfter.Format(time.RFC3339))) {
			t.Error("the report does not have the expiry of the certificate that the device got")
		}
	}
	counts, err := store.CountTenantCertificates(w.ctx, w.app.DB.SQL(), w.clk.Now())
	if err != nil {
		t.Fatal(err)
	}
	if first && !counts.NextExpiry.IsZero() || !first && !counts.NextExpiry.Equal(good.NotAfter) {
		t.Errorf("the next expiry of the tenant is %v", counts.NextExpiry)
	}
	// The page lists it with its fingerprint, as withheld, but without itself.
	if strings.Contains(read(page, nil), private[0]) {
		t.Error("the page of the certificate has the withheld certificate")
	}
	refused := admin.must(400, "POST", "/api/v1/consumers/"+w.consumerID+"/bindings", map[string]any{"certificateId": certificate, "kind": fortios.KindAdminServerCert})
	if !strings.Contains(refused["error"].(string), "private key is held by its requester") {
		t.Errorf("a delivery is refused with: %v", refused)
	}

	// The search finds it and says so.
	for number, part := range private[1:] {
		hits := admin.search(part)["certificate"]
		if len(hits) != 1 {
			t.Fatalf("search %d found %v", number, hits)
		}
		if v, _ := hits[0]["version"].(map[string]any); v["id"] != version || v["unreleased"] != true {
			t.Errorf("search %d found %v", number, hits)
		}
	}
	// It can be revoked where it is listed.
	v, err := store.GetVersion(w.ctx, w.app.DB.SQL(), version)
	if err != nil {
		t.Fatal(err)
	}
	admin.must(202, "POST", issuingCAsPath+"/"+ca+"/revocations", w.revocationBody(v, 1))
	if revoked, err := store.IsVersionRevoked(w.ctx, w.app.DB.SQL(), version); err != nil || !revoked {
		t.Fatalf("revoked = %v, %v", revoked, err)
	}
}
