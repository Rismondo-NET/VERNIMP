package e2e_test

import (
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/engine"
	"github.com/Rismondo-NET/VERNIMP/internal/pki"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/pebbletest"
)

func TestReviewProbeTemplateWidensCAUsage(t *testing.T) {
	w := newWorld(t)
	admin := w.admin()
	ca := id(w, admin.must(201, "POST", issuingCAsPath, map[string]any{
		"name": "Server-only lab CA", "environment": "lab", "ekuTemplate": "tls_server",
	}))
	path := "/api/v1/ca-profiles/" + ca + "/templates"
	var webID string
	for _, row := range objects(admin.must(200, "GET", path, nil)["templates"]) {
		if row["name"] == "Domain controller" || row["name"] == "Client authentication" {
			t.Fatalf("server-only CA seeded an incompatible template: %v", row["name"])
		}
		if row["name"] == "Web server" {
			webID = row["id"].(string)
			admin.must(400, "PUT", path+"/"+webID, map[string]any{
				"name": "Web server", "keyPolicies": []string{"ecdsa-p256"}, "sanTypes": []string{"dns"},
				"expectedVersionId": row["versionId"],
				"keyUsages":         []string{"digital_signature"}, "extendedKeyUsages": []string{"server_auth", "client_auth", "kdc_auth", "smartcard_logon"},
			})
		}
	}
	if webID == "" {
		t.Fatal("server CA did not get a Web server template")
	}
	certPath := "/api/v1/certificates"
	crt := id(w, admin.must(201, "POST", certPath, map[string]any{
		"name": "Server-only lab certificate", "caProfileId": ca, "templateId": webID, "environment": "lab",
		"keyPolicy": "ecdsa-p256", "names": []string{"host.example.test"},
	}))
	cert, err := store.GetCertificate(w.ctx, w.app.DB.SQL(), crt)
	backupOK(t, err)
	// Bypass save validation to exercise the signing boundary independently.
	_, err = w.app.DB.SQL().ExecContext(w.ctx, `UPDATE certificate_template_versions
		SET policy=json_set(policy,'$.extendedKeyUsages',json('["server_auth","client_auth"]')) WHERE id=?`, cert.TemplateVersionID)
	backupOK(t, err)
	jobID := admin.must(202, "POST", certPath+"/"+crt+"/issue", nil)["jobId"].(string)
	w.drive()
	job, err := w.app.Engine.Job(w.ctx, jobID)
	backupOK(t, err)
	if job.State == engine.JobSucceeded || !strings.Contains(job.LastError, "exceeds the CA profile") {
		t.Fatalf("signer did not refuse the broader pin: %s (%s)", job.State, job.LastError)
	}
}

func TestACMETemplateRefusalAtEachIssuanceBoundary(t *testing.T) {
	for _, tc := range []struct {
		name, step, watchedPath string
		duringDirectoryRequest  bool
	}{
		{name: "account gate", watchedPath: pebbletest.PathAccount},
		{name: "order preflight", step: "order", watchedPath: pebbletest.PathDirectory},
		{name: "order transaction", step: "order", watchedPath: pebbletest.PathNewOrder, duringDirectoryRequest: true},
		{name: "finalize transaction", step: "finalize", watchedPath: pebbletest.PathFinalize},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := newWorld(t)
			w.configure(options{noBinding: true})
			admin := w.admin()
			path := "/api/v1/ca-profiles/" + w.caID + "/templates"
			tpl := id(w, admin.must(201, "POST", path, map[string]any{
				"name": "ACME boundary test", "acmeProfile": "default", "keyPolicies": []string{"ecdsa-p256"}, "sanTypes": []string{"dns"},
			}))
			crt := id(w, admin.must(201, "POST", "/api/v1/certificates", map[string]any{
				"name": "Certificate for boundary test", "caProfileId": w.caID, "dnsProfileId": w.dnsID, "templateId": tpl,
				"environment": "lab", "keyPolicy": "ecdsa-p256", "names": []string{"first.example.test"},
			}))
			cert, err := store.GetCertificate(w.ctx, w.app.DB.SQL(), crt)
			backupOK(t, err)
			// Introduce a database fault inside the selected window. Saving a
			// template through the API would append a version and leave this pin intact.
			fault := make(chan error, 1)
			corruptPin := func() {
				_, err := w.app.DB.SQL().ExecContext(w.ctx, `UPDATE certificate_template_versions
					SET policy=json_set(policy,'$.allowedNamePatterns',json('["other.example.test"]')) WHERE id=?`, cert.TemplateVersionID)
				fault <- err
			}
			startCount := w.ca.Requests(tc.watchedPath)
			if tc.step == "" {
				corruptPin()
			} else {
				armed := false
				w.app.Engine.Crash = func(kind, step string, point engine.CrashPoint) bool {
					if armed || kind != "issue" || step != tc.step || point != engine.AfterIntent {
						return false
					}
					armed = true
					startCount = w.ca.Requests(tc.watchedPath)
					if tc.duringDirectoryRequest {
						var once sync.Once
						w.ca.SetDate(func() time.Time {
							once.Do(corruptPin)
							return w.clk.Now()
						})
					} else {
						corruptPin()
					}
					return false
				}
			}
			jobID := admin.must(202, "POST", "/api/v1/certificates/"+crt+"/issue", nil)["jobId"].(string)
			w.drive()
			select {
			case err := <-fault:
				backupOK(t, err)
			default:
				t.Fatal("the injected policy fault did not reach the issuer")
			}
			job, err := w.app.Engine.Job(w.ctx, jobID)
			backupOK(t, err)
			if after := w.ca.Requests(tc.watchedPath); after != startCount || job.CauseCode != "certificate_template_refused" {
				t.Fatalf("refusal at %s: %d %s requests (started at %d), job %s, cause %q: %s",
					tc.name, after, tc.watchedPath, startCount, job.State, job.CauseCode, job.LastError)
			}
		})
	}
}

func TestCertificateTemplateIPChangeAllowsReplacementWithSameExpiry(t *testing.T) {
	w := newWorld(t)
	admin := w.admin()
	caID := id(w, admin.must(201, "POST", issuingCAsPath, map[string]any{
		"name": "Short-lived test root", "environment": "lab", "caValidityDays": 44, "leafValidityDays": 30,
	}))
	g, _, _ := issuingGeneration(w, caID+"-g1")
	w.clk.Set(g.NotAfter.Add(-24 * 24 * time.Hour))
	admin = w.admin()
	w.certID = id(w, admin.must(201, "POST", "/api/v1/certificates", map[string]any{
		"name": "IP leaf clamped to chain expiry", "caProfileId": caID, "keyPolicy": "ecdsa-p256", "renewBeforeDays": 7,
		"sans": []map[string]string{{"type": "ip", "value": "192.0.2.10"}},
	}))
	admin.must(202, "POST", "/api/v1/certificates/"+w.certID+"/issue", nil)
	w.drive()
	issued, err := store.LatestVersion(w.ctx, w.app.DB.SQL(), w.certID)
	backupOK(t, err)
	if !issued.NotAfter.Equal(g.NotAfter) {
		t.Fatal("first leaf did not use the chain's expiry")
	}
	// Model an identity update to isolate the replacement comparison. This
	// path does not depend on exposing identity edits through the inventory API.
	_, err = w.app.DB.SQL().ExecContext(w.ctx, `UPDATE certificates
		SET identity=json_set(identity,'$.sans[0].value','192.0.2.11'), names='["192.0.2.11"]' WHERE id=?`, w.certID)
	backupOK(t, err)
	w.clk.Set(g.NotAfter.Add(-7 * 24 * time.Hour))
	w.drive()
	latest, err := store.LatestVersion(w.ctx, w.app.DB.SQL(), w.certID)
	backupOK(t, err)
	leaf, err := pki.ParseBundle([]byte(latest.LeafPEM))
	backupOK(t, err)
	if latest.ID == issued.ID || !latest.NotAfter.Equal(issued.NotAfter) || leaf.Leaf.VerifyHostname("192.0.2.11") != nil {
		t.Fatalf("renewal should replace the old IP SAN even at the same expiry: %v, %v", latest.ID, leaf.Leaf.IPAddresses)
	}
}

func TestReviewProbeACMETemplateEditedAfterCreate(t *testing.T) {
	w := newWorld(t)
	w.configure(options{noBinding: true})
	admin := w.admin()
	path := "/api/v1/ca-profiles/" + w.caID + "/templates"
	body := map[string]any{"name": "Probe ACME", "acmeProfile": "default", "keyPolicies": []string{"ecdsa-p256"}, "sanTypes": []string{"dns"},
		"allowedNamePatterns": []string{"*.example.test"}}
	tpl := id(w, admin.must(201, "POST", path, body))
	certPath := "/api/v1/certificates/" + id(w, admin.must(201, "POST", "/api/v1/certificates", map[string]any{
		"name": "Probe ACME cert", "caProfileId": w.caID, "dnsProfileId": w.dnsID, "templateId": tpl,
		"environment": "lab", "keyPolicy": "ecdsa-p256", "sans": []map[string]string{{"type": "dns", "value": "first.example.test"}},
	}))
	before := admin.must(200, "GET", certPath, nil)
	body["expectedVersionId"] = before["templateVersionId"]
	body["allowedNamePatterns"] = []string{"other.example.test"}
	after := admin.must(200, "PUT", path+"/"+tpl, body)
	jobID := admin.must(202, "POST", certPath+"/issue", nil)["jobId"].(string)
	w.drive()
	job, err := w.app.Engine.Job(w.ctx, jobID)
	if err != nil || job.State != engine.JobSucceeded || w.ca.Requests(pebbletest.PathNewOrder) != 1 {
		t.Fatalf("ACME issuance did not use the pinned policy: %+v, %v", job, err)
	}
	if before["templateVersionId"] == nil || before["templateVersionId"] == after["versionId"] {
		t.Fatalf("certificate pin %v does not identify a distinct version from %v", before["templateVersionId"], after["versionId"])
	}
}
