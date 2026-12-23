package e2e_test

import (
	"strings"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

func (w *world) retirement(c *client, path, need string) map[string]any {
	w.t.Helper()
	out := c.must(200, "GET", path+"/retirement", nil)
	if out["ready"] != (need == "") || (need != "" && out["need"] != need) {
		w.t.Fatalf("%s: want %q, got %v", path, need, out)
	}
	return out
}

func (w *world) retiredNames(c *client, path string) string {
	w.t.Helper()
	var names []string
	for _, p := range objects(c.must(200, "GET", path, nil)["retired"]) {
		names = append(names, p["name"].(string))
	}
	return strings.Join(names, ",")
}

// A CA and a DNS profile are retired once nothing needs them: the credentials
// go, the history stays, and nothing new can use them.
func TestProfilesAreRetired(t *testing.T) {
	w := dnsWorld(t)
	c := w.admin()
	dns := w.labDNS("old dns", "example.test")
	cert := w.mustCert("web", []string{"web.example.test"}, dns)
	w.issued()
	caPath, dnsPath := "/api/v1/ca-profiles/"+w.caID, "/api/v1/dns-profiles/"+dns
	caName, dnsName := map[string]any{"confirmName": "lab ca"}, map[string]any{"confirmName": "old dns"}
	secrets := func(id string) int { return w.count(`SELECT count(*) FROM secrets WHERE object_id=?`, id) }

	for _, path := range []string{caPath, dnsPath} {
		out := w.retirement(c, path, "certificates")
		if certs := objects(out["certificates"]); len(certs) != 1 || certs[0]["id"] != cert || !strings.Contains(out["reason"].(string), "web") {
			t.Fatalf("the certificate is not named: %v", out)
		}
		for _, role := range []string{"viewer", "operator", "scoped"} {
			w.user(role).must(403, "GET", path+"/retirement", nil)
		}
	}
	c.must(409, "POST", caPath+"/retire", caName)
	c.must(409, "POST", dnsPath+"/retire", dnsName)
	for _, list := range []string{"/api/v1/ca-profiles", "/api/v1/dns-profiles"} {
		for _, p := range objects(c.must(200, "GET", list, nil)[map[bool]string{true: "caProfiles", false: "dnsProfiles"}[strings.Contains(list, "ca-")]]) {
			w.expect(p, "hasHistory", true)
		}
	}

	w.archive(c, 204)
	w.retirement(c, dnsPath, "")
	c.must(409, "POST", dnsPath+"/retire", map[string]any{"confirmName": "Old dns"})

	// A record that an order left can only be removed with this credential.
	w.exec(`UPDATE dns_records SET state='created' WHERE dns_profile_id=?`, dns)
	if left := w.retirement(c, dnsPath, "dns_record"); left["jobId"] == nil || !strings.Contains(left["reason"].(string), "_acme-challenge.web.example.test") {
		t.Fatalf("the record is not named: %v", left)
	}
	c.must(409, "POST", dnsPath+"/retire", dnsName)
	w.exec(`UPDATE dns_records SET state='removed'`)

	w.exec(`CREATE TRIGGER no_audit BEFORE INSERT ON audit_log WHEN NEW.action LIKE '%_profile.retired' BEGIN SELECT RAISE(ABORT,'audit storage unavailable'); END`)
	c.must(500, "POST", dnsPath+"/retire", dnsName)
	if secrets(dns) == 0 {
		t.Fatal("a failed audit lost the credential")
	}
	w.exec(`DROP TRIGGER no_audit`)
	c.must(204, "POST", dnsPath+"/retire", dnsName)
	if secrets(dns) != 0 || w.retiredNames(c, "/api/v1/dns-profiles") != "old dns" || len(objects(c.must(200, "GET", "/api/v1/dns-profiles", nil)["dnsProfiles"])) != 0 {
		t.Fatal("the DNS profile is still offered or kept its credential")
	}

	// The account is still needed to revoke a valid certificate.
	held := w.retirement(c, caPath, "revocation")
	if certs := objects(held["certificates"]); len(certs) != 1 || certs[0]["validUntil"] == nil {
		t.Fatalf("the valid certificate is not named: %v", held)
	}
	c.must(409, "POST", caPath+"/retire", caName)
	path, body := acmeRevokeRequest(w)
	c.must(200, "POST", path, body)
	if err := w.app.Audit.RaiseAlert(w.ctx, w.app.DB.SQL(), "ca_profile", w.caID, store.StatusCredentialRejected, "refused"); err != nil {
		t.Fatal(err)
	}
	w.retirement(c, caPath, "")
	c.must(204, "POST", caPath+"/retire", caName)
	if secrets(w.caID) != 0 || w.retiredNames(c, "/api/v1/ca-profiles") != "lab ca" || w.count(`SELECT count(*) FROM alerts WHERE state='open' AND object_type='ca_profile'`) != 0 {
		t.Fatalf("the CA kept its account or an alert: %v", w.openAlerts())
	}
	if n := w.count(`SELECT count(*) FROM audit_log WHERE action IN ('ca_profile.retired','dns_profile.retired')`); n != 2 {
		t.Fatalf("%d retirements in History", n)
	}

	// Nothing brings them back into use.
	refused := func(method, path string, body any) {
		t.Helper()
		if out := c.must(409, method, path, body); !strings.Contains(out["error"].(string), "retired") {
			t.Fatalf("%s %s: %v", method, path, out)
		}
	}
	refused("GET", caPath+"/retirement", nil)
	refused("POST", caPath+"/retire", caName)
	refused("POST", caPath+"/reset", nil)
	refused("POST", caPath+"/test", nil)
	refused("PUT", caPath+"/eab", map[string]any{"eabKid": "kid", "eabHmacKey": strings.Repeat("A", 32)})
	refused("POST", caPath+"/templates", map[string]any{"name": "web", "keyPolicies": []string{"ecdsa-p256"}})
	refused("POST", dnsPath+"/test", map[string]any{})
	refused("PUT", dnsPath+"/zones", map[string]any{"expectedZones": []string{"example.test"}, "zones": []string{"new.test"}})
	refused("PUT", dnsPath+"/credential", map[string]any{"credential": map[string]any{"management_url": w.ca.ManagementURL, "dns_address": w.ca.DNSAddress}})
	refused("PUT", "/api/v1/certificates/"+cert+"/archived", map[string]any{"archived": false, "confirmName": "web"})
	if status, out := w.newCert("new", []string{"new.example.test"}, w.labDNS("next dns", "example.test")); status != 409 || !strings.Contains(out["error"].(string), "lab ca was retired") {
		t.Fatalf("a retired CA was accepted: %d %v", status, out)
	}

	// The history still opens.
	w.expect(c.must(200, "GET", "/api/v1/certificates/"+cert, nil), "caProfile", "lab ca")
	w.drive()
	w.requireSound()
}

// A certificate that expired needs no revocation, and neither does a lost
// account key hold its profile: it could not revoke anything.
func TestCAProfileIsRetiredWithoutUsableAccount(t *testing.T) {
	for _, tc := range []struct {
		name string
		then func(*world)
	}{
		{"expired", func(w *world) { w.exec(`UPDATE versions SET not_after_ms=?`, store.Ms(w.clk.Now())-1) }},
		{"unreadable key", func(w *world) {
			w.exec(`UPDATE secrets SET ciphertext=zeroblob(64) WHERE object_id=? AND purpose='acme-account-key'`, w.caID)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := dnsWorld(t)
			c := w.admin()
			w.mustCert("web", []string{"web.example.test"}, w.labDNS("dns", "example.test"))
			w.issued()
			w.archive(c, 204)
			path := "/api/v1/ca-profiles/" + w.caID
			w.retirement(c, path, "revocation")
			tc.then(w)
			w.retirement(c, path, "")
			c.must(204, "POST", path+"/retire", map[string]any{"confirmName": "lab ca"})
			w.requireSound()
		})
	}
}

// What holds a profile besides certificates is named with its place.
func TestProfileRetirementNamesWhatHoldsIt(t *testing.T) {
	w := dnsWorld(t)
	c := w.admin()
	dns := w.labDNS("dns", "example.test")
	caPath, dnsPath := "/api/v1/ca-profiles/"+w.caID, "/api/v1/dns-profiles/"+dns
	w.exec("INSERT INTO teams(id,name) VALUES ('team','Web shop')")
	w.exec("INSERT INTO team_dns_profiles VALUES ('team',?)", dns)
	w.exec("INSERT INTO team_ca_profiles VALUES ('team',?)", w.caID)
	for _, path := range []string{caPath, dnsPath} {
		if out := w.retirement(c, path, "team"); !strings.Contains(out["reason"].(string), "Web shop") {
			t.Fatalf("the team is not named: %v", out)
		}
	}
	w.exec("DELETE FROM teams")
	w.exec(`INSERT INTO jobs(id,kind,idempotency_key,subject_type,subject_id,state,next_run_ms,created_ms,updated_ms) VALUES('job_open','issue','open','certificate',?,'needs_attention',1,1,1)`, w.caID)
	w.expect(w.retirement(c, caPath, "work"), "jobId", "job_open")
	w.exec(`DELETE FROM jobs WHERE id='job_open'`)
	w.exec(`INSERT INTO ca_profiles(id,name,directory_url,environment,created_ms) VALUES('next','Next CA','','lab',0)`)
	w.exec(`INSERT INTO ca_reissues(id,ca_profile_id,target_ca_profile_id,key_policy,state,actor,created_ms) VALUES('rei','next',?,'','paused','usr',1)`, w.caID)
	if out := w.retirement(c, caPath, "reissue"); !strings.Contains(out["reason"].(string), "Next CA") {
		t.Fatalf("the other CA is not named: %v", out)
	}
	for _, source := range []string{store.CASourceManual, store.CASourceVernimp} {
		w.exec(`INSERT INTO ca_profiles(id,name,directory_url,environment,created_ms,source) VALUES(?1,?1,'','lab',0,?1)`, source)
		c.must(409, "GET", "/api/v1/ca-profiles/"+source+"/retirement", nil)
	}
	c.must(404, "GET", "/api/v1/ca-profiles/none/retirement", nil)
}

// A retired AD CS profile no longer holds the agents it issued through.
func TestRetiredADCSProfileReleasesItsAgents(t *testing.T) {
	w, _, _, _, settings, _ := newADCSWorld(t)
	c := w.admin()
	p := id(w, c.must(201, "POST", adcsPath, settings))
	if w.count(`SELECT count(*) FROM adcs_profile_agents WHERE ca_profile_id=?`, p) == 0 {
		t.Fatal("fixture: no agent")
	}
	c.must(204, "POST", "/api/v1/ca-profiles/"+p+"/retire", map[string]any{"confirmName": settings["name"]})
	if w.count(`SELECT count(*) FROM adcs_profile_agents WHERE ca_profile_id=?`, p) != 0 {
		t.Fatal("the retired profile still holds an agent")
	}
	if out := c.must(409, "POST", adcsPath, settings); !strings.Contains(out["error"].(string), "a retired profile is called "+settings["name"].(string)) {
		t.Fatalf("the name is held by the retired profile: %v", out)
	}
	if out := c.must(409, "PUT", "/api/v1/ca-profiles/"+p+"/adcs", settings); !strings.Contains(out["error"].(string), "retired") {
		t.Fatalf("edited: %v", out)
	}
	w.requireSound()
}
