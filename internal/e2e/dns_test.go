package e2e_test

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/approval"
	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/dnsprovider/challtestsrv"
	"github.com/Rismondo-NET/VERNIMP/internal/engine"
	"github.com/Rismondo-NET/VERNIMP/internal/lifecycle"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/cloudflaredouble"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

// Validation is resolved per name: each name is answered through the DNS
// profile with the longest matching zone, after a CNAME at its _acme-challenge
// name has been followed.

// dnsWorld is a world with a CA profile and nothing else.
func dnsWorld(t *testing.T) *world { return dnsWorldWith(t, worldOptions{}) }

func dnsWorldWith(t *testing.T, o worldOptions) *world {
	t.Helper()
	o.cloudflare = true
	o.noDev = true
	w := newWorldWith(t, o)
	c := w.admin()
	w.caID = id(w, c.must(201, "POST", "/api/v1/ca-profiles", map[string]any{"name": "lab ca", "directoryUrl": w.ca.DirectoryURL,
		"environment": "lab", "tlsRootsPem": w.ca.TLSRootsPEM, "issuerRootsPem": w.ca.IssuerRootPEM, "allowLoopback": true}))
	return w
}

// labDNS makes a profile for the lab DNS server.
func (w *world) labDNS(name string, zones ...string) string {
	w.t.Helper()
	return id(w, w.admin().must(201, "POST", "/api/v1/dns-profiles", map[string]any{"name": name, "provider": challtestsrv.ID,
		"environment": "lab", "zones": zones, "allowLoopback": true,
		"credential": map[string]any{"management_url": w.ca.ManagementURL, "dns_address": w.ca.DNSAddress}}))
}

// cfDNS makes a profile for the Cloudflare double.
func (w *world) cfDNS(name string, zones ...string) string {
	w.t.Helper()
	for _, z := range zones {
		w.cf.AddZone(z)
	}
	return id(w, w.admin().must(201, "POST", "/api/v1/dns-profiles", map[string]any{"name": name, "provider": "cloudflare",
		"environment": "lab", "zones": zones, "allowLoopback": true, "credential": map[string]any{"api_token": cloudflaredouble.Token}}))
}

// mirror serves the records of the Cloudflare double from the lab DNS server, as
// real DNS would.
func (w *world) mirror() {
	w.cf.OnChange(func(name, value string, present bool) {
		if present {
			w.ca.SetTXT(name, value)
		} else {
			w.ca.ClearTXT(name)
		}
	})
}

// zonesServed names the lab DNS server as the authoritative server of zones.
func (w *world) serveZones(zones ...string) {
	w.t.Helper()
	w.cfg.DNSZoneServers = map[string][]string{}
	for _, z := range zones {
		w.cfg.DNSZoneServers[z] = []string{w.ca.DNSAddress}
	}
	w.restart()
}

// newCert asks for a certificate and returns the status and the body.
func (w *world) newCert(name string, names []string, dns ...string) (int, map[string]any) {
	w.t.Helper()
	return w.admin().do("POST", "/api/v1/certificates", map[string]any{"name": name, "names": names, "caProfileId": w.caID,
		"dnsProfileIds": dns, "keyPolicy": "ecdsa-p256"}, nil)
}

func (w *world) mustCert(name string, names []string, dns ...string) string {
	w.t.Helper()
	status, out := w.newCert(name, names, dns...)
	if status != 201 {
		w.t.Fatalf("certificate %s: %d %v", name, status, out)
	}
	w.certID = id(w, out)
	return w.certID
}

type recordRow struct{ Profile, Name, State string }

func (w *world) records() []recordRow {
	w.t.Helper()
	rows, err := w.app.DB.SQL().QueryContext(w.ctx, `SELECT dns_profile_id,name,state FROM dns_records ORDER BY rowid`)
	if err != nil {
		w.t.Fatal(err)
	}
	defer rows.Close()
	var out []recordRow
	for rows.Next() {
		var r recordRow
		if err := rows.Scan(&r.Profile, &r.Name, &r.State); err != nil {
			w.t.Fatal(err)
		}
		out = append(out, r)
	}
	return out
}

func (w *world) issued() {
	w.t.Helper()
	w.admin().must(202, "POST", "/api/v1/certificates/"+w.certID+"/issue", nil)
	w.drive()
	if w.versionCount() != 1 {
		w.t.Fatalf("no certificate was issued\n%s", w.jobs())
	}
}

func TestEachNameIsAnsweredThroughTheProfileWithTheLongestZone(t *testing.T) {
	w := dnsWorld(t)
	a := w.labDNS("zone a", "a.example.test")
	b := w.labDNS("zone b", "b.example.test")
	sub := w.labDNS("zone sub", "sub.a.example.test")
	cert := w.mustCert("three zones", []string{"x.a.example.test", "y.b.example.test", "z.sub.a.example.test", "*.b.example.test"}, a, b, sub)
	c := w.admin()
	plan := c.must(200, "GET", "/api/v1/certificates/"+cert+"/dns-plan", nil)
	got := map[string]string{}
	for _, d := range objects(plan["domains"]) {
		got[d["domain"].(string)] = d["profileId"].(string)
	}
	// The wildcard *.b.example.test is validated as b.example.test.
	want := map[string]string{"x.a.example.test": a, "y.b.example.test": b, "z.sub.a.example.test": sub, "b.example.test": b}
	for domain, profile := range want {
		if got[domain] != profile {
			t.Errorf("%s is answered by %q, want %q (plan %v)", domain, got[domain], profile, plan["domains"])
		}
	}
	if len(got) != 4 {
		t.Errorf("plan %v", plan["domains"])
	}
	view := c.must(200, "GET", "/api/v1/certificates/"+cert, nil)
	if n := len(objects(view["dnsProfiles"])); n != 3 {
		t.Errorf("the certificate lists %d profiles", n)
	}

	w.issued()
	byName := map[string]string{}
	for _, r := range w.records() {
		byName[r.Name] = r.Profile
		if r.State != "removed" {
			t.Errorf("record %v was not cleaned up", r)
		}
	}
	for name, profile := range map[string]string{"_acme-challenge.x.a.example.test.": a, "_acme-challenge.y.b.example.test.": b, "_acme-challenge.z.sub.a.example.test.": sub} {
		if byName[name] != profile {
			t.Errorf("record %s was written through %q, want %q", name, byName[name], profile)
		}
	}
	for _, name := range []string{"_acme-challenge.x.a.example.test.", "_acme-challenge.y.b.example.test."} {
		if left := w.ca.TXT(name); len(left) != 0 {
			t.Errorf("%s still serves %v", name, left)
		}
	}
}

func TestANameNoProfileCoversIsRefusedWhenTheCertificateIsSaved(t *testing.T) {
	w := dnsWorld(t)
	a := w.labDNS("zone a", "a.example.test")
	b := w.labDNS("zone b", "b.example.test")
	status, out := w.newCert("uncovered", []string{"x.a.example.test", "www.c.example.test"}, a, b)
	msg, _ := out["error"].(string)
	if status != 400 {
		t.Fatalf("status %d %v", status, out)
	}
	for _, part := range []string{"no DNS profile of this certificate covers www.c.example.test", "_acme-challenge.www.c.example.test", "zones offered: a.example.test, b.example.test", "Add a DNS profile"} {
		if !strings.Contains(msg, part) {
			t.Errorf("the message lacks %q: %s", part, msg)
		}
	}
	if n := len(objects(w.admin().must(200, "GET", "/api/v1/certificates", nil)["certificates"])); n != 0 {
		t.Errorf("%d certificates were saved", n)
	}
	// Two profiles claiming one zone cannot decide.
	twin := w.labDNS("zone a again", "a.example.test")
	status, out = w.newCert("ambiguous", []string{"x.a.example.test"}, a, twin)
	msg, _ = out["error"].(string)
	if status != 400 || !strings.Contains(msg, "more than one of the DNS profiles") || !strings.Contains(msg, "zone a") || !strings.Contains(msg, "zone a again") {
		t.Errorf("ambiguous zones: %d %s", status, msg)
	}
	// Neither form of the input may be missing, nor both given.
	c := w.admin()
	if status, _ := c.do("POST", "/api/v1/certificates", map[string]any{"name": "none", "names": []string{"x.a.example.test"}, "caProfileId": w.caID}, nil); status != 400 {
		t.Errorf("no profile: %d", status)
	}
	if status, _ := c.do("POST", "/api/v1/certificates", map[string]any{"name": "both", "names": []string{"x.a.example.test"}, "caProfileId": w.caID,
		"dnsProfileId": a, "dnsProfileIds": []string{a}}, nil); status != 400 {
		t.Errorf("both forms: %d", status)
	}
	// The single-profile form of the first version still works.
	if status, out := c.do("POST", "/api/v1/certificates", map[string]any{"name": "single", "names": []string{"x.a.example.test"}, "caProfileId": w.caID, "dnsProfileId": a}, nil); status != 201 {
		t.Errorf("single form: %d %v", status, out)
	}
}

func TestACNAMEAtTheChallengeNameDelegatesTheValidationToAnotherZone(t *testing.T) {
	w := dnsWorld(t)
	b := w.labDNS("zone b", "b.example.test")
	names := []string{"app.a.example.test"}
	// Without a resolver the CNAME is not followed, and the name is not covered.
	if status, _ := w.newCert("before", names, b); status != 400 {
		t.Fatalf("without a resolver: %d", status)
	}
	w.ca.AddCNAME("_acme-challenge.app.a.example.test", "_acme-challenge.deleg.b.example.test")
	w.cfg.DNSResolvers = []string{w.ca.DNSAddress}
	w.restart()
	cert := w.mustCert("delegated", names, b)
	plan := w.admin().must(200, "GET", "/api/v1/certificates/"+cert+"/dns-plan", nil)
	w.expect(plan, "cnamesChecked", true)
	d := objects(plan["domains"])
	if len(d) != 1 || d[0]["viaCname"] != true || d[0]["record"] != "_acme-challenge.deleg.b.example.test" || d[0]["challenge"] != "_acme-challenge.app.a.example.test" || d[0]["profileId"] != b {
		t.Fatalf("plan %v", plan["domains"])
	}
	w.issued()
	rows := w.records()
	if len(rows) != 1 || rows[0].Name != "_acme-challenge.deleg.b.example.test." || rows[0].Profile != b {
		t.Errorf("records %v", rows)
	}
}

// ---- Cloudflare ----

func cloudflareWorld(t *testing.T) (*world, string) {
	w := dnsWorld(t)
	p := w.cfDNS("cloudflare lab", "cf.example.test")
	w.mirror()
	w.serveZones("cf.example.test")
	w.mustCert("cf cert", []string{"a.cf.example.test"}, p)
	return w, p
}

func TestCloudflareIssuesAndCleansUp(t *testing.T) {
	w, p := cloudflareWorld(t)
	w.issued()
	if w.cf.Records() != 0 {
		t.Errorf("%d records are left in the zone", w.cf.Records())
	}
	if n := w.cf.Calls("POST /zones/"); n != 1 {
		t.Errorf("%d record creations", n)
	}
	rows := w.records()
	if len(rows) != 1 || rows[0].Profile != p || rows[0].State != "removed" {
		t.Errorf("records %v", rows)
	}
	if left := w.ca.TXT("_acme-challenge.a.cf.example.test."); len(left) != 0 {
		t.Errorf("the lab DNS server still serves %v", left)
	}
}

func TestCloudflareRejectedCredentialIsTerminalAndNotCalledAgain(t *testing.T) {
	w, p := cloudflareWorld(t)
	w.cf.SetFaults(cloudflaredouble.Faults{Status: 401})
	w.admin().must(202, "POST", "/api/v1/certificates/"+w.certID+"/issue", nil)
	w.drive()
	if w.versionCount() != 0 {
		t.Fatal("a certificate was issued with a rejected credential")
	}
	profile := w.dnsProfile(p)
	w.expect(profile, "status", "credential_rejected")
	if !slices.Contains(w.openAlerts(), "credential_rejected") {
		t.Errorf("alerts: %v", w.openAlerts())
	}
	calls := w.cf.Calls("")
	// An operator tries again: the endpoint is not called until the credential is replaced.
	w.admin().must(202, "POST", "/api/v1/jobs/"+w.lastJob()+"/retry", nil)
	w.drive()
	if got := w.cf.Calls(""); got != calls {
		t.Errorf("%d calls reached the DNS service after its credential was rejected", got-calls)
	}
	// Replacing the credential closes the alert and issuance goes on.
	w.cf.SetFaults(cloudflaredouble.Faults{})
	w.admin().must(204, "PUT", "/api/v1/dns-profiles/"+p+"/credential", map[string]any{"credential": map[string]any{"api_token": cloudflaredouble.Token}})
	w.admin().must(202, "POST", "/api/v1/jobs/"+w.lastJob()+"/retry", nil)
	w.drive()
	if w.versionCount() != 1 {
		t.Fatalf("no certificate after the credential was replaced\n%s", w.jobs())
	}
}

func TestCloudflareRateLimitIsWaitedOutNotFailed(t *testing.T) {
	w, _ := cloudflareWorld(t)
	w.cf.SetFaults(cloudflaredouble.Faults{Status: 429, RetryAfter: "3600"})
	w.admin().must(202, "POST", "/api/v1/certificates/"+w.certID+"/issue", nil)
	if err := w.driveUntil(func() bool { return w.cf.Calls("") > 0 }); err != nil {
		t.Fatal(err)
	}
	calls := w.cf.Calls("")
	// Time moves by less than the Retry-After: nothing more is sent.
	for range 5 {
		w.clk.Advance(5 * time.Minute)
		if _, err := w.step(); err != nil {
			t.Fatal(err)
		}
	}
	if got := w.cf.Calls(""); got != calls {
		t.Errorf("%d requests were sent inside the Retry-After", got-calls)
	}
	job := w.job(w.lastJob())
	if job["state"] == "failed" || job["state"] == "needs_attention" {
		t.Errorf("the job is %v: %v", job["state"], job["error"])
	}
	w.cf.SetFaults(cloudflaredouble.Faults{})
	w.drive()
	if w.versionCount() != 1 {
		t.Fatalf("not issued after the rate limit passed\n%s", w.jobs())
	}
}

func TestCloudflareLostAnswerToCreateIsReconciledByListing(t *testing.T) {
	w, _ := cloudflareWorld(t)
	creates := 0
	w.cf.OnChange(func(name, value string, present bool) {
		if present {
			creates++
			w.ca.SetTXT(name, value)
		} else {
			w.ca.ClearTXT(name)
		}
	})
	w.cf.SetFaults(cloudflaredouble.Faults{LoseCreateAnswer: true})
	w.issued()
	if creates != 1 {
		t.Errorf("the record was created %d times", creates)
	}
	if w.cf.Records() != 0 {
		t.Errorf("%d records are left", w.cf.Records())
	}
}

func TestCloudflareRecordIsCleanedUpAfterACrash(t *testing.T) {
	w, _ := cloudflareWorld(t)
	creates := 0
	w.cf.OnChange(func(name, value string, present bool) {
		if present {
			creates++
			w.ca.SetTXT(name, value)
		} else {
			w.ca.ClearTXT(name)
		}
	})
	crashed := false
	w.app.Engine.Crash = func(kind, step string, at engine.CrashPoint) bool {
		if kind == "issue" && step == "authorize" && at == engine.BeforeOutcome && !crashed {
			crashed = true
			return true
		}
		return false
	}
	w.admin().must(202, "POST", "/api/v1/certificates/"+w.certID+"/issue", nil)
	if err := w.driveUntil(nil); err == nil {
		t.Fatal("the crash did not happen")
	}
	if w.cf.Records() != 1 {
		t.Fatalf("%d records existed at the crash", w.cf.Records())
	}
	w.restart()
	w.drive()
	if w.versionCount() != 1 {
		t.Fatalf("not issued after the restart\n%s", w.jobs())
	}
	if w.cf.Records() != 0 || creates != 1 {
		t.Errorf("records left %d, created %d", w.cf.Records(), creates)
	}
	for _, r := range w.records() {
		if r.State != "removed" {
			t.Errorf("record %v was not cleaned up", r)
		}
	}
}

func TestOneCertificateAcrossTwoZonesAtTwoProviders(t *testing.T) {
	w := dnsWorld(t)
	cf := w.cfDNS("cloudflare lab", "cf.example.test")
	lab := w.labDNS("lab dns", "lab.example.test")
	w.mirror()
	w.serveZones("cf.example.test")
	w.mustCert("two providers", []string{"a.cf.example.test", "b.lab.example.test"}, cf, lab)
	w.issued()
	byName := map[string]string{}
	for _, r := range w.records() {
		byName[r.Name] = r.Profile
	}
	if byName["_acme-challenge.a.cf.example.test."] != cf || byName["_acme-challenge.b.lab.example.test."] != lab {
		t.Errorf("records %v", byName)
	}
	if w.cf.Calls("POST /zones/") != 1 {
		t.Errorf("Cloudflare was asked to create %d records", w.cf.Calls("POST /zones/"))
	}
	if w.cf.Records() != 0 {
		t.Errorf("%d records left at Cloudflare", w.cf.Records())
	}
}

// The CA is not asked before the record is served by the authoritative server,
// and the wait is bounded.
func TestTheCAIsNotAskedBeforeTheRecordIsServedAndTheWaitIsBounded(t *testing.T) {
	w := dnsWorld(t)
	p := w.cfDNS("cloudflare lab", "cf.example.test")
	// No mirror: the zone serves nothing yet.
	w.serveZones("cf.example.test")
	w.mustCert("slow dns", []string{"a.cf.example.test"}, p)
	w.admin().must(202, "POST", "/api/v1/certificates/"+w.certID+"/issue", nil)
	if err := w.driveUntil(func() bool { return w.cf.Records() == 1 }); err != nil {
		t.Fatal(err)
	}
	for range 20 {
		if _, err := w.step(); err != nil {
			t.Fatal(err)
		}
		w.clk.Advance(10 * time.Second)
	}
	if n := w.ca.Requests("/chalZ/"); n != 0 {
		t.Fatalf("the CA was asked to validate %d times before the record was served", n)
	}
	if n := w.cf.Calls("POST /zones/"); n != 1 {
		t.Errorf("%d creations", n)
	}
	// The record appears at the authoritative server: validation goes on.
	w.mirrorExisting()
	w.mirror()
	w.drive()
	if w.versionCount() != 1 {
		t.Fatalf("not issued once the record was served\n%s", w.jobs())
	}

	// And a record that never appears fails the step, with the reason.
	w2 := dnsWorld(t)
	p2 := w2.cfDNS("cloudflare lab", "cf.example.test")
	w2.serveZones("cf.example.test")
	w2.mustCert("never", []string{"a.cf.example.test"}, p2)
	w2.admin().must(202, "POST", "/api/v1/certificates/"+w2.certID+"/issue", nil)
	var last string
	for range 400 {
		if _, err := w2.step(); err != nil {
			t.Fatal(err)
		}
		w2.clk.Advance(30 * time.Second)
		last = fmt.Sprint(w2.job(w2.lastJob())["error"])
		if strings.Contains(last, "still not served") {
			break
		}
	}
	if !strings.Contains(last, "still not served by the authoritative servers") {
		t.Errorf("the job says %q", last)
	}
	if n := w2.ca.Requests("/chalZ/"); n != 0 {
		t.Errorf("the CA was asked %d times", n)
	}
}

// mirrorExisting serves what the Cloudflare double holds now.
func (w *world) mirrorExisting() {
	w.t.Helper()
	for _, name := range []string{"_acme-challenge.a.cf.example.test"} {
		for _, v := range w.cf.TXT(name) {
			w.ca.SetTXT(name, v)
		}
	}
}

func (w *world) lastJob() string {
	w.t.Helper()
	jobs := objects(w.get("/api/v1/jobs")["jobs"])
	return jobs[0]["id"].(string)
}

func (w *world) job(id string) map[string]any {
	w.t.Helper()
	return w.get("/api/v1/jobs/" + id)
}

func (w *world) dnsProfile(id string) map[string]any {
	w.t.Helper()
	for _, p := range objects(w.get("/api/v1/dns-profiles")["dnsProfiles"]) {
		if p["id"] == id {
			return p
		}
	}
	w.t.Fatalf("no DNS profile %s", id)
	return nil
}

func TestProviderTypesListTheirFieldsAndSecrets(t *testing.T) {
	w := dnsWorldWith(t, worldOptions{productionDNS: true, stagingZones: []string{"example.test"}})
	var cf map[string]any
	for _, p := range objects(w.get("/api/v1/dns-providers")["providers"]) {
		if p["id"] == "cloudflare" {
			cf = p
		}
	}
	if cf == nil {
		t.Fatal("no Cloudflare entry")
	}
	fields := map[string]map[string]any{}
	for _, f := range objects(cf["fields"]) {
		fields[f["name"].(string)] = f
	}
	if fields["api_token"]["secret"] != true || fields["api_token"]["required"] != true || fields["zone_id"]["secret"] != false || fields["zone_id"]["required"] != false || len(fields) != 2 {
		t.Errorf("fields %v", cf["fields"])
	}
	if cf["labOnly"] != false {
		t.Errorf("Cloudflare is not a lab-only provider: %v", cf)
	}
	// A credential that names a field the provider does not have, or lacks a
	// required one, is refused with the fields it has.
	c := w.admin()
	body := func(cred map[string]any) map[string]any {
		return map[string]any{"name": "x", "provider": "cloudflare", "environment": "lab", "zones": []string{"cf.example.test"}, "allowLoopback": false, "credential": cred}
	}
	if status, out := c.do("POST", "/api/v1/dns-profiles", body(map[string]any{"api_token": "t", "email": "a@b"}), nil); status != 400 || !strings.Contains(out["error"].(string), "email") {
		t.Errorf("an unknown field: %d %v", status, out)
	}
	if status, out := c.do("POST", "/api/v1/dns-profiles", body(map[string]any{"zone_id": "z"}), nil); status != 400 || !strings.Contains(out["error"].(string), "api_token") {
		t.Errorf("a missing token: %d %v", status, out)
	}
}

// The operator rotates the credential while the original test is still using
// its provider. Neither success nor a late refusal describes the replacement.
func TestDNSProfileTestDuringCredentialChange(t *testing.T) {
	for _, status := range []int{0, 401} {
		t.Run(fmt.Sprintf("deleteFault%d", status), func(t *testing.T) {
			w := dnsWorld(t)
			p := w.cfDNS("lab", "cf.example.test")
			w.serveZones("cf.example.test")
			admin := w.app.Service.As(lifecycle.Actor{ID: "admin", Role: authz.Admin})
			w.cf.SetFaults(cloudflaredouble.Faults{DeleteStatus: status})
			changed := make(chan error, 1)
			w.cf.OnChange(func(_, _ string, present bool) {
				if present {
					key := vault.SecretString(`{"api_token":"` + cloudflaredouble.Token + `"}`)
					defer key.Zero()
					changed <- admin.SetDNSCredential(w.ctx, p, key)
				}
			})
			c := w.admin()
			path := "/api/v1/dns-profiles/" + p + "/test"
			result := c.must(200, "POST", path, map[string]any{})
			select {
			case err := <-changed:
				if err != nil {
					t.Fatal(err)
				}
			default:
				t.Fatal("test never published its record")
			}
			w.expect(result, "ok", false)
			steps := objects(result["steps"])
			w.expect(steps[len(steps)-1], "name", "check credential")
			w.expect(w.dnsProfile(p), "status", "ok")
			if slices.Contains(w.openAlerts(), "credential_rejected") || w.auditActions()["credential.rejected"] != 0 {
				t.Error("old test rejected a replacement credential")
			}
			want := 0
			if status == 401 {
				want = 1
				if !strings.Contains(fmt.Sprint(steps), "vernimp-dns-test-") {
					t.Error("cleanup failure lost the test record to remove")
				}
			}
			w.cf.SetFaults(cloudflaredouble.Faults{})
			w.cf.OnChange(nil)
			w.expect(c.must(200, "POST", path, map[string]any{}), "ok", true)
			if got := w.cf.Records(); got != want {
				t.Fatalf("records after retest = %d, want %d", got, want)
			}
		})
	}
}

func TestDNSProfileTestRespectsHostPauses(t *testing.T) {
	for _, fault := range []cloudflaredouble.Faults{
		{Status: 429, RetryAfter: "1800"}, {Status: 408, RetryAfter: "1800"}, {Status: 202, RetryAfter: "1800"}, {DeleteStatus: 429},
	} {
		t.Run(fmt.Sprintf("read%d-delete%d", fault.Status, fault.DeleteStatus), func(t *testing.T) {
			w := dnsWorldWith(t, worldOptions{productionDNS: true, loopback: true})
			c := w.admin()
			code, body := w.cfDerived("zone", "cf.example.test")
			if code != 201 {
				t.Fatalf("profile creation: %d", code)
			}
			p := id(w, body)
			w.serveZones("cf.example.test")
			path := "/api/v1/dns-profiles/" + p + "/test"
			w.singleUse(c, "dns_test", [2]string{"dns_profile", p})
			w.cf.SetFaults(fault)
			result := c.must(200, "POST", path, map[string]any{})
			w.expect(result, "ok", false)
			steps := objects(result["steps"])
			if fault.Status != 0 && (w.cf.Calls("") != 1 || w.cf.Records() != 0 || len(steps) != 2) {
				t.Errorf("called provider again or suggested a spurious cleanup after throttle: %v", steps)
			}
			if fault.DeleteStatus == 429 && (w.cf.Records() != 1 || !strings.Contains(fmt.Sprint(steps), "vernimp-dns-test-")) {
				t.Fatal("no recovery instructions for a throttled removal")
			}
			w.expect(result, "cleanupPending", fault.DeleteStatus == 429)
			if !strings.Contains(fmt.Sprint(steps), "UTC") {
				t.Errorf("retry time not shown: %v", steps)
			}
			w.cf.SetFaults(cloudflaredouble.Faults{})
			a := w.singleUse(c, "dns_test", [2]string{"dns_profile", p})
			calls := w.cf.Calls("")
			if fault.Status != 0 {
				w.clk.Advance(29 * time.Minute)
			}
			c.must(409, "POST", path, map[string]any{})
			if w.cf.Calls("") != calls {
				t.Fatal("another call reached a paused provider")
			}
			w.clk.Advance(time.Minute)
			w.expect(c.must(200, "POST", path, map[string]any{}), "ok", true)
			w.expect(w.approvals(c)[a["id"].(string)], "state", "used")
		})
	}
}

func TestDNSProfileTestCleanupBlocksChanges(t *testing.T) {
	w := dnsWorld(t)
	p := w.cfDNS("lab", "cf.example.test")
	w.serveZones("cf.example.test")
	path := "/api/v1/dns-profiles/" + p
	change := map[string]any{"expectedZones": []string{"cf.example.test"}, "zones": []string{"other.test"}}
	remove := map[string]any{"confirmName": "lab"}
	c := w.admin()
	blocked := func() {
		t.Helper()
		for _, out := range []map[string]any{
			c.must(409, "PUT", path+"/zones", change),
			c.must(409, "DELETE", path, remove),
		} {
			if !strings.Contains(out["error"].(string), "Review cleanup") {
				t.Fatalf("no recovery action: %v", out)
			}
		}
	}
	w.cf.SetFaults(cloudflaredouble.Faults{DeleteStatus: 429})
	w.expect(c.must(200, "POST", path+"/test", map[string]any{}), "ok", false)
	name := "_acme-challenge.cf.example.test"
	txt := w.cf.TXT(name)
	if len(txt) != 1 || !strings.HasPrefix(txt[0], "vernimp-dns-test-") {
		t.Fatal("expected one test record after throttled cleanup")
	}
	blocked()
	w.cf.SetFaults(cloudflaredouble.Faults{})
	w.clk.Advance(time.Minute)
	w.expect(c.must(200, "POST", path+"/test", map[string]any{}), "ok", true)
	w.restart()
	c = w.admin()
	blocked()
	pending := w.dnsProfile(p)["testCleanup"].(map[string]any)
	w.expect(pending, "record", name)
	w.expect(pending, "value", txt[0])
	if len(pending) != 2 {
		t.Fatal("unexpected data in cleanup instructions")
	}
	op := w.user("operator")
	for _, row := range objects(op.must(200, "GET", "/api/v1/dns-profiles", nil)["dnsProfiles"]) {
		if row["testCleanup"] != nil {
			t.Fatal("non-admin saw cleanup details")
		}
	}
	ack := path + "/test-cleanup"
	body := map[string]any{"record": name, "value": txt[0], "confirmedAbsent": true}
	op.must(403, "POST", ack, body)
	checked := store.DNSTestCleanup{Record: name, Value: txt[0]}
	stale := w.app.Service.As(lifecycle.Actor{ID: w.userID("operator-user"), Role: authz.Admin})
	if err := stale.AcknowledgeDNSTestCleanup(w.ctx, p, checked, true); !errors.Is(err, authz.ErrRole) {
		t.Fatal("trusted stale admin role")
	}
	admin := w.app.Service.As(lifecycle.Actor{ID: w.userID("admin"), Role: authz.Admin})
	if err := admin.AcknowledgeDNSTestCleanup(approval.WithMCPToken(w.ctx, "test", "admin"), p, checked, true); !errors.Is(err, authz.ErrRole) {
		t.Fatal("accepted an MCP acknowledgement")
	}
	c.must(400, "POST", ack, pending)
	c.must(409, "POST", ack, map[string]any{"record": name, "value": "another", "confirmedAbsent": true})
	c.must(409, "POST", ack, map[string]any{"record": "another", "value": txt[0], "confirmedAbsent": true})
	// Simulate the operator removing exactly that value on the fixture.
	profile, err := store.GetDNSProfile(w.ctx, w.app.DB.SQL(), p)
	if err != nil {
		t.Fatal(err)
	}
	provider, err := w.app.Issuer.Provider(w.ctx, profile)
	if err != nil {
		t.Fatal(err)
	}
	if err := provider.CleanUp(w.ctx, name+".", txt[0]); err != nil || w.cf.Records() != 0 {
		t.Fatalf("fixture cleanup: %v", err)
	}
	calls := w.cf.Calls("")
	w.exec(`CREATE TRIGGER reject_cleanup_audit BEFORE INSERT ON audit_log WHEN NEW.action='dns_profile.test.cleanup_acknowledged'
		BEGIN SELECT RAISE(ABORT,'audit storage unavailable'); END`)
	c.must(500, "POST", ack, body)
	w.exec("DROP TRIGGER reject_cleanup_audit")
	blocked()
	c.must(204, "POST", ack, body)
	c.must(409, "POST", ack, body)
	if w.dnsProfile(p)["testCleanup"] != nil || w.auditActions()["dns_profile.test.cleanup_acknowledged"] != 1 {
		t.Fatal("expected one recorded acknowledgement")
	}
	c.must(204, "PUT", path+"/zones", change)
	c.must(204, "DELETE", path, remove)
	if w.cf.Calls("") != calls {
		t.Fatal("acknowledgement or profile changes contacted the provider")
	}
	if chain, err := w.app.Audit.Verify(w.ctx); err != nil || !chain.OK {
		t.Fatalf("audit chain broken after cleanup acknowledgement: %v", err)
	}
}

func TestDNSProfileTestUnknownAndDeferredCleanup(t *testing.T) {
	exerciseDNSCleanup(t)
}

func exerciseDNSCleanup(t *testing.T) *world {
	w := dnsWorld(t)
	p := w.cfDNS("lab", "cf.example.test")
	w.serveZones("cf.example.test")
	c := w.admin()
	path := "/api/v1/dns-profiles/" + p
	w.cf.SetFaults(cloudflaredouble.Faults{LoseDeleteAnswer: true})
	w.expect(c.must(200, "POST", path+"/test", map[string]any{}), "cleanupPending", true)
	first := w.dnsProfile(p)["testCleanup"].(map[string]any)
	w.cf.SetFaults(cloudflaredouble.Faults{CreateStatus: 202, RetryAfter: "300"})
	result := c.must(200, "POST", path+"/test", map[string]any{})
	w.expect(result, "cleanupPending", true)
	if !strings.Contains(fmt.Sprint(result["steps"]), "Cleanup deferred") || w.cf.Records() != 0 {
		t.Fatal("expected a deferred cleanup and no remaining test records")
	}
	w.clk.Advance(5 * time.Minute)
	first["confirmedAbsent"] = true
	c.must(204, "POST", path+"/test-cleanup", first)
	c.must(409, "POST", path+"/test-cleanup", first)
	c.must(409, "DELETE", path, map[string]any{"confirmName": "lab"})
	second := w.dnsProfile(p)["testCleanup"].(map[string]any)
	if second["value"] == first["value"] || !strings.Contains(fmt.Sprint(result["steps"]), second["value"].(string)) {
		t.Fatal("one review cleared the wrong test")
	}
	second["confirmedAbsent"] = true
	c.must(204, "POST", path+"/test-cleanup", second)
	c.must(204, "DELETE", path, map[string]any{"confirmName": "lab"})
	return w
}

func TestDNSProfileTestLegacyAndUnfinished(t *testing.T) {
	w := dnsWorld(t)
	p := w.cfDNS("lab", "cf.example.test")
	path := "/api/v1/dns-profiles/" + p
	c := w.admin()
	const name = "_acme-challenge.cf.example.test"
	event := func(action, outcome, value string) {
		t.Helper()
		detail := map[string]any{"zone": "cf.example.test"}
		if value != "" {
			detail["record"], detail["value"] = name, value
		}
		if err := w.app.Audit.Append(w.ctx, audit.Event{Actor: "system", Action: "dns_profile.test." + action,
			ObjectType: "dns_profile", ObjectID: p, Outcome: outcome, Detail: detail}); err != nil {
			t.Fatal(err)
		}
	}
	event("started", "ok", "vernimp-dns-test-safe")
	event("finished", "ok", "")
	event("started", "ok", "vernimp-dns-test-one")
	event("started", "ok", "vernimp-dns-test-two")
	event("finished", "ok", "")
	event("finished", "failed", "")
	for _, v := range []string{"vernimp-dns-test-one", "vernimp-dns-test-two"} {
		c.must(409, "DELETE", path, map[string]any{"confirmName": "lab"})
		c.must(204, "POST", path+"/test-cleanup", map[string]any{"record": name, "value": v, "confirmedAbsent": true})
	}
	event("started", "ok", "vernimp-dns-test-live")
	c.must(409, "POST", path+"/test-cleanup", map[string]any{"record": name, "value": "vernimp-dns-test-live", "confirmedAbsent": true})
	c.must(409, "DELETE", path, map[string]any{"confirmName": "lab"})
	event("finished", "ok", "")
	c.must(204, "DELETE", path, map[string]any{"confirmName": "lab"})
}

func TestDNSProfileTestMissingFinishStaysBlocked(t *testing.T) {
	w := dnsWorld(t)
	p := w.cfDNS("lab", "cf.example.test")
	w.serveZones("cf.example.test")
	c := w.admin()
	path := "/api/v1/dns-profiles/" + p
	w.exec(`CREATE TRIGGER reject_test_finish BEFORE INSERT ON audit_log WHEN NEW.action='dns_profile.test.finished'
		BEGIN SELECT RAISE(ABORT,'audit storage unavailable'); END`)
	w.expect(c.must(200, "POST", path+"/test", map[string]any{}), "ok", false)
	w.exec("DROP TRIGGER reject_test_finish")
	w.expect(c.must(200, "POST", path+"/test", map[string]any{}), "ok", true)
	var value string
	if err := w.app.DB.SQL().QueryRowContext(w.ctx, `SELECT json_extract(detail,'$.value') FROM audit_log
		WHERE action='dns_profile.test.started' AND object_id=? ORDER BY seq LIMIT 1`, p).Scan(&value); err != nil {
		t.Fatal(err)
	}
	c.must(409, "POST", path+"/test-cleanup", map[string]any{"record": "_acme-challenge.cf.example.test", "value": value, "confirmedAbsent": true})
	c.must(409, "DELETE", path, map[string]any{"confirmName": "lab"})
	c.must(409, "PUT", path+"/zones", map[string]any{"expectedZones": []string{"cf.example.test"}, "zones": []string{"other.test"}})
}

func TestADNSProfileCanBeTestedWithoutIssuing(t *testing.T) {
	w := dnsWorld(t)
	p := w.cfDNS("cloudflare lab", "cf.example.test")
	w.mirror()
	w.serveZones("cf.example.test")
	c := w.admin()
	out := c.must(200, "POST", "/api/v1/dns-profiles/"+p+"/test", map[string]any{})
	w.expect(out, "ok", true)
	w.expect(out, "record", "_acme-challenge.cf.example.test")
	var names []string
	for _, s := range objects(out["steps"]) {
		names = append(names, fmt.Sprintf("%v:%v", s["name"], s["ok"]))
	}
	if !slices.Equal(names, []string{"connect:true", "create record:true", "look for record:true", "remove record:true"}) {
		t.Errorf("steps %v", names)
	}
	if w.cf.Records() != 0 {
		t.Errorf("%d records are left", w.cf.Records())
	}
	if w.cf.Calls("POST /zones/") != 1 {
		t.Errorf("creations %d", w.cf.Calls("POST /zones/"))
	}
	// Only a zone of the profile, and only an administrator.
	if status, _ := c.do("POST", "/api/v1/dns-profiles/"+p+"/test", map[string]any{"zone": "other.example.test"}, nil); status != 400 {
		t.Errorf("a zone outside the profile: %d", status)
	}
	if status, _ := w.user("operator").do("POST", "/api/v1/dns-profiles/"+p+"/test", map[string]any{}, nil); status != 403 {
		t.Errorf("an operator tested a profile: %d", status)
	}
	// A rejected token is reported, and marks the profile.
	w.cf.SetFaults(cloudflaredouble.Faults{Status: 401})
	out = c.must(200, "POST", "/api/v1/dns-profiles/"+p+"/test", map[string]any{})
	w.expect(out, "ok", false)
	w.expect(w.dnsProfile(p), "status", "credential_rejected")
	calls := w.cf.Calls("")
	if status, _ := c.do("POST", "/api/v1/dns-profiles/"+p+"/test", map[string]any{}, nil); status != 409 {
		t.Errorf("testing a profile whose credential was rejected: %d", status)
	}
	if w.cf.Calls("") != calls {
		t.Error("the endpoint was called again")
	}
	for _, action := range []string{"dns_profile.test.started", "dns_profile.test.finished"} {
		if w.auditActions()[action] == 0 {
			t.Errorf("no %s row", action)
		}
	}
}

// On a production profile the test is a production action: refused without an
// approval, before anything is sent.
func TestTestingAProductionDNSProfileNeedsASingleUseApproval(t *testing.T) {
	w := dnsWorld(t)
	p := w.cfDNS("cloudflare lab", "cf.example.test")
	// The label is changed in the database: a production profile cannot reach the
	// lab double, and the point is that nothing is sent without the approval.
	if _, err := w.app.DB.SQL().ExecContext(w.ctx, `UPDATE dns_profiles SET environment='production' WHERE id=?`, p); err != nil {
		t.Fatal(err)
	}
	c := w.admin()
	path := "/api/v1/dns-profiles/" + p + "/test"
	status, out := c.do("POST", path, map[string]any{}, nil)
	if status != 403 || !strings.Contains(out["error"].(string), "approval") || w.cf.Calls("") != 0 {
		t.Fatalf("without an approval: %d %v (%d calls)", status, out, w.cf.Calls(""))
	}
	a := w.singleUse(c, "dns_test", [2]string{"dns_profile", p})
	out = c.must(200, "POST", path, map[string]any{})
	// The guard refuses the loopback address of a production profile: the
	// approval was spent, and the report says what failed.
	w.expect(out, "ok", false)
	w.expect(w.approvals(c)[a["id"].(string)], "state", "used")
	if status, _ := c.do("POST", path, map[string]any{}, nil); status != 403 {
		t.Errorf("the approval was used twice: %d", status)
	}
}
