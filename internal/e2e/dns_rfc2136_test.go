package e2e_test

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/Rismondo-NET/VERNIMP/internal/dnsprovider/rfc2136"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/rfc2136double"
)

// The RFC 2136 provider, end to end: a certificate for a base name and its
// wildcard, issued by Pebble, with the challenge records written by dynamic
// update, signed with a TSIG key, to an in-process authoritative server.

const rfZone = "rf.example.test"

// rfWorld is a world with an RFC 2136 server for rf.example.test. Its records
// are mirrored into the DNS server Pebble asks, as real DNS would.
type rfWorld struct {
	*world
	d       *rfc2136double.Double
	profile string
	// held stops the mirror: the lab DNS server Pebble asks does not serve what
	// the update server serves yet.
	mu       sync.Mutex
	held     bool
	mirrored map[string][]string
}

func (r *rfWorld) mirror(name string, value string, present bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if present {
		if !slices.Contains(r.mirrored[name], value) {
			r.mirrored[name] = append(r.mirrored[name], value)
		}
	} else {
		r.mirrored[name] = slices.DeleteFunc(r.mirrored[name], func(v string) bool { return v == value })
	}
	r.publishLocked(name)
}

func (r *rfWorld) publishLocked(name string) {
	if r.held {
		return
	}
	r.ca.ClearTXT(name)
	for _, v := range r.mirrored[name] {
		r.ca.SetTXT(name, v)
	}
}

// release lets the lab DNS server serve what the update server has.
func (r *rfWorld) release() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.held = false
	for name := range r.mirrored {
		r.publishLocked(name)
	}
}

func rfc2136Credential(d *rfc2136double.Double, secret string) map[string]any {
	return map[string]any{"server": d.Addr, "key_name": d.KeyName, "algorithm": d.Algorithm, "secret": secret}
}

func rfWorldWith(t *testing.T, secret func(d *rfc2136double.Double) string) *rfWorld {
	t.Helper()
	// Neither provider is lab-only: the environment of its profile is derived from
	// the zones, staging here. The doubles are on loopback, reached through the
	// test seam.
	w := dnsWorldWith(t, worldOptions{loopback: true, stagingZones: []string{"example.test"}})
	// The server judges the signature times by the clock of the system under
	// test, which the tests move.
	d := rfc2136double.Start(t, rfc2136double.Options{Zones: []string{rfZone}, Now: w.clk.Now, ChallengeOnly: true})
	r := &rfWorld{world: w, d: d, mirrored: map[string][]string{}}
	d.OnChange(r.mirror)
	r.profile = id(w, w.admin().must(201, "POST", "/api/v1/dns-profiles", map[string]any{"name": "rfc2136 lab", "provider": rfc2136.ID,
		"zones": []string{rfZone}, "credential": rfc2136Credential(d, secret(d))}))
	w.expect(w.dnsProfile(r.profile), "environment", "staging")
	// The lab DNS server Pebble asks is also named as a server of the zone: a
	// record has to be there too before the CA is asked.
	w.serveZones(rfZone)
	return r
}

// randomSecret is a base64 secret made for the test.
func randomSecret(t *testing.T) string {
	t.Helper()
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return base64.StdEncoding.EncodeToString(b)
}

func rfc2136World(t *testing.T) *rfWorld {
	t.Helper()
	r := rfWorldWith(t, func(d *rfc2136double.Double) string { return d.Secret })
	r.mustCert("rfc2136 cert", []string{rfZone, "*." + rfZone}, r.profile)
	return r
}

// leaks fails the test when text a provider must never reveal is in the logs,
// the API answers or the audit rows.
func (w *world) leaks(secrets ...string) {
	w.t.Helper()
	rows, err := w.app.Audit.Rows(w.ctx, 0, 5000)
	if err != nil {
		w.t.Fatal(err)
	}
	audit, err := json.Marshal(rows)
	if err != nil {
		w.t.Fatal(err)
	}
	if w.answers.String() == "" || len(audit) < 10 {
		w.t.Fatal("nothing to scan")
	}
	for _, s := range secrets {
		if s == "" {
			w.t.Fatal("an empty secret cannot be searched for")
		}
		for place, text := range map[string]string{"logs": w.logs.String(), "API answers": w.answers.String(), "audit rows": string(audit)} {
			if strings.Contains(text, s) {
				w.t.Errorf("a secret is in the %s", place)
			}
		}
	}
}

func TestRFC2136IssuesABaseNameAndItsWildcardAndRemovesOnlyItsOwnValues(t *testing.T) {
	r := rfc2136World(t)
	name := "_acme-challenge." + rfZone + "."
	// Another tool keeps a record at the same name.
	r.d.AddTXT(name, "another-tools-record")
	r.issued()
	if got := r.d.TXT(name); !slices.Equal(got, []string{"another-tools-record"}) {
		t.Errorf("the server serves %v at the end: only the other tool's record may be left", got)
	}
	if adds := r.d.Adds(); len(adds) != 3 {
		t.Errorf("adds %v: the foreign record and one value for each of the base name and the wildcard", adds)
	}
	rows := r.records()
	if len(rows) != 2 || rows[0].State != "removed" || rows[1].State != "removed" || rows[0].Profile != r.profile {
		t.Errorf("records %v", rows)
	}
	if left := r.ca.TXT(name); !slices.Equal(left, []string{"another-tools-record"}) {
		t.Errorf("the lab DNS server serves %v", left)
	}
	// The plan said where the record is waited for.
	if dom := planChecks(r.world); len(dom) != 1 || dom[0]["check"] != "authoritative" || dom[0]["profileId"] != r.profile {
		t.Errorf("plan %v", dom)
	}
	r.leaks(r.d.Secret)
}

func TestRFC2136WaitsForEveryNameServerOfTheZoneBeforeAskingTheCA(t *testing.T) {
	r := rfc2136World(t)
	r.mu.Lock()
	r.held = true // the second name server of the zone does not serve the record yet
	r.mu.Unlock()
	r.admin().must(202, "POST", "/api/v1/certificates/"+r.certID+"/issue", nil)
	if err := r.driveUntil(func() bool { return r.d.Records() == 2 }); err != nil {
		t.Fatal(err)
	}
	for range 6 {
		r.clk.Advance(10 * time.Second)
		if _, err := r.step(); err != nil {
			t.Fatal(err)
		}
	}
	if n := r.ca.Requests("/chalZ/"); n != 0 {
		t.Fatalf("the CA was asked to validate %d times while one name server of the zone did not serve the record", n)
	}
	r.release()
	r.drive()
	if r.versionCount() != 1 {
		t.Fatalf("not issued after the record was served everywhere\n%s", r.jobs())
	}
}

func TestRFC2136ALostAnswerIsReadBackAndNothingIsAddedTwice(t *testing.T) {
	r := rfc2136World(t)
	r.d.SetFaults(rfc2136double.Faults{LoseAnswer: true})
	r.issued()
	if adds := r.d.Adds(); len(adds) != 2 {
		t.Errorf("adds %v", adds)
	}
}

func TestRFC2136BadKeyFailsWithItsCauseAndIsNotCalledAgain(t *testing.T) {
	wrong := randomSecret(t)
	r := rfWorldWith(t, func(*rfc2136double.Double) string { return wrong })
	r.mustCert("bad key", []string{rfZone, "*." + rfZone}, r.profile)
	r.admin().must(202, "POST", "/api/v1/certificates/"+r.certID+"/issue", nil)
	r.drive()
	if r.versionCount() != 0 {
		t.Fatal("a certificate was issued with a key the server does not accept")
	}
	if r.d.Records() != 0 {
		t.Errorf("the server applied %d records signed with a wrong key", r.d.Records())
	}
	r.expect(r.dnsProfile(r.profile), "status", "credential_rejected")
	if !slices.Contains(r.openAlerts(), "credential_rejected") {
		t.Errorf("alerts: %v", r.openAlerts())
	}
	ev := r.expectCause(r.job(r.lastJob())["cause"], "dns_tsig_key_rejected", "error")
	if ev["endpoint"] != r.d.Addr || ev["keyName"] != strings.TrimSuffix(r.d.KeyName, ".") || ev["reason"] != "BADSIG" {
		t.Errorf("evidence %v", ev)
	}
	if s, _ := r.job(r.lastJob())["cause"].(map[string]any)["summary"].(string); !strings.Contains(s, "key name") || !strings.Contains(s, "secret") {
		t.Errorf("the sentence does not say what to check: %q", s)
	}
	queries := r.d.Queries()
	r.admin().must(202, "POST", "/api/v1/jobs/"+r.lastJob()+"/retry", nil)
	r.drive()
	if got := r.d.Queries(); got != queries {
		t.Errorf("%d more questions reached the server after its key was rejected", got-queries)
	}
	// Replacing the credential closes the alert and issuance goes on.
	r.admin().must(204, "PUT", "/api/v1/dns-profiles/"+r.profile+"/credential", map[string]any{"credential": rfc2136Credential(r.d, r.d.Secret)})
	r.admin().must(202, "POST", "/api/v1/jobs/"+r.lastJob()+"/retry", nil)
	r.drive()
	if r.versionCount() != 1 {
		t.Fatalf("no certificate after the key was replaced\n%s", r.jobs())
	}
	r.leaks(r.d.Secret, wrong)
}

func TestRFC2136ProfileTestReportsEachStep(t *testing.T) {
	wrong := randomSecret(t)
	r := rfc2136World(t)
	c := r.admin()
	out := c.must(200, "POST", "/api/v1/dns-profiles/"+r.profile+"/test", map[string]any{})
	r.expect(out, "ok", true)
	r.expect(out, "record", "_acme-challenge."+rfZone)
	var names []string
	for _, s := range objects(out["steps"]) {
		names = append(names, fmt.Sprintf("%v:%v", s["name"], s["ok"]))
	}
	if !slices.Equal(names, []string{"connect:true", "create record:true", "look for record:true", "remove record:true"}) {
		t.Errorf("steps %v", names)
	}
	if r.d.Records() != 0 || len(r.d.Adds()) != 1 {
		t.Errorf("records left %d, adds %v", r.d.Records(), r.d.Adds())
	}
	// A key the server does not accept is reported as a step and marks the profile.
	r.admin().must(204, "PUT", "/api/v1/dns-profiles/"+r.profile+"/credential", map[string]any{"credential": rfc2136Credential(r.d, wrong)})
	out = c.must(200, "POST", "/api/v1/dns-profiles/"+r.profile+"/test", map[string]any{})
	r.expect(out, "ok", false)
	steps := objects(out["steps"])
	if len(steps) < 2 || steps[1]["name"] != "create record" || steps[1]["ok"] != false || !strings.Contains(steps[1]["detail"].(string), "TSIG key") {
		t.Errorf("steps %v", steps)
	}
	r.expect(r.dnsProfile(r.profile), "status", "credential_rejected")
	r.leaks(r.d.Secret, wrong)
}

func TestRFC2136RefusedUpdateFailsWithItsCauseAndLeavesNoPlannedRecord(t *testing.T) {
	r := rfc2136World(t)
	name := "_acme-challenge." + rfZone + "."
	r.d.AddTXT(name, "another-tools-record")
	r.d.SetFaults(rfc2136double.Faults{Rcode: dns.RcodeRefused})
	r.admin().must(202, "POST", "/api/v1/certificates/"+r.certID+"/issue", nil)
	r.drive()
	if err := r.app.Issuer.Sweep(r.ctx); err != nil {
		t.Fatal(err)
	}
	r.expectCause(r.job(r.lastJob())["cause"], "dns_update_refused", "error")
	if r.versionCount() != 0 || r.ca.Requests("/chalZ/") != 0 {
		t.Fatalf("versions %d, validations %d after the server refused the update", r.versionCount(), r.ca.Requests("/chalZ/"))
	}
	if got := r.d.TXT(name); !slices.Equal(got, []string{"another-tools-record"}) {
		t.Errorf("the server serves %v: the other tool's record must be left alone", got)
	}
	// The refused value is known to be absent: its journal entry is closed.
	rows := r.records()
	if len(rows) == 0 {
		t.Fatal("no journal entry for the refused value")
	}
	for _, row := range rows {
		if row.State != "removed" {
			t.Errorf("records %v: a value the server refused is not planned", rows)
		}
	}
	updates := r.d.Updates()
	if err := r.app.Issuer.Sweep(r.ctx); err != nil {
		t.Fatal(err)
	}
	if got := r.d.Updates(); got != updates {
		t.Errorf("a second sweep sent %d more updates for a value known to be absent", got-updates)
	}
}
