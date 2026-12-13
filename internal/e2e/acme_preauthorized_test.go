package e2e_test

import (
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/engine"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/pebbletest"
)

func preauthorizedCertificate(w *world, names ...string) string {
	w.t.Helper()
	return id(w, w.admin().must(201, "POST", "/api/v1/certificates", map[string]any{
		"name": "Previously validated", "names": names, "caProfileId": w.caID, "keyPolicy": "ecdsa-p256", "acmePreauthorizedOnly": true,
	}))
}

// Seed real ACME authorizations on the same account, then remove access to
// DNS from the new definition. Pebble still validates the first order.
func TestACMEPreauthorizedOnlyIssuesAndRenews(t *testing.T) {
	w := newWorldWith(t, worldOptions{reuseAuthorizations: true})
	w.configure(options{noBinding: true})
	w.issue()
	w.drive()
	if w.versionCount() != 1 || w.ca.Requests("/chalZ/") != 2 {
		t.Fatal("missing initial DNS validations")
	}
	w.admin().must(204, "PUT", "/api/v1/certificates/"+w.certID+"/paused", map[string]bool{"paused": true})
	writes := len(w.ca.TXTLog())
	before := len(w.records())
	w.certID = preauthorizedCertificate(w, "*.lab.example.test", "lab.example.test")
	w.restart()
	view := w.get("/api/v1/certificates/" + w.certID)
	w.expect(view, "acmePreauthorizedOnly", true)
	if len(objects(view["dnsProfiles"])) != 0 {
		t.Fatal("unexpected DNS profile")
	}
	plan := w.get("/api/v1/certificates/" + w.certID + "/dns-plan")
	w.expect(plan, "acmePreauthorizedOnly", true)
	w.expect(plan, "cnamesChecked", false)
	if len(objects(plan["domains"])) != 0 {
		t.Fatal("unexpected DNS assignments")
	}
	w.issue()
	w.drive()
	if w.versionCount() != 2 {
		t.Fatalf("no certificate from existing authorizations: %s", w.jobs())
	}
	due, _ := renewalAt(w)
	w.restart()
	w.clk.Set(due.Add(-time.Millisecond))
	scheduleRenewal(w)
	if len(w.jobsOfKind("issue")) != 2 {
		t.Fatal("unexpected early renewal")
	}
	w.clk.Set(due)
	scheduleRenewal(w)
	w.drive()
	if w.versionCount() != 3 || w.ca.Requests(pebbletest.PathFinalize) != 3 {
		t.Fatalf("no renewal: %s", w.jobs())
	}
	if w.ca.Requests("/chalZ/") != 2 || len(w.records()) != before || len(w.ca.TXTLog()) != writes {
		t.Fatal("reused authorization triggered DNS or challenge validation")
	}
}

func TestACMEPreauthorizedOnlyNeedsValidation(t *testing.T) {
	w := newWorld(t)
	w.configure(options{noBinding: true})
	w.certID = preauthorizedCertificate(w, "other.lab.example.test")
	w.issue()
	w.drive()
	job := w.newestJob()
	if job.State != engine.JobFailed {
		t.Fatalf("state %s", job.State)
	}
	w.jobCauseOf(job.ID, "ca_authorization_required")
	if w.ca.Requests("/chalZ/") != 0 || len(w.ca.TXTLog()) != 0 || len(w.records()) != 0 || w.ca.Requests(pebbletest.PathFinalize) != 0 || w.versionCount() != 0 {
		t.Fatal("new challenge was attempted or a certificate was issued")
	}
}

// A separate DNS-enabled definition proves the same names on the same account.
// The stopped job must recover without inheriting that definition's DNS access.
func TestACMEPreauthorizedOnlyRetryAfterValidation(t *testing.T) {
	w := newWorldWith(t, worldOptions{reuseAuthorizations: true})
	w.configure(options{noBinding: true})
	seed := w.certID
	w.certID = preauthorizedCertificate(w, "*.lab.example.test", "lab.example.test")
	w.issue()
	w.drive()
	stopped := w.newestJob()
	w.jobCauseOf(stopped.ID, "ca_authorization_required")
	if w.ca.Requests("/chalZ/") != 0 || len(w.records()) != 0 {
		t.Fatal("the stopped order attempted validation")
	}

	w.certID = seed
	w.issue()
	w.drive()
	if w.versionCount() != 1 || w.ca.Requests("/chalZ/") != 2 {
		t.Fatal("missing external proof")
	}
	writes, accounts, records := len(w.ca.TXTLog()), w.ca.Requests(pebbletest.PathAccount), len(w.records())
	w.restart()
	w.retry(stopped.ID)
	if jobState(w, stopped.ID).State != engine.JobSucceeded || w.versionCount() != 2 {
		t.Fatalf("order did not recover after validation: %v", jobState(w, stopped.ID))
	}
	if w.ca.Requests("/chalZ/") != 2 || len(w.ca.TXTLog()) != writes || w.ca.Requests(pebbletest.PathAccount) != accounts || len(w.records()) != records {
		t.Fatal("retry validated names or changed accounts")
	}
}

func TestACMEPreauthorizedOnlyIsExplicit(t *testing.T) {
	w := newWorld(t)
	w.configure(options{noBinding: true})
	c := w.admin()
	path := "/api/v1/certificates"
	body := map[string]any{"name": "Explicit only", "names": []string{"lab.example.test"}, "caProfileId": w.caID}
	c.must(400, "POST", path, body)
	body["acmePreauthorizedOnly"] = false
	c.must(400, "POST", path, body)
	body["acmePreauthorizedOnly"] = true
	for _, profile := range []string{"dnsProfileIds", "dnsProfileId"} {
		if profile == "dnsProfileIds" {
			body[profile] = []string{w.dnsID}
		} else {
			body[profile] = w.dnsID
		}
		c.must(400, "POST", path, body)
		delete(body, profile)
	}
	draft := map[string]any{"names": body["names"], "acmePreauthorizedOnly": true}
	c.must(400, "POST", "/api/v1/dns-plan", draft)
	draft["caProfileId"] = w.caID
	preview := c.must(200, "POST", "/api/v1/dns-plan", draft)
	w.expect(preview, "acmePreauthorizedOnly", true)
	draft["dnsProfileIds"] = []string{w.dnsID}
	c.must(400, "POST", "/api/v1/dns-plan", draft)
	local := id(w, c.must(201, "POST", issuingCAsPath, map[string]any{"name": "Local root", "environment": "lab"}))
	body["caProfileId"] = local
	c.must(400, "POST", path, body)
	c.must(400, "POST", "/api/v1/dns-plan", map[string]any{"names": body["names"], "caProfileId": local, "acmePreauthorizedOnly": true})
}

func TestACMEPreauthorizedOnlyNeedsAdministratorAndProductionApproval(t *testing.T) {
	w := newWorld(t)
	w.configure(options{noBinding: true})
	c := w.admin()
	manager := w.user("scoped")
	teamID := id(w, c.must(201, "POST", "/api/v1/teams", map[string]any{
		"name": "Engineering", "allowedNamePatterns": []string{"*.lab.example.test"},
		"memberSources": []map[string]any{{"source": "local", "principal": w.userID("scoped-user"), "access": "manage"}},
		"caProfileIds":  []string{w.caID}, "dnsProfileIds": []string{w.dnsID},
	}))
	body := map[string]any{"name": "Existing proof", "names": []string{"svc.lab.example.test"},
		"caProfileId": w.caID, "acmePreauthorizedOnly": true, "ownerTeamId": teamID}
	manager.must(403, "POST", "/api/v1/certificates", body)
	delete(body, "ownerTeamId")
	body["environment"] = "production"
	cert := id(w, c.must(201, "POST", "/api/v1/certificates", body))
	path := "/api/v1/certificates/" + cert + "/issue"
	w.refusedFor(c, "POST", path, nil, "single-use")
	need := c.must(200, "POST", "/api/v1/approvals/preview", map[string]any{"action": "issue", "certificateId": cert})
	w.expect(need, "production", true)
	w.expect(need, "required", "single_use")
	w.expect(need, "covered", false)
	w.singleUse(c, "issue", [2]string{"certificate", cert})
	c.must(202, "POST", path, nil)
}
