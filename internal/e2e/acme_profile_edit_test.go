package e2e_test

import (
	"maps"
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/approval"
	"github.com/Rismondo-NET/VERNIMP/internal/backup"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/pebbletest"
)

func (w *world) acmeEditBody(id string) map[string]any {
	w.t.Helper()
	p := w.caProfile(id)
	v := p["acmeEdit"].(map[string]any)
	return map[string]any{"revision": v["revision"], "directoryUrl": p["directoryUrl"], "contactEmail": p["contactEmail"],
		"tlsRootsPem": v["tlsRootsPem"], "issuerRootsPem": v["issuerRootsPem"], "allowLoopback": p["allowLoopback"]}
}

func TestACMEProfileCorrectionAndReadOnlyCheck(t *testing.T) {
	w := newWorld(t)
	c := w.configureCA(options{})
	path := "/api/v1/ca-profiles/" + w.caID
	body := w.acmeEditBody(w.caID)
	for _, p := range objects(w.user("viewer").must(200, "GET", "/api/v1/ca-profiles", nil)["caProfiles"]) {
		if p["acmeEdit"] != nil {
			t.Fatal("viewer received the edit snapshot")
		}
	}
	check := func(want string, registered bool) {
		t.Helper()
		got := c.must(200, "POST", path+"/test", nil)
		w.expect(got, "result", want)
		w.expect(got, "accountRegistered", registered)
	}
	start := w.ca.Requests("")
	check("ok", false)
	if w.ca.Requests("") != start+1 || w.ca.Requests(pebbletest.PathDirectory) != 1 {
		t.Fatal("expected exactly one directory read")
	}
	p, err := store.GetCAProfile(w.ctx, w.app.DB.SQL(), w.caID)
	if err != nil || p.AccountKeySecretID != "" || p.AccountURL != "" || w.caProfile(w.caID)["clockOffset"] != nil {
		t.Fatal("directory test changed account or CA time")
	}
	w.ca.Inject(pebbletest.Fault{Path: pebbletest.PathDirectory, Mode: pebbletest.RespondWith, Status: 200, Body: `{"newNonce":"untrusted-response-fixture"}`})
	check("invalid_directory", false)
	if strings.Contains(w.answers.String(), "untrusted-response-fixture") {
		t.Fatal("returned remote data")
	}
	w.ca.Inject(pebbletest.Fault{Path: pebbletest.PathDirectory, Mode: pebbletest.RespondRateLimited})
	check("rate_limited", false)
	w.ca.Inject(pebbletest.Fault{Path: pebbletest.PathDirectory, Mode: pebbletest.DropBeforeServing})
	check("unreachable", false)
	c.must(400, "POST", path+"/test", map[string]any{"directoryUrl": w.ca.DirectoryURL})
	for _, field := range []string{"allowLoopback", "issuerRootsPem", "tlsRootsPem", "contactEmail"} {
		bad := maps.Clone(body)
		delete(bad, field)
		c.must(400, "PUT", path, bad)
	}
	for field, value := range map[string]any{"environment": "production", "eabKid": "other", "accountUrl": "other", "issuerRootsPem": "invalid", "tlsRootsPem": w.ca.TLSRootsPEM + "incomplete second certificate", "contactEmail": "bad", "directoryUrl": "http://127.0.0.1/dir"} {
		bad := maps.Clone(body)
		bad[field] = value
		c.must(400, "PUT", path, bad)
	}
	body["directoryUrl"] = w.ca.DirectoryURL + "-typo"
	body["contactEmail"] = "ops@example.test"
	body["allowLoopback"] = false
	c.must(204, "PUT", path, body)
	c.must(409, "PUT", path, body)
	check("blocked", false)
	body = w.acmeEditBody(w.caID)
	body["directoryUrl"] = w.ca.DirectoryURL
	body["allowLoopback"] = true
	body["tlsRootsPem"] = w.ca.IssuerRootPEM
	c.must(204, "PUT", path, body)
	check("untrusted", false)
	body = w.acmeEditBody(w.caID)
	body["tlsRootsPem"] = w.ca.TLSRootsPEM
	c.must(204, "PUT", path, body)
	check("ok", false)
	if w.ca.Requests(pebbletest.PathAccount) != 0 || w.versionCount() != 0 {
		t.Fatal("profile checks registered an account or issued")
	}
	w.issue()
	busy := w.acmeEditBody(w.caID)
	busy["allowLoopback"] = false
	c.must(409, "PUT", path, busy)
	w.drive()
	check("ok", true)
	before, err := store.GetCAProfile(w.ctx, w.app.DB.SQL(), w.caID)
	if err != nil || before.AccountURL == "" {
		t.Fatal("missing account")
	}
	body = w.acmeEditBody(w.caID)
	body["directoryUrl"] = w.ca.DirectoryURL + "-changed"
	c.must(409, "PUT", path, body)
	body["directoryUrl"] = w.ca.DirectoryURL
	body["contactEmail"] = "corrected@example.test"
	body["issuerRootsPem"] = w.ca.IssuerRootPEM + w.ca.IssuerRootPEM
	c.must(204, "PUT", path, body)
	after, err := store.GetCAProfile(w.ctx, w.app.DB.SQL(), w.caID)
	if err != nil || before.AccountKeySecretID != after.AccountKeySecretID || before.AccountURL != after.AccountURL ||
		after.ContactEmail != "corrected@example.test" || w.versionCount() != 1 {
		t.Fatal("edit changed the account or lost history")
	}
	counts := w.auditActions()
	if counts["ca_profile.updated"] != 4 || counts["ca_profile.test.started"] != 8 || counts["ca_profile.test.finished"] != 8 {
		t.Fatal("missing or repeated audit events")
	}
}

func TestACMEProfilePreservesApprovalAndRestoreHolds(t *testing.T) {
	w := productionWorld(t, options{})
	c := w.admin()
	path := "/api/v1/ca-profiles/" + w.caID
	body := w.acmeEditBody(w.caID)
	body["allowLoopback"] = false
	grant := w.singleUse(c, "issue", [2]string{"certificate", w.certID})
	c.must(409, "PUT", path, body)
	c.must(200, "POST", path+"/test", nil)
	w.expect(w.approvals(c)[grant["id"].(string)], "state", "active")
	c.must(200, "POST", "/api/v1/approvals/"+grant["id"].(string)+"/revoke", w.approvalRevokeBody(grant["id"].(string)))
	w.standing(c, 60, "renew", "deliver", "retry", "rollback_compensating")
	c.must(409, "PUT", path, body)
	if err := w.app.Audit.RaiseAlert(w.ctx, w.app.DB.SQL(), "system", "restore", backup.ConditionRestored, "restored"); err != nil {
		t.Fatal(err)
	}
	before := w.ca.Requests("")
	c.must(409, "POST", path+"/test", nil)
	c.must(409, "PUT", path, w.acmeEditBody(w.caID))
	if w.ca.Requests("") != before {
		t.Fatal("contact during quarantine")
	}
}

func TestACMEProfileProtectsEABAndRollsBackOnAuditFailure(t *testing.T) {
	w := newWorld(t)
	c := w.configureCA(options{caExtra: eab(eabKid, newEABKey(t))})
	path := "/api/v1/ca-profiles/" + w.caID
	body := w.acmeEditBody(w.caID)
	body["directoryUrl"] = w.ca.DirectoryURL + "-changed"
	c.must(409, "PUT", path, body)
	body["directoryUrl"] = w.ca.DirectoryURL
	body["contactEmail"] = "new@example.test"
	if _, err := w.app.DB.SQL().ExecContext(w.ctx, `CREATE TRIGGER refuse_ca_audit BEFORE INSERT ON audit_log
		WHEN NEW.action IN ('ca_profile.updated','ca_profile.test.started') BEGIN SELECT RAISE(ABORT,'audit failure fixture'); END`); err != nil {
		t.Fatal(err)
	}
	c.must(500, "PUT", path, body)
	start := w.ca.Requests("")
	c.must(500, "POST", path+"/test", nil)
	if w.ca.Requests("") != start || w.acmeEditBody(w.caID)["revision"] != body["revision"] || w.storedEABKeys() != 1 {
		t.Fatal("failed audit allowed changes or network access")
	}
}

func TestACMEProfilePrivateTrustAndSourceBoundary(t *testing.T) {
	w := newWorld(t)
	// Classify a literal with the existing private-directory fixture. Neither
	// a directory check nor issuance is run against the private address.
	const directory = "https://10.227.45.17:8443/acme/team/directory"
	w.cfg.PrivateACMEDirectories = map[string]string{directory: "10.227.45.17"}
	w.restart()
	c := w.admin()
	id := id(w, c.must(201, "POST", "/api/v1/ca-profiles", map[string]any{"name": "Private test directory", "directoryUrl": directory, "tlsRootsPem": w.ca.TLSRootsPEM, "issuerRootsPem": w.ca.IssuerRootPEM}))
	path := "/api/v1/ca-profiles/" + id
	body := w.acmeEditBody(id)
	for _, field := range []string{"tlsRootsPem", "issuerRootsPem"} {
		bad := maps.Clone(body)
		bad[field] = ""
		c.must(400, "PUT", path, bad)
	}
	body["allowLoopback"] = true
	c.must(400, "PUT", path, body)
	body["allowLoopback"] = false
	body["directoryUrl"] = w.ca.DirectoryURL
	c.must(409, "PUT", path, body)
	body["directoryUrl"] = directory
	body["issuerRootsPem"] = w.ca.IssuerRootPEM + w.ca.IssuerRootPEM
	c.must(204, "PUT", path, body)
	if w.caProfile(id)["privateDirectory"] != true {
		t.Fatal("lost the private directory marker")
	}
	for _, source := range []string{store.CASourceManual, store.CASourceVernimp} {
		if err := store.CreateCAProfile(w.ctx, w.app.DB.SQL(), store.CAProfile{ID: source, Source: source, Name: source, Environment: "lab", Created: w.clk.Now()}); err != nil {
			t.Fatal(err)
		}
		c.must(400, "PUT", "/api/v1/ca-profiles/"+source, body)
		c.must(400, "POST", "/api/v1/ca-profiles/"+source+"/test", nil)
	}
}

func TestACMEProfileKeyWithoutConfirmedRegistrationLocksDirectory(t *testing.T) {
	w := newWorld(t)
	c := w.configureCA(options{})
	path := "/api/v1/ca-profiles/" + w.caID
	w.exec(`CREATE TRIGGER lose_account BEFORE UPDATE OF account_url ON ca_profiles BEGIN SELECT RAISE(ABORT,'storage failure fixture'); END`)
	w.issue()
	if err := w.driveUntil(func() bool { return w.ca.Requests(pebbletest.PathAccount) > 0 && w.newestJob().LastError != "" }); err != nil {
		t.Fatal(err)
	}
	p := w.caProfile(w.caID)
	if p["accountRegistered"] != false || p["acmeEdit"].(map[string]any)["directoryLocked"] != true {
		t.Fatal("unconfirmed registration lost its directory lock")
	}
	body := w.acmeEditBody(w.caID)
	body["directoryUrl"] = w.ca.DirectoryURL + "-other"
	c.must(409, "PUT", path, body)
}

func TestACMEProfileChecksCatalogueBeforeContact(t *testing.T) {
	w := newWorld(t)
	c := w.configureCA(options{})
	path := "/api/v1/ca-profiles/" + w.caID
	other := w.ca.DirectoryURL + "-eab"
	w.requireEABFor(other)
	body := w.acmeEditBody(w.caID)
	body["directoryUrl"] = other
	c.must(400, "PUT", path, body)
	w.requireEABFor(w.ca.DirectoryURL)
	c.must(400, "POST", path+"/test", nil)
	if w.ca.Requests("") != 0 {
		t.Fatal("called CA without required EAB")
	}
}

func TestACMEProfileProductionReadUsesNoApproval(t *testing.T) {
	// The production classification is simulated entirely on loopback.
	w := newWorldWith(t, worldOptions{loopback: true, labNetworks: []string{"10.0.0.0/8"}})
	c := w.admin()
	ca := id(w, c.must(201, "POST", "/api/v1/ca-profiles", map[string]any{"name": "Synthetic CA", "directoryUrl": w.ca.DirectoryURL, "tlsRootsPem": w.ca.TLSRootsPEM}))
	w.expect(w.caProfile(ca), "environment", "production")
	w.expect(c.must(200, "POST", "/api/v1/ca-profiles/"+ca+"/test", nil), "result", "ok")
	if w.ca.Requests("") != 1 || w.ca.Requests(pebbletest.PathDirectory) != 1 || w.count("SELECT COUNT(*) FROM approvals") != 0 {
		t.Fatal("unexpected work or approval")
	}
}

func TestACMEProfileTrustCannotChangeUnderRetryPermission(t *testing.T) {
	w := productionWorld(t, options{noBinding: true})
	c := w.admin()
	w.singleUse(c, "issue", [2]string{"certificate", w.certID})
	w.ca.Inject(pebbletest.Fault{Path: pebbletest.PathAccount, Mode: pebbletest.RespondWith, Status: 403, Body: `{"message":"refused"}`})
	w.issue()
	w.drive()
	job := w.newestJob()
	if job.State != "failed" {
		t.Fatalf("expected a failed registration, got %s", job.State)
	}
	path := "/api/v1/ca-profiles/" + w.caID
	body := w.acmeEditBody(w.caID)
	body["allowLoopback"] = false
	c.must(409, "PUT", path, body)
	w.clk.Advance(approval.RetryWindow + time.Minute)
	c = w.admin()
	grant := w.singleUse(c, "retry", [2]string{"job", job.ID})
	c.must(409, "PUT", path, body)
	c.must(200, "POST", "/api/v1/approvals/"+grant["id"].(string)+"/revoke", w.approvalRevokeBody(grant["id"].(string)))
	c.must(204, "PUT", path, body)
}
