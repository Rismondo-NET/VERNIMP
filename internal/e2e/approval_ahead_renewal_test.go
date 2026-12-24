package e2e_test

import (
	"crypto/rand"
	"encoding/hex"
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters/fortios"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/pebbletest"
)

func TestStandingPreviewComparesPriorGrantAndRejectsConcurrentReplacement(t *testing.T) {
	w, first, second := productionTwoBindings(t)
	c := w.admin()
	old := w.standingFor(c, 0, []string{first}, "renew", "deliver")
	p := c.must(200, "POST", approvals+"/preview", map[string]any{"action": "standing", "certificateId": w.certID})
	prior := p["previous"].(map[string]any)
	w.expect(prior, "id", old["id"])
	if ids := prior["bindingIds"].([]any); len(ids) != 1 || ids[0] != first {
		t.Fatal("wrong prior binding selection")
	}
	next := w.standingFor(c, 0, []string{first, second}, "renew", "deliver")
	c.must(409, "POST", approvals, map[string]any{"kind": "standing", "certificateId": w.certID,
		"scopeHash": p["scopeHash"], "bindingIds": []string{first}, "actions": []string{"renew"}, "password": adminPassword})
	current := c.must(200, "POST", approvals+"/preview", map[string]any{"action": "standing", "certificateId": w.certID})
	w.expect(current["previous"].(map[string]any), "id", next["id"])
}

func renewalAlert(w *world, condition string) map[string]any {
	w.t.Helper()
	for _, a := range objects(w.get("/api/v1/alerts")["alerts"]) {
		if a["objectId"] == w.certID && a["condition"] == condition && a["state"] == "open" {
			return a
		}
	}
	return nil
}

func TestApprovalAheadWarnsUpdatesAndClosesThenRenewsWithDeliveries(t *testing.T) {
	w := productionWorld(t, options{})
	c := w.admin()
	w.singleUse(c, "issue", [2]string{"certificate", w.certID})
	w.standing(c, 60*24*30, "renew", "deliver", "retry")
	c.must(202, "POST", "/api/v1/certificates/"+w.certID+"/issue", nil)
	w.drive()
	at, cert := renewalAt(w)
	w.expect(cert, "approvalNeededBy", at.Format(time.RFC3339Nano))
	early := c.must(200, "POST", "/api/v1/approvals/preview", map[string]any{"action": "standing", "certificateId": w.certID})
	w.expect(early, "coversNextRenewal", true)
	w.expect(w.get("/api/v1/policy"), "approvalNoticeDays", float64(7))
	c.must(400, "PUT", "/api/v1/policy", map[string]any{"autoRollback": true, "renewalAttempts": 3, "renewalSpacingMinutes": 120, "approvalNoticeDays": 0})
	c.must(204, "PUT", "/api/v1/policy", map[string]any{"autoRollback": true, "renewalAttempts": 3, "renewalSpacingMinutes": 120, "approvalNoticeDays": 5})
	w.clk.Set(at.Add(-5*renewalDay - time.Millisecond))
	scheduleRenewal(w)
	if renewalAlert(w, "approval_due") != nil {
		t.Fatal("advance notice opened too early")
	}
	asks := func(early any) {
		t.Helper()
		cert := w.get("/api/v1/certificates/" + w.certID)
		if next, code := cert["next"].(map[string]any), cert["status"].(map[string]any)["code"]; next["kind"] != "approve" || next["early"] != early || (code == "act") != (early == nil) {
			t.Fatalf("status %v, next %v", cert["status"], next)
		}
	}
	asks(true)
	w.clk.Set(at.Add(-5 * renewalDay))
	asks(nil)
	scheduleRenewal(w)
	first := renewalAlert(w, "approval_due")
	w.expect(first, "certificateId", w.certID)
	w.expect(first, "severity", "warning")
	c = w.admin()
	p := c.must(200, "POST", "/api/v1/approvals/preview", map[string]any{"action": "standing", "certificateId": w.certID})
	w.expect(p, "coversNextRenewal", true)
	w.expect(p, "caProfileId", w.caID)
	bindings := objects(p["bindings"])
	if len(bindings) != 1 || bindings[0]["id"] != w.bindingID || bindings[0]["receivesPrivateKey"] != true {
		t.Fatalf("preview bindings: %v", bindings)
	}
	limits := p["limits"].(map[string]any)
	w.expect(limits["standing"].(map[string]any), "defaultMinutes", nil)
	w.expect(limits["standing"].(map[string]any), "maximumMinutes", nil)
	w.expect(limits["singleUse"].(map[string]any), "maximumMinutes", float64(1440))
	w.standingFor(c, 0, nil, "renew", "retry") // covers the order, not the delivery
	w.clk.Advance(time.Minute)
	scheduleRenewal(w)
	updated := renewalAlert(w, "approval_due")
	if updated["id"] != first["id"] || !strings.Contains(updated["message"].(string), " for delivery to ") || strings.Contains(updated["message"].(string), "bnd_") || updated["updatedAt"] == first["updatedAt"] {
		t.Fatalf("notice was not updated in place with the missing binding: %v -> %v", first, updated)
	}
	w.expect(updated, "occurrences", first["occurrences"])
	if !strings.Contains(updated["message"].(string), "current approval has no end date") {
		t.Fatalf("the partial standing grant is missing from the warning: %v", updated)
	}
	grant := w.standing(c, 0, "renew", "deliver", "retry")
	if grant["createdByName"] == "" {
		t.Fatal("approval omitted creator's name")
	}
	scheduleRenewal(w)
	_, cert = renewalAt(w)
	if renewalAlert(w, "approval_due") != nil || cert["approvalNeededBy"] != nil {
		t.Fatalf("covered renewal still warns: %v", cert)
	}
	w.clk.Set(at)
	if err := w.driveUntil(func() bool { return w.versionCount() == 2 }); err != nil {
		t.Fatal(err)
	}
	// Pebble stamps a fresh leaf at real time, not the fake future time.
	// Assert delivery admission for the renewed leaf before another schedule
	// would legitimately see that leaf as already due under the fake clock.
	scheduleRenewal(w)
	deliveries := w.jobsOfKind("deploy")
	if len(deliveries) != 2 || deliveries[0]["approvalId"] != grant["id"] {
		t.Fatalf("renewed version's delivery was not admitted by the new grant: %v", deliveries)
	}
}

func TestApprovalAheadHandsOffToMissingAndParksWithoutAnOrder(t *testing.T) {
	w := productionWorld(t, options{noBinding: true})
	w.ca.DisableARI()
	c := w.admin()
	w.singleUse(c, "issue", [2]string{"certificate", w.certID})
	c.must(202, "POST", "/api/v1/certificates/"+w.certID+"/issue", nil)
	w.drive()
	at, _ := renewalAt(w)
	w.clk.Set(at.Add(-2 * renewalDay))
	w.standingFor(w.admin(), 60, nil, "renew")
	scheduleRenewal(w)
	if a := renewalAlert(w, "approval_due"); a == nil || !strings.Contains(a["message"].(string), "current approval ends") {
		t.Fatalf("no warning about expiry: %v", a)
	}
	orders := w.ca.Requests(pebbletest.PathNewOrder)
	w.clk.Set(at)
	w.drive()
	missing := renewalAlert(w, "approval_missing")
	if missing == nil || missing["certificateId"] != w.certID || missing["certificateName"] == "" || renewalAlert(w, "approval_due") != nil {
		t.Fatalf("incorrect handoff: %v", w.get("/api/v1/alerts"))
	}
	jobs := w.jobsOfKind("issue")
	if len(jobs) != 2 || jobs[0]["state"] != "needs_attention" || w.ca.Requests(pebbletest.PathNewOrder) != orders {
		t.Fatalf("denied renewal was not durably parked before newOrder: %v", jobs)
	}
	question := jobs[0]["approvalQuestion"].(map[string]any)
	c = w.admin()
	p := c.must(200, "POST", "/api/v1/approvals/preview", question)
	w.expect(p, "certificateId", w.certID)
	jobID := jobs[0]["id"].(string)
	w.singleUse(c, "retry", [2]string{"job", jobID})
	w.refusedFor(c, "POST", "/api/v1/jobs/"+jobID+"/retry", nil, "renew")
	w.standingFor(c, 0, nil, "renew", "retry")
	if err := w.driveUntil(func() bool { return w.versionCount() == 2 }); err != nil {
		t.Fatal(err)
	}
	if w.versionCount() != 2 || len(w.jobsOfKind("issue")) != 2 {
		t.Fatalf("parked renewal was not resumed in place:\n%s", w.jobs())
	}
}

func TestApprovalAheadNoWarningForLabOrStaging(t *testing.T) {
	for _, env := range []string{"lab", "staging"} {
		t.Run(env, func(t *testing.T) {
			w := newWorld(t)
			w.ca.DisableARI()
			w.configure(options{noBinding: true, certEnvironment: env})
			w.issue()
			w.drive()
			at, _ := renewalAt(w)
			w.clk.Set(at.Add(-time.Hour))
			scheduleRenewal(w)
			if renewalAlert(w, "approval_due") != nil {
				t.Fatal("nonproduction certificate got a production warning")
			}
		})
	}
}

func TestApprovalAheadSupersededGrantFinishesAdmittedRenewalButAdmitsNothingNew(t *testing.T) {
	w, adminBinding, authBinding := productionTwoBindings(t)
	w.ca.DisableARI()
	c := w.admin()
	c.must(202, "POST", "/api/v1/certificates/"+w.certID+"/issue", nil)
	w.drive()
	at, _ := renewalAt(w)
	w.clk.Set(at.Add(-time.Hour))
	c = w.admin()
	old := w.standingFor(c, 0, []string{adminBinding, authBinding}, "renew", "deliver", "retry")
	w.clk.Set(at)
	scheduleRenewal(w)
	job := w.jobsOfKind("issue")[0]
	w.expect(job, "approvalId", old["id"])
	// Start the renewal, stopping at the DNS delay rather than merely leaving it queued.
	if _, err := w.app.Engine.Tick(w.ctx); err != nil {
		t.Fatal(err)
	}
	if w.ca.Requests(pebbletest.PathNewOrder) != 2 || w.versionCount() != 1 {
		t.Fatal("expected the replacement order to exist but not be finalised")
	}
	c = w.admin()
	fresh := w.standingFor(c, 0, []string{adminBinding}, "renew")
	approvals := w.approvals(c)
	w.expect(approvals[old["id"].(string)], "state", "superseded")
	w.expect(approvals[old["id"].(string)], "supersededBy", fresh["id"])
	need := c.must(200, "POST", "/api/v1/approvals/preview", map[string]any{"action": "deliver", "certificateId": w.certID, "consumerId": w.consumerID})
	w.expect(need, "covered", false)
	if err := w.driveUntil(func() bool {
		j, err := w.app.Engine.Job(w.ctx, job["id"].(string))
		return err == nil && j.State == "succeeded"
	}); err != nil {
		t.Fatal(err)
	}
	// The scheduler gets a chance to consult the new grant for delivery.
	scheduleRenewal(w)
	finished := w.get("/api/v1/jobs/" + job["id"].(string))
	w.expect(finished, "state", "succeeded")
	w.expect(finished, "approvalId", old["id"])
	if w.versionCount() != 2 {
		t.Fatalf("in-flight renewal did not finish:\n%s", w.jobs())
	}
	for _, d := range w.jobsOfKind("deploy") {
		if d["approvalId"] == old["id"] {
			// The scheduler was also allowed to admit delivery of the old
			// version before the replacement grant existed.
			dep := w.get("/api/v1/deployments/" + d["subjectId"].(string))
			if dep["versionNumber"] != float64(1) {
				t.Fatalf("superseded grant admitted a new delivery: %v", d)
			}
		}
	}
	w.refusedFor(c, "POST", "/api/v1/consumers/"+w.consumerID+"/deploy", map[string]any{"bindingId": adminBinding}, "deliver")
}

func credentialApprovalWorld(t *testing.T) *world {
	t.Helper()
	return newWorldWith(t, worldOptions{loopback: true, labNetworks: []string{"10.0.0.0/8"}, productionDevices: []string{"127.0.0.0/8"}})
}

func TestApprovalAheadPortChangeRequiresTheExistingCredentialApproval(t *testing.T) {
	w := credentialApprovalWorld(t)
	c := w.admin()
	id := id(w, c.must(201, "POST", "/api/v1/connection-profiles", map[string]any{"name": "test listener", "adapter": fortios.Type, "host": w.dev.Host, "port": 2, "environment": "production", "pins": []string{w.dev.FactoryPin()}, "token": w.dev.Token}))
	w.exec("UPDATE connection_profiles SET device_identity=? WHERE id=?", fortios.Type+":"+w.dev.Serial(), id)
	path := "/api/v1/connection-profiles/" + id + "/credential"
	body := map[string]any{"token": w.dev.Token, "portChange": map[string]any{"host": w.dev.Host, "current": 2, "port": w.dev.Port}}
	before := w.dev.Calls("")
	w.refusedFor(c, "PUT", path, body, "credential_replace")
	if w.dev.Calls("") != before {
		t.Fatal("contacted device without approval")
	}
	grant := w.singleUse(c, "credential_replace", [2]string{"connection_profile", id})
	c.must(204, "PUT", path, body)
	w.expect(w.approvals(c)[grant["id"].(string)], "state", "used")
	if len(w.dev.Writes()) != 0 || w.profile(id).Port != w.dev.Port {
		t.Fatal("unexpected effect of port change")
	}
}

func TestApprovalAheadProductionCredentialReplacementRequiresExactSingleUse(t *testing.T) {
	w := credentialApprovalWorld(t)
	c := w.admin()
	conn := id(w, c.must(201, "POST", "/api/v1/connection-profiles", map[string]any{"name": "production profile", "adapter": fortios.Type,
		"host": w.dev.Host, "port": w.dev.Port, "environment": "production", "pins": []string{w.dev.FactoryPin()}, "token": w.dev.Token}))
	token := make([]byte, 32)
	if _, err := rand.Read(token); err != nil {
		t.Fatal(err)
	}
	body := map[string]any{"token": hex.EncodeToString(token)}
	path := "/api/v1/connection-profiles/" + conn + "/credential"
	for _, role := range []string{"viewer", "operator"} {
		w.user(role).must(403, "PUT", path, body)
	}
	need := c.must(200, "POST", "/api/v1/approvals/preview", map[string]any{"action": "credential_replace", "connectionProfileId": conn})
	w.expect(need, "required", "single_use")
	w.singleUse(c, "pin_change", [2]string{"connection_profile", conn})
	w.refusedFor(c, "PUT", path, body, "credential_replace")
	a := w.singleUse(c, "credential_replace", [2]string{"connection_profile", conn})
	// An approval cannot elevate a role and cannot be consumed by that refusal.
	w.user("operator").must(403, "PUT", path, body)
	c.must(204, "PUT", path, body)
	w.expect(w.approvals(c)[a["id"].(string)], "state", "used")
	w.refusedFor(c, "PUT", path, body, "credential_replace")
	next := w.singleUse(c, "credential_replace", [2]string{"connection_profile", conn})
	revoked := c.must(200, "POST", "/api/v1/approvals/"+next["id"].(string)+"/revoke", w.approvalRevokeBody(next["id"].(string)))
	if revoked["revokedByName"] == "" || revoked["revokedByName"] != next["createdByName"] {
		t.Fatalf("no username beside the revoker's ID: %v", revoked)
	}
}
