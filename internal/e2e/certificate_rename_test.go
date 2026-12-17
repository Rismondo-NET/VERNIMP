package e2e_test

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/testutil/entradouble"
)

// Renaming a certificate changes only its label. Its definition, versions,
// bindings and deliveries read back as they were, and nothing reaches the CA
// or the device. A stale, duplicate or badly formed name, a lower role and a
// missing CSRF token are refused and change nothing.
func TestRenamingACertificateChangesOnlyItsLabel(t *testing.T) {
	w := newWorld(t)
	w.configure(options{})
	w.issue()
	w.drive()
	c := w.admin()
	ca, device := w.outbound()
	path := "/api/v1/certificates/" + w.certID
	before := w.get(path)
	original := before["name"].(string)
	consumer := w.get("/api/v1/consumers/" + w.consumerID)
	jobs := len(objects(c.must(200, "GET", "/api/v1/jobs", nil)["jobs"]))

	for _, role := range []string{"viewer", "operator"} {
		w.user(role).must(403, "PUT", path+"/name", map[string]any{"name": "Renamed", "currentName": original})
	}
	bare := *c
	bare.csrf = ""
	bare.must(403, "PUT", path+"/name", map[string]any{"name": "Renamed", "currentName": original})
	c.must(400, "PUT", path+"/name", map[string]any{"name": "-bad name", "currentName": original})
	c.must(400, "PUT", path+"/name", map[string]any{"name": "Renamed"})
	c.must(404, "PUT", "/api/v1/certificates/cert_missing/name", map[string]any{"name": "Renamed", "currentName": "x"})
	c.must(201, "POST", "/api/v1/certificates", map[string]any{"name": "Taken name", "names": []string{"taken.lab.example.test"},
		"caProfileId": w.caID, "dnsProfileId": w.dnsID, "environment": "lab"})
	duplicate := c.must(409, "PUT", path+"/name", map[string]any{"name": "Taken name", "currentName": original})
	if msg, _ := duplicate["error"].(string); !strings.Contains(msg, `already named "Taken name"`) {
		t.Fatalf("duplicate refusal: %v", duplicate)
	}
	if n := w.auditActions()["certificate.renamed"]; n != 0 {
		t.Fatalf("a refused rename was audited %d times", n)
	}

	c.must(204, "PUT", path+"/name", map[string]any{"name": "Gateway 01", "currentName": original})
	after := w.get(path)
	w.expect(after, "name", "Gateway 01")
	// Everything else reads back the same, including versions, schedule,
	// bindings and deliveries, on the certificate and on its consumer.
	same := func(what string, before, after map[string]any) {
		t.Helper()
		was, err := json.Marshal(before)
		if err != nil {
			t.Fatal(err)
		}
		now, err := json.Marshal(after)
		if err != nil {
			t.Fatal(err)
		}
		if want := strings.ReplaceAll(string(was), `"`+original+`"`, `"Gateway 01"`); want != string(now) {
			t.Fatalf("the %s changed in more than the name:\n%s\n%s", what, want, now)
		}
	}
	same("certificate", before, after)
	same("consumer", consumer, w.get("/api/v1/consumers/"+w.consumerID))
	if len(objects(after["versions"])) != 1 || len(objects(consumer["bindings"])) != 1 {
		t.Fatal("the fixture has no version or binding to keep")
	}
	if n := len(objects(c.must(200, "GET", "/api/v1/jobs", nil)["jobs"])); n != jobs || w.versionCount() != 1 {
		t.Fatalf("the rename created work: %d jobs, want %d; %d versions", n, jobs, w.versionCount())
	}
	stale := c.must(409, "PUT", path+"/name", map[string]any{"name": "Something else", "currentName": original})
	if msg, _ := stale["error"].(string); !strings.Contains(msg, `renamed this certificate to "Gateway 01"`) {
		t.Fatalf("stale refusal: %v", stale)
	}
	c.must(204, "PUT", path+"/name", map[string]any{"name": "Gateway 01", "currentName": "Gateway 01"})
	if n := w.count(`SELECT COUNT(*) FROM audit_log WHERE action='certificate.renamed' AND object_id=?
		AND json_extract(detail,'$.name')='Gateway 01' AND json_extract(detail,'$.previous_name')=?`, w.certID, original); n != 1 || w.auditActions()["certificate.renamed"] != 1 {
		t.Fatalf("want one certificate.renamed audit event, got %d", n)
	}
	if ca2, device2 := w.outbound(); ca2 != ca || device2 != device {
		t.Fatalf("renaming reached the CA %d times and the device %d times", ca2-ca, device2-device)
	}
}

// renameBody is a rename that also gives the standing approval again, as the
// console sends it after its preview.
func renameBody(w *world, c *client, current, name string) map[string]any {
	w.t.Helper()
	return map[string]any{"name": name, "currentName": current, "approvalScopeHash": w.standingScopeHash(c, w.certID)}
}

// renewalUnder drives the renewal that is due and expects its order and the
// delivery of the new version to run under one approval.
func renewalUnder(w *world, grant string) {
	w.t.Helper()
	if err := w.driveUntil(func() bool { return w.versionCount() == 2 }); err != nil {
		w.t.Fatal(err)
	}
	scheduleRenewal(w)
	var order, delivery map[string]any
	for _, j := range w.jobsOfKind("issue") {
		if j["approvalId"] == grant {
			order = j
		}
	}
	for _, j := range w.jobsOfKind("deploy") {
		if j["approvalId"] == grant && w.get("/api/v1/deployments/" + j["subjectId"].(string))["versionNumber"] == float64(2) {
			delivery = j
		}
	}
	if order == nil || delivery == nil {
		w.t.Fatalf("the renewal and its delivery did not run under approval %s\n%s", grant, w.jobs())
	}
	if err := w.driveUntil(func() bool {
		j, err := w.app.Engine.Job(w.ctx, delivery["id"].(string))
		return err == nil && j.State == "succeeded"
	}); err != nil {
		w.t.Fatalf("%v\n%s", err, w.jobs())
	}
}

// An administrator renames a production certificate and gives its standing
// approval again in one confirmed step. The unattended renewal that falls due
// next orders and delivers under the new approval.
func TestRenamingACertificateCarriesItsStandingApprovalOver(t *testing.T) {
	w := productionWorld(t, options{})
	w.ca.DisableARI()
	c := w.admin()
	w.standing(c, 60*24*400, "renew", "deliver", "retry")
	issueForApprovalParking(w)
	at, cert := renewalAt(w)
	original := cert["name"].(string)
	w.clk.Set(at.Add(-time.Hour))
	c = w.admin()
	path := "/api/v1/certificates/" + w.certID + "/name"
	var before map[string]any
	for _, a := range w.approvals(c) {
		if a["kind"] == "standing" && a["state"] == "active" {
			before = a
		}
	}
	ca, device := w.outbound()
	jobs := len(objects(c.must(200, "GET", "/api/v1/jobs", nil)["jobs"]))

	// Without the approval, without a confirmation, or with a wrong one,
	// nothing changes: these are the refusals of giving any such approval.
	body := renameBody(w, c, original, "Gateway 01")
	plain := map[string]any{"name": "Gateway 01", "currentName": original}
	refused := c.must(409, "PUT", path, plain)
	if msg, _ := refused["error"].(string); !strings.Contains(msg, "Only a global administrator") {
		t.Fatalf("refusal: %v", refused)
	}
	c.must(400, "PUT", path, with(plain, "password", adminPassword))
	c.must(400, "PUT", path, body)
	c.must(400, "PUT", path, with(body, "reauthId", "sfl_unknown"))
	c.must(403, "PUT", path, with(body, "confirmWithSession", true)) // not chosen at this sign-in
	c.must(403, "PUT", path, with(body, "password", "not the password"))
	c.must(409, "PUT", path, with(with(body, "approvalScopeHash", "an earlier preview"), "password", adminPassword))
	// A recent confirmation opens no standing approval.
	w.singleUse(c, "force_renew", [2]string{"certificate", w.certID})
	c.must(400, "PUT", path, body)
	w.expect(w.approvals(c)[before["id"].(string)], "state", "active")
	w.expect(w.get("/api/v1/certificates/"+w.certID), "name", original)
	if w.auditActions()["certificate.renamed"] != 0 {
		t.Fatal("a refused rename was audited")
	}

	c.must(204, "PUT", path, with(body, "password", adminPassword))
	all := w.approvals(c)
	old := all[before["id"].(string)]
	w.expect(old, "state", "revoked")
	after := all[old["supersededBy"].(string)]
	w.expect(after, "state", "active")
	for _, field := range []string{"certificateId", "caProfileId", "expiresAt", "reason"} {
		w.expect(after, field, before[field])
	}
	for _, field := range []string{"bindingIds", "actions"} {
		if !reflect.DeepEqual(after[field], before[field]) {
			t.Fatalf("%s changed from %v to %v", field, before[field], after[field])
		}
	}
	grant := after["id"].(string)
	if n := w.count(`SELECT COUNT(*) FROM audit_log WHERE action='certificate.renamed' AND object_id=?
		AND json_extract(detail,'$.previous_approval')=? AND json_extract(detail,'$.approval')=?`, w.certID, old["id"], grant); n != 1 {
		t.Fatalf("%d rename events link both approvals", n)
	}
	if ca2, device2 := w.outbound(); ca2 != ca || device2 != device {
		t.Fatalf("renaming reached the CA %d times and the device %d times", ca2-ca, device2-device)
	}
	if n := len(objects(c.must(200, "GET", "/api/v1/jobs", nil)["jobs"])); n != jobs {
		t.Fatalf("renaming created %d jobs", n-jobs)
	}
	_, cert = renewalAt(w)
	w.expect(cert, "approvalNeededBy", nil)

	w.clk.Set(at)
	scheduleRenewal(w)
	renewalUnder(w, grant)
}

// A renewal that was already admitted under the old approval goes on under the
// new one, without stopping for a person.
func TestRenamingACertificateDuringItsRenewal(t *testing.T) {
	w := productionWorld(t, options{})
	w.ca.DisableARI()
	c := w.admin()
	first := id(w, w.standing(c, 0, "renew", "deliver", "retry"))
	issueForApprovalParking(w)
	at, cert := renewalAt(w)
	w.clk.Set(at)
	scheduleRenewal(w)
	w.expect(w.jobsOfKind("issue")[0], "approvalId", first)
	c = w.admin()
	c.must(204, "PUT", "/api/v1/certificates/"+w.certID+"/name", with(renameBody(w, c, cert["name"].(string), "Gateway 01"), "password", adminPassword))
	renewalUnder(w, w.approvals(c)[first]["supersededBy"].(string))
}

// A manager of the owner team may rename, but not give a standing approval.
// The certificate keeps its name and its approval until an administrator acts.
func TestATeamManagerCannotRenameAwayAStandingApproval(t *testing.T) {
	w := productionWorld(t, options{noBinding: true})
	admin, manager := w.admin(), w.user("scoped")
	team := id(w, admin.must(201, "POST", "/api/v1/teams", map[string]any{"name": "Operations",
		"memberSources": []map[string]any{{"source": "local", "principal": w.userID("scoped-user"), "access": "manage"}}}))
	admin.must(204, "PUT", "/api/v1/certificates/"+w.certID+"/owner-team", map[string]any{"teamId": team})
	grant := id(w, w.standingFor(admin, 0, nil, "renew"))
	path := "/api/v1/certificates/" + w.certID
	body := renameBody(w, admin, w.get(path)["name"].(string), "Gateway 01")
	plain := map[string]any{"name": "Gateway 01", "currentName": body["currentName"]}
	refused := manager.must(409, "PUT", path+"/name", plain)
	if msg, _ := refused["error"].(string); !strings.Contains(msg, "Only a global administrator") {
		t.Fatalf("refusal: %v", refused)
	}
	manager.must(403, "PUT", path+"/name", with(body, "password", userPassword))
	manager.must(403, "POST", path+"/name/reauth", body)
	w.expect(w.get(path), "name", body["currentName"])
	w.expect(w.approvals(admin)[grant], "state", "active")
	if n := w.auditActions(); n["certificate.renamed"]+n["approval.revoked"]+n["approval.superseded"] != 0 {
		t.Fatalf("a refused rename left audit events: %v", n)
	}
	admin.must(200, "POST", approvals+"/"+grant+"/revoke", w.approvalRevokeBody(grant))
	manager.must(204, "PUT", path+"/name", plain)
}

// The choice made at sign-in for standing approvals confirms this too.
func TestRenamingACertificateAcceptsTheRenewalSignInChoice(t *testing.T) {
	w := productionWorld(t, options{noBinding: true})
	w.standingFor(w.admin(), 0, nil, "renew")
	c := w.newClient()
	out := c.must(200, "POST", "/api/v1/session", map[string]any{"username": "admin", "password": adminPassword, "renewalConfirm": true})
	c.csrf, _ = out["csrfToken"].(string)
	path := "/api/v1/certificates/" + w.certID
	body := with(renameBody(w, c, w.get(path)["name"].(string), "Gateway 01"), "confirmWithSession", true)
	c.must(400, "PUT", path+"/name", with(body, "password", adminPassword))
	c.must(204, "PUT", path+"/name", body)
	if n := w.count(`SELECT COUNT(*) FROM audit_log WHERE action='approval.created' AND json_extract(detail,'$.authentication')='session_login'`); n != 1 {
		t.Fatalf("%d approvals record how the administrator confirmed", n)
	}
}

// A directory administrator confirms by signing in for exactly this rename.
func TestDirectoryConfirmationOfARenameIsBoundToIt(t *testing.T) {
	w, d, c, _ := approvalWorld(t)
	w.standingFor(w.admin(), 60, nil, "renew")
	path := "/api/v1/certificates/" + w.certID
	body := renameBody(w, c, w.get(path)["name"].(string), "Gateway 01")
	c.must(400, "POST", path+"/name/reauth", map[string]any{"name": "Gateway 01", "currentName": body["currentName"]})
	c.must(409, "POST", path+"/name/reauth", with(body, "approvalScopeHash", "an earlier preview"))
	proof, _ := confirm(w, d, c, path+"/name/reauth", body, entradouble.Admin)
	c.must(403, "PUT", path+"/name", with(with(body, "name", "Gateway 02"), "reauthId", proof))
	proof, _ = confirm(w, d, c, path+"/name/reauth", body, entradouble.Admin)
	c.must(204, "PUT", path+"/name", with(body, "reauthId", proof))
	c.must(403, "PUT", path+"/name", with(renameBody(w, c, "Gateway 01", "Gateway 02"), "reauthId", proof))
	w.expect(w.get(path), "name", "Gateway 01")
}

// A name that is taken is refused before anybody is asked to confirm: no
// sign-in at Microsoft starts, and no password is asked for.
func TestATakenNameIsRefusedBeforeAnyConfirmation(t *testing.T) {
	w, _, c, _ := approvalWorld(t)
	w.standingFor(w.admin(), 60, nil, "renew")
	path := "/api/v1/certificates/" + w.certID
	c.must(201, "POST", "/api/v1/certificates", map[string]any{"name": "Taken name", "names": []string{"taken.lab.example.test"},
		"caProfileId": w.caID, "dnsProfileId": w.dnsID, "environment": "lab"})
	body := renameBody(w, c, w.get(path)["name"].(string), "Taken name")
	flows := w.count(`SELECT count(*) FROM sign_in_flows`)
	for _, refused := range []map[string]any{
		c.must(409, "POST", path+"/name/reauth", body),
		c.must(409, "PUT", path+"/name", body),
	} {
		if msg, _ := refused["error"].(string); !strings.Contains(msg, `already named "Taken name"`) || refused["url"] != nil {
			t.Fatalf("refusal: %v", refused)
		}
	}
	if n := w.count(`SELECT count(*) FROM sign_in_flows`); n != flows {
		t.Fatalf("%d sign-ins were started for a name that is taken", n-flows)
	}
	if n := w.auditActions()["certificate.renamed"]; n != 0 {
		t.Fatalf("a refused rename was audited %d times", n)
	}
}
