package e2e_test

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters"
	"github.com/Rismondo-NET/VERNIMP/internal/adapters/fortios"
	"github.com/Rismondo-NET/VERNIMP/internal/engine"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/fortiosdouble"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/pebbletest"
	"github.com/Rismondo-NET/VERNIMP/internal/workerchan"
)

// "Secure a system" from the plan to the certificate seen on the wire. The
// console and these tests use the same routes.

const setups = "/api/v1/system-setups"

// setupWorld has the profiles and the connection, but no consumer and no
// certificate for it.
func setupWorld(t *testing.T) *world {
	t.Helper()
	w := newWorld(t)
	c := w.admin()
	w.caID = id(w, c.must(201, "POST", "/api/v1/ca-profiles", w.caBody("lab ca", nil)))
	w.dnsID = w.labDNS("lab dns", "example.test")
	w.connID = id(w, c.must(201, "POST", "/api/v1/connection-profiles", map[string]any{"name": "Branch firewall", "adapter": fortios.Type, "host": w.dev.Host,
		"port": w.dev.Port, "environment": "lab", "pins": []string{w.dev.FactoryPin()}, "token": w.dev.Token, "allowLoopback": true}))
	return w
}

// productionPlan delivers a production certificate. Its CA and its device are
// doubles, so nothing real can be reached.
func (w *world) productionPlan(c *client) map[string]any {
	w.t.Helper()
	w.certID = id(w, c.must(201, "POST", "/api/v1/certificates", map[string]any{"name": "Shop", "names": []string{"fw.example.test"}, "caProfileId": w.caID,
		"dnsProfileIds": []string{w.dnsID}, "environment": "production"}))
	return map[string]any{"places": []map[string]any{adminPlace(w)}, "certificateId": w.certID, "unattended": true}
}

func adminPlace(w *world) map[string]any {
	return map[string]any{"kind": fortios.KindAdminServerCert, "endpoints": []map[string]any{{"host": w.dev.Host, "port": w.dev.Port, "sni": "fw.example.test"}}}
}

func authPlace(w *world) map[string]any {
	return map[string]any{"kind": fortios.KindAuthCert, "endpoints": []map[string]any{{"host": w.dev.Host, "port": w.dev.AuthPort, "sni": "fw.example.test"}}}
}

func (w *world) setupBody(plan map[string]any) map[string]any {
	return map[string]any{"connectionProfileId": w.connID, "plan": plan}
}

func (w *world) newPlan(places ...map[string]any) map[string]any {
	return map[string]any{"places": places, "names": []string{"fw.example.test"}, "caProfileId": w.caID, "dnsProfileIds": []string{w.dnsID}, "unattended": true}
}

// saveDraft replaces the plan of a draft as it is now.
func (w *world) saveDraft(c *client, setup string, plan map[string]any) {
	w.t.Helper()
	body := w.setupBody(plan)
	body["version"] = w.readSetup(c, setup)["version"]
	c.must(200, "PUT", setups+"/"+setup, body)
}

// readSetup is the page of one setup: its steps and its review.
func (w *world) readSetup(c *client, setup string) map[string]any {
	w.t.Helper()
	return c.must(200, "GET", setups+"/"+setup, nil)
}

func reviewOf(out map[string]any) map[string]any {
	review, _ := out["review"].(map[string]any)
	return review
}

// seenRevision is the body of a confirmation of what the page shows.
func seenRevision(out map[string]any) map[string]any {
	return map[string]any{"revision": reviewOf(out)["revision"]}
}

// continueSetup confirms the review as it is now.
func (w *world) continueSetup(c *client, setup string) map[string]any {
	w.t.Helper()
	return c.must(200, "POST", setups+"/"+setup+"/continue", seenRevision(w.readSetup(c, setup)))
}

// setupStep is one step: prepare, issue, place 0, place 1, renew.
func setupStep(out map[string]any, key string, place int) map[string]any {
	for _, st := range objects(out["steps"]) {
		if st["key"] == key && st["place"] == float64(place) {
			return st
		}
	}
	return nil
}

func (w *world) expectStep(out map[string]any, key string, place int, state, action, code string) {
	w.t.Helper()
	st := setupStep(out, key, place)
	problem, _ := st["problem"].(map[string]any)
	got := [3]string{fmt.Sprint(st["state"]), "", ""}
	got[1], _ = st["action"].(string)
	got[2], _ = problem["code"].(string)
	if got != [3]string{state, action, code} {
		w.t.Fatalf("step %s %d is %v, want %s %q %q; needs %v", key, place, got, state, action, code, out["needs"])
	}
}

// approveSetupStep gives exactly the approval a setup says it lacks, the way
// the console does: it names the review and nothing else.
func (w *world) approveSetupStep(c *client, out map[string]any) string {
	w.t.Helper()
	if out["needs"] != "approval" {
		w.t.Fatalf("the setup lacks no approval: %v", out)
	}
	w.approve(c, map[string]any{"setupId": out["id"], "revision": reviewOf(out)["revision"]})
	return checkActions(reviewOf(out))[0]
}

// runSetup continues and approves until nothing is asked any more.
func (w *world) runSetup(c *client, setup string) (map[string]any, []string) {
	w.t.Helper()
	var given []string
	facts := func(revision any) string { part, _, _ := strings.Cut(revision.(string), "."); return part }
	revision := reviewOf(w.readSetup(c, setup))["revision"]
	for range 12 {
		out := c.must(200, "POST", setups+"/"+setup+"/continue", map[string]any{"revision": revision})
		if facts(reviewOf(out)["revision"]) != facts(revision) {
			w.t.Fatalf("the review changed while it was carried out: %v", out)
		}
		if out["needs"] != "approval" {
			return out, given
		}
		given = append(given, w.approveSetupStep(c, out))
	}
	w.t.Fatal("the setup asks for approvals without end")
	return nil, nil
}

// draftSetup saves a plan and returns the setup with its review.
func (w *world) draftSetup(c *client, plan map[string]any) (string, map[string]any) {
	w.t.Helper()
	setup := id(w, c.must(201, "POST", setups, w.setupBody(plan)))
	return setup, w.readSetup(c, setup)
}

func checkActions(check map[string]any) []string {
	var out []string
	for _, a := range objects(check["approvals"]) {
		out = append(out, a["action"].(string))
	}
	return out
}

func (w *world) made() [4]int {
	return [4]int{w.count(`SELECT count(*) FROM certificates`), w.count(`SELECT count(*) FROM consumers`), w.count(`SELECT count(*) FROM bindings`), w.count(`SELECT count(*) FROM jobs WHERE kind='issue'`)}
}

// setupNeeds is what the list says about a setup.
func (w *world) setupNeeds(setup string) any {
	w.t.Helper()
	for _, s := range objects(w.get(setups)["systemSetups"]) {
		if s["id"] == setup {
			return s["needs"]
		}
	}
	w.t.Fatal("the setup is not listed")
	return nil
}

// setupRows are the titles of the overview about a setup or its new certificate.
func (w *world) setupRows(name string) (titles []string) {
	w.t.Helper()
	for _, row := range objects(w.get("/api/v1/incidents")["incidents"]) {
		if title := row["title"].(string); strings.HasPrefix(row["id"].(string), "setup:") || strings.Contains(title, name) {
			titles = append(titles, title)
		}
	}
	return titles
}

func TestSystemSetupFromThePlanToTheWire(t *testing.T) {
	w := setupWorld(t)
	c := w.admin()

	// The first look names no authority and no name: both are suggested.
	check := c.must(200, "POST", setups+"/check", w.setupBody(map[string]any{"places": []map[string]any{adminPlace(w), authPlace(w)}, "names": []string{"fw.example.test", "fw.other.invalid"}, "unattended": true}))
	w.expect(check, "caProfileId", w.caID)
	names := objects(check["names"])
	if len(names) != 2 || names[0]["ok"] != true || names[0]["dnsProfileId"] != w.dnsID || names[1]["ok"] != false || names[1]["reason"] != "no DNS provider covers it" {
		t.Fatalf("the names are not told apart: %v", names)
	}
	if got := w.made(); got != [4]int{} {
		t.Fatalf("a check created something: %v", got)
	}

	setup, draft := w.draftSetup(c, w.newPlan(adminPlace(w), authPlace(w)))
	review := reviewOf(draft)
	if got := checkActions(review); !slices.Equal(got, []string{"pair", "pair"}) || len(objects(review["problems"])) != 0 || len(objects(review["production"])) != 0 {
		t.Fatalf("review of a lab plan: %v", review)
	}
	w.expect(review["certificate"].(map[string]any), "name", "fw.example.test")
	w.expect(draft, "state", "draft")
	if len(objects(draft["steps"])) != 0 || w.setupNeeds(setup) != "" || w.made() != [4]int{} {
		t.Fatal("a draft did something")
	}
	w.drive()
	if w.made() != [4]int{} {
		t.Fatal("the scheduler started a draft that nobody confirmed")
	}

	out, given := w.runSetup(c, setup)
	if !slices.Equal(given, checkActions(review)) {
		t.Fatalf("asked for %v, the review had said %v", given, checkActions(review))
	}
	w.expectStep(out, "issue", -1, "working", "", "")
	if setupStep(out, "issue", -1)["jobId"] == nil || w.made() != [4]int{1, 1, 2, 1} {
		t.Fatalf("after the confirmation: %v, %v", out, w.made())
	}
	// Repeating it creates nothing twice.
	for range 3 {
		w.continueSetup(c, setup)
	}
	w.restart()
	w.drive()
	if w.made() != [4]int{1, 1, 2, 1} || w.versionCount() != 1 {
		t.Fatalf("a repeated setup made duplicates: %v", w.made())
	}
	out = w.get(setups + "/" + setup)
	w.expect(out, "state", "finished")
	w.expectStep(out, "place", 0, "seen", "", "")
	w.expectStep(out, "place", 1, "seen", "", "")
	if w.dev.Bound() == "" || len(objects(w.get(setups)["systemSetups"])) != 0 {
		t.Fatal("the setup did not come to its end")
	}
	w.admin().must(204, "DELETE", setups+"/"+setup, nil)
	if w.made() != [4]int{1, 1, 2, 1} {
		t.Fatal("removing the setup removed what it had made")
	}
}

func placeOf(out map[string]any, i int) map[string]any {
	return objects(out["plan"].(map[string]any)["places"])[i]
}

// A certificate that exists is used, not ordered again, and the scheduler
// delivers it.
func TestSystemSetupUsesTheWildcardThatIsThere(t *testing.T) {
	w := setupWorld(t)
	c := w.admin()
	w.certID = w.mustCert("Company wildcard", []string{"*.example.test"}, w.dnsID)
	c.must(202, "POST", "/api/v1/certificates/"+w.certID+"/issue", nil)
	w.drive()
	c = w.admin()
	check := c.must(200, "POST", setups+"/check", w.setupBody(map[string]any{"places": []map[string]any{adminPlace(w)}, "names": []string{"fw.example.test"}}))
	existing := objects(check["existing"])
	if len(existing) != 1 || existing[0]["id"] != w.certID {
		t.Fatalf("the wildcard is not offered: %v", check["existing"])
	}
	if name, _ := existing[0]["issuerName"].(string); name == "" || name == existing[0]["issuer"] {
		t.Fatalf("the issuer in the certificate is not named: %v", existing[0])
	}
	unnamed := w.setupBody(map[string]any{"places": []map[string]any{authPlace(w)}})
	if got := objects(c.must(200, "POST", setups+"/check", unnamed)["existing"]); len(got) != 0 {
		t.Fatalf("a certificate is offered although neither a name nor this system points to it: %v", got)
	}
	w.expect(check, "certificateId", w.certID)
	plan := map[string]any{"places": []map[string]any{adminPlace(w)}, "certificateId": w.certID, "names": []string{"fw.example.test", "fw.other.invalid"}, "unattended": true}
	setup, draft := w.draftSetup(c, plan)
	if missing := reviewOf(draft)["missingNames"].([]any); len(missing) != 1 || missing[0] != "fw.other.invalid" {
		t.Fatalf("the review does not say which name is lost: %v", missing)
	}
	out, _ := w.runSetup(c, setup)
	w.expectStep(out, "issue", -1, "done", "", "")
	w.expectStep(out, "place", 0, "waiting", "", "")
	w.drive()
	w.expect(w.get(setups+"/"+setup), "state", "finished")
	if w.versionCount() != 1 || w.made() != [4]int{1, 1, 1, 1} {
		t.Fatalf("the certificate was ordered again: %v", w.made())
	}
	// Another place of the system, whose names nobody knows: what the system uses already is the likely one.
	if got := objects(w.admin().must(200, "POST", setups+"/check", unnamed)["existing"]); len(got) != 1 || got[0]["id"] != w.certID {
		t.Fatalf("the certificate of the other place is not offered: %v", got)
	}
	// The same system again: the place is taken by this certificate already.
	again, _ := w.draftSetup(w.admin(), plan)
	w.continueSetup(w.admin(), again)
	w.expect(w.get(setups+"/"+again), "state", "finished")
	if w.made() != [4]int{1, 1, 1, 1} {
		t.Fatalf("a second setup of the same thing made duplicates: %v", w.made())
	}
}

// In production every step is still admitted by the gate, and a person who may
// not approve gets no further.
func TestSystemSetupInProductionWaitsForAnotherPersonAndThenContinuesByItself(t *testing.T) {
	w := setupWorld(t)
	c := w.admin()
	plan := w.productionPlan(c)
	setup, draft := w.draftSetup(c, plan)
	if got := checkActions(reviewOf(draft)); !slices.Equal(got, []string{"pair", "standing", "issue"}) {
		t.Fatalf("approvals of a production certificate: %v", got)
	}
	if p := objects(reviewOf(draft)["production"]); len(p) != 1 || p[0]["type"] != "certificate" || p[0]["name"] != "Shop" {
		t.Fatalf("production objects: %v", p)
	}
	out := w.continueSetup(c, setup)
	w.expectStep(out, "place", 0, "person", "approve", "")
	ca, _ := w.outbound()
	unchanged := func(after string, want [4]int) {
		t.Helper()
		if now, _ := w.outbound(); w.made() != want || now != ca || len(w.dev.Writes()) != 0 {
			t.Fatalf("%s: %v", after, w.made())
		}
	}
	for range 3 { // nothing moves without the approval
		w.drive()
	}
	unchanged("without an approval", [4]int{1, 1, 0, 0})
	if got := w.setupNeeds(setup); got != "approval" {
		t.Fatalf("the list does not say that an approval is missing: %v", got)
	}
	matter := func(want int) {
		t.Helper()
		if rows := w.setupRows("Shop"); len(rows) != want || want == 1 && !strings.HasSuffix(rows[0], " waits for an approval") {
			t.Fatalf("the overview does not say once that the setup waits: %v", rows)
		}
	}
	matter(1)
	w.expectStep(w.approveAndSchedule(setup), "renew", -1, "person", "approve", "")
	matter(1)
	unchanged("paired, without a browser", [4]int{1, 1, 1, 0})
	w.expectStep(w.approveAndSchedule(setup), "issue", -1, "person", "approve", "")
	matter(1)
	unchanged("standing approval", [4]int{1, 1, 1, 0})
	w.approveAndSchedule(setup)
	w.drive()
	w.expect(w.get(setups+"/"+setup), "state", "finished")
	matter(0)
	if w.made() != [4]int{1, 1, 1, 1} || len(w.dev.Writes()) == 0 {
		t.Fatal("the setup did not finish by itself after the last approval")
	}
	// The log tells the scheduler from the person, and names what was started.
	for action, scheduled := range map[string]any{"system_setup.started": nil, "binding.created": true, "system_setup.finished": true} {
		detail := w.auditDetail(action)
		if detail["byScheduler"] != scheduled || action != "binding.created" && (fmt.Sprint(detail["names"]) != "[fw.example.test]" || fmt.Sprint(detail["places"]) != "["+fortios.KindAdminServerCert+"]") {
			t.Fatalf("%s: %v", action, detail)
		}
	}
}

// approveAndSchedule gives the missing approval in one session and lets only
// the scheduler go on.
func (w *world) approveAndSchedule(setup string) map[string]any {
	w.t.Helper()
	c := w.admin()
	w.approveSetupStep(c, c.must(200, "GET", setups+"/"+setup, nil))
	backupOK(w.t, w.app.Service.Schedule(w.ctx))
	return w.get(setups + "/" + setup)
}

// auditDetail is what the newest entry of an action records.
func (w *world) auditDetail(action string) map[string]any {
	w.t.Helper()
	for _, e := range objects(w.get("/api/v1/audit")["entries"]) {
		if e["action"] == action {
			return e["detail"].(map[string]any)
		}
	}
	w.t.Fatalf("no entry %s", action)
	return nil
}

// Without standing approval the review asks for this one delivery only.
func TestSystemSetupForOneDelivery(t *testing.T) {
	w := setupWorld(t)
	c := w.admin()
	plan := w.productionPlan(c)
	plan["unattended"] = false
	setup, draft := w.draftSetup(c, plan)
	want := checkActions(reviewOf(draft))
	if !slices.Equal(want, []string{"pair", "issue"}) {
		t.Fatalf("approvals: %v", want)
	}
	_, given := w.runSetup(c, setup)
	w.drive()
	out := w.get(setups + "/" + setup)
	if !slices.Equal(given, want) || out["state"] != "finished" || w.count(`SELECT count(*) FROM approvals WHERE kind='standing'`) != 0 {
		t.Fatalf("given %v, want %v; ended as %v", given, want, out)
	}
	// The same version on another place of the same system is a delivery of its own.
	plan["places"] = []map[string]any{authPlace(w)}
	second := id(w, c.must(201, "POST", setups, w.setupBody(plan)))
	_, given = w.runSetup(c, second)
	w.drive()
	if out := w.get(setups + "/" + second); !slices.Equal(given, []string{"pair"}) || out["state"] != "finished" {
		t.Fatalf("second place: given %v; ended as %v", given, out)
	}
}

// The scheduler acts with the rights the author has now, not with those of the
// day the setup was started.
func TestSystemSetupStopsWhenItsAuthorLosesTheRight(t *testing.T) {
	w := setupWorld(t)
	other := w.user("admin")
	setup := id(w, other.must(201, "POST", setups, w.setupBody(w.newPlan(adminPlace(w)))))
	w.continueSetup(other, setup)
	w.exec(`UPDATE users SET role='viewer' WHERE username='admin-user'`)
	backupOK(t, w.app.Service.Schedule(w.ctx))
	w.expectStep(w.get(setups+"/"+setup), "place", 0, "person", "approve", "")
	w.approveSetupStep(w.admin(), w.get(setups+"/"+setup))
	backupOK(t, w.app.Service.Schedule(w.ctx))
	w.expectStep(w.get(setups+"/"+setup), "place", 0, "person", "continue", "setup_not_allowed")
	if w.made() != [4]int{1, 1, 0, 0} {
		t.Fatalf("after the author lost the right: %v", w.made())
	}
	// A person with the right goes on.
	w.runSetup(w.admin(), setup)
	w.drive()
	w.expect(w.get(setups+"/"+setup), "state", "finished")
}

// What a person removed is not made again, and nothing is left half done
// without a word.
func TestSystemSetupDoesNotRestoreARemovedPlace(t *testing.T) {
	w := setupWorld(t)
	c := w.admin()
	w.ca.Inject(pebbletest.Fault{Path: pebbletest.PathNewOrder, Mode: pebbletest.RespondWith, Status: 503, Times: 1000})
	setup := id(w, c.must(201, "POST", setups, w.setupBody(w.newPlan(adminPlace(w)))))
	out, _ := w.runSetup(c, setup)
	place := placeOf(out, 0)
	w.exec(`DELETE FROM bindings WHERE id=?`, place["bindingId"])
	backupOK(t, w.app.Service.Schedule(w.ctx))
	w.expectStep(w.get(setups+"/"+setup), "place", 0, "gone", "restart", "setup_object_removed")
	w.continueSetup(w.admin(), setup)
	if w.count(`SELECT count(*) FROM bindings`) != 0 {
		t.Fatal("continuing made the removed place again")
	}
}

// Another certificate at the place is said before anything is created, and the
// step refuses it as well.
func TestSystemSetupLeavesATakenPlaceAlone(t *testing.T) {
	w := newWorld(t)
	w.configure(options{})
	c := w.admin()
	check := c.must(200, "POST", setups+"/check", w.setupBody(w.newPlan(adminPlace(w))))
	problems := objects(check["problems"])
	if len(problems) != 1 || problems[0]["code"] != "setup_place_taken" || problems[0]["place"] != float64(0) {
		t.Fatalf("problems: %v", problems)
	}
	setup, _ := w.draftSetup(c, w.newPlan(adminPlace(w)))
	before := w.made()
	if out := w.continueSetup(c, setup); out["state"] != "draft" || len(objects(reviewOf(out)["problems"])) != 1 || w.made() != before {
		t.Fatalf("a plan that cannot be carried out was started: %v", out)
	}
}

// A failed order is repaired with its own actions; the setup then goes on and
// has not ordered twice.
func TestSystemSetupGoesOnAfterAFailedOrder(t *testing.T) {
	w := setupWorld(t)
	c := w.admin()
	setup := id(w, c.must(201, "POST", setups, w.setupBody(w.newPlan(adminPlace(w)))))
	w.ca.Inject(pebbletest.Fault{Path: pebbletest.PathNewOrder, Mode: pebbletest.RespondWith, Status: 403, Times: 1000, Body: `{"type":"urn:ietf:params:acme:error:rejectedIdentifier","detail":"policy","status":403}`})
	w.runSetup(c, setup)
	w.drive()
	out := w.get(setups + "/" + setup)
	w.expectStep(out, "issue", -1, "person", "retry", "ca_name_refused")
	job, _ := setupStep(out, "issue", -1)["jobId"].(string)
	if job == "" || out["state"] != "open" || w.job(job)["state"] != engine.JobFailed {
		t.Fatalf("a failed order: %v\n%s", out, w.jobs())
	}
	if len(w.dev.Writes()) != 0 {
		t.Fatal("the device was written without a certificate")
	}
	if rows := w.setupRows("portal"); len(rows) != 1 {
		t.Errorf("a stopped setup has not one row on the overview: %v", rows)
	}
	if got := w.setupNeeds(setup); got != "repair" {
		t.Fatalf("the list does not say that the order stopped: %v", got)
	}
	// Neither the scheduler nor continuing orders again. That is the person's decision.
	w.continueSetup(w.admin(), setup)
	w.drive()
	if w.made() != [4]int{1, 1, 1, 1} {
		t.Fatalf("a failed order was repeated without being asked: %v", w.made())
	}
	w.ca.ClearFaults()
	w.admin().must(202, "POST", "/api/v1/certificates/"+out["certificateId"].(string)+"/issue", nil)
	w.drive()
	w.expect(w.get(setups+"/"+setup), "state", "finished")
	if w.made() != [4]int{1, 1, 1, 2} || w.versionCount() != 1 {
		t.Fatalf("after the repair: %v", w.made())
	}
}

// "Finished" is only what the server saw on the wire.
func TestSystemSetupIsNotFinishedBeforeTheWireShowsIt(t *testing.T) {
	w := setupWorld(t)
	c := w.admin()
	w.dev.SetFaults(fortiosdouble.Faults{Broken: fortiosdouble.Management})
	setup := id(w, c.must(201, "POST", setups, w.setupBody(w.newPlan(adminPlace(w)))))
	w.runSetup(c, setup)
	w.drive()
	if out := w.get(setups + "/" + setup); out["state"] != "open" || setupStep(out, "place", 0)["state"] != "person" || setupStep(out, "place", 0)["jobId"] == nil {
		t.Fatalf("an unseen certificate counts as done: %v", out)
	}
	// The row of the failed delivery says it, and the setup adds none.
	if rows := w.setupRows("Securing"); len(rows) != 0 {
		t.Errorf("the setup repeats what the row of its delivery says: %v", rows)
	}
	failed := objects(w.get("/api/v1/incidents")["incidents"])
	failed = slices.DeleteFunc(failed, func(row map[string]any) bool { return row["failed"] != true })
	if len(failed) != 1 || len(objects(failed[0]["alerts"])) != 1 || len(objects(failed[0]["jobs"])) != 1 {
		t.Errorf("one failed delivery is not one row: %v", failed)
	}
	if got := w.setupNeeds(setup); got != "repair" {
		t.Fatalf("the list does not say that the delivery stopped: %v", got)
	}
}

func TestSystemSetupRefusesWhatNoStepCouldDo(t *testing.T) {
	w := setupWorld(t)
	c := w.admin()
	twice := w.newPlan(adminPlace(w), adminPlace(w))
	unknown := w.newPlan(map[string]any{"kind": "no_such_place"})
	noCA := w.newPlan(adminPlace(w))
	delete(noCA, "caProfileId")
	labelled := w.newPlan(map[string]any{"kind": fortios.KindAuthCert, "label": "Admin console"})
	for name, body := range map[string]map[string]any{
		"no place": w.setupBody(w.newPlan()), "a place twice": w.setupBody(twice), "no authority": w.setupBody(noCA),
		"unknown kind": w.setupBody(unknown), "words of the author for a place": w.setupBody(labelled),
		"unknown connection": {"connectionProfileId": "cxp_missing", "plan": w.newPlan(adminPlace(w))},
	} {
		if status, _ := c.do("POST", setups, body, nil); status != 400 {
			t.Errorf("%s: %d", name, status)
		}
	}
	c.must(400, "POST", setups+"/check", w.setupBody(unknown))
	c.must(404, "GET", setups+"/sup_missing", nil)
	c.must(404, "POST", setups+"/sup_missing/continue", map[string]any{"revision": "x"})
	setup := id(w, c.must(201, "POST", setups, w.setupBody(w.newPlan(adminPlace(w)))))
	w.saveDraft(c, setup, w.newPlan(authPlace(w)))
	w.continueSetup(c, setup)
	c.must(409, "PUT", setups+"/"+setup, w.setupBody(w.newPlan(adminPlace(w))))
	viewer := w.user("viewer")
	viewer.must(200, "GET", setups+"/"+setup, nil)
	viewer.must(403, "POST", setups+"/"+setup+"/continue", map[string]any{"revision": "x"})
	viewer.must(403, "DELETE", setups+"/"+setup, nil)
}

// Whoever looks at a review, leaves and starts over finds the same draft again
// instead of leaving an unfinished one behind.
func TestSystemSetupStartedAgainIsTheSameDraft(t *testing.T) {
	w := setupWorld(t)
	c := w.admin()
	first := id(w, c.must(201, "POST", setups, w.setupBody(w.newPlan(adminPlace(w)))))
	again := w.newPlan(adminPlace(w))
	again["unattended"] = false
	if second := id(w, c.must(201, "POST", setups, w.setupBody(again))); second != first {
		t.Errorf("the same places again made %s beside %s", second, first)
	}
	if other := id(w, c.must(201, "POST", setups, w.setupBody(w.newPlan(authPlace(w))))); other == first {
		t.Error("another place took over the draft")
	}
	colleague := w.user("admin")
	if theirs := id(w, colleague.must(201, "POST", setups, w.setupBody(w.newPlan(adminPlace(w))))); theirs == first {
		t.Error("another person took over the draft")
	}
	w.continueSetup(c, first)
	if later := id(w, c.must(201, "POST", setups, w.setupBody(w.newPlan(adminPlace(w))))); later == first {
		t.Error("a setup that has started became a draft again")
	}
}

// A root that VERNIMP runs itself issues certificates like every other
// authority. Without any authority nothing is said about the names.
func TestSystemSetupOffersTheRootOfVERNIMP(t *testing.T) {
	w := setupWorld(t)
	c := w.admin()
	plan := map[string]any{"places": []map[string]any{adminPlace(w)}, "names": []string{"fw.example.test"}, "unattended": true}
	w.exec(`UPDATE ca_profiles SET status='credential_rejected'`)
	name := c.must(200, "POST", setups+"/check", w.setupBody(plan))["names"].([]any)[0].(map[string]any)
	if name["ok"] != false || name["unchecked"] != true || name["reason"] != nil && name["reason"] != "" {
		t.Errorf("without an authority the name says %v", name)
	}
	c.must(201, "POST", "/api/v1/issuing-cas", map[string]any{"name": "House root", "environment": "lab", "subject": "House root",
		"allowedNamePatterns": []string{"*.example.test"}, "permittedDNSDomains": []string{"example.test"}})
	check := c.must(200, "POST", setups+"/check", w.setupBody(plan))
	cas := check["cas"].([]any)
	if len(cas) != 1 || cas[0].(map[string]any)["name"] != "House root" || check["caProfileId"] != cas[0].(map[string]any)["id"] {
		t.Fatalf("the root is not offered: %v", cas)
	}
	plan["caProfileId"] = check["caProfileId"]
	setup := id(w, c.must(201, "POST", setups, w.setupBody(plan)))
	w.runSetup(c, setup)
	w.drive()
	if out := w.get(setups + "/" + setup); out["state"] != "finished" {
		t.Errorf("the setup ended %v", out)
	}
}

// A team sees and starts setups for its own objects only.
func TestSystemSetupStaysInsideATeam(t *testing.T) {
	w := setupWorld(t)
	admin, manager := w.admin(), w.user("scoped")
	team := func(name string, members []map[string]any) string {
		return id(w, admin.must(201, "POST", "/api/v1/teams", map[string]any{"name": name, "allowedNamePatterns": []string{"*.example.test"}, "caProfileIds": []string{w.caID},
			"dnsProfileIds": []string{w.dnsID}, "connectionProfileIds": []string{w.connID}, "memberSources": members}))
	}
	mine := team("Engineering", []map[string]any{{"source": "local", "principal": w.userID("scoped-user"), "access": "manage"}})
	theirs := team("Operations", []map[string]any{})
	body := w.setupBody(w.newPlan(adminPlace(w)))
	manager.must(403, "POST", setups, body) // without a team it would be nobody's
	body["ownerTeamId"] = theirs
	if status, _ := manager.do("POST", setups, body, nil); status != 403 && status != 404 {
		t.Fatalf("a setup for another team: %d", status)
	}
	foreign := id(w, admin.must(201, "POST", setups, body))
	if status, _ := manager.do("POST", setups+"/check", body, nil); status != 403 && status != 404 {
		t.Fatalf("a check for another team: %d", status)
	}
	manager.must(404, "GET", setups+"/"+foreign, nil)
	manager.must(404, "POST", setups+"/"+foreign+"/continue", map[string]any{"revision": "x"})
	manager.must(404, "DELETE", setups+"/"+foreign, nil)
	manager.must(404, "PUT", setups+"/"+foreign, body)
	body["ownerTeamId"] = mine
	manager.must(404, "PUT", setups+"/"+foreign, body) // nor taken over
	manager.must(200, "POST", setups+"/check", body)
	own := id(w, manager.must(201, "POST", setups, body))
	if all := objects(manager.must(200, "GET", setups, nil)["systemSetups"]); len(all) != 1 || all[0]["id"] != own {
		t.Fatalf("a team sees: %v", all)
	}
	out := w.continueSetup(manager, own)
	w.expectStep(out, "place", 0, "person", "approve", "")
	w.expect(reviewOf(out), "ownerTeam", "Engineering")
	w.expect(out, "mayApprove", false)
	if w.count(`SELECT count(*) FROM certificates WHERE owner_team_id=?`, mine) != 1 || w.count(`SELECT count(*) FROM consumers WHERE owner_team_id=?`, mine) != 1 {
		t.Fatal("the objects do not belong to the team")
	}
	if kept := admin.must(200, "GET", setups+"/"+foreign, nil); kept["state"] != "draft" || kept["ownerTeamId"] != theirs {
		t.Fatalf("another team changed the setup: %v", kept)
	}
	// A global administrator approves, the scheduler goes on as the manager.
	w.approveAndSchedule(own)
	w.drive()
	w.expect(w.get(setups+"/"+own), "state", "finished")
}

// A Windows host that is only inspected: the setup allows delivery first, with
// the approval this needs.
func TestSystemSetupAllowsDeliveryOnAnInspectedHost(t *testing.T) {
	w := workerInspectSetup(t, true, adapters.Binding{Kind: "rdgw", Params: map[string]string{}})
	c := w.admin()
	conn := c.must(200, "GET", "/api/v1/consumers/"+w.consumer, nil)["connectionProfileId"]
	place := map[string]any{"kind": "iis", "params": map[string]string{"site": "Default Web Site", "ip": "*", "port": "8443", "hostname": "agent.lab.example.test"},
		"endpoints": []map[string]any{{"host": w.worker.Source, "port": 8443, "sni": "agent.lab.example.test"}}}
	plan := map[string]any{"places": []map[string]any{place}, "certificateId": w.certID, "unattended": true}
	setup := id(w.world, c.must(201, "POST", setups, map[string]any{"connectionProfileId": conn, "plan": plan}))
	if got := checkActions(reviewOf(w.readSetup(c, setup))); len(got) == 0 || got[0] != "enable_worker_delivery" {
		t.Fatalf("approvals of an inspected host: %v", got)
	}
	if review := reviewOf(w.readSetup(c, setup)); review["host"] != "" || review["port"] != 0.0 {
		t.Fatalf("the review names an address for an agent: %v:%v", review["host"], review["port"])
	}
	out := w.continueSetup(c, setup)
	w.expectStep(out, "prepare", -1, "person", "approve", "")
	if hostMode(w) != "inspect" {
		t.Fatal("delivery was allowed without the approval")
	}
	w.approveSetupStep(c, out)
	out = w.continueSetup(c, setup)
	w.expectStep(out, "prepare", -1, "done", "", "")
	if hostMode(w) != workerchan.ModeDeliver {
		t.Fatal("the approved delivery is not allowed")
	}
	// Somebody takes delivery back. That approval was not in the review any more.
	w.exec(`UPDATE worker_hosts SET mode='inspect'`)
	status, answer := c.do("POST", approvals, map[string]any{"setupId": setup, "revision": reviewOf(out)["revision"], "password": adminPassword}, nil)
	if status != 409 || !strings.Contains(fmt.Sprint(answer), "setup_changed") {
		t.Fatalf("an approval that the review did not name was given: %d %v", status, answer)
	}
}

// The certificate a device already serves comes with its names if a scan or
// VERNIMP itself knows it.
func TestInventoryNamesTheCertificatesVERNIMPKnows(t *testing.T) {
	w := setupWorld(t)
	c := w.admin()
	setup := id(w, c.must(201, "POST", setups, w.setupBody(w.newPlan(adminPlace(w)))))
	w.runSetup(c, setup)
	w.drive()
	out := w.admin().must(200, "POST", "/api/v1/connection-profiles/"+w.connID+"/inventory", nil)
	known := out["known"].(map[string]any)
	if len(known) != 1 {
		t.Fatalf("known: %v", known)
	}
	for _, v := range known {
		entry := v.(map[string]any)
		w.expect(entry, "certificateName", "fw.example.test")
		w.expect(entry, "selfSigned", false)
	}
}

func init() {
	registerEndpointChecks(beforeSignOut, "system setups", func(w *world, c *client) {
		body := w.setupBody(map[string]any{"places": []map[string]any{authPlace(w)}, "certificateId": w.certID, "unattended": true})
		c.must(200, "POST", setups+"/check", body)
		setup := setups + "/" + id(w, c.must(201, "POST", setups, body))
		c.must(200, "GET", setups, nil)
		c.must(200, "GET", setup, nil)
		body["version"] = c.must(200, "GET", setup, nil)["version"]
		c.must(200, "PUT", setup, body)
		c.must(200, "POST", setup+"/continue", seenRevision(c.must(200, "GET", setup, nil)))
		c.must(204, "DELETE", setup, nil)
	})
}

// A plan whose certificate has its key on another computer opens and says so. It
// has to be found and removed, and the other setups are in the same list.
func TestSystemSetupNamesAKeyOnAnotherComputer(t *testing.T) {
	w := setupWorld(t)
	c := w.admin()
	w.certID = w.mustCert("Shop", []string{"fw.example.test"}, w.dnsID)
	c.must(201, "POST", "/api/v1/consumers", map[string]any{"name": "Firewall", "connectionProfileId": w.connID, "adapter": "fortios"})
	setup := setups + "/" + id(w, c.must(201, "POST", setups, w.setupBody(map[string]any{"places": []map[string]any{authPlace(w)}, "certificateId": w.certID, "unattended": true})))
	enableWorkers(w)
	other := activateWorker(t, w, pendingWorker(t, w, workerServer(t, w), "other.lab.example.test", "lab"))
	adcsExec(w, `INSERT INTO certificate_local_keys(certificate_id,connection_profile_id,created_ms) VALUES(?,?,0)`, w.certID, other)
	c = w.admin()
	status, answer := c.do("GET", setup, nil, nil)
	if status != 200 || !strings.Contains(fmt.Sprint(answer), "is on other.lab.example.test and cannot leave it") {
		t.Errorf("the draft: %d %v", status, answer)
	}
	c.must(200, "GET", setups, nil)
	adcsExec(w, `UPDATE system_setups SET state='open' WHERE id=?`, strings.TrimPrefix(setup, setups+"/"))
	status, answer = c.do("GET", setup, nil, nil)
	if status != 200 || !strings.Contains(fmt.Sprint(answer["steps"]), "is on other.lab.example.test and cannot leave it") {
		t.Errorf("the started setup: %d %v", status, answer)
	}
	c.must(200, "GET", setups, nil)

	// A team that may not use the other computer does not read its name.
	member := w.user("scoped")
	team := id(w, c.must(201, "POST", "/api/v1/teams", map[string]any{"name": "Engineering", "caProfileIds": []string{w.caID}, "dnsProfileIds": []string{w.dnsID}, "connectionProfileIds": []string{w.connID},
		"allowedNamePatterns": []string{"*.example.test"}, "memberSources": []map[string]any{{"source": "local", "principal": w.userID("scoped-user"), "access": "manage"}}}))
	for _, table := range []string{"system_setups", "certificates", "consumers"} {
		adcsExec(w, `UPDATE `+table+` SET owner_team_id=?`, team)
	}
	status, answer = member.do("GET", setup, nil, nil)
	if says := fmt.Sprint(answer); status != 200 || strings.Contains(says, "other.lab.example.test") || !strings.Contains(says, "cannot leave the computer that made it") {
		t.Errorf("the team reads: %d %v", status, answer)
	}
	c.must(204, "DELETE", setup, nil)
}
