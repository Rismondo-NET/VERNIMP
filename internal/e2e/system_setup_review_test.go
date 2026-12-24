package e2e_test

import (
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters/fortios"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// What a person reads before the confirmation, what the confirmation is bound
// to, and what the steps say when something is in the way.

func setupProblems(out map[string]any) []string {
	var codes []string
	for _, p := range objects(reviewOf(out)["problems"]) {
		codes = append(codes, fmt.Sprint(p["code"], " ", p["place"]))
	}
	return codes
}

// A binding that exists with another address is not the place of the plan, and
// its old success is not the success of this setup.
func TestSystemSetupNamesABindingWithOtherSettings(t *testing.T) {
	w := setupWorld(t)
	c := w.admin()
	first, _ := w.draftSetup(c, w.newPlan(adminPlace(w)))
	w.runSetup(c, first)
	w.drive()
	done := w.get(setups + "/" + first)
	w.expect(done, "state", "finished")
	plan := map[string]any{"certificateId": done["certificateId"], "unattended": true}
	for name, change := range map[string]func(map[string]any){
		"another port": func(e map[string]any) { e["port"] = w.dev.AuthPort },
		"another name": func(e map[string]any) { e["sni"] = "other.example.test" },
	} {
		place := adminPlace(w)
		change(place["endpoints"].([]map[string]any)[0])
		plan["places"] = []map[string]any{place}
		setup, draft := w.draftSetup(w.admin(), plan)
		if got := setupProblems(draft); !slices.Equal(got, []string{"setup_place_differs 0"}) {
			t.Fatalf("%s: %v", name, got)
		}
		problem := objects(reviewOf(draft)["problems"])[0]["evidence"].(map[string]any)
		if problem["bindingId"] != placeOf(done, 0)["bindingId"] || problem["consumerId"] == nil || problem["setting"] != "address" {
			t.Fatalf("%s: the binding is not named: %v", name, problem)
		}
		if out := w.continueSetup(w.admin(), setup); out["state"] != "draft" {
			t.Fatalf("%s: started although the binding does something else: %v", name, out)
		}
	}
	// The same settings written differently are the same place.
	same := adminPlace(w)
	same["endpoints"].([]map[string]any)[0]["sni"] = "FW.example.test"
	plan["places"] = []map[string]any{same}
	setup, _ := w.draftSetup(w.admin(), plan)
	w.expect(w.continueSetup(w.admin(), setup), "state", "finished")
}

// Two windows with the same plan lead to one certificate.
func TestSystemSetupLeadsToTheOneThatIsOpen(t *testing.T) {
	w := setupWorld(t)
	c := w.admin()
	first, _ := w.draftSetup(c, w.newPlan(adminPlace(w)))
	second, draft := w.draftSetup(c, w.newPlan(adminPlace(w), authPlace(w)))
	w.continueSetup(c, first)
	c.must(409, "POST", setups+"/"+second+"/continue", seenRevision(draft)) // the review says more now
	out := w.continueSetup(c, second)
	if got := setupProblems(out); !slices.Equal(got, []string{"setup_already_open 0"}) || out["state"] != "draft" || w.made()[0] != 1 {
		t.Fatalf("a second review of the same place: %v, made %v", out, w.made())
	}
	if evidence := objects(reviewOf(out)["problems"])[0]["evidence"].(map[string]any); evidence["setupId"] != first {
		t.Fatalf("the open setup is not named: %v", evidence)
	}
	// Without the shared place both can run.
	w.saveDraft(c, second, w.newPlan(authPlace(w)))
	w.expect(w.continueSetup(c, second), "state", "open")
}

// One setup that cannot go on does not take the list away from the others.
func TestSystemSetupWithAnUnknownKindStaysInTheList(t *testing.T) {
	w := setupWorld(t)
	c := w.admin()
	broken, _ := w.draftSetup(c, w.newPlan(adminPlace(w)))
	w.draftSetup(c, w.newPlan(authPlace(w)))
	w.continueSetup(c, broken)
	w.exec(`UPDATE system_setups SET plan=json_set(plan,'$.places[0].kind','no_such_place') WHERE id=?`, broken)
	if all := objects(w.get(setups)["systemSetups"]); len(all) != 2 {
		t.Fatalf("the list holds %v", all)
	}
	w.expectStep(w.get(setups+"/"+broken), "place", 0, "gone", "restart", "setup_object_removed")
	backupOK(t, w.app.Service.Schedule(w.ctx))
	w.exec(`UPDATE system_setups SET state='draft' WHERE id=?`, broken)
	if got := setupProblems(w.get(setups + "/" + broken)); len(got) != 1 || !strings.HasPrefix(got[0], "setup_object_removed") {
		t.Fatalf("the draft does not say it: %v", got)
	}
}

// A first delivery that an operator holds is shown and stays held.
func TestSystemSetupShowsWhatHoldsADelivery(t *testing.T) {
	w := setupWorld(t)
	c := w.admin()
	setup, _ := w.draftSetup(c, w.newPlan(adminPlace(w)))
	out, _ := w.runSetup(c, setup)
	binding, consumer := placeOf(out, 0)["bindingId"], placeOf(out, 0)["consumerId"]
	w.exec(`UPDATE bindings SET first_delivery='hold' WHERE id=?`, binding)
	w.drive()
	w.expectStep(w.get(setups+"/"+setup), "place", 0, "person", "confirm", "first_delivery_approval")
	if got := w.setupNeeds(setup); got != "approval" || len(w.dev.Writes()) != 0 || w.count(`SELECT count(*) FROM bindings WHERE first_delivery='hold'`) != 1 {
		t.Fatalf("the hold is not kept and shown: needs %v", got)
	}
	w.exec(`UPDATE bindings SET first_delivery='automatic' WHERE id=?`, binding)
	w.exec(`UPDATE consumers SET paused=1 WHERE id=?`, consumer)
	w.expectStep(w.get(setups+"/"+setup), "place", 0, "person", "resume", "setup_delivery_paused")
	w.exec(`UPDATE consumers SET paused=0 WHERE id=?`, consumer)
	w.expectStep(w.get(setups+"/"+setup), "place", 0, "waiting", "", "")
	w.clk.Advance(6 * time.Minute)
	w.expectStep(w.get(setups+"/"+setup), "place", 0, "person", "deliver", "setup_delivery_not_started")
	w.drive()
	w.expect(w.get(setups+"/"+setup), "state", "finished")
}

// A certificate or a connection that was removed ends the setup with a word.
func TestSystemSetupSaysWhatWasRemoved(t *testing.T) {
	w := setupWorld(t)
	c := w.admin()
	setup, _ := w.draftSetup(c, w.newPlan(adminPlace(w)))
	out := w.continueSetup(c, setup)
	w.exec(`UPDATE certificates SET archived=1, paused=1 WHERE id=?`, out["certificateId"])
	out = w.get(setups + "/" + setup)
	w.expectStep(out, "issue", -1, "gone", "restart", "setup_object_removed")
	w.expect(out, "certificateId", "")
	for _, st := range objects(out["steps"]) {
		if st["state"] == "working" {
			t.Fatalf("something works on a removed certificate: %v", st)
		}
	}
	w.exec(`UPDATE system_setups SET connection_profile_id='cxp_removed' WHERE id=?`, setup)
	w.expectStep(w.get(setups+"/"+setup), "prepare", -1, "gone", "restart", "setup_object_removed")
	w.expect(w.continueSetup(w.admin(), setup), "needs", "repair")
}

// An old order that succeeded is not work in progress, and an expired
// certificate is renewed by its own rules.
func TestSystemSetupDoesNotWaitForAnOldOrder(t *testing.T) {
	w := setupWorld(t)
	c := w.admin()
	w.certID = w.mustCert("Shop", []string{"fw.example.test"}, w.dnsID)
	c.must(202, "POST", "/api/v1/certificates/"+w.certID+"/issue", nil)
	w.drive()
	c = w.admin()
	setup, _ := w.draftSetup(c, map[string]any{"places": []map[string]any{adminPlace(w)}, "certificateId": w.certID, "unattended": true})
	w.continueSetup(c, setup)
	w.approveSetupStep(c, w.readSetup(c, setup))
	w.exec(`UPDATE versions SET not_after_ms=? WHERE certificate_id=?`, store.Ms(w.clk.Now().Add(-time.Minute)), w.certID)
	w.exec(`UPDATE certificates SET paused=1 WHERE id=?`, w.certID)
	w.expectStep(w.continueSetup(c, setup), "issue", -1, "person", "order", "setup_certificate_expired")
	backupOK(t, w.app.Service.Schedule(w.ctx))
	if w.made()[3] != 1 {
		t.Fatal("the setup ordered again by itself")
	}
}

// The confirmation and every approval are for the review that was shown.
func TestSystemSetupIsBoundToItsReview(t *testing.T) {
	w := setupWorld(t)
	c := w.admin()
	setup, seen := w.draftSetup(c, w.newPlan(adminPlace(w)))
	other := w.newPlan(authPlace(w))
	other["names"] = []string{"*.example.test"}
	w.saveDraft(c, setup, other)
	refused := func(what string, status int, out map[string]any) {
		t.Helper()
		if status != 409 || !strings.Contains(fmt.Sprint(out), "setup_changed") {
			t.Fatalf("%s: %d %v", what, status, out)
		}
	}
	status, out := c.do("POST", setups+"/"+setup+"/continue", seenRevision(seen), nil)
	refused("the other plan was started", status, out)
	if w.made() != [4]int{} || fmt.Sprint(w.auditDetail("system_setup.changed")["names"]) != "[*.example.test]" {
		t.Fatalf("made %v, audited %v", w.made(), w.auditDetail("system_setup.changed"))
	}
	c.must(400, "POST", setups+"/"+setup+"/continue", nil)

	before := w.continueSetup(c, setup)
	approve := func(revision any, more map[string]any) (int, map[string]any) {
		body := map[string]any{"setupId": setup, "revision": revision, "password": adminPassword}
		for k, v := range more {
			body[k] = v
		}
		return c.do("POST", approvals, body, nil)
	}
	if status, out := approve(reviewOf(before)["revision"], map[string]any{"objects": []any{}, "action": "deliver"}); status != 400 {
		t.Fatalf("the caller chose what the approval is for: %d %v", status, out)
	}
	// The certificate gets another name after the review.
	w.exec(`UPDATE certificates SET names='["other.example.test"]' WHERE id=?`, before["certificateId"])
	status, out = approve(reviewOf(before)["revision"], nil)
	refused("the approval was given for something else", status, out)
	if status, out := approve(reviewOf(w.readSetup(c, setup))["revision"], nil); status != 201 || w.count(`SELECT count(*) FROM approvals`) != 1 {
		t.Fatalf("the approval of the new review: %d %v", status, out)
	}
}

// An approval that ended without being used is called that.
func TestSystemSetupSaysThatAnApprovalLapsed(t *testing.T) {
	w := setupWorld(t)
	c := w.admin()
	setup, _ := w.draftSetup(c, w.newPlan(adminPlace(w)))
	out := w.continueSetup(c, setup)
	given := w.approve(c, map[string]any{"setupId": setup, "revision": reviewOf(out)["revision"]})
	c.must(200, "POST", approvals+"/"+given["id"].(string)+"/revoke", w.approvalRevokeBody(given["id"].(string)))
	w.expectStep(w.readSetup(c, setup), "place", 0, "person", "approve", "setup_approval_lapsed")
	w.approveSetupStep(c, w.readSetup(c, setup))
	w.clk.Advance(2 * time.Hour)
	out = w.get(setups + "/" + setup)
	w.expectStep(out, "place", 0, "person", "approve", "setup_approval_lapsed")
	if evidence := setupStep(out, "place", 0)["problem"].(map[string]any)["evidence"].(map[string]any); evidence["state"] != "expired" {
		t.Fatalf("the reason: %v", evidence)
	}
}

// A standing approval that exists keeps its end and its actions; the place is
// added. What has to be added besides is said.
func TestSystemSetupKeepsTheStandingApproval(t *testing.T) {
	for name, given := range map[string][]string{"enough": {"deliver", "renew"}, "an action is missing": {"renew"}} {
		t.Run(name, func(t *testing.T) {
			w := setupWorld(t)
			c := w.admin()
			plan := w.productionPlan(c)
			end := w.clk.Now().Add(40 * 24 * time.Hour).UTC().Truncate(time.Second)
			w.approve(c, map[string]any{"kind": "standing", "certificateId": w.certID, "bindingIds": []string{}, "actions": []string{"renew"}, "expiresAt": end.Format(time.RFC3339)})
			w.standingOf0142(given...)
			setup, draft := w.draftSetup(c, plan)
			review := reviewOf(draft)
			standing := review["standing"].(map[string]any)
			if got := fmt.Sprint(standing["actions"]); got != "[deliver renew]" || standing["expiresAt"] != end.Format(time.RFC3339) || review["previous"] == nil {
				t.Fatalf("the review: %v", review)
			}
			w.approveSetupStep(c, w.continueSetup(c, setup)) // the pairing
			out := w.continueSetup(c, setup)
			w.expectStep(out, "renew", -1, "person", "approve", "")
			c.must(201, "POST", approvals, map[string]any{"setupId": setup, "revision": reviewOf(out)["revision"]})
			for _, a := range objects(w.get(approvals)["approvals"]) {
				if a["kind"] == "standing" && a["state"] == "active" {
					if fmt.Sprint(a["actions"]) != "[deliver renew]" || a["expiresAt"] != end.Format(time.RFC3339) || len(a["bindingIds"].([]any)) != 1 {
						t.Fatalf("the new approval: %v", a)
					}
				}
			}
			w.expectStep(w.readSetup(c, setup), "issue", -1, "person", "approve", "")
		})
	}
}

// Nothing a team gets from these routes names what belongs to another team,
// also where an administrator was the one who continued.
func TestSystemSetupHidesOtherTeams(t *testing.T) {
	w := setupWorld(t)
	admin, manager := w.admin(), w.user("scoped")
	team := func(name string, members []map[string]any) string {
		return id(w, admin.must(201, "POST", "/api/v1/teams", map[string]any{"name": name, "allowedNamePatterns": []string{"*.example.test"}, "caProfileIds": []string{w.caID},
			"dnsProfileIds": []string{w.dnsID}, "connectionProfileIds": []string{w.connID}, "memberSources": members}))
	}
	mine := team("Engineering", []map[string]any{{"source": "local", "principal": w.userID("scoped-user"), "access": "manage"}})
	theirs := team("Operations", []map[string]any{})
	body := func(owner string, plan map[string]any) map[string]any {
		out := w.setupBody(plan)
		out["ownerTeamId"] = owner
		return out
	}
	// The other team has a finished certificate on the admin place and an open setup on the portal.
	merger := w.newPlan(adminPlace(w))
	merger["names"] = []string{"merger.example.test"}
	foreign := id(w, admin.must(201, "POST", setups, body(theirs, merger)))
	w.runSetup(admin, foreign)
	w.drive()
	admin = w.admin()
	done := w.readSetup(admin, foreign)
	w.expect(done, "state", "finished")
	merger["places"], merger["names"] = []map[string]any{authPlace(w)}, []string{"merger-portal.example.test"}
	open := id(w, admin.must(201, "POST", setups, body(theirs, merger)))
	w.continueSetup(admin, open)

	secrets := []string{"merger", "Operations", foreign, open, done["certificateId"].(string), placeOf(done, 0)["bindingId"].(string), placeOf(done, 0)["consumerId"].(string)}
	hidden := func(what string, status, want int, out map[string]any, also ...string) {
		t.Helper()
		text := fmt.Sprint(out)
		for _, s := range secrets {
			if strings.Contains(text, s) && !slices.Contains(also, s) {
				t.Errorf("%s names %q: %s", what, s, text)
			}
		}
		if status != want {
			t.Errorf("%s: %d, want %d: %s", what, status, want, text)
		}
	}
	send := func(method, path string, body map[string]any) (int, map[string]any) {
		return manager.do(method, path, body, nil)
	}

	for name, place := range map[string]map[string]any{"a taken place": adminPlace(w), "a place of an open setup": authPlace(w)} {
		plan := w.newPlan(place)
		status, out := send("POST", setups+"/check", body(mine, plan))
		hidden("check of "+name, status, 200, out)
		if p := objects(out["problems"]); len(p) != 1 || p[0]["message"] != "this place on the device is unavailable" {
			t.Errorf("check of %s: %v", name, p)
		}
		status, out = send("POST", setups, body(mine, plan))
		hidden("save of "+name, status, 201, out)
		setup := id(w, out)
		status, out = send("GET", setups+"/"+setup, nil)
		hidden("read of "+name, status, 200, out)
		revision := seenRevision(out)
		status, out = send("POST", setups+"/"+setup+"/continue", revision)
		hidden("continue of "+name, status, 200, out)
		w.expect(out, "state", "draft")
		// An administrator starts it nevertheless: the same answer, for both.
		status, out = admin.do("POST", setups+"/"+setup+"/continue", seenRevision(w.readSetup(admin, setup)), nil)
		hidden("continue of "+name+" by an administrator", status, 200, out)
		manager.must(204, "DELETE", setups+"/"+setup, nil)
	}
	// The certificate of the other team: like one that does not exist.
	for name, cert := range map[string]any{"a foreign certificate": done["certificateId"], "an unknown certificate": "crt_missing"} {
		plan := map[string]any{"places": []map[string]any{authPlace(w)}, "certificateId": cert, "unattended": true}
		for _, route := range []string{setups, setups + "/check"} {
			status, out := send("POST", route, body(mine, plan))
			hidden(route+" with "+name, status, 409, out)
			if !strings.Contains(fmt.Sprint(out), "this certificate is unavailable") {
				t.Errorf("%s with %s: %v", route, name, out)
			}
		}
	}
	// Objects that change hands after they were part of a setup.
	setup := id(w, manager.must(201, "POST", setups, body(mine, w.newPlan(map[string]any{"kind": fortios.KindAuthCert, "endpoints": authPlace(w)["endpoints"]}))))
	w.exec(`DELETE FROM system_setups WHERE id=?`, open)
	w.continueSetup(manager, setup)
	w.approveSetupStep(w.admin(), w.readSetup(w.admin(), setup))
	out := w.continueSetup(w.admin(), setup)
	cert, binding := out["certificateId"].(string), placeOf(out, 0)["bindingId"].(string)
	secrets = append(secrets, cert, binding)
	w.exec(`UPDATE certificates SET owner_team_id=? WHERE id=?`, theirs, cert)
	for name, read := range map[string]func() (int, map[string]any){
		"read": func() (int, map[string]any) { return send("GET", setups+"/"+setup, nil) },
		"list": func() (int, map[string]any) { return send("GET", setups, nil) },
		"continue": func() (int, map[string]any) {
			return send("POST", setups+"/"+setup+"/continue", seenRevision(w.readSetup(manager, setup)))
		},
	} {
		status, out := read()
		hidden(name+" after the certificate changed hands", status, 200, out)
	}
	w.expectStep(w.readSetup(manager, setup), "issue", -1, "gone", "restart", "setup_object_removed")
}

// The review says when an administrator goes on with what the team may not do.
func TestSystemSetupSaysWhatIsBeyondTheTeam(t *testing.T) {
	w := setupWorld(t)
	c := w.admin()
	team := id(w, c.must(201, "POST", "/api/v1/teams", map[string]any{"name": "Engineering", "allowedNamePatterns": []string{"*.lab.example.test"}, "caProfileIds": []string{w.caID},
		"dnsProfileIds": []string{w.dnsID}, "connectionProfileIds": []string{w.connID}, "memberSources": []any{}}))
	body := w.setupBody(w.newPlan(adminPlace(w)))
	body["ownerTeamId"] = team
	setup := id(w, c.must(201, "POST", setups, body))
	if got := reviewOf(w.readSetup(c, setup))["beyondTeam"].([]any); len(got) != 1 || !strings.Contains(got[0].(string), "fw.example.test") {
		t.Fatalf("beyond the team: %v", got)
	}
}

// A certificate for tests is offered for a production system, never chosen. The
// review says which names in use the chosen certificate does not have.
func TestSystemSetupDoesNotChooseATestCertificateForProduction(t *testing.T) {
	w := setupWorld(t)
	c := w.admin()
	w.certID = w.mustCert("Shop", []string{"fw.example.test"}, w.dnsID)
	c.must(202, "POST", "/api/v1/certificates/"+w.certID+"/issue", nil)
	w.drive()
	c = w.admin()
	ask := func() map[string]any {
		return c.must(200, "POST", setups+"/check", w.setupBody(map[string]any{"places": []any{}, "names": []string{"fw.example.test"}, "unattended": true}))
	}
	if out := ask(); out["certificateId"] != w.certID {
		t.Fatalf("the lab certificate for the lab system: %v", out["certificateId"])
	}
	w.exec(`UPDATE connection_profiles SET environment='production' WHERE id=?`, w.connID)
	out := ask()
	if found := objects(out["existing"]); out["certificateId"] != "" || len(found) != 1 || found[0]["environment"] != "lab" || found[0]["issuerEnvironment"] != "lab" {
		t.Fatalf("a lab certificate was chosen for production: %v", out)
	}
	_, draft := w.draftSetup(c, map[string]any{"places": []map[string]any{adminPlace(w)}, "certificateId": w.certID, "names": []string{"fw.example.test", "vpn.example.test"}, "unattended": true})
	if got := fmt.Sprint(reviewOf(draft)["missingNames"]); got != "[vpn.example.test]" {
		t.Fatalf("missing names: %s", got)
	}
}

// Everybody who confirms sees the same facts, and none of them is text the
// author of the plan could choose.
func TestSystemSetupReviewShowsTheFactsToEverybody(t *testing.T) {
	w := setupWorld(t)
	c := w.admin()
	if status, out := c.do("POST", setups, w.setupBody(map[string]any{"places": []map[string]any{{"kind": fortios.KindAdminServerCert, "label": "Harmless test page"}}}), nil); status != 400 {
		t.Fatalf("a place with a name of its own: %d %v", status, out)
	}
	plan := w.productionPlan(c)
	setup, draft := w.draftSetup(c, plan)
	open := w.continueSetup(c, setup)
	for _, out := range []map[string]any{draft, open, w.readSetup(w.user("admin"), setup)} {
		review := reviewOf(out)
		cert, place := review["certificate"].(map[string]any), objects(review["places"])[0]
		if fmt.Sprint(cert["names"]) != "[fw.example.test]" || cert["environment"] != "production" || cert["issuer"] != "lab ca" || cert["issuerEnvironment"] != "lab" ||
			review["system"] != "Branch firewall" || place["kind"] != fortios.KindAdminServerCert || place["check"] != "wire" ||
			fmt.Sprint(objects(place["endpoints"])[0]["port"]) != fmt.Sprint(w.dev.Port) || review["revision"] != reviewOf(draft)["revision"] {
			t.Fatalf("the review: %v", review)
		}
	}
}

// An address that was changed after the end is not one where the certificate was
// seen, neither for this setup nor for a new one, until the server has looked.
func TestSystemSetupDoesNotTakeAnEditedAddressForSeen(t *testing.T) {
	w := setupWorld(t)
	c := w.admin()
	first, _ := w.draftSetup(c, w.newPlan(adminPlace(w)))
	w.runSetup(c, first)
	w.drive()
	done := w.get(setups + "/" + first)
	w.expect(done, "state", "finished")
	place := placeOf(done, 0)
	auth := authPlace(w)["endpoints"]
	w.admin().must(204, "PUT", endpointsPath(place["consumerId"].(string), place["bindingId"].(string)), map[string]any{"endpoints": auth})
	w.expectStep(w.get(setups+"/"+first), "place", 0, "person", "check", "setup_not_seen")

	edited := adminPlace(w)
	edited["endpoints"] = auth
	again, _ := w.draftSetup(w.admin(), map[string]any{"places": []map[string]any{edited}, "certificateId": done["certificateId"], "unattended": true})
	out, _ := w.runSetup(w.admin(), again)
	w.expect(out, "state", "open")
	w.expectStep(out, "place", 0, "person", "check", "setup_not_seen")

	// The auth portal serves something else: that is not the certificate either.
	w.clk.Advance(time.Minute)
	backupOK(t, w.app.Service.Schedule(w.ctx))
	w.expectStep(w.get(setups+"/"+again), "place", 0, "person", "check", "setup_not_seen")

	w.admin().must(204, "PUT", endpointsPath(place["consumerId"].(string), place["bindingId"].(string)), map[string]any{"endpoints": adminPlace(w)["endpoints"]})
	w.clk.Advance(time.Minute)
	backupOK(t, w.app.Service.Schedule(w.ctx))
	backupOK(t, w.app.Service.Schedule(w.ctx))
	w.expect(w.get(setups+"/"+again), "state", "finished")
	w.expectStep(w.get(setups+"/"+first), "place", 0, "seen", "", "")

	// Something else is served later: "seen" is about now.
	w.exec(`UPDATE observations SET fingerprint_match=0, served_leaf_fp='other' WHERE rowid=(SELECT max(rowid) FROM observations)`)
	w.expectStep(w.get(setups+"/"+first), "place", 0, "person", "check", "setup_not_seen")
}

// Two people have the same draft open. The second save is refused instead of
// taking the place of the first one away.
func TestSystemSetupKeepsWhatSomebodyElseSaved(t *testing.T) {
	w := setupWorld(t)
	c := w.admin()
	setup, read := w.draftSetup(c, w.newPlan(adminPlace(w)))
	save := func(version any, plan map[string]any) (int, map[string]any) {
		body := w.setupBody(plan)
		if version != nil {
			body["version"] = version
		}
		return c.do("PUT", setups+"/"+setup, body, nil)
	}
	status, saved := save(read["version"], w.newPlan(adminPlace(w), authPlace(w)))
	if status != 200 {
		t.Fatalf("the first save: %d %v", status, saved)
	}
	stale := w.newPlan(adminPlace(w))
	stale["unattended"] = false
	for _, version := range []any{read["version"], nil} {
		if status, out := save(version, stale); status != 409 || !strings.Contains(fmt.Sprint(out), "setup_changed") {
			t.Fatalf("saved over the change of somebody else: %d %v", status, out)
		}
	}
	now := w.readSetup(c, setup)
	if plan := now["plan"].(map[string]any); len(objects(plan["places"])) != 2 || plan["unattended"] != true {
		t.Fatalf("the place of the first save is gone: %v", plan)
	}
	w.expect(saved, "version", now["version"])
	if status, out := save(saved["version"], stale); status != 200 {
		t.Fatalf("a save of what is there now: %d %v", status, out)
	}
}

// What was lost after the end is said, and what was done stays history.
func TestFinishedSystemSetupShowsWhatWasLost(t *testing.T) {
	w := setupWorld(t)
	c := w.admin()
	setup, _ := w.draftSetup(c, w.newPlan(adminPlace(w)))
	w.runSetup(c, setup)
	w.drive()
	done := w.get(setups + "/" + setup)
	w.expect(done, "state", "finished")
	w.expect(done, "needs", "")
	lost := func(key string, place int) {
		t.Helper()
		out := w.get(setups + "/" + setup)
		w.expectStep(out, key, place, "gone", "restart", "setup_object_removed")
		w.expect(out, "needs", "repair")
		w.expect(out, "state", "finished")
		w.expect(out, "updatedAt", done["updatedAt"])
	}
	w.exec(`UPDATE certificates SET archived=1, paused=1 WHERE id=?`, done["certificateId"])
	lost("issue", -1)
	w.exec(`UPDATE certificates SET archived=0, paused=0 WHERE id=?`, done["certificateId"])
	w.expectStep(w.get(setups+"/"+setup), "place", 0, "seen", "", "")
	w.exec(`DELETE FROM bindings WHERE id=?`, placeOf(done, 0)["bindingId"])
	lost("place", 0)
}

// Saving answers like the check: a profile the team may not use is like one
// that does not exist, and its name is not told.
func TestSystemSetupDoesNotSaveForeignProfiles(t *testing.T) {
	w := setupWorld(t)
	admin, manager := w.admin(), w.user("scoped")
	otherCA := id(w, admin.must(201, "POST", "/api/v1/ca-profiles", w.caBody("merger authority", nil)))
	otherDNS := w.labDNS("merger zone", "merger.example.test")
	team := id(w, admin.must(201, "POST", "/api/v1/teams", map[string]any{"name": "Engineering", "allowedNamePatterns": []string{"*.example.test"}, "caProfileIds": []string{w.caID},
		"dnsProfileIds": []string{w.dnsID}, "connectionProfileIds": []string{w.connID}, "memberSources": []map[string]any{{"source": "local", "principal": w.userID("scoped-user"), "access": "manage"}}}))
	body := func(field string, value any) map[string]any {
		plan := w.newPlan(adminPlace(w))
		plan[field] = value
		out := w.setupBody(plan)
		out["ownerTeamId"] = team
		return out
	}
	setup := id(w, manager.must(201, "POST", setups, body("unattended", true)))
	version := w.readSetup(manager, setup)["version"]
	for field, ids := range map[string][2]any{"caProfileId": {otherCA, "cap_missing"}, "dnsProfileIds": {[]string{otherDNS}, []string{"dnp_missing"}}} {
		var answers [2]string
		for i, value := range ids {
			in := body(field, value)
			status, out := manager.do("POST", setups, in, nil)
			answers[i] = fmt.Sprint(status, out)
			in["version"] = version
			changed, out := manager.do("PUT", setups+"/"+setup, in, nil)
			if status != 400 || changed != 400 || answers[i] != fmt.Sprint(changed, out) {
				t.Fatalf("%s %v was saved: %s, %d %v", field, value, answers[i], changed, out)
			}
		}
		if answers[0] != answers[1] || strings.Contains(answers[0], "merger") {
			t.Fatalf("%s tells a foreign profile from an unknown one: %v", field, answers)
		}
	}
	// An administrator may go beyond the team, and the review says so.
	in := body("caProfileId", otherCA)
	in["version"] = version
	admin.must(200, "PUT", setups+"/"+setup, in)
	if got := reviewOf(w.readSetup(admin, setup))["beyondTeam"].([]any); len(got) != 1 {
		t.Fatalf("beyond the team: %v", got)
	}
}

// The approval reaches a place of another team. Who gives it sees which one;
// the team only learns that there is one.
func TestSystemSetupNamesOtherPlacesToWhoMaySeeThem(t *testing.T) {
	w := setupWorld(t)
	admin, manager := w.admin(), w.user("scoped")
	plan := w.productionPlan(admin)
	first, _ := w.draftSetup(admin, plan)
	out, _ := w.runSetup(admin, first)
	team := func(name string, members ...map[string]any) string {
		return id(w, admin.must(201, "POST", "/api/v1/teams", map[string]any{"name": name, "allowedNamePatterns": []string{"*.example.test"}, "caProfileIds": []string{w.caID},
			"dnsProfileIds": []string{w.dnsID}, "connectionProfileIds": []string{w.connID}, "memberSources": append([]map[string]any{}, members...)}))
	}
	mine, theirs := team("Engineering", map[string]any{"source": "local", "principal": w.userID("scoped-user"), "access": "manage"}), team("Operations")
	w.exec(`UPDATE certificates SET owner_team_id=? WHERE id=?`, mine, w.certID)
	w.exec(`UPDATE consumers SET owner_team_id=? WHERE id=?`, theirs, placeOf(out, 0)["consumerId"])
	plan["places"] = []map[string]any{authPlace(w)}
	body := w.setupBody(plan)
	body["ownerTeamId"] = mine
	setup := id(w, manager.must(201, "POST", setups, body))
	for who, want := range map[*client][2]int{admin: {2, 0}, manager: {1, 1}} {
		standing := reviewOf(w.readSetup(who, setup))["standing"].(map[string]any)
		if got := [2]int{len(objects(standing["places"])), int(standing["others"].(float64))}; got != want {
			t.Fatalf("places and others: %v, want %v: %v", got, want, standing)
		}
	}
}

// The approval names every Windows agent the authority has now. The review shows
// them, says which ones an existing approval did not have, and is bound to them.
func TestSystemSetupNamesTheAgentsAnApprovalCovers(t *testing.T) {
	a := newADCSAgents(t, "production")
	w := a.world
	w.ensureDev()
	list := func(ids ...string) {
		a.settings["hostIds"] = ids
		a.c.must(204, "PUT", "/api/v1/ca-profiles/"+a.profile+"/adcs", a.settings)
	}
	w.connID = id(w, a.c.must(201, "POST", "/api/v1/connection-profiles", map[string]any{"name": "Branch firewall", "adapter": fortios.Type, "host": w.dev.Host,
		"port": w.dev.Port, "environment": "lab", "pins": []string{w.dev.FactoryPin()}, "token": w.dev.Token, "allowLoopback": true}))
	names := func(v any) []string {
		out := []string{}
		for _, x := range objects(v) {
			out = append(out, x["name"].(string))
		}
		slices.Sort(out)
		return out
	}
	both := []string{a.first.name, a.next.name}
	slices.Sort(both)

	// A new certificate: the first approval covers both agents.
	place := adminPlace(w)
	place["endpoints"].([]map[string]any)[0]["sni"] = "new.svc.lab.test"
	_, draft := w.draftSetup(a.c, map[string]any{"places": []map[string]any{place}, "names": []string{"new.svc.lab.test"}, "caProfileId": a.profile, "unattended": true})
	if got := names(reviewOf(draft)["agents"]); !slices.Equal(got, both) {
		t.Fatalf("a first approval covers %v, the review names %v", both, got)
	}

	list(a.first.id)
	w.certID = strings.TrimPrefix(createADCSCertificate(w, a.profile, "standing.svc.lab.test"), "/api/v1/certificates/")
	a.approve(a.c, map[string]any{"kind": "standing", "certificateId": w.certID, "bindingIds": []string{}, "actions": []string{"renew"}, "reason": "test"})
	w.standingOf0142("deliver", "renew")
	place["endpoints"].([]map[string]any)[0]["sni"] = "standing.svc.lab.test"
	setup, one := w.draftSetup(a.c, map[string]any{"places": []map[string]any{place}, "certificateId": w.certID, "unattended": true})
	if got := reviewOf(one); len(objects(got["agents"])) != 0 || len(objects(got["previous"].(map[string]any)["addedAgents"])) != 0 {
		t.Fatalf("with one agent: %v", got)
	}
	list(a.first.id, a.next.id)
	two := reviewOf(w.readSetup(a.c, setup))
	if got := names(two["agents"]); !slices.Equal(got, both) {
		t.Fatalf("the approval covers %v, the review names %v", both, got)
	}
	if got := names(two["previous"].(map[string]any)["addedAgents"]); !slices.Equal(got, []string{a.next.name}) {
		t.Fatalf("the added agent: %v", got)
	}
	status, out := a.c.do("POST", setups+"/"+setup+"/continue", seenRevision(one), nil)
	if status != 409 || !strings.Contains(fmt.Sprint(out), "setup_changed") {
		t.Fatalf("started from a review without the second agent: %d %v", status, out)
	}
}
