package e2e_test

import (
	"fmt"
	"slices"
	"strings"
	"testing"
)

// A certificate that has its own maintenance window on a system brings it to a
// new place there. The review says so before anybody agrees.
func TestSystemSetupShowsTheWindowThatThePlaceGets(t *testing.T) {
	w := setupWorld(t)
	c := w.admin()
	first, _ := w.draftSetup(c, w.newPlan(adminPlace(w)))
	w.runSetup(c, first)
	w.drive()
	done := w.get(setups + "/" + first)
	w.expect(done, "state", "finished")
	plan := map[string]any{"certificateId": done["certificateId"], "unattended": true, "places": []map[string]any{authPlace(w)}}
	windowOf := func(out map[string]any) map[string]any {
		window, _ := objects(reviewOf(out)["places"])[0]["window"].(map[string]any)
		return window
	}
	setup, before := w.draftSetup(w.admin(), plan)
	if got := windowOf(before); got["system"] != true || got["days"] != "off" {
		t.Fatalf("the review does not show that the place follows the system: %v", got)
	}
	system := "/api/v1/consumers/" + placeOf(done, 0)["consumerId"].(string)
	place := objects(w.get(system)["bindings"])[0]
	w.admin().must(204, "PUT", system+"/delivery-window", map[string]any{"current": place["deliveryWindowReview"], "place": place["id"], "days": "daily", "startUtc": "22:00", "endUtc": "04:00", "timeZone": "Europe/Vienna"})
	after := w.readSetup(w.admin(), setup)
	if got := windowOf(after); got["system"] != false || got["days"] != "daily" || got["startUtc"] != "22:00" || got["endUtc"] != "04:00" || got["timeZone"] != "Europe/Vienna" {
		t.Fatalf("the review does not show the window: %v", got)
	}
	// Somebody who read the review before does not agree to this one.
	w.admin().must(409, "POST", setups+"/"+setup+"/continue", seenRevision(before))
}

// The person agreed to a new place with the window that the review showed. While
// the setup waits for the approval of the pairing, somebody changes that window.
// The scheduler then stores no place and uses no approval. The setup says why
// and shows what applies now, also that the certificate follows the system
// again. Only that review finishes it.
func TestSystemSetupPairsOnlyWithTheWindowThatWasShown(t *testing.T) {
	for _, days := range []string{"off", "system"} {
		t.Run(days, func(t *testing.T) { pairsOnlyWithTheWindowThatWasShown(t, days) })
	}
}

// The place follows its system. Its approval waits while the system gets other
// hours, and those were not shown to anybody.
func TestSystemSetupPairsOnlyWithTheHoursThatWereShown(t *testing.T) {
	w := setupWorld(t)
	first, _ := w.draftSetup(w.admin(), w.newPlan(adminPlace(w)))
	w.runSetup(w.admin(), first)
	w.drive()
	done := w.get(setups + "/" + first)
	w.expect(done, "state", "finished")
	system := "/api/v1/consumers/" + placeOf(done, 0)["consumerId"].(string)
	setup, _ := w.draftSetup(w.admin(), map[string]any{"certificateId": done["certificateId"], "unattended": true, "places": []map[string]any{authPlace(w)}})
	out := w.continueSetup(w.admin(), setup)
	w.approveSetupStep(w.admin(), out)
	w.admin().must(204, "PUT", system+"/delivery-window", map[string]any{"current": "off", "days": "daily", "startUtc": "22:00", "endUtc": "04:00"})
	w.drive()
	if n := w.count(`SELECT count(*) FROM bindings`); n != 1 {
		t.Fatalf("%d places: one was added with hours that nobody agreed to", n)
	}
	stopped := w.readSetup(w.admin(), setup)
	w.expectStep(stopped, "place", 0, "person", "continue", "failed")
	w.admin().must(200, "POST", setups+"/"+setup+"/continue", seenRevision(stopped))
	w.runSetup(w.admin(), setup)
	w.drive()
	if n := w.count(`SELECT count(*) FROM bindings`); n != 2 {
		t.Fatalf("%d places: the fresh review did not add it", n)
	}
}

func pairsOnlyWithTheWindowThatWasShown(t *testing.T, days string) {
	w := setupWorld(t)
	first, _ := w.draftSetup(w.admin(), w.newPlan(adminPlace(w)))
	w.runSetup(w.admin(), first)
	w.drive()
	done := w.get(setups + "/" + first)
	w.expect(done, "state", "finished")
	system := "/api/v1/consumers/" + placeOf(done, 0)["consumerId"].(string)
	window := func(days, from, until string) {
		t.Helper()
		place := objects(w.get(system)["bindings"])[0]
		w.admin().must(204, "PUT", system+"/delivery-window", map[string]any{"current": place["deliveryWindowReview"], "place": place["id"], "days": days, "startUtc": from, "endUtc": until})
	}
	places := func() int { return w.count(`SELECT count(*) FROM bindings`) }
	window("daily", "22:00", "04:00")
	setup, _ := w.draftSetup(w.admin(), map[string]any{"certificateId": done["certificateId"], "unattended": true, "places": []map[string]any{authPlace(w)}})
	out := w.continueSetup(w.admin(), setup)
	if !slices.Contains(checkActions(reviewOf(out)), "pair") {
		t.Fatalf("the pairing needs no approval here: %v", out)
	}
	if _, told := placeOf(out, 0)["window"]; told {
		t.Fatalf("the stored plan is shown with its window: %v", placeOf(out, 0))
	}
	w.approveSetupStep(w.admin(), out)
	window(days, "", "")
	w.drive()
	if places() != 1 {
		t.Fatal("the place was added with a window that nobody agreed to")
	}
	if n := w.count(`SELECT count(*) FROM approvals WHERE state='active' AND action='pair'`); n != 1 {
		t.Fatalf("%d approvals are left", n)
	}
	stopped := w.readSetup(w.admin(), setup)
	w.expectStep(stopped, "place", 0, "person", "continue", "failed")
	if problem := fmt.Sprint(setupStep(stopped, "place", 0)["problem"]); !strings.Contains(problem, "the maintenance window of this certificate on the system changed") {
		t.Fatalf("the setup does not say why: %s", problem)
	}
	w.expect(stopped, "needs", "repair")
	if got, _ := objects(reviewOf(stopped)["places"])[0]["window"].(map[string]any); got["system"] != (days == "system") || got["days"] != "off" {
		t.Fatalf("the review does not show what applies now: %v", got)
	}
	// The page that stopped sends its own revision. The one from before is refused and changes nothing.
	w.admin().must(409, "POST", setups+"/"+setup+"/continue", seenRevision(out))
	// Any time and an unrestricted system allow the same hours today, but
	// only the latter follows later edits. Switching between them must also
	// invalidate the button on the stopped page.
	next := "off"
	if days == "off" {
		next = "system"
	}
	window(next, "", "")
	w.admin().must(409, "POST", setups+"/"+setup+"/continue", seenRevision(stopped))
	stopped = w.readSetup(w.admin(), setup)
	if got, _ := objects(reviewOf(stopped)["places"])[0]["window"].(map[string]any); got["system"] != (next == "system") || got["days"] != "off" {
		t.Fatalf("the new review does not show the change of inheritance: %v", got)
	}
	if n := w.count(`SELECT count(*) FROM approvals WHERE state='active' AND action='pair'`); n != 1 || places() != 1 {
		t.Fatalf("the refused step left %d approvals and %d places", n, places())
	}
	w.admin().must(200, "POST", setups+"/"+setup+"/continue", seenRevision(stopped))
	w.runSetup(w.admin(), setup)
	w.drive()
	w.expect(w.get(setups+"/"+setup), "state", "finished")
	if places() != 2 {
		t.Fatal("the fresh review did not add the place")
	}
}
