package e2e_test

import "testing"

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
	if got := windowOf(before); got != nil {
		t.Fatalf("a window that the certificate does not have: %v", got)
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
