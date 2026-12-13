package e2e_test

import (
	"regexp"
	"strings"
	"testing"
)

const alertsClear = "/api/v1/alerts/clear"

var clearTokenPattern = regexp.MustCompile(`^[0-9a-f]{64}$`)

// openAlertFor returns the open alert of the certificate with this condition,
// as the client sees it, or nil.
func openAlertFor(c *client, certificate, condition string) map[string]any {
	c.w.t.Helper()
	for _, a := range objects(c.must(200, "GET", "/api/v1/alerts", nil)["alerts"]) {
		if a["objectId"] == certificate && a["condition"] == condition && a["state"] == "open" {
			return a
		}
	}
	return nil
}

// clearState returns the token of the open alert and whether it is cleared for
// the client; it fails when the alert is not listed open or has no valid token.
func clearState(c *client, certificate, condition string) (string, bool) {
	c.w.t.Helper()
	a := openAlertFor(c, certificate, condition)
	if a == nil {
		c.w.t.Fatalf("alert %s not listed open", condition)
	}
	token, _ := a["clearToken"].(string)
	if !clearTokenPattern.MatchString(token) {
		c.w.t.Fatalf("alert %s: clearToken %q", condition, token)
	}
	cleared, present := a["cleared"]
	if present && cleared != true {
		c.w.t.Fatalf("alert %s: cleared is %v, only true or absent", condition, cleared)
	}
	return token, cleared == true
}

func TestClearingAlertsIsPersonalAndKeepsThemOpen(t *testing.T) {
	w := newWorld(t)
	admin := w.admin()
	viewer := w.user("viewer")
	raise := func(condition, message string) {
		t.Helper()
		if err := w.app.Audit.RaiseAlert(w.ctx, w.app.DB.SQL(), "certificate", w.certID, condition, message); err != nil {
			t.Fatal(err)
		}
	}
	openRows := func() int {
		return w.count(`SELECT COUNT(*) FROM alerts WHERE object_id=? AND state='open'`, w.certID)
	}
	raise("expiring", "Near expiry")
	raise("clock_skew", "the server clock and the CA dates disagree")

	adminToken, adminCleared := clearState(admin, w.certID, "expiring")
	viewerToken, viewerCleared := clearState(viewer, w.certID, "expiring")
	if adminCleared || viewerCleared {
		t.Fatal("a new alert is cleared before anybody cleared it")
	}

	// Refusals: the format is checked, the CSRF token is needed, and nothing changes.
	for _, body := range []any{
		map[string]any{"tokens": []string{}},
		map[string]any{},
		map[string]any{"tokens": []string{strings.ToUpper(adminToken)}},
		map[string]any{"tokens": []string{adminToken[:63]}},
		map[string]any{"tokens": []string{adminToken + "0"}},
		map[string]any{"tokens": []any{42}},
		map[string]any{"tokens": []string{adminToken}, "extra": true},
	} {
		if status, out := admin.do("POST", alertsClear, body, nil); status != 400 {
			t.Errorf("clear %v: %d %v", body, status, out)
		}
	}
	if status, _ := admin.do("POST", alertsClear, map[string]any{"tokens": []string{adminToken}}, map[string]string{"X-CSRF-Token": ""}); status != 403 {
		t.Errorf("clear without CSRF token: %d", status)
	}
	if _, cleared := clearState(admin, w.certID, "expiring"); cleared {
		t.Fatal("a refused request cleared the alert")
	}

	// An unknown token has no effect.
	admin.must(204, "POST", alertsClear, map[string]any{"tokens": []string{strings.Repeat("0", 64)}})
	if _, cleared := clearState(admin, w.certID, "expiring"); cleared {
		t.Fatal("an unknown token cleared the alert")
	}

	// The viewer clears for themself only.
	viewer.must(204, "POST", alertsClear, map[string]any{"tokens": []string{viewerToken}})
	if _, cleared := clearState(viewer, w.certID, "expiring"); !cleared {
		t.Fatal("the viewer's own clearing did not apply")
	}
	if _, cleared := clearState(admin, w.certID, "expiring"); cleared {
		t.Fatal("the viewer's clearing hid the alert for the admin")
	}
	if _, cleared := clearState(viewer, w.certID, "clock_skew"); cleared {
		t.Fatal("clearing one alert cleared another")
	}

	// A token of another account has no effect for the account it belongs to.
	if adminToken == viewerToken {
		t.Fatal("two readers received the same token")
	}
	skewAdmin, _ := clearState(admin, w.certID, "clock_skew")
	viewer.must(204, "POST", alertsClear, map[string]any{"tokens": []string{skewAdmin}})
	if _, cleared := clearState(viewer, w.certID, "clock_skew"); cleared {
		t.Fatal("the admin's token cleared the alert for the viewer")
	}
	if _, cleared := clearState(admin, w.certID, "clock_skew"); cleared {
		t.Fatal("the viewer cleared an alert for the admin")
	}

	// The admin clears for themself; repeating it is harmless.
	admin.must(204, "POST", alertsClear, map[string]any{"tokens": []string{adminToken}})
	admin.must(204, "POST", alertsClear, map[string]any{"tokens": []string{adminToken}})
	if _, cleared := clearState(admin, w.certID, "expiring"); !cleared {
		t.Fatal("the admin's own clearing did not apply")
	}

	// Clearing changes no status: both stay open in the list and for monitoring.
	if n := openRows(); n != 2 {
		t.Fatalf("%d open alerts after clearing, want 2", n)
	}
	for _, c := range []*client{admin, viewer} {
		for _, a := range objects(c.must(200, "GET", "/api/v1/alerts?state=open", nil)["alerts"]) {
			if a["objectId"] == w.certID && a["state"] != "open" {
				t.Errorf("state %v after clearing", a["state"])
			}
		}
	}
	if n := w.count(`SELECT COUNT(*) FROM audit_log WHERE action='alert.closed'`); n != 0 {
		t.Errorf("%d alert.closed events from clearing", n)
	}

	// A new alert stays visible to both.
	raise("issuance_failed", "Waiting for the CA.")
	for _, c := range []*client{admin, viewer} {
		if _, cleared := clearState(c, w.certID, "issuance_failed"); cleared {
			t.Fatal("a new alert arrived cleared")
		}
	}

	// Repeated monitoring of the same failure must not undo Clear all.
	raise("expiring", "Near expiry")
	if same, cleared := clearState(viewer, w.certID, "expiring"); !cleared || same != viewerToken {
		t.Fatal("an unchanged observation brought back the alert")
	}
	raise("expiring", "Urgent expiry")
	viewer.must(204, "POST", alertsClear, map[string]any{"tokens": []string{viewerToken}})
	changed, cleared := clearState(viewer, w.certID, "expiring")
	if changed == viewerToken || cleared {
		t.Fatal("a change to the same open alert was hidden")
	}
	viewer.must(204, "POST", alertsClear, map[string]any{"tokens": []string{changed}})
	// Same message and clock tick, but a new occurrence.
	if err := w.app.Audit.CloseAlert(w.ctx, w.app.DB.SQL(), "certificate", w.certID, "expiring"); err != nil {
		t.Fatal(err)
	}
	raise("expiring", "Urgent expiry")
	again, cleared := clearState(viewer, w.certID, "expiring")
	if cleared || again == changed || again == viewerToken {
		t.Fatalf("a recurrence is cleared %v, token renewed %v", cleared, again != viewerToken)
	}
	if _, cleared := clearState(admin, w.certID, "expiring"); cleared {
		t.Fatal("a recurrence is cleared for the admin")
	}
	viewer.must(204, "POST", alertsClear, map[string]any{"tokens": []string{viewerToken}})
	admin.must(204, "POST", alertsClear, map[string]any{"tokens": []string{adminToken}})
	for _, c := range []*client{admin, viewer} {
		if _, cleared := clearState(c, w.certID, "expiring"); cleared {
			t.Fatal("a stale token cleared the recurrence")
		}
	}
	if n := openRows(); n != 3 {
		t.Fatalf("%d open alerts at the end, want 3", n)
	}
}

func TestClearingAlertsRespectsCurrentTeamAccess(t *testing.T) {
	w := newWorld(t)
	w.configure(options{noBinding: true})
	admin, reader := w.admin(), w.user("scoped")
	team := id(w, admin.must(201, "POST", "/api/v1/teams", map[string]any{
		"name": "Engineering", "memberSources": []map[string]any{{"source": "local", "principal": w.userID("scoped-user"), "access": "read"}},
	}))
	assign := func(owner string) {
		admin.must(204, "PUT", "/api/v1/certificates/"+w.certID+"/owner-team", map[string]any{"teamId": owner})
	}
	assign(team)
	if err := w.app.Audit.RaiseAlert(w.ctx, w.app.DB.SQL(), "certificate", w.certID, "expiring", "Near expiry"); err != nil {
		t.Fatal(err)
	}
	token, _ := clearState(reader, w.certID, "expiring")
	assign("")
	if openAlertFor(reader, w.certID, "expiring") != nil {
		t.Fatal("alert still visible after losing access")
	}
	clear := func() { reader.must(204, "POST", alertsClear, map[string]any{"tokens": []string{token}}) }
	clear()
	assign(team)
	if _, cleared := clearState(reader, w.certID, "expiring"); cleared {
		t.Fatal("a token cleared an alert outside the reader's team")
	}
	clear()
	if _, cleared := clearState(reader, w.certID, "expiring"); !cleared {
		t.Fatal("could not clear visible team alert")
	}
}
