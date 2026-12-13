package e2e_test

import (
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/approval"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/entradouble"
)

const approvals = "/api/v1/approvals"

// approverAlerts are the open approver_disabled alerts by approval.
func (w *world) approverAlerts() map[string]map[string]any {
	w.t.Helper()
	out := map[string]map[string]any{}
	for _, a := range objects(w.get("/api/v1/alerts")["alerts"]) {
		if a["state"] == "open" && a["condition"] == approval.ConditionApproverDisabled {
			out[a["objectId"].(string)] = a
		}
	}
	return out
}

func idsOf(v any) []string {
	out := []string{}
	for _, a := range objects(v) {
		out = append(out, a["id"].(string))
	}
	return out
}

func TestDisablingAnApproverRevokesTheUnspentAndAsksAboutTheStanding(t *testing.T) {
	w := newWorld(t)
	w.configure(options{})
	other := w.user("admin")
	otherID := w.userID("admin-user")
	give := func(c *client, password string, body map[string]any) string {
		t.Helper()
		if body["kind"] == "standing" {
			body["scopeHash"] = w.standingScopeHash(c, w.certID)
		}
		body["password"] = password
		return id(w, c.must(201, "POST", approvals, body))
	}
	single := func() map[string]any {
		return map[string]any{"kind": "single_use", "action": "force_renew", "objects": []map[string]any{{"type": "certificate", "id": w.certID}}}
	}
	standing := func() map[string]any {
		return map[string]any{"kind": "standing", "certificateId": w.certID, "actions": []string{"renew"}, "expiresInMinutes": 90}
	}
	state := func(id string) map[string]any {
		t.Helper()
		for _, a := range objects(w.get(approvals)["approvals"]) {
			if a["id"] == id {
				return a
			}
		}
		t.Fatalf("no approval %s", id)
		return nil
	}

	once := give(other, userPassword, single())
	grant := give(other, userPassword, standing())
	mine := give(w.admin(), adminPassword, single())

	// What disabling does is said before it is done.
	before := w.get(users + "/" + otherID + "/approvals")
	if got := idsOf(before["singleUse"]); !slices.Equal(got, []string{once}) {
		t.Errorf("single-use of the user: %v", got)
	}
	if got := idsOf(before["standing"]); !slices.Equal(got, []string{grant}) {
		t.Errorf("standing of the user: %v", got)
	}
	if len(w.approverAlerts()) != 0 || state(once)["state"] != "active" {
		t.Error("looking changed something")
	}

	out := w.admin().must(200, "POST", users+"/"+otherID+"/disable", confirmed(nil))
	if got := idsOf(out["revokedApprovals"]); !slices.Equal(got, []string{once}) {
		t.Errorf("revoked: %v", got)
	}
	if got := idsOf(out["standingApprovals"]); !slices.Equal(got, []string{grant}) {
		t.Errorf("standing: %v", got)
	}
	adminID := w.userID("admin")
	if a := state(once); a["state"] != "revoked" || a["revokedBy"] != adminID {
		t.Errorf("the unspent single-use approval: %v", a)
	}
	if state(grant)["state"] != "active" || state(mine)["state"] != "active" {
		t.Errorf("standing %v, another's %v", state(grant)["state"], state(mine)["state"])
	}
	if n := w.count(`SELECT COUNT(*) FROM audit_log WHERE action='approval.revoked' AND object_id=? AND detail LIKE '%approver_disabled%'`, once); n != 1 {
		t.Errorf("%d audit rows for the revocation", n)
	}
	alerts := w.approverAlerts()
	a := alerts[grant]
	if len(alerts) != 1 || a == nil || a["objectType"] != "approval" || a["certificateId"] != w.certID || a["objectName"] != "lab wildcard" || a["severity"] != "warning" {
		t.Fatalf("alerts: %v", alerts)
	}
	// Disabling again says what is left and opens nothing twice.
	out = w.admin().must(200, "POST", users+"/"+otherID+"/disable", confirmed(nil))
	if len(idsOf(out["revokedApprovals"])) != 0 || !slices.Equal(idsOf(out["standingApprovals"]), []string{grant}) {
		t.Errorf("a second disable: %v", out)
	}
	if again := w.approverAlerts()[grant]; again == nil || again["occurrences"] != a["occurrences"] {
		t.Errorf("the alert after a second disable: %v", again)
	}
	// Nothing is approved in the name of a disabled account, whatever session
	// asked for it.
	if _, err := w.app.Service.Approvals.Create(w.ctx, otherID, approval.CreateInput{Kind: approval.SingleUse, Action: approval.ActionForceRenew,
		Objects: []approval.Ref{{Type: "certificate", ID: w.certID}}}); err == nil || !strings.Contains(err.Error(), "disabled") {
		t.Errorf("an approval in the name of a disabled account: %v", err)
	}

	// Revoked: closed.
	w.admin().must(200, "POST", approvals+"/"+grant+"/revoke", w.approvalRevokeBody(grant))
	if n := len(w.approverAlerts()); n != 0 {
		t.Errorf("%d alerts after the revocation", n)
	}

	enable := func() {
		t.Helper()
		w.admin().must(200, "POST", users+"/"+otherID+"/enable", confirmed(nil))
	}
	disable := func() {
		t.Helper()
		w.admin().must(200, "POST", users+"/"+otherID+"/disable", confirmed(nil))
	}
	grantAgain := func() string {
		t.Helper()
		enable()
		other := w.newClient()
		other.signIn("admin-user", userPassword)
		next := give(other, userPassword, standing())
		disable()
		if w.approverAlerts()[next] == nil {
			t.Fatalf("no alert for %s", next)
		}
		return next
	}

	// Replaced by another administrator: closed.
	grantAgain()
	give(w.admin(), adminPassword, standing())
	if n := len(w.approverAlerts()); n != 0 {
		t.Errorf("%d alerts after the replacement", n)
	}
	// Expired: closed by the next scan.
	grantAgain()
	w.clk.Advance(91 * time.Minute)
	w.step()
	if n := len(w.approverAlerts()); n != 0 {
		t.Errorf("%d alerts after the expiry", n)
	}
	// Enabled again: the approver is not disabled any more.
	next := grantAgain()
	enable()
	if n := len(w.approverAlerts()); n != 0 || state(next)["state"] != "active" {
		t.Errorf("%d alerts after enabling", n)
	}
}

// Freshness is judged without comparing the two clocks, so an old sign-in is
// old whatever is known about this server's clock.
func TestAnOldSignInIsNotBlamedOnTheServerClock(t *testing.T) {
	w, d, c, body := approvalWorld(t)
	d.Set(entradouble.Faults{Claims: func(m map[string]any) { m["auth_time"] = w.clk.Now().Add(-time.Minute).Unix() }})
	if err := w.app.Service.Audit.RaiseAlert(w.ctx, w.app.DB.SQL(), "certificate", w.certID, "clock_skew", "the server clock and the CA dates disagree"); err != nil {
		t.Fatal(err)
	}
	_, flow := confirm(w, d, c, approvals+"/reauth", body, entradouble.Admin)
	if problem, _ := flow["problem"].(map[string]any); problem["code"] != "auth_not_fresh" {
		t.Errorf("with the clock alert open: %v", flow)
	}
}

// Disabling a user and taking their approvals away is one change. A revocation
// that fails leaves the user as they were.
func TestADisableWhoseRevocationFailsChangesNothing(t *testing.T) {
	w := newWorld(t)
	w.configure(options{})
	other := w.user("admin")
	otherID := w.userID("admin-user")
	once := id(w, other.must(201, "POST", approvals, map[string]any{"kind": "single_use", "action": "force_renew",
		"objects": []map[string]any{{"type": "certificate", "id": w.certID}}, "password": userPassword}))
	exec := func(statement string) {
		t.Helper()
		if _, err := w.app.DB.SQL().ExecContext(w.ctx, statement); err != nil {
			t.Fatal(err)
		}
	}
	exec(`CREATE TRIGGER revocation_fails BEFORE UPDATE ON approvals BEGIN SELECT RAISE(ABORT, 'the disk is full'); END`)

	w.admin().must(500, "POST", users+"/"+otherID+"/disable", confirmed(nil))

	if n := w.count(`SELECT disabled FROM users WHERE id=?`, otherID); n != 0 {
		t.Error("the user was disabled although their approvals were not revoked")
	}
	other.must(200, "GET", session, nil)
	if n := w.count(`SELECT COUNT(*) FROM approvals WHERE id=? AND revoked_ms IS NULL`, once); n != 1 {
		t.Error("the approval is not as it was")
	}
	if n := w.count(`SELECT COUNT(*) FROM audit_log WHERE action IN ('user.disabled','approval.revoked')`); n != 0 {
		t.Errorf("%d audit rows of a change that did not happen", n)
	}

	exec(`DROP TRIGGER revocation_fails`)
	out := w.admin().must(200, "POST", users+"/"+otherID+"/disable", confirmed(nil))
	if got := idsOf(out["revokedApprovals"]); !slices.Equal(got, []string{once}) {
		t.Errorf("revoked: %v", got)
	}
}
