package e2e_test

import (
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/notify"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/notifydouble"
)

// A setup that waits for an administrator tells the ones who can help, with the
// person, the system and the certificate, and nobody of another team.
func TestWaitingSetupTellsWhoCanApprove(t *testing.T) {
	w := setupWorld(t)
	admin, manager, other := w.admin(), w.user("scoped"), w.newClient()
	admin.must(201, "POST", "/api/v1/users", confirmed(map[string]any{"username": "operations-user", "password": userPassword, "role": "scoped"}))
	other.signIn("operations-user", userPassword)
	h := notifydouble.StartWebhook(t, w.clk.Now(), nil)
	events := admin.must(200, "GET", rulePath, nil)["event_options"].(map[string]any)[notify.Immediately]
	channel := map[string]string{}
	team := func(name, user string) string {
		out := id(w, admin.must(201, "POST", "/api/v1/teams", map[string]any{"name": name, "allowedNamePatterns": []string{"*.example.test"}, "caProfileIds": []string{w.caID}, "dnsProfileIds": []string{w.dnsID},
			"connectionProfileIds": []string{w.connID}, "memberSources": []map[string]any{{"source": "local", "principal": w.userID(user), "access": "manage"}}}))
		channel[name] = id(w, admin.must(201, "POST", channelPath, webhookInput(name, h, newNotificationSecret())))
		admin.must(201, "POST", rulePath, map[string]any{"name": name, "events": events, "channel_ids": []string{channel[name]}, "delivery": notify.Immediately, "team_id": out})
		return out
	}
	mine := team("Engineering", "scoped-user")
	team("Operations", "operations-user")

	alerts := func(c *client) (out []map[string]any) {
		for _, a := range objects(c.must(200, "GET", "/api/v1/alerts", nil)["alerts"]) {
			if a["objectType"] == "system_setup" && a["state"] == "open" {
				out = append(out, a)
			}
		}
		return out
	}
	sent := func(name string) string {
		return strings.Join(w.ids(`SELECT payload FROM notification_outbox WHERE channel_id=? ORDER BY rowid`, channel[name]), "\n")
	}

	body := w.setupBody(w.newPlan(adminPlace(w)))
	body["ownerTeamId"] = mine
	setup := id(w, manager.must(201, "POST", setups, body))
	w.expect(w.continueSetup(manager, setup), "needs", "approval")
	w.drive()
	if got := alerts(admin); len(got) != 0 {
		t.Fatalf("an alert while the person may still be giving the approval: %v", got)
	}
	w.clk.Advance(2 * time.Minute)
	w.drive()
	admin, manager = w.admin(), w.user("scoped")
	other = w.newClient()
	other.signIn("operations-user", userPassword)
	said := "scoped-user waits for an approval to secure Branch firewall with the certificate fw.example.test."
	for who, c := range map[string]*client{"administrator": admin, "team": manager} {
		if got := alerts(c); len(got) != 1 || got[0]["cause"].(map[string]any)["summary"] != said || got[0]["objectName"] != "Branch firewall" || got[0]["page"] != "secure/"+setup {
			t.Fatalf("%s reads %v", who, got)
		}
		var rows []map[string]any
		for _, row := range objects(c.must(200, "GET", "/api/v1/incidents", nil)["incidents"]) {
			if row["object"].(map[string]any)["id"] == setup {
				rows = append(rows, row)
			}
		}
		if len(rows) != 1 || rows[0]["summary"] != said || rows[0]["title"] != "Securing Branch firewall waits for an approval" {
			t.Fatalf("the overview of the %s says it as %v", who, rows)
		}
	}
	if got := alerts(other); len(got) != 0 || strings.Contains(sent("Operations"), "firewall") {
		t.Fatalf("another team reads %v, %s", got, sent("Operations"))
	}
	if got := sent("Engineering"); strings.Count(got, said) != 1 || !strings.Contains(got, "Approval needed: Branch firewall") {
		t.Fatalf("the channel of the team got %s", got)
	}
	w.drive()
	if n := w.count(`SELECT count(*) FROM audit_log WHERE action='alert.opened' AND object_type='system_setup'`); n != 1 {
		t.Fatalf("%d alerts for one wait", n)
	}

	w.runSetup(admin, setup)
	w.drive()
	w.expect(w.readSetup(admin, setup), "state", "finished")
	if got := alerts(admin); len(got) != 0 || !strings.Contains(sent("Engineering"), "Resolved: Branch firewall") {
		t.Fatalf("the alert stays: %v, %s", got, sent("Engineering"))
	}

	// Discarding it ends the alert with it.
	body["plan"] = w.newPlan(authPlace(w))
	setup = id(w, manager.must(201, "POST", setups, body))
	w.continueSetup(manager, setup)
	w.clk.Advance(2 * time.Minute)
	w.drive()
	admin, manager = w.admin(), w.user("scoped")
	if got := alerts(manager); len(got) != 1 {
		t.Fatalf("the second wait: %v", got)
	}
	manager.must(204, "DELETE", setups+"/"+setup, nil)
	if got := alerts(admin); len(got) != 0 {
		t.Fatalf("the alert of a setup that is gone: %v", got)
	}
}
