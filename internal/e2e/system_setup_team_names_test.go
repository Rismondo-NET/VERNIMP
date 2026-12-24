package e2e_test

import (
	"fmt"
	"strings"
	"testing"
)

// The guided flow says at the name that the team may not use it, before
// anybody waits for an answer. An administrator may go beyond the team.
func TestSetupSaysWhichNamesTheTeamMayUse(t *testing.T) {
	w := setupWorld(t)
	admin, manager := w.admin(), w.user("scoped")
	policy := map[string]any{"name": "Engineering", "caProfileIds": []string{w.caID}, "dnsProfileIds": []string{w.dnsID}, "connectionProfileIds": []string{w.connID},
		"memberSources": []map[string]any{{"source": "local", "principal": w.userID("scoped-user"), "access": "manage"}}}
	team := id(w, admin.must(201, "POST", "/api/v1/teams", policy))
	body := w.setupBody(w.newPlan(adminPlace(w)))
	body["ownerTeamId"] = team
	expect := func(c *client, reason string) {
		t.Helper()
		out := c.must(200, "POST", setups+"/check", body)
		name := objects(out["names"])[0]
		if got, _ := name["reason"].(string); got != reason || name["ok"] != (reason == "") || (name["beyondTeam"] == true) != (reason != "") {
			t.Fatalf("the check says %v, want %q", name, reason)
		}
	}
	expect(manager, "Engineering may not use any names yet")
	expect(admin, "")
	policy["allowedNamePatterns"] = []string{"*.other.example.test"}
	admin.must(200, "PUT", "/api/v1/teams/"+team, policy)
	expect(manager, "Engineering may not use this name")
	policy["allowedNamePatterns"] = []string{"*.example.test"}
	admin.must(200, "PUT", "/api/v1/teams/"+team, policy)
	expect(manager, "")

	// The review of an administrator says it in the same words.
	policy["allowedNamePatterns"] = []string{}
	admin.must(200, "PUT", "/api/v1/teams/"+team, policy)
	setup := id(w, admin.must(201, "POST", setups, body))
	if beyond := fmt.Sprint(reviewOf(w.readSetup(admin, setup))["beyondTeam"]); !strings.Contains(beyond, "the team may not use any names") {
		t.Fatalf("the review says %v", beyond)
	}
}

// A CA that needs no DNS changes nothing about what the team may use.
func TestSetupSaysWhichNamesTheTeamMayUseWithoutDNS(t *testing.T) {
	w := setupWorld(t)
	admin, manager := w.admin(), w.user("scoped")
	_, _, _, settings, _ := adcsFixture(w)
	ca := id(w, admin.must(201, "POST", adcsPath, settings))
	policy := map[string]any{"name": "Engineering", "caProfileIds": []string{ca}, "dnsProfileIds": []string{}, "connectionProfileIds": []string{w.connID},
		"memberSources": []map[string]any{{"source": "local", "principal": w.userID("scoped-user"), "access": "manage"}}}
	team := id(w, admin.must(201, "POST", "/api/v1/teams", policy))
	body := w.setupBody(map[string]any{"places": []any{}, "names": []string{"svc.lab.test"}, "caProfileId": ca})
	body["ownerTeamId"] = team
	expect := func(c *client, reason string) {
		t.Helper()
		name := objects(c.must(200, "POST", setups+"/check", body)["names"])[0]
		if got, _ := name["reason"].(string); got != reason || name["ok"] != (reason == "") || (name["beyondTeam"] == true) != (reason != "") {
			t.Fatalf("the check says %v, want %q", name, reason)
		}
	}
	expect(manager, "Engineering may not use any names yet")
	expect(admin, "")
	policy["allowedNamePatterns"] = []string{"*.other.test"}
	admin.must(200, "PUT", "/api/v1/teams/"+team, policy)
	expect(manager, "Engineering may not use this name")
	policy["allowedNamePatterns"] = []string{"*.lab.test"}
	admin.must(200, "PUT", "/api/v1/teams/"+team, policy)
	expect(manager, "")
}
