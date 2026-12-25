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

// While nobody chose who issues the certificate, no name is called impossible:
// an own CA needs no proof, so a missing DNS provider may not matter.
func TestSetupSaysNothingAboutNamesBeforeTheAuthorityIsChosen(t *testing.T) {
	w := newWorld(t)
	c := w.admin()
	w.caID = id(w, c.must(201, "POST", "/api/v1/ca-profiles", w.caBody("lab ca", nil)))
	_, _, _, settings, _ := adcsFixture(w)
	own := id(w, c.must(201, "POST", adcsPath, settings))
	conn := id(w, c.must(201, "POST", "/api/v1/connection-profiles", map[string]any{"name": "Branch firewall", "adapter": "fortios", "host": w.dev.Host,
		"port": w.dev.Port, "environment": "lab", "pins": []string{w.dev.FactoryPin()}, "token": w.dev.Token, "allowLoopback": true}))
	check := func(ca string) map[string]any {
		t.Helper()
		plan := map[string]any{"places": []any{}, "names": []string{"svc.lab.test"}}
		if ca != "" {
			plan["caProfileId"] = ca
		}
		out := c.must(200, "POST", setups+"/check", map[string]any{"connectionProfileId": conn, "plan": plan})
		if out["caProfileId"] != ca {
			t.Fatalf("the check names the authority %v, want %q", out["caProfileId"], ca)
		}
		return objects(out["names"])[0]
	}
	if n := check(""); n["unchecked"] != true || n["reason"] != nil || n["ok"] == true {
		t.Fatalf("before the choice: %v", n)
	}
	if n := check(own); n["ok"] != true {
		t.Fatalf("with an own CA: %v", n)
	}
	if n := check(w.caID); n["ok"] == true || n["reason"] != "no DNS provider is set up" {
		t.Fatalf("with a public CA: %v", n)
	}
}

// The name check happens before Review, while the console is still choosing
// names. A working DNS provider cannot make a name fit an internal CA.
func TestSetupChecksNamesAgainstTheChosenAuthority(t *testing.T) {
	w := setupWorld(t)
	c := w.admin()
	own := id(w, c.must(201, "POST", issuingCAsPath, map[string]any{
		"name": "Site CA", "environment": "lab", "allowedNamePatterns": []string{"*.site.example.test"},
	}))
	_, _, _, settings, _ := adcsFixture(w)
	settings["allowedNames"] = []string{"web.site.example.test"}
	windows := id(w, c.must(201, "POST", adcsPath, settings))
	for ca, label := range map[string]string{own: "Site CA", windows: "Lab AD CS"} {
		body := w.setupBody(map[string]any{"places": []any{}, "caProfileId": ca,
			"names": []string{"web.site.example.test", "outside.example.test"}})
		out := c.must(200, "POST", setups+"/check", body)
		names := objects(out["names"])
		if len(names) != 2 || names[0]["ok"] != true || names[1]["ok"] != false ||
			names[1]["unchecked"] != nil || names[1]["beyondTeam"] != nil ||
			!strings.Contains(fmt.Sprint(names[1]["reason"]), label+" does not allow") {
			t.Errorf("%s name check: %v", label, names)
		}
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
