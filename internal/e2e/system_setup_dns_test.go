package e2e_test

import (
	"fmt"
	"strings"
	"testing"
)

// Two DNS providers list the zone of the system. VERNIMP takes the one that
// issued last, else the one that passed its test, and asks only if neither says
// anything.
func TestSetupWithTwoProvidersForTheZone(t *testing.T) {
	w := setupWorld(t)
	c := w.admin()
	first, second := w.dnsID, w.labDNS("lab dns 2", "example.test")
	check := func(chosen ...string) map[string]any {
		t.Helper()
		plan := w.newPlan(adminPlace(w))
		plan["dnsProfileIds"] = chosen
		return c.must(200, "POST", setups+"/check", w.setupBody(plan))
	}
	expect := func(out map[string]any, provider string, choices int) {
		t.Helper()
		name := objects(out["names"])[0]
		if got, _ := name["dnsProfileId"].(string); got != provider || name["ok"] != (provider != "") || len(objects(name["choices"])) != choices || len(objects(out["problems"])) != 0 && provider != "" {
			t.Fatalf("the check answers %v, want %q and %d choices", out, provider, choices)
		}
	}

	expect(check(), "", 2)
	expect(check(second), second, 2) // the choice stays, and can be changed
	expect(check(first), first, 2)

	c.must(200, "POST", "/api/v1/dns-profiles/"+second+"/test", map[string]any{})
	expect(check(), second, 0)
	expect(check(first), first, 0) // what the plan names counts

	w.certID = id(w, c.must(201, "POST", "/api/v1/certificates", map[string]any{"name": "Shop", "names": []string{"shop.example.test"}, "caProfileId": w.caID,
		"dnsProfileIds": []string{first}, "environment": "lab"}))
	w.issued()
	expect(check(), first, 0)

	w.dnsID = first
	setup, _ := w.draftSetup(c, w.newPlan(adminPlace(w)))
	if by := reviewOf(w.readSetup(c, setup))["validatedBy"]; len(by.([]any)) != 1 || by.([]any)[0] != "lab dns" {
		t.Fatalf("the review names %v", by)
	}
}

// Each zone keeps the provider the person chose for it. Two choices that cannot
// be in one certificate are refused at the name, and nothing is replaced.
func TestSetupKeepsTheProviderChosenForEachZone(t *testing.T) {
	w := setupWorld(t)
	c := w.admin()
	parent, both, child := w.dnsID, w.labDNS("Both", "example.test", "sub.example.test"), w.labDNS("Child", "sub.example.test")
	check := func(saved []string, choices map[string]string) (top, sub map[string]any, providers string) {
		t.Helper()
		plan := w.newPlan(adminPlace(w))
		plan["names"], plan["dnsProfileIds"] = []string{"shop.example.test", "shop.sub.example.test"}, saved
		body := w.setupBody(plan)
		if choices != nil {
			body["dnsChoices"] = choices
		}
		out := c.must(200, "POST", setups+"/check", body)
		names := objects(out["names"])
		return names[0], names[1], fmt.Sprint(out["dnsProfileIds"])
	}
	const conflict = "a certificate can use only one of Both and Child for sub.example.test"

	for name, tc := range map[string]struct {
		saved    []string
		top, sub string
	}{
		"chosen for each zone": {top: both, sub: child},
		"saved, then changed":  {saved: []string{parent, child}, top: both, sub: ""},
	} {
		choices := map[string]string{"example.test": tc.top}
		if tc.sub != "" {
			choices["sub.example.test"] = tc.sub
		}
		top, sub, _ := check(tc.saved, choices)
		if top["ok"] != true || top["dnsProfileId"] != both || len(objects(top["choices"])) != 2 {
			t.Fatalf("%s: the parent zone answers %v", name, top)
		}
		if reason, _ := sub["reason"].(string); sub["ok"] != false || sub["dnsProfileId"] != child || sub["zone"] != "sub.example.test" || len(objects(sub["choices"])) != 2 || reason != conflict {
			t.Fatalf("%s: the child zone answers %v", name, sub)
		}
	}
	// A list without zones says the same, in either order.
	for _, saved := range [][]string{{both, child}, {child, both}} {
		if _, sub, _ := check(saved, nil); sub["ok"] != false || !strings.Contains(fmt.Sprint(sub["reason"]), "sub.example.test") || len(objects(sub["choices"])) != 2 {
			t.Fatalf("%v answers %v", saved, sub)
		}
	}
	top, sub, providers := check(nil, map[string]string{"example.test": parent, "sub.example.test": child})
	if top["dnsProfileId"] != parent || sub["dnsProfileId"] != child || top["ok"] != true || sub["ok"] != true || len(objects(sub["choices"])) != 2 || providers != fmt.Sprint([]string{parent, child}) {
		t.Fatalf("two that fit answer %v and %v with %s", top, sub, providers)
	}
}
