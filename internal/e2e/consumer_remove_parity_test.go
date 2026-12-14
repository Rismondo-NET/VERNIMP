package e2e_test

import (
	"strings"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/lifecycle"
)

// The detail's actions.remove reads the service's own removal check, so it
// never offers what DELETE then refuses and says the reason early: a
// preauthorized request rule of the server configuration, an approval stored
// in a form the server cannot read, and a hold on outbound work all keep the
// consumer in both places. Only a global administrator is told what holds a
// consumer; a team manager of its own team is told only that removal needs an
// administrator, and another team does not see the consumer at all.
func TestConsumerRemovalDetailAgreesWithDelete(t *testing.T) {
	w := newWorldWith(t, worldOptions{loopback: true})
	w.configure(options{})
	admin := w.admin()

	// Its own standing approval lists its binding: both the binding and the
	// approval hold it, in the detail and on DELETE. Once the binding is
	// gone, the standing approval of the certificate no longer names it.
	w.standing(admin, 60, "renew")
	r := w.removal(admin)
	if reason := str(r["reason"]); r["allowed"] != false || !strings.Contains(reason, "1 binding") || !strings.Contains(reason, "1 active approval") {
		t.Fatalf("removal with a binding and its standing approval: %v", r)
	}
	w.consumerRemovalRefused(admin, "it has a binding", "an active approval names it or one of its bindings")
	admin.must(204, "DELETE", "/api/v1/consumers/"+w.consumerID+"/bindings/"+w.bindingID, nil)
	if r := w.removal(admin); r["allowed"] != true {
		t.Fatalf("an unused consumer beside a standing approval: %v", r)
	}

	// A preauthorized request rule names the consumer: neither offered nor
	// removed, and both say why.
	w.app.Service.RequestPolicy = lifecycle.RequestPolicy{Preauthorized: []lifecycle.RequestGrant{{ConsumerID: w.consumerID}}}
	r = w.removal(admin)
	if r["allowed"] != false || !strings.Contains(str(r["reason"]), "1 preauthorized request rule in request_policy") {
		t.Fatalf("removal with a request rule: %v", r)
	}
	w.consumerRemovalRefused(admin, "a preauthorized request rule in the server configuration names it")
	w.app.Service.RequestPolicy = lifecycle.RequestPolicy{}

	// An approval in a form this server cannot read may name the consumer:
	// it holds it in both places until it is revoked or expires.
	now := w.clk.Now().UnixMilli()
	if _, err := w.app.DB.SQL().ExecContext(w.ctx, `INSERT INTO approvals(id,kind,state,action,objects,created_by,created_ms,expires_ms)
		VALUES('apv_unreadable','single_use','active','deliver','["`+w.consumerID+`"]','u',?,?)`, now, now+3600_000); err != nil {
		t.Fatal(err)
	}
	r = w.removal(admin)
	if r["allowed"] != false || !strings.Contains(str(r["reason"]), "1 active approval in a form this server cannot read") {
		t.Fatalf("removal with an unreadable approval: %v", r)
	}
	w.consumerRemovalRefused(admin, "an active approval is stored in a form this server cannot read")
	if _, err := w.app.DB.SQL().ExecContext(w.ctx, `UPDATE approvals SET state='revoked' WHERE id='apv_unreadable'`); err != nil {
		t.Fatal(err)
	}

	// A platform update holds outbound work: DELETE waits, and the detail
	// says so before anyone tries.
	w.app.Service.UpdateHold = func() (bool, error) { return true, nil }
	r = w.removal(admin)
	if r["allowed"] != false || !strings.Contains(str(r["reason"]), "platform update") {
		t.Fatalf("removal during an update hold: %v", r)
	}
	admin.must(409, "DELETE", "/api/v1/consumers/"+w.consumerID, nil)
	w.app.Service.UpdateHold = nil

	// Roles: a viewer, an operator and the team manager of the consumer's
	// own team are told only that an administrator removes consumers, and
	// DELETE refuses them; another team does not see the consumer.
	scoped := w.user("scoped")
	if status, out := admin.do("POST", "/api/v1/users", confirmed(map[string]any{"username": "other-team-user", "password": userPassword, "role": "scoped"}), nil); status != 201 {
		t.Fatalf("create the other team's user: %d %v", status, out)
	}
	otherTeam := w.newClient()
	otherTeam.signIn("other-team-user", userPassword)
	own := id(w, admin.must(201, "POST", "/api/v1/teams", map[string]any{"name": "Engineering",
		"memberSources": []map[string]any{{"source": "local", "principal": w.userID("scoped-user"), "access": "manage"}}}))
	admin.must(201, "POST", "/api/v1/teams", map[string]any{"name": "Operations",
		"memberSources": []map[string]any{{"source": "local", "principal": w.userID("other-team-user"), "access": "manage"}}})
	admin.must(204, "PUT", "/api/v1/consumers/"+w.consumerID+"/owner-team", map[string]any{"teamId": own})
	for role, c := range map[string]*client{"viewer": w.user("viewer"), "operator": w.user("operator"), "team manager": scoped} {
		if r := w.removal(c); r["allowed"] != false || r["reason"] != "Only an administrator can remove a consumer." {
			t.Fatalf("%s sees removal %v", role, r)
		}
		c.must(403, "DELETE", "/api/v1/consumers/"+w.consumerID, nil)
	}
	otherTeam.must(404, "GET", "/api/v1/consumers/"+w.consumerID, nil)

	// With nothing left, the administrator's detail offers it and DELETE
	// removes it.
	if r := w.removal(admin); r["allowed"] != true || str(r["reason"]) != "" {
		t.Fatalf("removal once nothing holds it: %v", r)
	}
	admin.must(204, "DELETE", "/api/v1/consumers/"+w.consumerID, nil)
}
