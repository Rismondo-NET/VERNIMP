package e2e_test

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters"
	"github.com/Rismondo-NET/VERNIMP/internal/adapters/flytimp"
	"github.com/Rismondo-NET/VERNIMP/internal/adapters/fortios"
	"github.com/Rismondo-NET/VERNIMP/internal/approval"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

func (w *world) firstDeliveryApprovals(state string) int {
	w.t.Helper()
	return w.count(`SELECT count(*) FROM approvals WHERE action=? AND state=?`, approval.ActionFirstDelivery, state)
}

func (w *world) approveIssue(c *client) {
	w.t.Helper()
	w.approve(c, map[string]any{"kind": "single_use", "action": "issue", "objects": []map[string]any{{"type": "certificate", "id": w.certID}}})
}

// An approval for the first delivery never pays for a later one. Whatever paid
// for the first delivery, it is over with it, and a renewal after unattended
// delivery was ended waits for a person.
func TestFirstDeliveryApprovalNeverPaysForARenewal(t *testing.T) {
	renewOnly := func(w flytimpWorld) {
		w.approve(w.admin(), map[string]any{"kind": "standing", "certificateId": w.certID, "bindingIds": []string{}, "actions": []string{"renew"}})
	}
	for name, deliver := range map[string]func(w flytimpWorld, c *client){
		"unattended approved in the setup and revoked later": func(w flytimpWorld, c *client) {
			setup, _ := w.draftSetup(c, w.consolePlan())
			w.runSetup(c, setup)
			w.drive()
			for id, a := range w.approvals(w.admin()) {
				if a["kind"] == "standing" && a["state"] == "active" {
					w.admin().must(200, "POST", approvals+"/"+id+"/revoke", w.approvalRevokeBody(id))
				}
			}
			renewOnly(w)
		},
		"unattended approved by hand and narrowed later": func(w flytimpWorld, c *client) {
			binding := w.saveAndDeliver(c, flytimp.KindConsole, nil)
			w.approve(c, map[string]any{"kind": "standing", "certificateId": w.certID, "bindingIds": []string{binding}, "actions": []string{"renew", "deliver"}})
			w.approveIssue(c)
			w.issue()
			w.drive()
			renewOnly(w)
		},
		"two approvals for the first delivery": func(w flytimpWorld, c *client) {
			w.saveAndDeliver(c, flytimp.KindConsole, nil)
			need := c.must(200, "POST", approvals+"/preview", map[string]any{"action": approval.ActionFirstDelivery, "certificateId": w.certID, "consumerId": w.consumerID})
			w.approve(c, map[string]any{"kind": "single_use", "action": approval.ActionFirstDelivery, "objects": need["named"]})
			w.approveIssue(c)
			w.issue()
			w.drive()
			renewOnly(w)
			// It cannot be given for a place that was served either.
			w.expect(w.admin().must(400, "POST", approvals, map[string]any{"kind": "single_use", "action": approval.ActionFirstDelivery, "objects": need["named"], "password": adminPassword}),
				"error", "invalid approval: binding "+w.bindings(w.consumerID)[0].ID+" does not wait for its first delivery")
		},
	} {
		t.Run(name, func(t *testing.T) {
			w := productionConsole(t)
			deliver(w, w.admin())
			if w.d.Counts().Installs != 1 || w.firstDeliveryApprovals("active") != 0 {
				t.Fatalf("after the first delivery: %+v, %d approvals for it are left\n%s", w.d.Counts(), w.firstDeliveryApprovals("active"), w.jobs())
			}
			w.clk.Advance(w.versions()[0].NotAfter.Sub(w.clk.Now()) - 5*24*time.Hour)
			w.drive()
			if w.versionCount() != 2 || w.d.Counts().Installs != 1 {
				t.Fatalf("%d versions, %+v: the renewal was installed without an approval\n%s", w.versionCount(), w.d.Counts(), w.jobs())
			}
		})
	}
}

func (w *world) bindings(consumer string) []store.Binding {
	w.t.Helper()
	all, err := store.ListConsumerBindings(w.ctx, w.app.DB.SQL(), consumer)
	if err != nil {
		w.t.Fatal(err)
	}
	return all
}

// The approval ends with the place it was given for. What was agreed to lose is
// in the audit log from the moment it was agreed to.
func TestFirstDeliveryApprovalEndsWithThePlace(t *testing.T) {
	w := productionConsole(t)
	c := w.admin()
	lost := w.d.CurrentFingerprint()
	binding := w.saveAndDeliver(c, flytimp.KindConsole, nil)
	if d := w.auditDetail("binding.created"); d["replaced"] != lost || d["replaced_agreed_by"] != w.bindings(w.consumerID)[0].Replaced.Actor || d["replaced_agreed_by"] == "" {
		t.Fatalf("the audit log does not say who agreed to lose %s: %v", lost, d)
	}
	c.must(204, "DELETE", "/api/v1/consumers/"+w.consumerID+"/bindings/"+binding, nil)
	if w.firstDeliveryApprovals("active") != 0 || w.firstDeliveryApprovals("revoked") != 1 {
		t.Fatal("the approval outlived the place it was given for")
	}
}

// Continuing a setup after its delivery changes nothing that was agreed.
func TestTakingOverADeliveredSetupKeepsWhatWasAgreed(t *testing.T) {
	w := flytimpSetupWorld(t)
	setup, _ := w.draftSetup(w.admin(), w.consolePlan())
	w.runSetup(w.admin(), setup)
	w.drive()
	w.exec(`UPDATE system_setups SET state='open',author_id='nobody'`)
	w.user("admin")
	other := w.newClient()
	other.signIn("admin-user", userPassword)
	other.must(200, "POST", setups+"/"+setup+"/continue", seenRevision(w.readSetup(other, setup)))
	var agreed string
	if err := w.app.DB.SQL().QueryRowContext(w.ctx, `SELECT replaced FROM bindings`).Scan(&agreed); err != nil || agreed != "" {
		t.Fatalf("the delivered place agrees again to lose %s (%v)", agreed, err)
	}
}

// Where an approval of the first delivery would not be enough, nobody is asked
// for one: the step leads to the delivery, whose own approval is.
func TestFirstDeliveryNeverAsksForAnApprovalThatDoesNotCount(t *testing.T) {
	for name, start := range map[string]func(t *testing.T) (w *world, binding string){
		"the chain of a certificate signed by hand was not accepted": func(t *testing.T) (*world, string) {
			w := productionConsole(t)
			c := w.admin()
			upload := w.signedByHand(c)
			binding := w.saveAndDeliver(c, flytimp.KindConsole, nil)
			upload()
			w.exec(`UPDATE manual_certificate_requests SET untrusted_acknowledged=0`)
			return w.world, binding
		},
		"the version also goes to a place that no approval covers": func(t *testing.T) (*world, string) {
			w := setupWorld(t)
			c := w.admin()
			w.productionPlan(c)
			w.consumerID = id(w, c.must(201, "POST", "/api/v1/consumers", map[string]any{"name": "Branch firewall", "adapter": fortios.Type, "connectionProfileId": w.connID}))
			w.pairAndDeliver(c, adminPlace(w))
			w.approveIssue(c)
			w.issue()
			w.drive()
			w.approve(c, map[string]any{"kind": "single_use", "action": "force_renew", "objects": []map[string]any{{"type": "certificate", "id": w.certID}}})
			renewForRotation(w)
			w.drive()
			if w.versionCount() != 2 {
				t.Fatalf("no second version\n%s", w.jobs())
			}
			return w, w.pairAndDeliver(w.admin(), authPlace(w))
		},
	} {
		t.Run(name, func(t *testing.T) {
			w, binding := start(t)
			w.drive()
			waiting := w.waitingFor(binding)
			if problem, _ := waiting["problem"].(map[string]any); waiting["action"] != "deliver" || problem["message"] != "The first delivery needs an approval of its own. It is given with the delivery." {
				t.Fatalf("the place says %v\n%s", waiting, w.jobs())
			}
			if text := fmt.Sprint(w.alertFor("approval_missing")["message"]); !strings.HasPrefix(text, "Approve the delivery of ") {
				t.Fatalf("the alert reads: %s", text)
			}
			c := w.admin()
			place := w.bindings(w.consumerID)[slices.IndexFunc(w.bindings(w.consumerID), func(b store.Binding) bool { return b.ID == binding })]
			setup, draft := w.draftSetup(c, map[string]any{"places": []map[string]any{{"kind": place.Kind, "params": place.Params, "endpoints": place.Endpoints}}, "certificateId": w.certID})
			if asked := checkActions(reviewOf(draft)); slices.Contains(asked, approval.ActionFirstDelivery) {
				t.Fatalf("the setup asks for %v", asked)
			}
			if out, given := w.runSetup(c, setup); len(given) != 0 || setupStep(out, "place", 0)["action"] != "deliver" || out["needs"] != "repair" {
				t.Fatalf("the setup asked for %v and says %v", given, setupStep(out, "place", 0))
			}
			// The delivery it leads to ends the wait.
			w.bindingID = binding
			body := approveProxmoxPlan(w, c, w.versionCount())
			need := c.must(200, "POST", approvals+"/preview", map[string]any{"action": "deliver", "certificateId": w.certID, "consumerId": w.consumerID})
			w.approve(c, map[string]any{"kind": "single_use", "action": "deliver", "objects": need["named"]})
			c.must(202, "POST", "/api/v1/consumers/"+w.consumerID+"/redeploy", body)
			w.drive()
			if got := w.waitingFor(binding); got != nil || w.deploymentFor(w.consumerID).State != "succeeded" || w.firstDeliveryApprovals("active") != 0 {
				t.Fatalf("the delivery did not end it: %v\n%s", got, w.jobs())
			}
		})
	}
}

// pairAndDeliver is saveAndDeliver for a place with an address.
func (w *world) pairAndDeliver(c *client, place map[string]any) string {
	w.t.Helper()
	need := c.must(200, "POST", approvals+"/preview", map[string]any{"action": "pair", "certificateId": w.certID, "consumerId": w.consumerID,
		"bindingKind": place["kind"], "bindingParams": map[string]string{}, "firstDelivery": true})
	w.approve(c, map[string]any{"kind": "single_use", "action": "pair", "objects": need["named"]})
	return id(w, c.must(201, "POST", "/api/v1/consumers/"+w.consumerID+"/bindings", map[string]any{"certificateId": w.certID, "kind": place["kind"],
		"endpoints": place["endpoints"], "firstDelivery": "automatic"}))
}

// timedConsole notes how long the reading of a system may take.
type timedConsole struct {
	*flytimp.Adapter
	limits *[]time.Duration
}

func (a timedConsole) ReadBack(ctx context.Context, t adapters.Target, name string, b []adapters.Binding) (adapters.State, error) {
	left := time.Duration(0)
	if end, ok := ctx.Deadline(); ok {
		left = end.Sub(clock.Real().Now())
	}
	*a.limits = append(*a.limits, left)
	return a.Adapter.ReadBack(ctx, t, name, b)
}

// A person waits while the system is read. Reading ends before the server would
// close the answer, also with a system that never answers.
func TestReadingASystemForAPersonHasALimit(t *testing.T) {
	w := productionConsole(t)
	var limits []time.Duration
	registry := w.app.Service.Adapters.With(timedConsole{flytimp.New(), &limits})
	w.app.Service.Adapters, w.app.Deployer.Adapters = registry, registry
	c := w.admin()
	w.draftSetup(c, w.consolePlan())
	w.saveAndDeliver(c, flytimp.KindConsole, nil)
	if len(limits) < 2 || slices.ContainsFunc(limits, func(d time.Duration) bool { return d <= 0 || d > 30*time.Second }) {
		t.Fatalf("the system was read with these limits: %v", limits)
	}
}
