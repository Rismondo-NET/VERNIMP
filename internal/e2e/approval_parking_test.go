package e2e_test

import (
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/testutil/pebbletest"
)

func issueForApprovalParking(w *world) {
	w.t.Helper()
	c := w.admin()
	w.singleUse(c, "issue", [2]string{"certificate", w.certID})
	c.must(202, "POST", "/api/v1/certificates/"+w.certID+"/issue", nil)
	w.drive()
	if w.versionCount() != 1 {
		w.t.Fatalf("first version did not issue\n%s", w.jobs())
	}
}

func newApprovalParkedDelivery(t *testing.T) *world {
	t.Helper()
	w := productionWorld(t, options{noBinding: true})
	w.ca.DisableARI()
	issueForApprovalParking(w)
	w.bind(nil)
	scheduleRenewal(w)
	if a := consumerAlert(w, "approval_missing"); a["state"] != "open" || a["occurrences"] != float64(1) || w.hasDeployment() {
		t.Fatalf("expected the first refusal to park before creating a deployment: %v", a)
	}
	return w
}

// SQLite counts row changes even if the statement's transaction was rolled back.
// Keep a single connection here to see attempted as well as committed writes.
func approvalParkingChanges(w *world) int64 {
	w.t.Helper()
	var n int64
	if err := w.app.DB.SQL().QueryRowContext(w.ctx, `SELECT total_changes()`).Scan(&n); err != nil {
		w.t.Fatal(err)
	}
	return n
}

func TestApprovalParkedDeliverySkipsIdlePassesAndRestarts(t *testing.T) {
	w := newApprovalParkedDelivery(t)
	a := consumerAlert(w, "approval_missing")
	_, calls := w.outbound()
	for _, restart := range []bool{false, true} {
		if restart {
			w.restart()
		}
		w.app.DB.SQL().SetMaxOpenConns(1)
		before := approvalParkingChanges(w)
		for range 8 {
			w.clk.Advance(2 * time.Second)
			scheduleRenewal(w)
		}
		if after := approvalParkingChanges(w); after != before {
			t.Errorf("eight idle passes attempted %d row changes (restart=%v)", after-before, restart)
		}
		parked := consumerAlert(w, "approval_missing")
		for _, field := range []string{"id", "state", "occurrences", "updatedAt"} {
			w.expect(parked, field, a[field])
		}
		if _, after := w.outbound(); after != calls || w.hasDeployment() {
			t.Fatal("parked delivery tried to reach the device or made a deployment")
		}
	}
}

func TestApprovalParkedDeliveryWakesOnCoveringApproval(t *testing.T) {
	for _, kind := range []string{"standing", "single_use"} {
		t.Run(kind, func(t *testing.T) {
			w := newApprovalParkedDelivery(t)
			c := w.admin()
			var grant map[string]any
			switch kind {
			case "standing":
				grant = w.standing(c, 60, "deliver")
			case "single_use":
				grant = w.singleUse(c, "deliver", [2]string{"certificate", w.certID}, [2]string{"consumer", w.consumerID})
			}
			_, calls := w.outbound()
			scheduleRenewal(w)
			jobs := w.jobsOfKind("deploy")
			if len(jobs) != 1 || jobs[0]["state"] != "queued" || jobs[0]["approvalId"] != grant["id"] {
				t.Fatalf("the next pass must admit exactly one delivery with the grant: %v", jobs)
			}
			if _, after := w.outbound(); after != calls {
				t.Fatal("admission contacted the device")
			}
			w.drive()
			w.expect(w.deployment(), "state", "succeeded")
			w.expect(consumerAlert(w, "approval_missing"), "state", "closed")
			if kind == "single_use" {
				used := w.approvals(c)[id(w, grant)]
				w.expect(used, "state", "used")
				w.expect(used, "usedBy", jobs[0]["id"])
			}
			if got := len(w.jobsOfKind("deploy")); got != 1 {
				t.Errorf("got %d deploy jobs, want 1", got)
			}
		})
	}
}

func TestApprovalParkedDeliveryRechecksRevocationAndMissedEvent(t *testing.T) {
	w := newApprovalParkedDelivery(t)
	c := w.admin()
	grant := w.standing(c, 60, "deliver")
	c.must(200, "POST", "/api/v1/approvals/"+id(w, grant)+"/revoke", w.approvalRevokeBody(id(w, grant)))
	_, calls := w.outbound()
	scheduleRenewal(w)
	if _, after := w.outbound(); after != calls || w.hasDeployment() {
		t.Fatal("the creation event let a revoked grant admit a delivery")
	}
	w.expect(consumerAlert(w, "approval_missing"), "occurrences", float64(1))
	// Simulate a covering approval whose committed notification was missed.
	// The scheduler still has to read and admit it through the normal gate.
	if _, err := w.app.DB.SQL().ExecContext(w.ctx, `UPDATE approvals SET state='active' WHERE id=?`, id(w, grant)); err != nil {
		t.Fatal(err)
	}
	w.singleUse(c, "force_renew", [2]string{"certificate", w.certID})
	w.clk.Advance(14 * time.Minute)
	scheduleRenewal(w)
	if w.hasDeployment() {
		t.Fatal("delivery left the park before a matching event or safety check")
	}
	w.clk.Advance(5 * time.Minute)
	scheduleRenewal(w)
	if jobs := w.jobsOfKind("deploy"); len(jobs) != 1 || jobs[0]["approvalId"] != grant["id"] {
		t.Fatalf("the safety check missed the covering approval: %v", jobs)
	}
}

func TestApprovalParkedDeliveryRechecksInsideAdmission(t *testing.T) {
	w := newApprovalParkedDelivery(t)
	c := w.admin()
	grant := w.standing(c, 60, "deliver")
	// Make the grant unavailable after the read-only check, inside the
	// admission transaction. The refusal must roll back both changes.
	if _, err := w.app.DB.SQL().ExecContext(w.ctx, `CREATE TRIGGER revoke_during_admission AFTER INSERT ON deployments BEGIN
		UPDATE approvals SET state='revoked' WHERE certificate_id=NEW.certificate_id AND kind='standing'; END`); err != nil {
		t.Fatal(err)
	}
	scheduleRenewal(w)
	if w.hasDeployment() || len(w.jobsOfKind("deploy")) != 0 {
		t.Fatal("an approval invalidated during admission admitted a deployment")
	}
	w.expect(consumerAlert(w, "approval_missing"), "occurrences", float64(1))
	w.expect(w.approvals(c)[id(w, grant)], "state", "active")
}

func TestApprovalParkedDeliveryCountsAnotherEpisodeAfterUnpairing(t *testing.T) {
	w := newApprovalParkedDelivery(t)
	open := consumerAlert(w, "approval_missing")
	c := w.admin()
	c.must(204, "DELETE", "/api/v1/consumers/"+w.consumerID+"/bindings/"+w.bindingID, nil)
	scheduleRenewal(w)
	w.expect(consumerAlert(w, "approval_missing"), "state", "closed")
	w.bind(nil)
	scheduleRenewal(w)
	again := consumerAlert(w, "approval_missing")
	w.expect(again, "id", open["id"])
	w.expect(again, "state", "open")
	w.expect(again, "occurrences", float64(2))
}

func TestApprovalParkedDeliveryWakesWhenItsBindingChanges(t *testing.T) {
	w := newApprovalParkedDelivery(t)
	c := w.admin()
	grant := w.standing(c, 60, "deliver")
	c.must(200, "POST", "/api/v1/approvals/"+id(w, grant)+"/revoke", w.approvalRevokeBody(id(w, grant)))
	scheduleRenewal(w)
	if _, err := w.app.DB.SQL().ExecContext(w.ctx, `UPDATE approvals SET state='active' WHERE id=?`, id(w, grant)); err != nil {
		t.Fatal(err)
	}
	c.must(204, "PUT", endpointsPath(w.consumerID, w.bindingID), map[string]any{
		"endpoints": []map[string]any{{"host": w.dev.Host, "port": w.dev.Port, "sni": "fw.lab.example.test"}},
	})
	scheduleRenewal(w)
	if jobs := w.jobsOfKind("deploy"); len(jobs) != 1 || jobs[0]["approvalId"] != grant["id"] {
		t.Fatalf("the binding edit did not wake its parked delivery: %v", jobs)
	}
}

func TestApprovalParkedRenewalSkipsIdlePassesAndUsesSingleUseOnce(t *testing.T) {
	w := productionWorld(t, options{noBinding: true})
	w.ca.DisableARI()
	issueForApprovalParking(w)
	at, _ := renewalAt(w)
	w.clk.Set(at)
	orders := w.ca.Requests(pebbletest.PathNewOrder)
	scheduleRenewal(w)
	jobs := w.jobsOfKind("issue")
	if len(jobs) != 2 || jobs[0]["state"] != "needs_attention" {
		t.Fatalf("missing approval did not park a renewal: %v", jobs)
	}
	a := renewalAlert(w, "approval_missing")
	w.expect(a, "occurrences", float64(1))
	for _, restart := range []bool{false, true} {
		if restart {
			w.restart()
		}
		w.app.DB.SQL().SetMaxOpenConns(1)
		before := approvalParkingChanges(w)
		for range 8 {
			w.clk.Advance(2 * time.Second)
			scheduleRenewal(w)
		}
		if after := approvalParkingChanges(w); after != before {
			t.Errorf("eight idle renewal passes attempted %d row changes (restart=%v)", after-before, restart)
		}
	}
	open := renewalAlert(w, "approval_missing")
	w.expect(open, "updatedAt", a["updatedAt"])
	w.expect(open, "occurrences", float64(1))
	if got := w.ca.Requests(pebbletest.PathNewOrder); got != orders {
		t.Fatal("parked renewal placed an order")
	}
	c := w.admin()
	grant := w.singleUse(c, "renew", [2]string{"certificate", w.certID})
	scheduleRenewal(w)
	queued := w.jobsOfKind("issue")
	if len(queued) != 2 || queued[0]["id"] != jobs[0]["id"] || queued[0]["state"] != "queued" || queued[0]["approvalId"] != grant["id"] {
		t.Fatalf("the next pass must admit the parked renewal in place: %v", queued)
	}
	if renewalAlert(w, "approval_missing") != nil {
		t.Fatal("the admitted renewal still asks for approval")
	}
	used := w.approvals(c)[id(w, grant)]
	w.expect(used, "state", "used")
	w.expect(used, "usedBy", jobs[0]["id"])
}

func TestApprovalParkedRenewalWaitsForSafetyCheckWithoutMatchingEvent(t *testing.T) {
	w := productionWorld(t, options{noBinding: true})
	w.ca.DisableARI()
	issueForApprovalParking(w)
	at, _ := renewalAt(w)
	w.clk.Set(at)
	scheduleRenewal(w)
	c := w.admin()
	grant := w.standingFor(c, 60, nil, "renew")
	c.must(200, "POST", "/api/v1/approvals/"+id(w, grant)+"/revoke", w.approvalRevokeBody(id(w, grant)))
	scheduleRenewal(w)
	if _, err := w.app.DB.SQL().ExecContext(w.ctx, `UPDATE approvals SET state='active' WHERE id=?`, id(w, grant)); err != nil {
		t.Fatal(err)
	}
	w.clk.Advance(14 * time.Minute)
	scheduleRenewal(w)
	if jobs := w.jobsOfKind("issue"); len(jobs) != 2 || jobs[0]["state"] != "needs_attention" {
		t.Fatalf("the renewal attempted admission before the safety check: %v", jobs)
	}
	w.clk.Advance(5 * time.Minute)
	scheduleRenewal(w)
	if jobs := w.jobsOfKind("issue"); len(jobs) != 2 || jobs[0]["state"] != "queued" || jobs[0]["approvalId"] != grant["id"] {
		t.Fatalf("the renewal safety check missed the covering approval: %v", jobs)
	}
}
