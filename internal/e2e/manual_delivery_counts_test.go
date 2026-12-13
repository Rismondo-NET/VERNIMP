package e2e_test

import (
	"testing"
	"time"
)

func consumerAlert(w *world, condition string) map[string]any {
	w.t.Helper()
	for _, a := range objects(w.get("/api/v1/alerts")["alerts"]) {
		if a["objectType"] == "consumer" && a["objectId"] == w.consumerID && a["condition"] == condition {
			return a
		}
	}
	return nil
}

func TestAManualDeliveryOfAVersionIsNotRepeatedByTheScheduler(t *testing.T) {
	w := productionWorld(t, options{noBinding: true})
	c := w.admin()
	w.singleUse(c, "issue", [2]string{"certificate", w.certID})
	c.must(202, "POST", "/api/v1/certificates/"+w.certID+"/issue", nil)
	w.drive()
	if w.versionCount() != 1 {
		t.Fatalf("not issued\n%s", w.jobs())
	}
	const condition = "approval_missing"
	if consumerAlert(w, condition) != nil {
		t.Fatal("an unpaired consumer is waiting for delivery approval")
	}

	// Pair the already-issued version's certificate under a separate approval.
	w.bind(nil)
	scheduleRenewal(w)
	opened := consumerAlert(w, condition)
	if opened["state"] != "open" || opened["certificateId"] != w.certID || w.hasDeployment() {
		t.Fatalf("want an open approval alert and no deployment: %v", opened)
	}
	w.clk.Advance(2 * time.Second)
	scheduleRenewal(w)
	waiting := consumerAlert(w, condition)
	if waiting["state"] != "open" || waiting["id"] != opened["id"] || w.hasDeployment() {
		t.Fatalf("approval is still missing, want the same open alert and no deployment: %v", waiting)
	}
	t.Logf("waiting for approval across one pass: occurrences %v -> %v", opened["occurrences"], waiting["occurrences"])

	grant := w.singleUse(c, "deliver", [2]string{"certificate", w.certID}, [2]string{"consumer", w.consumerID})
	c.must(202, "POST", "/api/v1/consumers/"+w.consumerID+"/deploy", map[string]any{"bindingId": w.bindingID})
	w.drive()
	delivery := w.deployment()
	if delivery["state"] != "succeeded" {
		t.Fatalf("manual delivery did not succeed: %v", delivery)
	}
	used := w.approvals(c)[id(w, grant)]
	w.expect(used, "state", "used")
	w.expect(used, "usedBy", delivery["jobId"])

	afterDelivery := consumerAlert(w, condition)
	_, deviceCalls := w.outbound()
	for range 3 {
		w.clk.Advance(2 * time.Second)
		scheduleRenewal(w)
	}
	settled := consumerAlert(w, condition)
	t.Logf("after manual delivery and three passes: state %v, occurrences %v -> %v", settled["state"], afterDelivery["occurrences"], settled["occurrences"])
	if settled["state"] != "closed" || settled["id"] != opened["id"] ||
		settled["closedAt"] == nil || settled["closedAt"] != settled["updatedAt"] ||
		settled["occurrences"] != afterDelivery["occurrences"] {
		t.Error("the scheduler must close the original alert without counting another occurrence after the successful delivery")
	}

	// The alert is durable. Opening the same database must preserve its state,
	// and the first pass after restart must leave the resolved delivery alone.
	w.restart()
	afterRestart := consumerAlert(w, condition)
	for _, field := range []string{"id", "state", "occurrences", "updatedAt"} {
		w.expect(afterRestart, field, settled[field])
	}
	w.clk.Advance(2 * time.Second)
	scheduleRenewal(w)
	resumed := consumerAlert(w, condition)
	t.Logf("after restart and one pass: state %v, occurrences %v -> %v", resumed["state"], settled["occurrences"], resumed["occurrences"])
	if resumed["state"] != "closed" || resumed["occurrences"] != settled["occurrences"] || resumed["updatedAt"] != settled["updatedAt"] {
		t.Error("the first scheduler pass after restart must preserve the closed alert and its timestamps")
	}
	if _, calls := w.outbound(); calls != deviceCalls {
		t.Errorf("scheduler contacted the target again: %d -> %d calls", deviceCalls, calls)
	}

	// A later standing approval still must not cause another delivery of v1.
	w.standing(w.admin(), 60*24, "renew", "deliver")
	scheduleRenewal(w)
	w.drive()
	if jobs := w.jobsOfKind("deploy"); len(jobs) != 1 {
		t.Errorf("the delivered version was delivered again: got %d deploy jobs, want 1", len(jobs))
	}
}

// The production FortiGate case: v1 delivered by an operator, then a new
// version is delivered unattended under the standing approval.
func TestAfterAManualDeliveryTheNextVersionIsDeliveredUnattended(t *testing.T) {
	w := productionWorld(t, options{})
	c := w.admin()
	w.singleUse(c, "issue", [2]string{"certificate", w.certID})
	c.must(202, "POST", "/api/v1/certificates/"+w.certID+"/issue", nil)
	w.drive()
	w.singleUse(c, "deliver", [2]string{"certificate", w.certID}, [2]string{"consumer", w.consumerID})
	c.must(202, "POST", "/api/v1/consumers/"+w.consumerID+"/deploy", map[string]any{"bindingId": w.bindingID})
	w.drive()
	w.expect(w.deployment(), "state", "succeeded")
	first := w.fingerprint()

	w.standing(c, 60*24, "renew", "deliver", "retry")
	w.singleUse(c, "force_renew", [2]string{"certificate", w.certID})
	c.must(202, "POST", "/api/v1/certificates/"+w.certID+"/force-renew", nil)
	w.drive()
	scheduleRenewal(w)
	w.drive()
	if w.versionCount() != 2 || w.fingerprint() == first {
		t.Fatalf("no second version\n%s", w.jobs())
	}
	jobs := w.jobsOfKind("deploy")
	if len(jobs) != 2 || jobs[0]["state"] != "succeeded" {
		t.Fatalf("the second version was not delivered unattended: %v", jobs)
	}
	if w.probe(w.dev.Port).ServedLeafFingerprint != w.fingerprint() {
		t.Fatal("the device does not serve the second version")
	}
}

// An import-only run selects the certificate nowhere, so it does not stand in
// for the delivery: once an approval covers it, the scheduler still binds.
func TestAnImportOnlyRunDoesNotCountAsTheDelivery(t *testing.T) {
	w := productionWorld(t, options{})
	c := w.admin()
	w.singleUse(c, "issue", [2]string{"certificate", w.certID})
	c.must(202, "POST", "/api/v1/certificates/"+w.certID+"/issue", nil)
	w.drive()
	w.singleUse(c, "import_only", [2]string{"certificate", w.certID}, [2]string{"consumer", w.consumerID})
	c.must(202, "POST", "/api/v1/consumers/"+w.consumerID+"/import", map[string]any{"certificateId": w.certID, "versionNumber": 1})
	w.drive()
	scheduleRenewal(w)
	if a := consumerAlert(w, "approval_missing"); a["state"] != "open" {
		t.Fatalf("after an import-only run the delivery no longer waits for its approval: %v", w.get("/api/v1/alerts"))
	}
	w.standing(c, 60*24, "renew", "deliver")
	scheduleRenewal(w)
	w.drive()
	if jobs := w.jobsOfKind("deploy"); len(jobs) != 2 || jobs[0]["state"] != "succeeded" {
		t.Fatalf("the scheduler did not deliver after an import-only run: %v", jobs)
	}
}
