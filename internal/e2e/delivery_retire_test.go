package e2e_test

import (
	"strings"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/engine"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// parkAfterPlanning runs the next delivery until it planned its places and
// lets refuse stop it at the gate of the step after the plan, before that
// step acts.
func (w *world) parkAfterPlanning(refuse func()) map[string]any {
	w.t.Helper()
	w.app.Engine.Crash = func(kind, step string, at engine.CrashPoint) bool {
		if kind == "deploy" && step == "plan" && at == engine.BeforeOutcome {
			refuse()
		}
		return false
	}
	w.drive()
	w.app.Engine.Crash = nil
	dep := w.deployment()
	w.expect(dep, "stage", "issued")
	return dep
}

// refuseCredential stops a lab delivery after its plan: the credential is
// refused at the gate of the stage step, which ends it as failed.
func (w *world) refuseCredential() map[string]any {
	w.t.Helper()
	dep := w.parkAfterPlanning(func() {
		if err := store.SetConnectionStatus(w.ctx, w.app.DB.SQL(), w.connID, store.StatusCredentialRejected, "credential refused"); err != nil {
			w.t.Errorf("refuse the next step: %v", err)
		}
	})
	if err := store.SetConnectionStatus(w.ctx, w.app.DB.SQL(), w.connID, store.StatusOK, ""); err != nil {
		w.t.Fatal(err)
	}
	w.expect(dep, "state", "failed")
	return dep
}

// approvalParkedAfterPlanning parks a production delivery after its plan: its
// standing grant is revoked, so the approval gate parks the stage step.
func approvalParkedAfterPlanning(t *testing.T) (*world, map[string]any) {
	t.Helper()
	w := newApprovalParkedDelivery(t)
	c := w.admin()
	grant := w.standing(c, 60, "deliver")
	scheduleRenewal(w)
	dep := w.parkAfterPlanning(func() {
		if _, err := w.app.DB.SQL().ExecContext(w.ctx, `UPDATE approvals SET state='revoked' WHERE id=?`, id(w, grant)); err != nil {
			t.Errorf("revoke: %v", err)
		}
	})
	w.expect(dep, "state", "needs_attention")
	if j := w.job(dep["jobId"].(string)); j["state"] != "needs_attention" {
		t.Fatalf("the delivery's job is %v, want needs_attention", j["state"])
	}
	return w, dep
}

func (w *world) deliveryFailedAlert() map[string]any {
	w.t.Helper()
	return consumerAlert(w, "deploy_failed:"+w.certID)
}

// requireRetired checks that the delivery ended without a write: its job is
// cancelled, its record is kept as failed, its alert is closed and the
// retirement is audited once.
func (w *world) requireRetired(dep map[string]any, writes int) {
	w.t.Helper()
	got := w.get("/api/v1/deployments/" + dep["id"].(string))
	w.expect(got, "state", "failed")
	w.expect(got, "stage", "issued")
	if j := w.job(dep["jobId"].(string)); j["state"] != "cancelled" {
		w.t.Fatalf("the retired delivery's job is %v", j["state"])
	}
	if a := w.deliveryFailedAlert(); a == nil || a["state"] != "closed" {
		w.t.Fatalf("the delivery-failure alert is still open: %v", a)
	}
	if n := w.auditActions()["deployment.retired"]; n != 1 {
		w.t.Fatalf("want one deployment.retired event, got %d", n)
	}
	if len(w.dev.Writes()) != writes {
		w.t.Fatalf("retiring wrote to the device: %v", w.dev.Writes()[writes:])
	}
	c := w.admin()
	refused := c.must(409, "POST", "/api/v1/deployments/"+dep["id"].(string)+"/retry", nil)
	if msg, _ := refused["error"].(string); msg == "" {
		w.t.Fatalf("retry of a retired delivery: %v", refused)
	}
	c.must(409, "POST", "/api/v1/deployments/"+dep["id"].(string)+"/retire", nil)
	w.drive()
	if len(w.dev.Writes()) != writes {
		w.t.Fatalf("a retired delivery wrote to the device: %v", w.dev.Writes()[writes:])
	}
}

// Before the fix the place stayed in a failed delivery that could not be
// retried any more, and its alert stayed open for good.
func TestRemovingTheLastPlaceOfAFailedDeliveryRetiresIt(t *testing.T) {
	w := newWorld(t)
	w.configure(options{})
	w.setPolicy(false)
	w.issue()
	dep := w.refuseCredential()
	if a := w.deliveryFailedAlert(); a == nil || a["state"] != "open" {
		t.Fatalf("no open delivery-failure alert: %v", a)
	}
	writes := len(w.dev.Writes())
	w.admin().must(204, "DELETE", "/api/v1/consumers/"+w.consumerID+"/bindings/"+w.bindingID, nil)
	w.requireRetired(dep, writes)
	// The plan and consumer name survive explicit removal from inventory.
	w.removeAfterRetirement(dep)
	if bindings := objects(w.get("/api/v1/deployments/" + dep["id"].(string))["bindings"]); len(bindings) != 1 {
		t.Fatalf("the failed delivery's plan was not kept: %v", bindings)
	}
}

func TestRemovingTheLastPlaceOfAParkedDeliveryRetiresIt(t *testing.T) {
	w, dep := approvalParkedAfterPlanning(t)
	writes := len(w.dev.Writes())
	w.admin().must(204, "DELETE", "/api/v1/consumers/"+w.consumerID+"/bindings/"+w.bindingID, nil)
	w.requireRetired(dep, writes)
	w.removeAfterRetirement(dep)
}

func (w *world) removeAfterRetirement(dep map[string]any) {
	w.t.Helper()
	c := w.admin()
	consumer := "/api/v1/consumers/" + w.consumerID
	path := "/api/v1/deployments/" + dep["id"].(string)
	before := w.get(consumer)
	w.expect(w.removal(c), "allowed", true)
	w.expect(w.get(path), "retired", true)
	ca, device := w.outbound()
	w.user("operator").must(403, "DELETE", consumer, nil)
	c.must(204, "DELETE", consumer, nil)
	c.must(404, "GET", consumer, nil)
	c.must(404, "DELETE", consumer, nil)
	c.must(404, "PUT", consumer+"/paused", map[string]any{"paused": false})
	for _, item := range objects(w.get("/api/v1/consumers")["consumers"]) {
		if item["id"] == w.consumerID {
			w.t.Fatal("removed consumer in inventory")
		}
	}
	check := func(item map[string]any) {
		w.expect(item, "retired", true)
		w.expect(item, "consumerRemoved", true)
		w.expect(item, "consumerName", before["name"])
		w.expect(item, "consumerId", w.consumerID)
		w.expect(item, "jobId", dep["jobId"])
	}
	check(w.get(path))
	found := false
	for _, item := range objects(w.get("/api/v1/deployments")["deployments"]) {
		if item["id"] == dep["id"] {
			check(item)
			found = true
		}
	}
	if !found {
		w.t.Fatal("lost the historical delivery")
	}
	if n := w.auditActions()["consumer.deleted"]; n != 1 {
		w.t.Fatalf("consumer.deleted count %d", n)
	}
	if ca2, device2 := w.outbound(); ca != ca2 || device != device2 {
		w.t.Fatal("removal reached the CA or device")
	}
}

// orphanedParkedDelivery is what 0.1.26 left after the last planned place of
// a parked delivery was removed: the place dropped from the plan, the binding
// gone, and the job still parked with nothing that could resolve it.
func orphanedParkedDelivery(t *testing.T) (*world, map[string]any) {
	t.Helper()
	w, dep := approvalParkedAfterPlanning(t)
	w.exec(`DELETE FROM deployment_bindings WHERE deployment_id=?`, dep["id"])
	w.exec(`DELETE FROM bindings WHERE id=?`, w.bindingID)
	return w, dep
}

// A record left behind by 0.1.26 is retired by an administrator on request,
// not on upgrade or restart.
func TestAnOrphanedParkedDeliveryIsRetiredOnRequest(t *testing.T) {
	w, dep := orphanedParkedDelivery(t)
	w.restart()
	if j := w.job(dep["jobId"].(string)); j["state"] != "needs_attention" {
		t.Fatalf("a restart changed the orphaned job: %v", j["state"])
	}
	if a := w.deliveryFailedAlert(); a == nil || a["state"] != "open" {
		t.Fatalf("the orphaned delivery's alert: %v", a)
	}
	path := "/api/v1/deployments/" + dep["id"].(string)
	view := w.get(path)
	actions, _ := view["actions"].(map[string]any)
	if retire, _ := actions["retire"].(map[string]any); retire["allowed"] != true {
		t.Fatalf("the delivery view does not offer to retire: %v", actions)
	}
	writes := len(w.dev.Writes())
	w.user("operator").must(403, "POST", path+"/retire", nil)
	out := w.admin().must(200, "POST", path+"/retire", nil)
	w.expect(out, "deploymentId", dep["id"])
	w.expect(out, "jobId", dep["jobId"])
	w.expect(out, "state", "failed")
	w.expect(out, "alertClosed", true)
	w.requireRetired(dep, writes)
	view = w.get(path)
	actions, _ = view["actions"].(map[string]any)
	if retire, _ := actions["retire"].(map[string]any); retire["allowed"] != false {
		t.Fatalf("a retired delivery is offered for retirement again: %v", actions)
	}
}

// Retirement is refused, and changes nothing, while a place is still paired,
// while the delivery holds a worker operation or a service-apply intent, or
// once a step past the plan started to act.
func TestRetiringADeliveryIsRefusedUnlessItChangedNothingAndHasNoPlaceLeft(t *testing.T) {
	retire := func(w *world, dep map[string]any, contains string) {
		t.Helper()
		before := w.auditActions()["job.cancelled"]
		out := w.admin().must(409, "POST", "/api/v1/deployments/"+dep["id"].(string)+"/retire", nil)
		if msg, _ := out["error"].(string); !strings.Contains(msg, contains) {
			t.Fatalf("refusal %q does not say %q", msg, contains)
		}
		if j := w.job(dep["jobId"].(string)); j["state"] == "cancelled" || w.auditActions()["job.cancelled"] != before {
			t.Fatalf("a refused retirement cancelled the job: %v", j)
		}
		if w.auditActions()["deployment.retired"] != 0 {
			t.Fatal("a refused retirement was audited")
		}
	}
	t.Run("paired", func(t *testing.T) {
		w, dep := approvalParkedAfterPlanning(t)
		retire(w, dep, "still paired")
	})
	t.Run("worker operation", func(t *testing.T) {
		w, dep := approvalParkedAfterPlanning(t)
		w.exec(`DELETE FROM deployment_bindings WHERE deployment_id=?`, dep["id"])
		w.exec(`DELETE FROM bindings WHERE id=?`, w.bindingID)
		w.exec(`INSERT INTO worker_hosts(id,hostname,address,environment,fingerprint,state,created_ms,csr)
			VALUES('wh_retire','host.lab.example.test','192.0.2.10','lab','fp','active',0,x'00')`)
		w.exec(`INSERT INTO worker_operations(id,call_key,host_id,job_id,delivery_id,state,operation,offered_ms,lease,expires_ms)
			VALUES('op_retire','call_retire','wh_retire',?,?,'leased','{"kind":"import_pfx"}',0,'lease',0)`, dep["jobId"], dep["id"])
		retire(w, dep, "worker operation")
	})
	t.Run("service apply", func(t *testing.T) {
		w, dep := approvalParkedAfterPlanning(t)
		w.exec(`DELETE FROM deployment_bindings WHERE deployment_id=?`, dep["id"])
		w.exec(`DELETE FROM bindings WHERE id=?`, w.bindingID)
		w.exec(`INSERT INTO service_apply_journal(intent_id,job_id,binding_id,selection,state,intended_ms) VALUES('int_retire',?,?,'x','intended',0)`,
			dep["jobId"], w.bindingID)
		retire(w, dep, "service apply")
	})
	t.Run("started step", func(t *testing.T) {
		w, dep := approvalParkedAfterPlanning(t)
		w.exec(`DELETE FROM deployment_bindings WHERE deployment_id=?`, dep["id"])
		w.exec(`DELETE FROM bindings WHERE id=?`, w.bindingID)
		w.exec(`UPDATE steps SET state='unknown' WHERE job_id=? AND name='stage'`, dep["jobId"])
		retire(w, dep, "step stage started to act")
	})
}

// A delivery whose bind outcome was lost may have written the place. Removal
// is refused for that place and retirement is refused for the delivery.
func TestADeliveryThatMayHaveWrittenIsNotRetired(t *testing.T) {
	w, c, admin, auth := twoPlaces(t)
	c.must(204, "PUT", "/api/v1/policy", map[string]any{"autoRollback": false, "renewalAttempts": 3, "renewalSpacingMinutes": 120, "approvalNoticeDays": 7})
	w.app.Engine.Crash = func(kind, step string, at engine.CrashPoint) bool {
		return kind == "deploy" && step == "bind" && at == engine.BeforeOutcome
	}
	c.must(202, "POST", "/api/v1/consumers/"+w.consumerID+"/deploy", map[string]any{"bindingId": admin})
	if err := w.driveUntil(nil); err == nil {
		t.Fatal("want a lost bind outcome")
	}
	w.app.Engine.Crash = nil
	if err := store.SetConnectionStatus(w.ctx, w.app.DB.SQL(), w.connID, store.StatusCredentialRejected, "credential refused"); err != nil {
		t.Fatal(err)
	}
	if _, err := w.app.Engine.Tick(w.ctx); err != nil {
		t.Fatal(err)
	}
	if err := store.SetConnectionStatus(w.ctx, w.app.DB.SQL(), w.connID, store.StatusOK, ""); err != nil {
		t.Fatal(err)
	}
	dep := w.deployment()
	w.expect(dep, "state", "needs_attention")
	c.must(204, "DELETE", "/api/v1/consumers/"+w.consumerID+"/bindings/"+admin, nil)
	c.must(409, "DELETE", "/api/v1/consumers/"+w.consumerID+"/bindings/"+auth, nil)
	out := c.must(409, "POST", "/api/v1/deployments/"+dep["id"].(string)+"/retire", nil)
	if msg, _ := out["error"].(string); !strings.Contains(msg, "was not retired") {
		t.Fatalf("refusal: %q", msg)
	}
	if j := w.job(dep["jobId"].(string)); j["state"] != "needs_attention" {
		t.Fatalf("the job that may have written changed: %v", j["state"])
	}
	if w.auditActions()["deployment.retired"] != 0 {
		t.Fatal("a delivery that may have written was retired")
	}
}

// planReads leaves behind, on an orphaned parked delivery, what a 0.1.26 plan
// on a worker host could leave: four inventory reads the agent reported as
// failed, and one plan read that was offered, never leased and invalidated
// when the job stopped (no lease, no deadline, no artifact, the plan step's
// call key). None of them changed anything on the host.
func planReads(w *world, dep map[string]any) {
	w.t.Helper()
	job := dep["jobId"].(string)
	w.exec(`INSERT INTO worker_hosts(id,hostname,address,environment,fingerprint,state,created_ms,csr)
		VALUES('wh_retire','host.lab.example.test','192.0.2.10','lab','fp','active',0,x'00')`)
	for i := range 4 {
		w.exec(`INSERT INTO worker_operations(id,call_key,host_id,job_id,delivery_id,state,operation,result,reported_status,offered_ms,lease,expires_ms)
			VALUES(?,?,'wh_retire',?,?,'reported','{"kind":"inventory"}','{"reason":"binding_ldaps_store_empty"}','failed',0,?,1)`,
			"op_failed_read_"+string(rune('a'+i)), job+"/1/plan/"+string(rune('1'+i))+"/false/0/h", job, dep["id"], "lease_"+string(rune('a'+i)))
	}
	w.exec(`INSERT INTO worker_operations(id,call_key,host_id,job_id,delivery_id,state,operation,offered_ms,lease,expires_ms)
		VALUES('op_unleased_read',?,'wh_retire',?,?,'unknown','{"kind":"inventory"}',0,'',0)`, job+"/1/plan/5/false/0/h", job, dep["id"])
}

// An orphaned parked delivery whose plan only read the host is retired on
// request: failed reads and a read that never ran do not hold it. Anything of
// which it is not known that it changed nothing still holds it: a write in
// any state, a read that was leased and ended unknown, a read outside the
// plan step, an operation that still refers to an artifact.
func TestAnOrphanedDeliveryWithOnlyPlanReadsIsRetired(t *testing.T) {
	t.Run("plan reads only", func(t *testing.T) {
		w, dep := orphanedParkedDelivery(t)
		planReads(w, dep)
		w.consumerRemovalRefused(w.admin(), "retire the stopped delivery first")
		for _, role := range []string{"operator", "viewer"} {
			detail := w.user(role).must(200, "GET", "/api/v1/consumers/"+w.consumerID, nil)
			if _, ok := detail["retireDeliveryId"]; ok {
				t.Fatalf("%s received retirement offer", role)
			}
		}
		w.expect(w.get("/api/v1/consumers/"+w.consumerID), "retireDeliveryId", dep["id"])
		path := "/api/v1/deployments/" + dep["id"].(string)
		actions, _ := w.get(path)["actions"].(map[string]any)
		if retire, _ := actions["retire"].(map[string]any); retire["allowed"] != true {
			t.Fatalf("the delivery view does not offer to retire: %v", actions)
		}
		writes := len(w.dev.Writes())
		out := w.admin().must(200, "POST", path+"/retire", nil)
		w.expect(out, "state", "failed")
		w.requireRetired(dep, writes)
		// If the audit write fails, the name and the original identity must
		// still be in inventory and the attempt must remain retired.
		w.exec(`CREATE TRIGGER refuse_consumer_audit BEFORE INSERT ON audit_log WHEN NEW.action='consumer.deleted'
			BEGIN SELECT RAISE(ABORT,'audit storage unavailable'); END`)
		consumer := "/api/v1/consumers/" + w.consumerID
		before := w.get(consumer)
		w.admin().must(500, "DELETE", consumer, nil)
		w.expect(w.get(consumer), "name", before["name"])
		w.exec(`DROP TRIGGER refuse_consumer_audit`)
		w.removeAfterRetirement(dep)
	})
	for name, op := range map[string]struct{ state, operation, lease, step, digest string }{
		"write never leased":        {"unknown", `{"kind":"import_pfx"}`, "", "plan", ""},
		"write reported":            {"reported", `{"kind":"bind"}`, "lease_w", "plan", ""},
		"read leased, then unknown": {"unknown", `{"kind":"inventory"}`, "lease_r", "plan", ""},
		"read of another step":      {"unknown", `{"kind":"read_binding"}`, "", "bind", ""},
		"read with an artifact":     {"unknown", `{"kind":"inventory"}`, "", "plan", "sha256:00"},
		"read leased, never ended":  {"leased", `{"kind":"inventory"}`, "lease_l", "plan", ""},
	} {
		t.Run(name, func(t *testing.T) {
			w, dep := orphanedParkedDelivery(t)
			planReads(w, dep)
			job := dep["jobId"].(string)
			var digest any
			if op.digest != "" {
				digest = op.digest
			}
			expires := 0
			if op.lease != "" {
				expires = 1
			}
			w.exec(`INSERT INTO worker_operations(id,call_key,host_id,job_id,delivery_id,state,operation,offered_ms,lease,expires_ms,artifact_digest)
				VALUES('op_holding',?,'wh_retire',?,?,?,?,0,?,?,?)`, job+"/1/"+op.step+"/9/false/0/h", job, dep["id"], op.state, op.operation, op.lease, expires, digest)
			path := "/api/v1/deployments/" + dep["id"].(string)
			actions, _ := w.get(path)["actions"].(map[string]any)
			if retire, _ := actions["retire"].(map[string]any); retire["allowed"] != false {
				t.Fatalf("retirement offered with %s: %v", name, actions)
			}
			out := w.admin().must(409, "POST", path+"/retire", nil)
			if msg, _ := out["error"].(string); !strings.Contains(msg, "worker operation") {
				t.Fatalf("refusal %q does not name the worker operation", msg)
			}
			if j := w.job(job); j["state"] != "needs_attention" {
				t.Fatalf("a refused retirement changed the job: %v", j["state"])
			}
			detail := w.get("/api/v1/consumers/" + w.consumerID)
			if _, offered := detail["retireDeliveryId"]; offered {
				t.Fatal("consumer suggests retiring a possible write")
			}
			w.consumerRemovalRefused(w.admin(), "a delivery to it is not settled")
			if w.auditActions()["deployment.retired"] != 0 {
				t.Fatal("a delivery that may have written was retired")
			}
		})
	}
}
