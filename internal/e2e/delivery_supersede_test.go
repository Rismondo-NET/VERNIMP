package e2e_test

import (
	"context"
	"database/sql"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters/fortios"
	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/deploy"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/fortiosdouble"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/workerdouble"
	"github.com/Rismondo-NET/VERNIMP/internal/workerchan"
)

func TestSupersedeWorkerDeliveryAllowsBindingRemovalAfterRollback(t *testing.T) {
	w := workerSetupBinding(t, false, heldIIS)
	c := w.admin()
	consumer := "/api/v1/consumers/" + w.consumer
	w.worker.Faults = workerdouble.Faults{Refuse: workerchan.Bind, RefuseReason: "binding_http_sys_foreign_owner"}
	w.issue()
	w.run(w.ended)
	old := w.dep()
	places, err := store.ListDeploymentBindings(w.ctx, w.app.DB.SQL(), old.ID)
	backupOK(t, err)
	if old.State != "needs_attention" || len(places) != 1 || places[0].State != store.BindWriting {
		t.Fatalf("first delivery = %s, places = %+v", old.State, places)
	}

	w.worker.Faults = workerdouble.Faults{}
	c.must(202, "POST", consumer+"/deploy", map[string]string{"bindingId": w.binding})
	w.run(func() bool { return w.dep().ID != old.ID && w.ended() })
	later := w.dep()
	if later.State != "succeeded" {
		t.Fatalf("later delivery = %s\n%s", later.State, w.jobs())
	}
	c.must(202, "POST", consumer+"/rollback", map[string]string{"bindingId": w.binding})
	w.run(func() bool { return w.dep().State == "rolled_back" })
	actions := c.must(200, "GET", consumer, nil)["actions"].(map[string]any)
	for _, action := range []string{"retry", "rollback"} {
		if actions[action].(map[string]any)["allowed"] != false {
			t.Fatalf("consumer %s describes an actionable newest delivery: %v", action, actions[action])
		}
	}
	status, body := c.do("DELETE", consumer+"/bindings/"+w.binding, nil, nil)
	if status != 204 {
		if message, _ := body["error"].(string); status != 409 || !strings.Contains(message, old.ID) {
			t.Fatalf("unexpected binding removal response: %d %v", status, body)
		}
		t.Fatalf("binding removal is blocked by the old delivery despite no consumer action: %d %v", status, body)
	}
	path := "/api/v1/deployments/" + old.ID
	d := c.must(200, "GET", path, nil)
	w.expect(d, "state", "superseded")
	w.expect(d, "supersededBy", later.ID)
	w.expect(objects(d["bindings"])[0], "state", "binding")
	w.expect(objects(d["bindings"])[0], "supersededBy", later.ID)
	c.must(409, "POST", path+"/retry", nil)
	refusal := c.must(409, "POST", "/api/v1/jobs/"+old.JobID+"/retry", nil)
	if !strings.Contains(refusal["error"].(string), later.ID) {
		t.Fatalf("retry does not name the successor: %v", refusal)
	}
	c.must(409, "POST", path+"/rollback", nil)
	w.requireSupersessionAudit(old.ID, later.ID, 1)
	var state, message string
	backupOK(t, w.app.DB.SQL().QueryRow(`SELECT state,message FROM alerts WHERE object_id=? AND condition=?`,
		w.consumer, deploy.ConditionFailed+w.certID).Scan(&state, &message))
	if state != "closed" || !strings.Contains(message, later.ID) {
		t.Fatalf("failure alert = %s, %q", state, message)
	}
	w.expect(w.get("/api/v1/audit/verify"), "ok", true)
}

func (w *world) requireSupersessionAudit(older, later string, want int) {
	w.t.Helper()
	var count int
	backupOK(w.t, w.app.DB.SQL().QueryRow(`SELECT COUNT(*) FROM audit_log
		WHERE action='deployment.superseded' AND object_type='deployment' AND object_id=?
		AND json_extract(detail,'$.supersededBy')=?`, older, later).Scan(&count))
	if count != want {
		w.t.Fatalf("supersession audit from %s to %s: %d, want %d", older, later, count, want)
	}
}

func TestSupersedePartialTakeoverLeavesOnlyUncoveredBindingsForRollback(t *testing.T) {
	w, c, admin, auth := twoPlaces(t)
	w.setPolicy(false)
	w.dev.SetFaults(fortiosdouble.Faults{BindFailsOn: "system/global"})
	consumer := "/api/v1/consumers/" + w.consumerID
	c.must(202, "POST", consumer+"/deploy", map[string]string{"bindingId": auth})
	w.drive()
	old := w.deployment()
	w.expect(old, "state", "needs_attention")
	w.expectCause(old["failure"], "change_observed_incomplete", "error")
	oldID := old["id"].(string)
	remaining, err := store.GetDeployment(w.ctx, w.app.DB.SQL(), oldID)
	backupOK(t, err)
	message := w.alertFor("deploy_failed")["message"].(string)
	step, bareError, hasStep := strings.Cut(message, ": ")
	if !hasStep || !strings.HasPrefix(step, "step ") || remaining.LastError != message {
		t.Fatalf("want the original alert to identify its failed step, got %q", message)
	}
	// An older release saved the bare error on the delivery. Keep its original
	// job outcome so the refresh can recover the step from the audit history.
	_, err = w.app.DB.SQL().Exec(`UPDATE deployments SET last_error=? WHERE id=?`, bareError, oldID)
	backupOK(t, err)
	w.expect(w.places(old)[fortios.KindAuthCert], "state", "verified")
	w.expect(w.places(old)[fortios.KindAdminServerCert], "state", "binding")
	backupOK(t, w.app.Audit.RaiseAlert(w.ctx, w.app.DB.SQL(), "consumer", w.consumerID,
		deploy.ConditionFailed+w.certID, "failure that the next delivery resolves"))

	// Model existing history where the next plan contained only the auth
	// pairing. Normal binding removal now refuses to hide the held place.
	status, cert := w.newCert("other pairing", []string{"other.lab.example.test"}, w.dnsID)
	if status != 201 {
		t.Fatalf("create other pairing certificate: %d %v", status, cert)
	}
	other := id(w, cert)
	_, err = w.app.DB.SQL().Exec(`UPDATE bindings SET certificate_id=? WHERE id=?`, other, admin)
	backupOK(t, err)
	w.dev.SetFaults(fortiosdouble.Faults{})
	c = w.admin()
	var observedUpdate atomic.Bool
	w.app.Audit.Observe(func(_ context.Context, _ *sql.Tx, event audit.Event, _ time.Time) error {
		if event.Action == "alert.updated" && event.ObjectID == w.consumerID && event.Detail["condition"] == deploy.ConditionFailed+w.certID {
			observedUpdate.Store(true)
		}
		return nil
	})
	c.must(202, "POST", consumer+"/deploy", map[string]string{"bindingId": auth})
	w.drive()
	later := w.deployment()
	w.expect(later, "state", "succeeded")
	laterID := later["id"].(string)
	_, err = w.app.DB.SQL().Exec(`UPDATE bindings SET certificate_id=? WHERE id=?`, w.certID, admin)
	backupOK(t, err)

	c = w.admin()
	path := "/api/v1/deployments/" + oldID
	detail := c.must(200, "GET", path, nil)
	w.expect(detail, "state", "needs_attention")
	w.expect(w.places(detail)[fortios.KindAuthCert], "supersededBy", laterID)
	w.expect(w.places(detail)[fortios.KindAdminServerCert], "supersededBy", nil)
	w.expect(detail["actions"].(map[string]any)["rollback"].(map[string]any), "allowed", true)
	w.requireSupersessionAudit(oldID, laterID, 0)
	var placesAudited int
	backupOK(t, w.app.DB.SQL().QueryRow(`SELECT COUNT(*) FROM audit_log
		WHERE action='deployment.place_superseded' AND object_id=?
		AND json_extract(detail,'$.binding')=? AND json_extract(detail,'$.supersededBy')=?`,
		oldID, auth, laterID).Scan(&placesAudited))
	if placesAudited != 1 {
		t.Fatalf("partial takeover recorded %d audit events", placesAudited)
	}
	w.expect(w.alertFor("deploy_failed"), "message", message)
	if !observedUpdate.Load() {
		t.Error("refreshing the open alert did not emit an alert.updated event")
	}
	c.must(409, "DELETE", consumer+"/bindings/"+admin, nil)
	c.must(409, "POST", path+"/retry", nil)
	c.must(204, "DELETE", consumer+"/bindings/"+auth, nil)
	need := c.must(200, "POST", "/api/v1/approvals/preview", map[string]string{"action": "rollback", "deploymentId": oldID})
	if places := objects(need["places"]); len(places) != 1 || places[0]["bindingId"] != admin {
		t.Fatalf("rollback preview: %v", need)
	}
	w.user("operator").must(403, "POST", path+"/rollback", nil)
	_, authBefore, _, _ := w.dev.Selected()
	c.must(202, "POST", path+"/rollback", nil)
	w.drive()
	c = w.admin()
	w.expect(c.must(200, "GET", path, nil), "state", "rolled_back")
	c.must(204, "DELETE", consumer+"/bindings/"+admin, nil)
	if _, got, _, _ := w.dev.Selected(); got != authBefore {
		t.Fatalf("rolling back the older delivery changed the covered binding: %s to %s", authBefore, got)
	}
}

func legacySupersessionHistory(t *testing.T) (*workerDelivery, store.Deployment, store.Deployment) {
	t.Helper()
	w := workerSetupBinding(t, false, heldIIS)
	w.worker.Faults = workerdouble.Faults{Refuse: workerchan.Bind}
	w.issue()
	w.run(w.ended)
	old := w.dep()
	// Keep the parked delivery out of the live transition until the newer
	// delivery and its rollback have finished, then restore the legacy state.
	_, err := w.app.DB.SQL().Exec(`UPDATE deployments SET state='running' WHERE id=?`, old.ID)
	backupOK(t, err)
	w.worker.Faults = workerdouble.Faults{}
	c := w.admin()
	consumer := "/api/v1/consumers/" + w.consumer
	c.must(202, "POST", consumer+"/deploy", map[string]string{"bindingId": w.binding})
	w.run(func() bool { return w.dep().ID != old.ID && w.dep().State == "succeeded" })
	c.must(202, "POST", consumer+"/rollback", map[string]string{"bindingId": w.binding})
	w.run(func() bool { return w.dep().State == "rolled_back" })
	later := w.dep()
	_, err = w.app.DB.SQL().Exec(`UPDATE deployments SET state='needs_attention' WHERE id=?`, old.ID)
	backupOK(t, err)
	backupOK(t, w.app.Audit.RaiseAlert(w.ctx, w.app.DB.SQL(), "consumer", w.consumer, deploy.ConditionFailed+w.certID, "legacy refused worker bind"))
	w.requireSupersessionAudit(old.ID, later.ID, 0)
	return w, old, later
}

func TestSupersedeStartupBackfillsRolledBackHistoryOnce(t *testing.T) {
	w, old, later := legacySupersessionHistory(t)
	var c *client
	for range 2 {
		w.restart()
		c = w.admin()
		d := c.must(200, "GET", "/api/v1/deployments/"+old.ID, nil)
		w.expect(d, "state", "superseded")
		w.expect(d, "supersededBy", later.ID)
		w.requireSupersessionAudit(old.ID, later.ID, 1)
		w.expect(w.get("/api/v1/audit/verify"), "ok", true)
	}
	c.must(204, "DELETE", "/api/v1/consumers/"+w.consumer+"/bindings/"+w.binding, nil)
}

func TestSupersedeStartupKeepsTheNewerImportFailureAlert(t *testing.T) {
	w, old, later := legacySupersessionHistory(t)
	// A later import failed before writing any selection. Restore the saved
	// plan and shared alert as they would have been on the previous release.
	parked := later
	parked.ID, parked.JobID, parked.RollbackJobID = store.NewID("dep"), "", ""
	parked.State, parked.LastError = deploy.StateNeedsAttention, "the worker refused the new certificate import"
	backupOK(t, store.CreateDeployment(w.ctx, w.app.DB.SQL(), parked))
	places, err := store.ListDeploymentBindings(w.ctx, w.app.DB.SQL(), later.ID)
	backupOK(t, err)
	place := places[0]
	place.DeploymentID, place.State = parked.ID, store.BindPlanned
	backupOK(t, store.CreateDeploymentBinding(w.ctx, w.app.DB.SQL(), place))
	backupOK(t, w.app.Audit.RaiseAlert(w.ctx, w.app.DB.SQL(), "consumer", w.consumer, deploy.ConditionFailed+w.certID, parked.LastError))

	w.restart()
	w.requireSupersessionAudit(old.ID, later.ID, 1)
	var state, message string
	backupOK(t, w.app.DB.SQL().QueryRow(`SELECT state,message FROM alerts WHERE object_id=? AND condition=?`,
		w.consumer, deploy.ConditionFailed+w.certID).Scan(&state, &message))
	if state != "open" || message != parked.LastError {
		t.Fatalf("backfill changed the pending import alert: %s, %q", state, message)
	}
}

func TestSupersedeSuccessfulDeliveryClearsOlderPlanFailure(t *testing.T) {
	w := workerSetupBinding(t, false, heldIIS)
	w.worker.Faults = workerdouble.Faults{Refuse: workerchan.Inventory}
	w.issue()
	w.run(w.ended)
	old := w.dep()
	places, err := store.ListDeploymentBindings(w.ctx, w.app.DB.SQL(), old.ID)
	backupOK(t, err)
	if old.State != deploy.StateNeedsAttention || len(places) != 0 {
		t.Fatalf("want an early failure without a plan, got %s with %d places", old.State, len(places))
	}
	w.alertFor("deploy_failed")

	w.worker.Faults = workerdouble.Faults{}
	w.admin().must(202, "POST", "/api/v1/certificates/"+w.certID+"/force-renew", nil)
	w.run(func() bool { return w.dep().ID != old.ID && w.dep().State == deploy.StateSucceeded })
	if slices.Contains(w.openAlerts(), "deploy_failed") {
		t.Error("a successful delivery left the older plan failure open")
	}

	// Recreate the message left open by the earlier release and reopen the DB.
	backupOK(t, w.app.Audit.RaiseAlert(w.ctx, w.app.DB.SQL(), "consumer", w.consumer, deploy.ConditionFailed+w.certID, old.LastError))
	w.restart()
	if slices.Contains(w.openAlerts(), "deploy_failed") {
		t.Error("startup left the obsolete plan failure open")
	}
}

func TestSupersedeSuccessfulDeliveryClearsOlderImportOnlyFailure(t *testing.T) {
	w, c, admin, _ := twoPlaces(t)
	consumer := "/api/v1/consumers/" + w.consumerID
	w.dev.SetFaults(fortiosdouble.Faults{ImportNotRecorded: true})
	imported := c.must(202, "POST", consumer+"/import", map[string]any{"certificateId": w.certID, "versionNumber": 1})
	w.drive()
	old := c.must(200, "GET", "/api/v1/deployments/"+imported["deploymentId"].(string), nil)
	w.expect(old, "mode", deploy.ModeImport)
	w.expect(old, "state", deploy.StateNeedsAttention)
	w.alertFor("deploy_failed")
	w.dev.SetFaults(fortiosdouble.Faults{})
	c = w.admin()
	c.must(202, "POST", consumer+"/deploy", map[string]string{"bindingId": admin})
	w.drive()
	w.expect(w.deployment(), "state", deploy.StateSucceeded)
	if slices.Contains(w.openAlerts(), "deploy_failed") {
		t.Fatal("a successful delivery left the older import-only failure open")
	}
}

func TestSupersedeRollbackSkipsFinishedNoOpRedeploy(t *testing.T) {
	w := newWorld(t)
	w.configure(options{})
	w.issue()
	w.drive()
	first := w.deploymentFor(w.consumerID)
	firstFingerprint := w.fingerprint()
	c := w.admin()
	consumer := "/api/v1/consumers/" + w.consumerID
	c.must(202, "POST", "/api/v1/certificates/"+w.certID+"/force-renew", nil)
	w.drive()
	changed := w.deploymentFor(w.consumerID)
	places, err := store.ListDeploymentBindings(w.ctx, w.app.DB.SQL(), changed.ID)
	backupOK(t, err)
	if changed.State != deploy.StateSucceeded || changed.VersionID == first.VersionID ||
		len(places) != 1 || places[0].Replaces != first.ObjectName || !deploy.Changed(changed, places) {
		t.Fatalf("want automatic renewal delivery to replace the first selection, got %+v and %+v", changed, places)
	}

	writes := len(w.dev.Writes())
	redeployed := c.must(202, "POST", consumer+"/redeploy", map[string]any{"bindingId": w.bindingID, "versionNumber": 2})
	w.drive()
	noop := w.deploymentFor(w.consumerID)
	places, err = store.ListDeploymentBindings(w.ctx, w.app.DB.SQL(), noop.ID)
	backupOK(t, err)
	if noop.ID != redeployed["deploymentId"] || noop.ID == changed.ID || noop.State != deploy.StateSucceeded ||
		noop.ObjectName != changed.ObjectName || len(places) != 1 || places[0].State != store.BindVerified ||
		!slices.Contains(places[0].Previous, noop.ObjectName) || deploy.Changed(noop, places) || len(w.dev.Writes()) != writes {
		t.Fatalf("want a verified redeploy of an already selected object with no writes, got %+v and %+v", noop, places)
	}

	detail := c.must(200, "GET", consumer, nil)
	actions := detail["actions"].(map[string]any)
	w.expect(actions["rollback"].(map[string]any), "allowed", true)
	w.expect(objects(detail["bindings"])[0]["rollback"].(map[string]any), "allowed", true)
	rollback := c.must(202, "POST", consumer+"/rollback", map[string]string{"bindingId": w.bindingID})
	w.expect(rollback, "deploymentId", changed.ID)
	w.drive()
	restored, err := store.GetDeployment(w.ctx, w.app.DB.SQL(), changed.ID)
	backupOK(t, err)
	if served := w.probe(w.dev.Port).ServedLeafFingerprint; restored.State != deploy.StateRolledBack || served != firstFingerprint {
		t.Fatalf("rollback ended in %s and served %s, want version 1 (%s)", restored.State, served, firstFingerprint)
	}
}

func TestSupersedeRollbackPreservesTheNewerParkedPlan(t *testing.T) {
	w := workerSetupBinding(t, false, heldIIS)
	w.setPolicy(false)
	w.issue()
	w.run(w.ended)
	first := w.dep()
	if first.State != deploy.StateSucceeded {
		t.Fatalf("first delivery: %s", first.State)
	}
	c := w.admin()
	renew := "/api/v1/certificates/" + w.certID + "/force-renew"
	w.worker.Faults = workerdouble.Faults{StaleTLS: true}
	c.must(202, "POST", renew, nil)
	w.run(func() bool { return w.dep().ID != first.ID && w.ended() })
	older := w.dep()
	bound, err := store.ListDeploymentBindings(w.ctx, w.app.DB.SQL(), older.ID)
	backupOK(t, err)
	if older.State != deploy.StateNeedsAttention || len(bound) != 1 || bound[0].State != store.BindBound {
		t.Fatalf("want a bound delivery that failed verification, got %s and %+v", older.State, bound)
	}
	w.worker.Faults = workerdouble.Faults{Refuse: workerchan.ImportPFX}
	c.must(202, "POST", renew, nil)
	w.run(func() bool { return w.dep().ID != older.ID && w.ended() })
	newer := w.dep()
	places, err := store.ListDeploymentBindings(w.ctx, w.app.DB.SQL(), newer.ID)
	backupOK(t, err)
	if newer.State != deploy.StateNeedsAttention || len(places) != 1 || places[0].State != store.BindPlanned || places[0].Replaces != older.ObjectName {
		t.Fatalf("want the newer saved plan to preserve %s, got %s and %+v", older.ObjectName, newer.State, places)
	}

	w.worker.Faults = workerdouble.Faults{}
	oldDetail := "/api/v1/deployments/" + older.ID
	consumer := "/api/v1/consumers/" + w.consumer
	for _, path := range []string{oldDetail, consumer} {
		detail := c.must(200, "GET", path, nil)
		actions := detail["actions"].(map[string]any)
		w.expect(actions["rollback"].(map[string]any), "allowed", false)
		if path == consumer {
			w.expect(objects(detail["bindings"])[0]["rollback"].(map[string]any), "allowed", false)
		}
	}
	exact := c.must(409, "POST", oldDetail+"/rollback", nil)
	byBinding := c.must(409, "POST", consumer+"/rollback", map[string]string{"bindingId": w.binding})
	for _, refusal := range []map[string]any{exact, byBinding} {
		if text := refusal["error"].(string); !strings.Contains(text, newer.ID) || !strings.Contains(text, "can be rolled back") {
			t.Fatalf("rollback does not name the newer delivery: %v", refusal)
		}
	}
	c.must(202, "POST", "/api/v1/deployments/"+newer.ID+"/retry", nil)
	w.run(func() bool { return w.dep().State == deploy.StateSucceeded })
	w.requireSupersessionAudit(older.ID, newer.ID, 1)
}

func TestSupersedeRetryWaitsForANewerQueuedDelivery(t *testing.T) {
	w := workerSetupBinding(t, false, heldIIS)
	w.worker.Faults = workerdouble.Faults{Refuse: workerchan.Bind}
	w.issue()
	w.run(w.ended)
	old := w.dep()
	c := w.admin()
	c.must(202, "POST", "/api/v1/consumers/"+w.consumer+"/deploy", map[string]string{"bindingId": w.binding})
	refused := c.must(409, "POST", "/api/v1/deployments/"+old.ID+"/retry", nil)
	if !strings.Contains(refused["error"].(string), "newer delivery is still in progress") {
		t.Fatalf("retry was refused for the wrong reason: %v", refused)
	}
	w.worker.Faults = workerdouble.Faults{}
	w.run(func() bool { return w.dep().ID != old.ID && w.dep().State == "succeeded" })
	w.requireSupersessionAudit(old.ID, w.dep().ID, 1)
}

func TestSupersedeRetryPreservesTheNewerParkedPlan(t *testing.T) {
	w := workerSetupBinding(t, false, heldIIS)
	w.worker.Faults = workerdouble.Faults{Refuse: workerchan.Bind}
	w.issue()
	w.run(w.ended)
	old := w.dep()
	w.worker.Faults = workerdouble.Faults{Refuse: workerchan.ImportPFX}
	c := w.admin()
	c.must(202, "POST", "/api/v1/certificates/"+w.certID+"/force-renew", nil)
	w.run(func() bool { return w.dep().ID != old.ID && w.ended() })
	later := w.dep()
	places, err := store.ListDeploymentBindings(w.ctx, w.app.DB.SQL(), later.ID)
	backupOK(t, err)
	if later.State != deploy.StateNeedsAttention || later.VersionID == old.VersionID ||
		len(places) != 1 || places[0].State != store.BindPlanned {
		t.Fatalf("want a newer version parked with a saved plan, got %+v and %+v", later, places)
	}

	w.worker.Faults = workerdouble.Faults{}
	trace := len(w.worker.Trace)
	jobRetry := "/api/v1/jobs/" + old.JobID + "/retry"
	for _, request := range []struct {
		path string
		body any
	}{
		{path: "/api/v1/deployments/" + old.ID + "/retry"},
		{path: jobRetry},
		{path: jobRetry, body: map[string]any{}},
	} {
		refusal := c.must(409, "POST", request.path, request.body)
		if !strings.Contains(refusal["error"].(string), later.ID) {
			t.Fatalf("retry does not name the newer delivery: %v", refusal)
		}
		if text := refusal["error"].(string); !strings.Contains(text, "can no longer be retried") || strings.Contains(text, "rolled back") {
			t.Fatalf("retry is refused with the advice of another action: %v", refusal)
		}
	}
	if len(w.worker.Trace) != trace {
		t.Fatal("refusing the old retry contacted the worker")
	}
	c.must(202, "POST", "/api/v1/deployments/"+later.ID+"/retry", nil)
	w.run(func() bool { return w.dep().State == deploy.StateSucceeded })
	w.requireSupersessionAudit(old.ID, later.ID, 1)
}

func TestSupersedeCompensatingRollbackReleasesAnEarlierHold(t *testing.T) {
	w := workerSetupBinding(t, false, heldIIS)
	w.worker.Faults = workerdouble.Faults{Refuse: workerchan.Bind}
	w.issue()
	w.run(w.ended)
	old := w.dep()
	alertTransitions := func() int {
		var count int
		backupOK(t, w.app.DB.SQL().QueryRow(`SELECT COUNT(*) FROM audit_log
			WHERE object_id=? AND json_extract(detail,'$.condition')=? AND action IN ('alert.opened','alert.closed')`,
			w.consumer, deploy.ConditionFailed+w.certID).Scan(&count))
		return count
	}
	before := alertTransitions()
	original := w.alertFor("deploy_failed")
	w.worker.Faults = workerdouble.Faults{StaleTLS: true}
	c := w.admin()
	consumer := "/api/v1/consumers/" + w.consumer
	c.must(202, "POST", consumer+"/deploy", map[string]string{"bindingId": w.binding})
	w.run(func() bool { return w.dep().ID != old.ID && w.dep().State == "rolled_back" })
	later := w.dep()
	w.requireSupersessionAudit(old.ID, later.ID, 1)
	w.expect(c.must(200, "GET", "/api/v1/deployments/"+old.ID, nil), "supersededBy", later.ID)
	c.must(204, "DELETE", consumer+"/bindings/"+w.binding, nil)
	if !slices.Contains(w.openAlerts(), "deploy_failed") {
		t.Fatal("the compensating rollback lost its own failure alert")
	}
	if after := alertTransitions(); after != before {
		t.Fatalf("the delivery alert changed open/closed state during rollback, before %d, after %d", before, after)
	}
	current := w.alertFor("deploy_failed")
	w.expect(current, "id", original["id"])
	w.expect(current, "openedAt", original["openedAt"])
	w.expect(current, "message", later.LastError)
}

func TestSupersedeRollbackRechecksOwnershipBeforeWriting(t *testing.T) {
	w := workerSetupBinding(t, false, heldIIS)
	w.worker.Faults = workerdouble.Faults{Refuse: workerchan.Bind}
	w.issue()
	w.run(w.ended)
	old := w.dep()
	c := w.admin()
	path := "/api/v1/deployments/" + old.ID
	job := c.must(202, "POST", path+"/rollback", nil)["jobId"].(string)

	// Recreate evidence of a newer, unsettled write appearing after the
	// request. Both attempts selected the same object, so comparing selection
	// alone cannot tell which attempt owns it.
	later := old
	later.ID, later.JobID = "dep_newer-write", ""
	later.Created, later.Updated = w.clk.Now(), w.clk.Now()
	backupOK(t, store.CreateDeployment(w.ctx, w.app.DB.SQL(), later))
	places, err := store.ListDeploymentBindings(w.ctx, w.app.DB.SQL(), old.ID)
	backupOK(t, err)
	p := places[0]
	p.DeploymentID = later.ID
	backupOK(t, store.CreateDeploymentBinding(w.ctx, w.app.DB.SQL(), p))
	w.worker.Faults = workerdouble.Faults{}
	trace := len(w.worker.Trace)
	w.run(func() bool {
		j, err := w.app.Engine.Job(w.ctx, job)
		backupOK(t, err)
		return j.State == "failed" || j.State == "succeeded" || j.State == "needs_attention"
	})
	fail := c.must(200, "GET", "/api/v1/jobs/"+job, nil)
	if errorText, _ := fail["error"].(string); !strings.Contains(errorText, later.ID) || len(w.worker.Trace) != trace {
		t.Fatalf("rollback did not stop before contacting the worker: %v, trace %v", fail, w.worker.Trace[trace:])
	}
}
