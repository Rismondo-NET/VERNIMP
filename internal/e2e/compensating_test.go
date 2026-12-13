package e2e_test

import (
	"context"
	"database/sql"
	"strings"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/approval"
	"github.com/Rismondo-NET/VERNIMP/internal/deploy"
	"github.com/Rismondo-NET/VERNIMP/internal/engine"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// submitCompensation submits what a failed delivery would: a compensating
// rollback of the deployment, claiming to cover coversJob. attempt keeps the
// idempotency keys of the cases apart.
func (w *world) submitCompensation(dep store.Deployment, coversJob string, attempt int, approvalID string) engine.Job {
	w.t.Helper()
	spec := deploy.RollbackSpec(dep, deploy.LockKey(w.profile(w.connID)), attempt, "system", approval.ActionRollbackCompensating)
	if coversJob != "" {
		spec.Params["covers_job"] = coversJob
	}
	spec.Admit = func(context.Context, *sql.Tx, string) (string, error) { return approvalID, nil }
	job, _, err := w.app.Engine.Submit(w.ctx, spec)
	if err != nil {
		w.t.Fatal(err)
	}
	return job
}

// Review item 4. The approval gate lets a compensating rollback through on the
// admission of the delivery it says it covers. Whether it does cover it is
// checked when it runs, before anything is written.
func TestCompensatingRollbackMustCoverTheDeliveryOfItsOwnDeployment(t *testing.T) {
	w := newWorld(t)
	w.configure(options{})
	w.issue()
	w.drive()
	w.expect(w.deployment(), "state", "succeeded")
	dep, err := store.GetDeployment(w.ctx, w.app.DB.SQL(), w.deployment()["id"].(string))
	if err != nil {
		t.Fatal(err)
	}
	delivery, err := w.app.Engine.Job(w.ctx, dep.JobID)
	if err != nil {
		t.Fatal(err)
	}
	// Some other job: the issuance that made the version.
	var other string
	for _, j := range objects(w.get("/api/v1/jobs")["jobs"]) {
		if j["kind"] != deploy.Kind {
			other = j["id"].(string)
			break
		}
	}
	if other == "" {
		t.Fatal("no job other than the delivery")
	}
	// A delivery of the same version to the same consumer, but another deployment.
	w.admin().must(202, "POST", "/api/v1/consumers/"+w.consumerID+"/redeploy", map[string]any{"bindingId": w.bindingID, "versionNumber": 1})
	w.drive()
	var sibling string
	for _, j := range objects(w.get("/api/v1/jobs")["jobs"]) {
		if j["kind"] == deploy.Kind && j["id"] != delivery.ID {
			sibling = j["id"].(string)
		}
	}
	if sibling == "" {
		t.Fatal("no second delivery")
	}
	writes := len(w.dev.Writes())

	for i, c := range []struct{ name, covers, approval, reason string }{
		{"names nothing", "", delivery.ApprovalID, "names no delivery job"},
		{"names a job that does not exist", "job_nothere", delivery.ApprovalID, "does not exist"},
		{"names another kind of job", other, delivery.ApprovalID, "not a delivery"},
		{"names the delivery of another deployment", sibling, delivery.ApprovalID, "not the delivery job of deployment"},
		{"carries another approval", delivery.ID, "apr_somebody_elses", "approval"},
	} {
		job := w.submitCompensation(dep, c.covers, 100+i, c.approval)
		w.drive()
		got, err := w.app.Engine.Job(w.ctx, job.ID)
		if err != nil {
			t.Fatal(err)
		}
		if got.State != engine.JobNeedsAttention || !strings.Contains(got.LastError, c.reason) || !strings.Contains(got.LastError, "not the compensation of a delivery of this deployment") {
			t.Errorf("%s: job is %s (%q), want parked with %q", c.name, got.State, got.LastError, c.reason)
		}
	}
	if got := len(w.dev.Writes()); got != writes {
		t.Fatalf("a rollback that does not cover the delivery wrote to the device: %v", w.dev.Writes()[writes:])
	}

	w.app.Engine.Wait()
	good := w.submitCompensation(dep, delivery.ID, 200, delivery.ApprovalID)
	w.drive()
	got, err := w.app.Engine.Job(w.ctx, good.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.State != engine.JobSucceeded {
		t.Errorf("the compensation of the delivery itself: %s (%q)", got.State, got.LastError)
	}
	if len(w.dev.Writes()) == writes {
		t.Error("the compensation of the delivery restored nothing")
	}
}
