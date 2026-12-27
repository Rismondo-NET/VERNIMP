package e2e_test

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters"
	"github.com/Rismondo-NET/VERNIMP/internal/adapters/entra"
	"github.com/Rismondo-NET/VERNIMP/internal/adapters/fortios"
	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/deploy"
	"github.com/Rismondo-NET/VERNIMP/internal/engine"
	"github.com/Rismondo-NET/VERNIMP/internal/remote"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/graphdouble"
)

func entraDeliveryFixture(t *testing.T, o graphdouble.Options, apps ...int) (*world, *client, *graphdouble.Double, string, string) {
	t.Helper()
	w := newWorldWith(t, worldOptions{loopback: true})
	w.configure(options{noBinding: true})
	w.issue()
	w.drive()
	if len(w.versions()) == 0 {
		t.Fatalf("no certificate was issued:\n%s", w.jobs())
	}
	c := w.admin()
	d, conn := configureEntra(w, c, o)
	consumer := id(w, c.must(201, "POST", "/api/v1/consumers", map[string]any{"name": "App Proxy fixture", "adapter": entra.New().Manifest().Type, "connectionProfileId": conn}))
	base := "/api/v1/consumers/" + consumer
	var bindings []string
	for _, i := range apps {
		params := map[string]string{entra.ParamApplication: d.Apps[i].ID}
		w.approvePair(c, w.certID, consumer, entra.Kind, params)
		w.bindingID = id(w, c.must(201, "POST", base+"/bindings", map[string]any{"certificateId": w.certID, "kind": entra.Kind, "params": params}))
		bindings = append(bindings, w.bindingID)
	}
	w.standingFor(c, 120, bindings, "deliver", "retry", "rollback_compensating")
	return w, c, d, conn, consumer
}

func submitEntraDelivery(w *world, c *client, consumer string) {
	c.must(202, "POST", "/api/v1/consumers/"+consumer+"/redeploy", map[string]any{"bindingId": w.bindingID, "versionNumber": 1})
}

func TestEntraPartialDeliveryDoesNotRepeatAmbiguousUpload(t *testing.T) {
	w, c, d, _, consumer := entraDeliveryFixture(t, graphdouble.Options{}, 0, 2)
	d.FailPatchFor(d.Apps[2].ID, false)
	submitEntraDelivery(w, c, consumer)
	if err := w.app.Engine.RunDue(w.ctx); err != nil {
		t.Fatal(err)
	}
	dep := w.deploymentFor(consumer)
	places, err := store.ListDeploymentBindings(w.ctx, w.app.DB.SQL(), dep.ID)
	if err != nil || len(places) != 2 || places[0].State != store.BindBound || places[1].State != store.BindWriting {
		t.Fatalf("partial progress not recorded: %v, %v", places, err)
	}
	driveEntraJobs(w)
	if dep = w.deploymentFor(consumer); dep.State != "needs_attention" || dep.FailureCode != "binding_upload_read_back_pending" ||
		dep.FailureEvidence["automaticRollbackHeld"] != true || dep.RollbackJobID != "" {
		t.Fatalf("an unsettled Graph write must keep the delivery parked: %s", w.jobs())
	}
	attempts, uploads, _, pages := d.Counts()
	if attempts != 2 || uploads != 1 || pages != 2 {
		t.Fatalf("want one inventory, one applied upload and one ambiguous reply; attempts=%d applied=%d pages=%d", attempts, uploads, pages)
	}
	rows, err := w.app.Audit.Rows(w.ctx, 0, 1000)
	if err != nil {
		t.Fatal(err)
	}
	seen := 0
	for _, r := range rows {
		if r.Action == "deployment.binding_read_back" && r.ObjectID == dep.ID {
			seen++
			if r.Detail["unreadable"] == float64(0) || r.Detail["unreadableBindings"] == nil {
				t.Fatal("unowned sibling was not reported as unreadable")
			}
		}
	}
	if seen != 1 {
		t.Fatalf("read-back samples = %d, want the confirmed first upload only", seen)
	}
}

func TestEntraForeignPreviousSelectionIsNotCompensated(t *testing.T) {
	w, c, d, _, consumer := entraDeliveryFixture(t, graphdouble.Options{}, 0, 2)
	w.setPolicy(true)
	preview := c.must(200, "POST", "/api/v1/consumers/"+consumer+"/preview", map[string]any{"bindingId": w.bindingID, "versionNumber": 1})
	notes, ok := preview["notes"].([]any)
	if !ok || !slices.ContainsFunc(notes, func(n any) bool { s, _ := n.(string); return strings.Contains(s, deploy.NoRetainedRollback) }) {
		t.Fatal("approval preview did not warn about the unretained certificate")
	}
	d.FailPatchFor(d.Apps[2].ID, true)
	submitEntraDelivery(w, c, consumer)
	driveEntraJobs(w)
	dep := w.deploymentFor(consumer)
	if dep.RollbackJobID != "" || dep.FailureCode != "rollback_previous_not_retained" {
		t.Fatalf("unexpected compensation or no manual recovery cause: %s", w.jobs())
	}
	view := c.must(200, "GET", "/api/v1/deployments/"+dep.ID, nil)
	for _, p := range objects(view["bindings"]) {
		if p["rollbackNote"] != deploy.NoRetainedRollback {
			t.Fatal("delivery did not show the rollback limitation")
		}
	}
	if attempts, applied, _, _ := d.Counts(); attempts != 2 || applied != 1 {
		t.Fatalf("writes=%d applied=%d", attempts, applied)
	}
}

func TestEntraIdentityChangeStopsEveryWrite(t *testing.T) {
	for _, tenant := range []bool{true, false} {
		name := "client"
		if tenant {
			name = "tenant"
		}
		t.Run(name, func(t *testing.T) {
			w, c, d, conn, consumer := entraDeliveryFixture(t, graphdouble.Options{}, 0, 2)
			c.must(200, "POST", "/api/v1/connection-profiles/"+conn+"/inventory", nil)
			w.clk.Advance(time.Hour)
			d.ChangeTokenIdentity(tenant, !tenant)
			submitEntraDelivery(w, w.admin(), consumer)
			driveEntraJobs(w)
			dep := w.deploymentFor(consumer)
			if attempts, _, _, _ := d.Counts(); attempts != 0 || dep.FailureCode != "device_identity_changed" {
				t.Fatalf("identity change did not stop delivery: %s", w.jobs())
			}
		})
	}
}

func TestEntraMovedEndpointStopsUpload(t *testing.T) {
	w, c, d, _, consumer := entraDeliveryFixture(t, graphdouble.Options{}, 0)
	submitEntraDelivery(w, c, consumer)
	w.app.Engine.Crash = func(kind, step string, at engine.CrashPoint) bool {
		return kind == deploy.Kind && step == "bind" && at == engine.AfterIntent
	}
	if err := w.app.Engine.RunDue(w.ctx); !errors.Is(err, engine.ErrCrashed) {
		t.Fatalf("did not pause after planning: %v", err)
	}
	w.app.Engine.Crash = nil
	d.MovePublishedHost(d.Apps[0].ID, "moved.lab.example.test")
	driveEntraJobs(w)
	dep := w.deploymentFor(consumer)
	if attempts, _, _, _ := d.Counts(); attempts != 0 || dep.FailureCode != "binding_endpoint_changed" {
		t.Fatalf("a moved endpoint did not stop delivery: %s", w.jobs())
	}
}

func TestEntraServingAlertWaitsForPropagationDeadline(t *testing.T) {
	w, c, _, _, consumer := entraDeliveryFixture(t, graphdouble.Options{Delay: time.Hour}, 0)
	submitEntraDelivery(w, c, consumer)
	if err := w.app.Engine.RunDue(w.ctx); err != nil {
		t.Fatal(err)
	}
	dep := w.deploymentFor(consumer)
	deadline := dep.LastBind.Add(15 * time.Minute)
	condition := strings.TrimSuffix(deploy.ConditionNotServing, ":")
	if dep.Stage != "bound" || dep.FailureCode != "verification_propagation_pending" || dep.FailureEvidence["propagationDeadline"] != deadline.UTC().Format(time.RFC3339) || slices.Contains(w.openAlerts(), condition) {
		t.Fatal("delivery did not wait without alerting inside its propagation window")
	}
	w.clk.Set(deadline)
	driveEntraJobs(w)
	if dep = w.deploymentFor(consumer); dep.Stage != "bound" || !slices.Contains(w.openAlerts(), condition) || dep.RollbackJobID != "" {
		t.Fatal("unverified edge did not alert after the deadline")
	}
}

func TestEntraScheduledRegistrationBackoffParksAndResumes(t *testing.T) {
	w, c, d, conn, consumer := entraDeliveryFixture(t, graphdouble.Options{}, 0)
	base := "/api/v1/connection-profiles/" + conn
	cert := downloadConnectionCertificate(w, c, base+"/credential-certificate")
	d.Register(nil)
	submitEntraDelivery(w, c, consumer)
	for _, want := range []time.Duration{5 * time.Second, 10 * time.Second, 20 * time.Second} {
		if err := w.app.Engine.RunDue(w.ctx); err != nil {
			t.Fatal(err)
		}
		dep := w.deploymentFor(consumer)
		j, err := w.app.Engine.Job(w.ctx, dep.JobID)
		if err != nil || j.State != engine.JobQueued || j.CauseCode != "connection_certificate_registration_pending" || j.NextRun.Sub(w.clk.Now()) != want {
			t.Fatalf("registration wait not scheduled for %s: %+v (%v)", want, j, err)
		}
		w.clk.Set(j.NextRun)
	}
	driveEntraJobs(w)
	dep := w.deploymentFor(consumer)
	if dep.State != "needs_attention" || dep.FailureCode != "connection_certificate_registration_unconfirmed" {
		t.Fatalf("registration did not park: %s", w.jobs())
	}
	d.Register(cert)
	c = w.admin()
	c.must(204, "POST", base+"/test-connection", nil)
	c.must(202, "POST", "/api/v1/jobs/"+dep.JobID+"/retry", nil)
	driveEntraJobs(w)
	if w.deploymentFor(consumer).Stage != "verified" {
		t.Fatalf("same-key retry did not verify: %s", w.jobs())
	}
}

func TestEntraProductionInventoryAudit(t *testing.T) {
	w := newWorldWith(t, worldOptions{loopback: true})
	c := w.admin()
	d, conn := configureEntra(w, c, graphdouble.Options{Shape: "missing"})
	c.must(200, "POST", "/api/v1/connection-profiles/"+conn+"/inventory", nil)
	rows, err := w.app.Audit.Rows(w.ctx, 0, 1000)
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, r := range rows {
		if r.Action == "connection_profile.inventory_read" {
			n++
			if r.Actor == "" || r.Actor == "system" || r.ObjectID != conn || r.Detail["read"] != float64(1) || r.Detail["unreadable"] != float64(2) || len(r.Detail) != 2 {
				t.Fatalf("wrong or excessive inventory audit evidence: %+v", r)
			}
		}
	}
	if n != 1 {
		t.Fatalf("audit results=%d, want 1", n)
	}
	if attempts, _, _, _ := d.Counts(); attempts != 0 {
		t.Fatal("inventory wrote to Graph")
	}
}

func TestEntraRefusedGateKeepsBindOutcomeUnknown(t *testing.T) {
	w, c, d, _, consumer := entraDeliveryFixture(t, graphdouble.Options{}, 0)
	w.app.Engine.Crash = func(kind, step string, at engine.CrashPoint) bool {
		return kind == "deploy" && step == "bind" && at == engine.BeforeOutcome
	}
	submitEntraDelivery(w, c, consumer)
	if err := w.app.Engine.RunDue(w.ctx); !errors.Is(err, engine.ErrCrashed) {
		t.Fatalf("want an open bind intent after Graph accepted the write, got %v", err)
	}
	w.app.Engine.Crash = nil
	dep := w.deploymentFor(consumer)
	job, err := w.app.Engine.Job(w.ctx, dep.JobID)
	if err != nil {
		t.Fatal(err)
	}
	if err := w.app.Approvals.Revoke(w.ctx, "test", job.ApprovalID); err != nil {
		t.Fatal(err)
	}
	if err := w.app.Engine.RunDue(w.ctx); err != nil {
		t.Fatal(err)
	}
	steps, err := w.app.Engine.Steps(w.ctx, job.ID)
	if err != nil {
		t.Fatal(err)
	}
	unknown := slices.ContainsFunc(steps, func(s engine.StepRecord) bool {
		return s.Name == "bind" && s.State == engine.StepUnknown
	})
	dep = w.deploymentFor(consumer)
	attempts, uploads, _, _ := d.Counts()
	if !unknown || dep.State != "needs_attention" || dep.RollbackJobID != "" || attempts != 1 || uploads != 1 {
		t.Fatalf("unknown=%t delivery=%s rollback=%s Graph writes=%d uploads=%d", unknown, dep.State, dep.RollbackJobID, attempts, uploads)
	}
}

func TestEntraRetryReadsParkedUploadAndReleasesLaterVersion(t *testing.T) {
	w, c, d, _, consumer := entraDeliveryFixture(t, graphdouble.Options{StaleAfterError: true}, 0)
	w.app.Engine.Policy.MaxAttempts = 2
	submitEntraDelivery(w, c, consumer)
	driveEntraJobs(w)
	parked := w.deploymentFor(consumer)
	if parked.State != "needs_attention" || parked.FailureCode != "binding_upload_read_back_pending" {
		t.Fatalf("want parked upload, got state=%s cause=%s", parked.State, parked.FailureCode)
	}

	c.must(202, "POST", "/api/v1/certificates/"+w.certID+"/force-renew", nil)
	driveEntraJobs(w)
	path := "/api/v1/consumers/" + consumer + "/redeploy"
	next := map[string]any{"bindingId": w.bindingID, "versionNumber": 2}
	for range 2 {
		refusal := c.must(409, "POST", path, next)
		if message, _ := refusal["error"].(string); !strings.Contains(message, parked.JobID) {
			t.Fatalf("the later version's refusal did not identify the parked job: %v", refusal)
		}
		w.clk.Advance(time.Minute)
	}

	d.ShowCurrentSelections()
	reads := d.PublishingReads(d.Apps[0].ID)
	c.must(202, "POST", "/api/v1/jobs/"+parked.JobID+"/retry", nil)
	driveEntraJobs(w)
	w.expect(w.job(parked.JobID), "state", "succeeded")
	attempts, uploads, _, _ := d.Counts()
	if got := w.deploymentFor(consumer); got.Stage != "verified" || d.PublishingReads(d.Apps[0].ID) <= reads || attempts != 1 || uploads != 1 {
		t.Fatalf("retry should verify after a fresh read, stage=%s attempts=%d uploads=%d", got.Stage, attempts, uploads)
	}

	c.must(202, "POST", path, next)
	driveEntraJobs(w)
	if got := w.deploymentFor(consumer); got.ID == parked.ID || got.Stage != "verified" {
		t.Fatalf("later delivery did not finish after recovery: %s", w.jobs())
	}
}

// This adapter double represents a provider that can rule out a delayed write.
// Graph's ordinary metadata read does not provide that assurance.
type finalSelectionDouble struct{ *entra.Adapter }

func (a finalSelectionDouble) ReadBack(ctx context.Context, target adapters.Target, object string, bindings []adapters.Binding) (adapters.State, error) {
	st, err := a.Adapter.ReadBack(ctx, target, object, bindings)
	st.SettledSelections = map[string]bool{}
	for key := range st.Bindings {
		st.SettledSelections[key] = true
	}
	return st, err
}

func TestEntraRenewalRecoversParkedUploadWithoutReplayingIt(t *testing.T) {
	for _, name := range []string{"confirmed", "unchanged", "exhausted"} {
		t.Run(name, func(t *testing.T) {
			w, c, graph, _, consumer := entraDeliveryFixture(t, graphdouble.Options{StaleAfterError: name != "unchanged"}, 0)
			appID := graph.Apps[0].ID
			applied := 1
			if name == "unchanged" {
				applied = 0
				graph.FailPatchFor(appID, false)
			}
			w.setPolicy(true)
			w.app.Engine.Policy.MaxAttempts = 2
			submitEntraDelivery(w, c, consumer)
			driveEntraJobs(w)
			parked := w.deploymentFor(consumer)
			if parked.State != deploy.StateNeedsAttention {
				t.Fatalf("want parked upload, got %s", w.jobs())
			}
			// Schedule a renewal and let the next normal scheduling pass try
			// delivery admission while Graph still shows the old selection.
			at, _ := renewalAt(w)
			w.clk.Set(at)
			w.standingFor(w.admin(), 120, []string{w.bindingID}, "renew", "deliver", "retry")
			if err := w.driveUntil(func() bool { return w.versionCount() == 2 }); err != nil {
				t.Fatal(err)
			}
			before := graph.PublishingReads(appID)
			if _, err := w.step(); err != nil {
				t.Fatal(err)
			}
			if reads := graph.PublishingReads(appID) - before; reads != 1 {
				t.Fatalf("held admission started %d recovery reads, want 1", reads)
			}
			attempts, uploads, _, _ := graph.Counts()
			if attempts != 1 || uploads != applied {
				t.Fatalf("ambiguous read caused a write: PATCH=%d applied=%d", attempts, uploads)
			}
			next, ok, err := w.app.Engine.NextDue(w.ctx)
			if err != nil || !ok || next.Sub(w.clk.Now()) != w.app.Engine.Policy.BaseDelay {
				t.Fatalf("recovery did not wait for retry: %v %t %v", next, ok, err)
			}
			w.restart()
			w.app.Engine.Policy.MaxAttempts = 2
			var adapter adapters.Adapter = entra.New()
			switch name {
			case "confirmed":
				graph.ShowCurrentSelections()
			case "unchanged":
				graph.FailPatchFor("", false)
				adapter = finalSelectionDouble{entra.New()}
			}
			registry := adapters.NewRegistry(fortios.New(), adapter)
			w.app.Service.Adapters, w.app.Deployer.Adapters = registry, registry
			w.app.Deployer.FixedTests = &deploy.FixedTestNetwork{Origins: graph.Origins, Endpoints: graph.Endpoints, Roots: graph.Roots}
			w.clk.Set(next)
			w.drive()
			attempts, uploads, _, _ = graph.Counts()
			latest := w.deploymentFor(consumer)
			if name != "exhausted" {
				if latest.ID == parked.ID || latest.Stage != "verified" || attempts != 2 || uploads != applied+1 {
					t.Fatalf("recovery did not admit and verify the renewal: PATCH=%d applied=%d\n%s", attempts, uploads, w.jobs())
				}
				if name == "confirmed" {
					w.expect(w.job(parked.JobID), "state", "succeeded")
				} else {
					places, err := store.ListDeploymentBindings(w.ctx, w.app.DB.SQL(), parked.ID)
					if err != nil || len(places) != 1 || places[0].State != store.BindPlanned {
						t.Fatalf("old selection was not settled as unchanged: %v (%v)", places, err)
					}
					old, err := store.GetDeployment(w.ctx, w.app.DB.SQL(), parked.ID)
					if err != nil || old.Stage != parked.Stage || !old.Bound.IsZero() {
						t.Fatalf("unchanged upload advanced to bound: %+v (%v)", old, err)
					}
					w.expect(w.job(parked.JobID), "state", engine.JobNeedsAttention)
				}
				return
			}
			if latest.ID != parked.ID || attempts != 1 || uploads != 1 || graph.PublishingReads(appID)-before != 2 {
				t.Fatalf("exhausted recovery did not keep its hold at the cap: PATCH=%d applied=%d reads=%d\n%s", attempts, uploads, graph.PublishingReads(appID)-before, w.jobs())
			}
			c = w.admin()
			path := "/api/v1/consumers/" + consumer + "/redeploy"
			for range 2 {
				out := c.must(409, "POST", path, map[string]any{"bindingId": w.bindingID, "versionNumber": 2})
				if why := out["cause"].(map[string]any); why["code"] != "binding_prior_upload_unresolved" {
					t.Fatalf("manual admission did not identify the hold: %v", out)
				}
				w.drive()
			}
			alerts := objects(c.must(200, "GET", "/api/v1/alerts?state=open", nil)["alerts"])
			alerts = slices.DeleteFunc(alerts, func(a map[string]any) bool { return a["condition"] != "binding_prior_upload_unresolved" })
			if len(alerts) != 1 || alerts[0]["objectType"] != "job" || alerts[0]["objectId"] != parked.JobID ||
				!strings.Contains(alerts[0]["message"].(string), "recovery actions") || graph.PublishingReads(appID)-before != 2 {
				t.Fatalf("want one alert and a persistent cap for the blocking job: %v", alerts)
			}
		})
	}
}

type entraReadHook struct {
	*entra.Adapter
	read func(context.Context, adapters.State) error
}

func (a entraReadHook) ReadBack(ctx context.Context, target adapters.Target, object string, bindings []adapters.Binding) (adapters.State, error) {
	st, err := a.Adapter.ReadBack(ctx, target, object, bindings)
	if err == nil {
		err = a.read(ctx, st)
	}
	return st, err
}

func parkedEntraUpload(t *testing.T, ambiguousApplied bool) (*world, *client, *graphdouble.Double, store.Deployment) {
	t.Helper()
	w, c, graph, _, consumer := entraDeliveryFixture(t, graphdouble.Options{StaleAfterError: ambiguousApplied}, 0)
	w.app.Engine.Policy.MaxAttempts = 2
	if !ambiguousApplied {
		graph.FailPatchFor(graph.Apps[0].ID, false)
	}
	submitEntraDelivery(w, c, consumer)
	driveEntraJobs(w)
	dep := w.deploymentFor(consumer)
	if dep.State != deploy.StateNeedsAttention {
		t.Fatalf("expected a parked upload: %s", w.jobs())
	}
	return w, c, graph, dep
}

func triggerEntraRecovery(w *world, c *client, dep store.Deployment) {
	w.t.Helper()
	c.must(409, "POST", "/api/v1/consumers/"+dep.ConsumerID+"/redeploy", map[string]any{"bindingId": w.bindingID, "versionNumber": 1})
}

func TestEntraRecoveryHonorsPauseWithoutGraphContact(t *testing.T) {
	w, c, graph, dep := parkedEntraUpload(t, true)
	triggerEntraRecovery(w, c, dep)
	c.must(204, "PUT", "/api/v1/consumers/"+dep.ConsumerID+"/paused", map[string]any{"paused": true})
	reads := graph.PublishingReads(graph.Apps[0].ID)
	_, _, tokens, lists := graph.Counts()
	if err := w.app.Engine.RunDue(w.ctx); err != nil {
		t.Fatal(err)
	}
	_, _, gotTokens, gotLists := graph.Counts()
	if graph.PublishingReads(graph.Apps[0].ID) != reads || tokens != gotTokens || lists != gotLists {
		t.Fatal("automatic recovery contacted Graph for a paused consumer")
	}
}

func TestEntraRecoveryIgnoresEvidenceAfterConcurrentJobChange(t *testing.T) {
	for _, change := range []string{"retry", "rollback"} {
		t.Run(change, func(t *testing.T) {
			w, c, graph, dep := parkedEntraUpload(t, true)
			triggerEntraRecovery(w, c, dep)
			graph.ShowCurrentSelections()
			called := false
			adapter := entraReadHook{entra.New(), func(ctx context.Context, _ adapters.State) error {
				called = true
				if change == "retry" {
					c.must(202, "POST", "/api/v1/jobs/"+dep.JobID+"/retry", nil)
					return nil
				}
				// Model the commit of a rollback admission while the read
				// was in flight. Its device work has not started yet.
				_, err := w.app.DB.SQL().ExecContext(ctx, `UPDATE deployments SET state=?,rollback_job_id='job_rollback_fixture' WHERE id=?`, deploy.StateRollingBack, dep.ID)
				return err
			}}
			registry := adapters.NewRegistry(fortios.New(), adapter)
			w.app.Service.Adapters, w.app.Deployer.Adapters = registry, registry
			if _, err := w.app.Engine.Tick(w.ctx); err != nil {
				t.Fatal(err)
			}
			places, err := store.ListDeploymentBindings(w.ctx, w.app.DB.SQL(), dep.ID)
			if !called || err != nil || len(places) != 1 || places[0].State != store.BindWriting || !w.deploymentFor(dep.ConsumerID).Bound.IsZero() {
				t.Fatalf("stale recovery evidence changed the job: %v (%v)\n%s", places, err, w.jobs())
			}
		})
	}
}

func TestEntraRecoveryHasOneJobPerParkedAttempt(t *testing.T) {
	w, c, _, dep := parkedEntraUpload(t, true)
	for attempt := 1; attempt <= 2; attempt++ {
		for range 2 {
			triggerEntraRecovery(w, c, dep)
		}
		if jobs := w.jobsOfKind(deploy.KindAtomicRecovery); len(jobs) != attempt {
			t.Fatalf("parked attempt %d has %d total recovery jobs", attempt, len(jobs))
		}
		driveEntraJobs(w)
		if attempt == 1 {
			c.must(202, "POST", "/api/v1/jobs/"+dep.JobID+"/retry", nil)
			driveEntraJobs(w)
		}
	}
	rows, err := w.app.Audit.Rows(w.ctx, 0, 1000)
	if err != nil {
		t.Fatal(err)
	}
	for _, row := range rows {
		if row.Action == "job.submitted" && row.Detail["kind"] == deploy.KindAtomicRecovery && row.Actor == "system" {
			t.Fatal("manual admission lost the triggering operator")
		}
	}
}

func TestEntraRecoveredVerificationCompensatesOnlyAfterOperatorRetry(t *testing.T) {
	w, c, graph, _, consumer := entraDeliveryFixture(t, graphdouble.Options{}, 0)
	w.setPolicy(true)
	w.app.Engine.Policy.MaxAttempts = 2
	submitEntraDelivery(w, c, consumer)
	driveEntraJobs(w)
	w.standingFor(c, 120, []string{w.bindingID}, "deliver", "retry", "rollback_compensating")
	c.must(202, "POST", "/api/v1/certificates/"+w.certID+"/force-renew", nil)
	driveEntraJobs(w)
	graph.HideNextUploadAfterError()
	path := "/api/v1/consumers/" + consumer + "/redeploy"
	input := map[string]any{"bindingId": w.bindingID, "versionNumber": 2}
	c.must(202, "POST", path, input)
	driveEntraJobs(w)
	dep := w.deploymentFor(consumer)
	c.must(409, "POST", path, input)
	graph.ShowCurrentSelections()
	adapter := entraReadHook{entra.New(), func(ctx context.Context, _ adapters.State) error {
		call, _ := engine.NextExternalCall(ctx)
		if call.JobID == dep.JobID && call.Step == "verify" {
			return remote.Errorf(remote.Terminal, "verification refused by fixture")
		}
		return nil
	}}
	registry := adapters.NewRegistry(fortios.New(), adapter)
	w.app.Service.Adapters, w.app.Deployer.Adapters = registry, registry
	driveEntraJobs(w)
	got := w.deploymentFor(consumer)
	if got.Stage != "bound" || got.RollbackJobID != "" {
		t.Fatalf("automatic verification unexpectedly compensated: %s", w.jobs())
	}
	c.must(202, "POST", "/api/v1/jobs/"+dep.JobID+"/retry", nil)
	driveEntraJobs(w)
	got = w.deploymentFor(consumer)
	if got.RollbackJobID == "" || got.State != deploy.StateRolledBack {
		t.Fatalf("operator retry did not compensate: %s", w.jobs())
	}
	if attempts, applied, _, _ := graph.Counts(); attempts != 3 || applied != 3 {
		t.Fatalf("want two deliveries and one restore, got PATCH=%d applied=%d", attempts, applied)
	}
	rows, err := w.app.Audit.Rows(w.ctx, 0, 1000)
	if err != nil || !slices.ContainsFunc(rows, func(r audit.Row) bool {
		return r.Action == "deployment.compensating_rollback_queued" && r.Detail["job"] == got.RollbackJobID && r.Detail["deliveryJob"] == dep.JobID
	}) {
		t.Fatalf("compensation did not name the original delivery job in the audit: %v", err)
	}
}

func TestEntraConfirmUploadNotApplied(t *testing.T) {
	for _, applied := range []bool{false, true} {
		name := "not_applied"
		if applied {
			name = "applied"
		}
		t.Run(name, func(t *testing.T) {
			w, c, graph, dep := parkedEntraUpload(t, applied)
			path := "/api/v1/deployments/" + dep.ID + "/upload-resolution"
			in := map[string]any{"bindingId": w.bindingID, "confirm": true}
			for _, role := range []string{"viewer", "operator"} {
				w.user(role).must(403, "POST", path, in)
			}
			check := c.must(200, "POST", path, map[string]any{"bindingId": w.bindingID})
			in["attempt"] = check["attempt"]
			deadline := uploadConfirmationDeadline(t, check)
			if check["canConfirm"] != false || !deadline.After(w.clk.Now()) {
				t.Fatalf("confirmation available inside the propagation window: %v", check)
			}
			reads := graph.PublishingReads(graph.Apps[0].ID)
			refusal := c.must(409, "POST", path, in)
			if !strings.Contains(refusal["error"].(string), deadline.UTC().Format(time.RFC3339Nano)) || graph.PublishingReads(graph.Apps[0].ID) != reads {
				t.Fatalf("early confirmation did not name the deadline and avoid contact: %v", refusal)
			}
			w.clk.Set(deadline)
			c.must(403, "POST", path, in)
			w.singleUse(c, "confirm_upload_not_applied", [2]string{"consumer", dep.ConsumerID})
			c.must(403, "POST", path, in)
			if graph.PublishingReads(graph.Apps[0].ID) != reads {
				t.Fatal("confirmation reached Graph without an exact approval")
			}
			grant := approveUploadConfirmation(c, uploadApprovalNames(c, dep.ID, w.bindingID))
			if applied {
				graph.ShowCurrentSelections()
				c.must(409, "POST", path, in)
				w.expect(w.job(dep.JobID), "state", engine.JobNeedsAttention)
				triggerEntraRecovery(w, c, dep) // the hold is still there
			} else {
				c.must(200, "POST", path, in)
				old := w.deploymentFor(dep.ConsumerID)
				if old.Stage != dep.Stage || old.FailureCode != "binding_upload_confirmed_incomplete" {
					t.Fatalf("unexpected delivery outcome: %s/%s", old.Stage, old.FailureCode)
				}
				c.must(409, "POST", path, in)
				rows, err := w.app.Audit.Rows(w.ctx, 0, 1000)
				if err != nil || !slices.ContainsFunc(rows, func(r audit.Row) bool {
					return r.Action == "deployment.upload_confirmed_not_applied" && r.Actor != "system" && r.Detail["approval"] == grant["id"] &&
						r.Detail["binding"] == w.bindingID && r.Detail["previousSelection"] != nil &&
						r.Detail["intentAt"] != nil && r.Detail["elapsedMs"] == float64((15*time.Minute).Milliseconds())
				}) {
					t.Fatalf("missing audit actor, approval or read-back evidence: %v", err)
				}
			}
			if n, _, _, _ := graph.Counts(); n != 1 {
				t.Fatalf("check or confirmation sent a Graph write: %d attempts", n)
			}
			if !applied {
				graph.FailPatchFor("", false)
				submitEntraDelivery(w, c, dep.ConsumerID)
				driveEntraJobs(w)
				if got := w.deploymentFor(dep.ConsumerID); got.ID == dep.ID || got.Stage != "verified" {
					t.Fatalf("confirmation did not release admission: %s", w.jobs())
				}
			}
		})
	}
}

func uploadConfirmationDeadline(t *testing.T, check map[string]any) time.Time {
	t.Helper()
	raw, _ := check["availableAt"].(string)
	at, err := time.Parse(time.RFC3339Nano, raw)
	if err != nil {
		t.Fatalf("upload check did not provide an availability time: %v", check)
	}
	return at
}

func uploadApprovalNames(c *client, delivery, binding string) []map[string]any {
	preview := c.must(200, "POST", "/api/v1/approvals/preview", map[string]string{
		"action": "confirm_upload_not_applied", "deploymentId": delivery, "bindingId": binding,
	})
	return objects(preview["named"])
}

func approveUploadConfirmation(c *client, names []map[string]any) map[string]any {
	return c.w.approve(c, map[string]any{"kind": "single_use", "action": "confirm_upload_not_applied", "objects": names, "reason": "test"})
}

func TestEntraUploadApprovalNamesExactJobAndAttempt(t *testing.T) {
	w, c, graph, dep := parkedEntraUpload(t, false)
	path := "/api/v1/deployments/" + dep.ID + "/upload-resolution"
	in := map[string]any{"bindingId": w.bindingID}
	check := c.must(200, "POST", path, in)
	w.clk.Set(uploadConfirmationDeadline(t, check))
	in["confirm"], in["attempt"] = true, check["attempt"]
	names := uploadApprovalNames(c, dep.ID, w.bindingID)
	for typ, id := range map[string]string{"job": dep.JobID, "job_attempt": fmt.Sprintf("%s:%v", dep.JobID, check["attempt"])} {
		if !slices.ContainsFunc(names, func(ref map[string]any) bool { return ref["type"] == typ && ref["id"] == id }) {
			t.Fatalf("preview did not name %s %s: %v", typ, id, names)
		}
	}
	other, _, err := w.app.Engine.Submit(w.ctx, engine.JobSpec{Kind: deploy.Kind, IdempotencyKey: "different-upload-job"})
	if err != nil {
		t.Fatal(err)
	}
	if err := w.app.Engine.Cancel(w.ctx, other.ID, "system", "approval scope fixture"); err != nil {
		t.Fatal(err)
	}
	wrong := make([]map[string]any, 0, len(names))
	for _, name := range names {
		typ, id := name["type"].(string), name["id"].(string)
		wrong = append(wrong, map[string]any{"type": typ, "id": strings.Replace(id, dep.JobID, other.ID, 1)})
	}
	approveUploadConfirmation(c, wrong)
	c.must(403, "POST", path, in)

	approveUploadConfirmation(c, names)
	c.must(202, "POST", "/api/v1/jobs/"+dep.JobID+"/retry", nil)
	driveEntraJobs(w)
	current := c.must(200, "POST", path, map[string]any{"bindingId": w.bindingID})
	if current["attempt"] == check["attempt"] {
		t.Fatal("retry did not advance the attempt")
	}
	in["attempt"] = current["attempt"]
	c.must(403, "POST", path, in)
	c.must(409, "POST", "/api/v1/approvals", map[string]any{
		"kind": "single_use", "action": "confirm_upload_not_applied", "objects": names, "reason": "stale attempt", "password": adminPassword,
	})
	approveUploadConfirmation(c, uploadApprovalNames(c, dep.ID, w.bindingID))

	before := graph.PublishingReads(graph.Apps[0].ID)
	delete(in, "attempt")
	c.must(400, "POST", path, in)
	in["attempt"] = check["attempt"]
	c.must(409, "POST", path, in)
	if graph.PublishingReads(graph.Apps[0].ID) != before {
		t.Fatal("confirmation received device evidence for the wrong attempt")
	}
	in["attempt"] = current["attempt"]
	c.must(200, "POST", path, in)
}

func TestEntraUploadConfirmationKeepsUnresolvedSibling(t *testing.T) {
	w, c, graph, _, consumer := entraDeliveryFixture(t, graphdouble.Options{}, 0, 2)
	w.app.Engine.Policy.MaxAttempts = 2
	graph.FailPatchFor(graph.Apps[0].ID, false)
	submitEntraDelivery(w, c, consumer)
	driveEntraJobs(w)
	dep := w.deploymentFor(consumer)
	places, err := store.ListDeploymentBindings(w.ctx, w.app.DB.SQL(), dep.ID)
	if err != nil || len(places) != 2 || places[0].State != store.BindWriting || places[1].State != store.BindPlanned {
		t.Fatalf("expected a parked upload and an unstarted sibling: %v (%v)", places, err)
	}
	path := "/api/v1/deployments/" + dep.ID + "/upload-resolution"
	check := c.must(200, "POST", path, map[string]any{"bindingId": places[0].BindingID})
	w.clk.Set(uploadConfirmationDeadline(t, check))
	approveUploadConfirmation(c, uploadApprovalNames(c, dep.ID, places[0].BindingID))
	// An unresolved sibling must keep the hold even if its intent was
	// recorded after confirmation loaded the delivery.
	hookEntraUploadRead(w, func(ctx context.Context, _ adapters.State) error {
		return store.SetDeploymentBindingState(ctx, w.app.DB.SQL(), dep.ID, places[1].Key, store.BindWriting)
	})
	c.must(200, "POST", path, map[string]any{"bindingId": places[0].BindingID, "confirm": true, "attempt": check["attempt"]})
	updated, err := store.ListDeploymentBindings(w.ctx, w.app.DB.SQL(), dep.ID)
	if err != nil || updated[0].State != store.BindPlanned || updated[1].State != store.BindWriting {
		t.Fatalf("confirmation touched the unresolved sibling: %v (%v)", updated, err)
	}
	step, err := w.app.Engine.Steps(w.ctx, dep.JobID)
	if err != nil || !slices.ContainsFunc(step, func(s engine.StepRecord) bool { return s.Name == "bind" && s.State == engine.StepUnknown }) {
		t.Fatalf("confirmation ended the step while a sibling was still uploading: %v (%v)", step, err)
	}
	c.must(409, "POST", path, map[string]any{"bindingId": places[0].BindingID})
	// An unresolved sibling makes the delivery eligible, but a superseded
	// place in that delivery can never be selected for confirmation.
	if err := store.SetDeploymentBindingState(w.ctx, w.app.DB.SQL(), dep.ID, places[0].Key, store.BindWriting); err != nil {
		t.Fatal(err)
	}
	execUploadFixture(t, w, "UPDATE deployment_bindings SET superseded_by='dep_replacement' WHERE deployment_id=? AND binding_key=?", dep.ID, places[0].Key)
	c.must(409, "POST", path, map[string]any{"bindingId": places[0].BindingID})
	triggerEntraRecovery(w, c, dep)
}

func TestEntraUploadConfirmationRefusesPausedConsumer(t *testing.T) {
	w, c, graph, dep := parkedEntraUpload(t, false)
	job, err := w.app.Engine.Job(w.ctx, dep.JobID)
	if err != nil {
		t.Fatal(err)
	}
	view := "/api/v1/deployments/" + dep.ID
	c.must(204, "PUT", "/api/v1/consumers/"+dep.ConsumerID+"/paused", map[string]any{"paused": true})
	before := graph.PublishingReads(graph.Apps[0].ID)
	actions := c.must(200, "GET", view, nil)["actions"].(map[string]any)
	w.expect(actions["checkUpload"].(map[string]any), "allowed", false)
	c.must(409, "POST", view+"/upload-resolution", map[string]any{"bindingId": w.bindingID})
	if _, err := w.app.Deployer.ResolveUpload(w.ctx, w.app.Engine, job, w.bindingID, "system", false); !errors.Is(err, deploy.ErrUploadResolutionUnavailable) {
		t.Fatalf("read path did not independently refuse the paused consumer: %v", err)
	}
	if graph.PublishingReads(graph.Apps[0].ID) != before {
		t.Fatal("the pause permitted Graph contact")
	}
}
