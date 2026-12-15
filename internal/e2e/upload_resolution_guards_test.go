package e2e_test

import (
	"context"
	"errors"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters"
	"github.com/Rismondo-NET/VERNIMP/internal/adapters/awsacm"
	"github.com/Rismondo-NET/VERNIMP/internal/adapters/azurekeyvault"
	"github.com/Rismondo-NET/VERNIMP/internal/adapters/entra"
	"github.com/Rismondo-NET/VERNIMP/internal/adapters/fortios"
	"github.com/Rismondo-NET/VERNIMP/internal/approval"
	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/backup"
	"github.com/Rismondo-NET/VERNIMP/internal/deploy"
	"github.com/Rismondo-NET/VERNIMP/internal/engine"
	"github.com/Rismondo-NET/VERNIMP/internal/lifecycle"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/acmdouble"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/graphdouble"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/keyvaultdouble"
)

type uploadContactProbe struct {
	adapters.Adapter
	calls atomic.Int32
}

func (a *uploadContactProbe) Identity(context.Context, adapters.Target) (string, error) {
	a.calls.Add(1)
	return "", errors.New("unexpected contact during upload confirmation")
}

func (a *uploadContactProbe) ReadBack(context.Context, adapters.Target, string, []adapters.Binding) (adapters.State, error) {
	a.calls.Add(1)
	return adapters.State{}, errors.New("unexpected read during upload confirmation")
}

func TestUploadConfirmationRefusesUnsupportedAdapters(t *testing.T) {
	for _, adapterType := range []string{azurekeyvault.Type, awsacm.Type} {
		t.Run(adapterType, func(t *testing.T) {
			w := cloudWorld(t)
			c := w.admin()
			var conn, kind string
			var params map[string]string
			switch adapterType {
			case azurekeyvault.Type:
				_, conn = configureKeyVault(w, c, keyvaultdouble.Options{LoseAnswer: true, NeverVisible: true}, false)
				kind, params = azurekeyvault.Kind, map[string]string{azurekeyvault.ParamName: "wildcard"}
			case awsacm.Type:
				_, conn, _ = configureACM(w, c, acmdouble.Options{LoseAnswer: true, NeverVisible: true, ForeignTag: true}, false)
				kind, params = awsacm.Kind, map[string]string{awsacm.ParamSlot: "wildcard"}
			}
			consumer := cloudPair(w, c, adapterType, conn, kind, params, nil)
			w.standing(c, 120, "deliver")
			w.app.Engine.Policy.MaxAttempts = 2
			base := "/api/v1/consumers/" + consumer
			input := map[string]any{"bindingId": w.bindingID, "versionNumber": 1}
			if adapterType == awsacm.Type {
				acmAcknowledgement(w, c, base, input)
			}
			c.must(202, "POST", base+"/redeploy", input)
			driveEntraJobs(w)
			dep := w.deploymentFor(consumer)
			places, err := store.ListDeploymentBindings(w.ctx, w.app.DB.SQL(), dep.ID)
			if err != nil || len(places) != 1 || places[0].State != store.BindWriting || dep.State != deploy.StateNeedsAttention {
				t.Fatalf("want an unresolved cloud upload: %v (%v)\n%s", places, err, w.jobs())
			}
			a, err := w.app.Service.Adapters.Get(adapterType)
			if err != nil {
				t.Fatal(err)
			}
			cloudProbe := &uploadContactProbe{Adapter: a}
			graphProbe := &uploadContactProbe{Adapter: entra.New()}
			registry := adapters.NewRegistry(cloudProbe, graphProbe)
			w.app.Service.Adapters, w.app.Deployer.Adapters = registry, registry
			path := "/api/v1/deployments/" + dep.ID
			actions := c.must(200, "GET", path, nil)["actions"].(map[string]any)
			w.expect(actions["checkUpload"].(map[string]any), "allowed", false)
			c.must(409, "POST", path+"/upload-resolution", map[string]any{"bindingId": w.bindingID})
			if cloudCalls, graphCalls := cloudProbe.calls.Load(), graphProbe.calls.Load(); cloudCalls != 0 || graphCalls != 0 {
				t.Fatalf("unsupported confirmation reached a provider: cloud=%d Graph=%d", cloudCalls, graphCalls)
			}
		})
	}
}

func TestEntraUploadConfirmationChecksBeforeContact(t *testing.T) {
	w, c, graph, dep := parkedEntraUpload(t, false)
	job, err := w.app.Engine.Job(w.ctx, dep.JobID)
	backupOK(t, err)
	path := "/api/v1/deployments/" + dep.ID + "/upload-resolution"
	in := map[string]any{"bindingId": w.bindingID}
	before := graph.PublishingReads(graph.Apps[0].ID)
	c.must(400, "POST", path, map[string]any{})
	c.must(409, "POST", path, map[string]any{"bindingId": "bnd_missing"})

	ctx := approval.WithMCPToken(w.ctx, "mcp-fixture", string(authz.Admin))
	acting := w.app.Service.As(lifecycle.Actor{ID: "admin-fixture", Role: authz.Admin})
	if _, err := acting.ResolveUpload(ctx, dep.ID, lifecycle.UploadResolutionInput{BindingID: w.bindingID}); !errors.Is(err, authz.ErrRole) {
		t.Fatalf("MCP entered the confirmation path: %v", err)
	}
	for _, role := range []authz.Role{authz.Viewer, authz.Operator} {
		acting := w.app.Service.As(lifecycle.Actor{ID: "member-fixture", Role: role})
		if _, err := acting.ResolveUpload(w.ctx, dep.ID, lifecycle.UploadResolutionInput{BindingID: w.bindingID}); !errors.Is(err, authz.ErrRole) {
			t.Fatalf("%s entered the confirmation path: %v", role, err)
		}
	}
	release, ok := w.app.Engine.TryReadLock(job.LockKey)
	if !ok {
		t.Fatal("fixture could not reserve the device lock")
	}
	func() {
		defer release()
		c.must(409, "POST", path, in)
	}()
	backupOK(t, w.app.Audit.RaiseAlert(w.ctx, w.app.DB.SQL(), "system", "restore", backup.ConditionRestored, "restored"))
	c.must(409, "POST", path, in)
	backupOK(t, w.app.Audit.CloseAlert(w.ctx, w.app.DB.SQL(), "system", "restore", backup.ConditionRestored))

	execUploadFixture(t, w, "UPDATE bindings SET params='{}' WHERE id=?", w.bindingID)
	c.must(409, "POST", path, in)
	execUploadFixture(t, w, "DELETE FROM bindings WHERE id=?", w.bindingID)
	c.must(409, "POST", path, in)
	if graph.PublishingReads(graph.Apps[0].ID) != before {
		t.Fatal("the refusal contacted Graph")
	}
}

func TestEntraUploadConfirmationHonorsHostBackoff(t *testing.T) {
	w, c, graph, dep := parkedEntraUpload(t, false)
	job, err := w.app.Engine.Job(w.ctx, dep.JobID)
	backupOK(t, err)
	for _, step := range w.app.Deployer.Steps(job) {
		if step.Name != "bind" {
			continue
		}
		hosts, err := step.Hosts(w.ctx, job)
		backupOK(t, err)
		if len(hosts) == 0 {
			t.Fatal("the bind step has no host to pause")
		}
		for _, host := range hosts {
			backupOK(t, w.app.Engine.PauseHost(w.ctx, host, w.clk.Now().Add(time.Hour), "fixture host pause"))
		}
	}
	before := graph.PublishingReads(graph.Apps[0].ID)
	c.must(502, "POST", "/api/v1/deployments/"+dep.ID+"/upload-resolution", map[string]any{"bindingId": w.bindingID})
	if graph.PublishingReads(graph.Apps[0].ID) != before {
		t.Fatal("the check ignored the host's backoff")
	}
}

func TestEntraUploadConfirmationRequiresParkedWriteIntent(t *testing.T) {
	for _, changed := range []struct{ name, query string }{
		{"job_kind", "UPDATE jobs SET kind='read_back_delivery' WHERE id=?"},
		{"job_state", "UPDATE jobs SET state='queued' WHERE id=?"},
		{"bind_mode", "UPDATE jobs SET params=json_remove(params,'$." + deploy.ParamAtomicBinding + "') WHERE id=?"},
		{"service_apply", "UPDATE jobs SET params=json_set(params,'$." + deploy.ParamAtomicApply + "','true') WHERE id=?"},
		{"rollback", "UPDATE deployments SET rollback_job_id='job_rollback_fixture' WHERE job_id=?"},
		{"plan_step", "UPDATE steps SET state='unknown' WHERE job_id=? AND name='plan'"},
		{"bind_step", "UPDATE steps SET state='succeeded' WHERE job_id=? AND name='bind'"},
		{"superseded", "UPDATE deployment_bindings SET superseded_by='dep_replacement' WHERE deployment_id=(SELECT id FROM deployments WHERE job_id=?)"},
	} {
		t.Run(changed.name, func(t *testing.T) {
			w, c, graph, dep := parkedEntraUpload(t, false)
			before := graph.PublishingReads(graph.Apps[0].ID)
			execUploadFixture(t, w, changed.query, dep.JobID)
			c.must(409, "POST", "/api/v1/deployments/"+dep.ID+"/upload-resolution", map[string]any{"bindingId": w.bindingID})
			if graph.PublishingReads(graph.Apps[0].ID) != before {
				t.Fatal("an ineligible job reached Graph")
			}
		})
	}
}

type uploadManifestHook struct {
	*entra.Adapter
	next atomic.Pointer[func()]
}

func (a *uploadManifestHook) Manifest() adapters.Manifest {
	if next := a.next.Swap(nil); next != nil {
		(*next)()
	}
	return a.Adapter.Manifest()
}

func TestEntraUploadConfirmationRechecksUnderLock(t *testing.T) {
	w, c, graph, dep := parkedEntraUpload(t, false)
	a := &uploadManifestHook{Adapter: entra.New()}
	registry := adapters.NewRegistry(fortios.New(), a)
	w.app.Service.Adapters, w.app.Deployer.Adapters = registry, registry
	before := graph.PublishingReads(graph.Apps[0].ID)
	// The first scope read already has the job when it checks the capability.
	// Simulate a retry between that read and the scope check under the lock.
	retry := func() { execUploadFixture(t, w, "UPDATE jobs SET attempt=attempt+1 WHERE id=?", dep.JobID) }
	a.next.Store(&retry)
	c.must(409, "POST", "/api/v1/deployments/"+dep.ID+"/upload-resolution", map[string]any{"bindingId": w.bindingID})
	if a.next.Load() != nil || graph.PublishingReads(graph.Apps[0].ID) != before {
		t.Fatal("a stale attempt reached Graph")
	}
}

func TestEntraUploadConfirmationRefusesStaleJobBeforeRead(t *testing.T) {
	w, c, graph, dep := parkedEntraUpload(t, false)
	path := "/api/v1/deployments/" + dep.ID + "/upload-resolution"
	check := c.must(200, "POST", path, map[string]any{"bindingId": w.bindingID})
	w.clk.Set(uploadConfirmationDeadline(t, check))
	old, err := w.app.Engine.Job(w.ctx, dep.JobID)
	backupOK(t, err)
	execUploadFixture(t, w, "UPDATE jobs SET attempt=attempt+1 WHERE id=?", dep.JobID)
	approveUploadConfirmation(c, uploadApprovalNames(c, dep.ID, w.bindingID))
	before := graph.PublishingReads(graph.Apps[0].ID)
	_, err = w.app.Deployer.ResolveUpload(w.ctx, w.app.Engine, old, w.bindingID, "admin-fixture", true)
	if !errors.Is(err, deploy.ErrUploadResolutionUnavailable) || graph.PublishingReads(graph.Apps[0].ID) != before {
		t.Fatalf("the stale job reached the provider: %v", err)
	}
}

func TestEntraUploadConfirmationRefusesDifferentReadBack(t *testing.T) {
	for _, change := range []string{"endpoint", "selection", "desired_seen"} {
		t.Run(change, func(t *testing.T) {
			w, c, graph, dep := parkedEntraUpload(t, false)
			path := "/api/v1/deployments/" + dep.ID + "/upload-resolution"
			if change == "endpoint" {
				graph.MovePublishedHost(graph.Apps[0].ID, "moved.lab.example.test")
			} else {
				selection := "different-selection"
				if change == "desired_seen" {
					selection = dep.ObjectName
					execUploadFixture(t, w, "UPDATE deployment_bindings SET previous=json_array(?) WHERE deployment_id=?", selection, dep.ID)
				}
				hookEntraUploadRead(w, func(_ context.Context, st adapters.State) error {
					for key := range st.Bindings {
						st.Bindings[key] = []string{selection}
					}
					return nil
				})
			}
			status := 409
			if change == "endpoint" {
				status = 502
			}
			c.must(status, "POST", path, map[string]any{"bindingId": w.bindingID})
		})
	}
}

func execUploadFixture(t *testing.T, w *world, query string, args ...any) {
	t.Helper()
	_, err := w.app.DB.SQL().ExecContext(w.ctx, query, args...)
	backupOK(t, err)
}

func hookEntraUploadRead(w *world, hook func(context.Context, adapters.State) error) {
	registry := adapters.NewRegistry(fortios.New(), entraReadHook{entra.New(), hook})
	w.app.Service.Adapters, w.app.Deployer.Adapters = registry, registry
}

func TestEntraUploadConfirmationRechecksInsideTransaction(t *testing.T) {
	for _, change := range []string{"pause", "binding", "attempt", "job", "connection", "approval", "clock"} {
		t.Run(change, func(t *testing.T) {
			w, c, graph, dep := parkedEntraUpload(t, false)
			path := "/api/v1/deployments/" + dep.ID + "/upload-resolution"
			check := c.must(200, "POST", path, map[string]any{"bindingId": w.bindingID})
			deadline := uploadConfirmationDeadline(t, check)
			w.clk.Set(deadline)
			grant := approveUploadConfirmation(c, uploadApprovalNames(c, dep.ID, w.bindingID))
			var called atomic.Bool
			status := 409
			if change == "approval" {
				status = 403
			}
			hookEntraUploadRead(w, func(_ context.Context, _ adapters.State) error {
				called.Store(true)
				switch change {
				case "pause":
					c.must(204, "PUT", "/api/v1/consumers/"+dep.ConsumerID+"/paused", map[string]any{"paused": true})
				case "binding":
					execUploadFixture(t, w, "UPDATE bindings SET params='{}' WHERE id=?", w.bindingID)
				case "attempt":
					execUploadFixture(t, w, "UPDATE jobs SET attempt=attempt+1 WHERE id=?", dep.JobID)
					approveUploadConfirmation(c, uploadApprovalNames(c, dep.ID, w.bindingID))
				case "job":
					original, err := w.app.Engine.Job(w.ctx, dep.JobID)
					backupOK(t, err)
					replacement, _, err := w.app.Engine.Submit(w.ctx, engine.JobSpec{
						Kind: original.Kind, IdempotencyKey: "replaced-upload-fixture", SubjectType: original.SubjectType,
						SubjectID: original.SubjectID, LockKey: original.LockKey, Params: original.Params,
					})
					backupOK(t, err)
					execUploadFixture(t, w, "UPDATE jobs SET state=? WHERE id=?", engine.JobNeedsAttention, replacement.ID)
					execUploadFixture(t, w, `INSERT INTO steps(job_id,seq,name,state,idempotency_key,intent_ms)
						SELECT ?,seq,name,state,idempotency_key||'-replacement',intent_ms FROM steps WHERE job_id=?`, replacement.ID, dep.JobID)
					execUploadFixture(t, w, "UPDATE deployments SET job_id=? WHERE id=?", replacement.ID, dep.ID)
					w.clk.Advance(16 * time.Minute) // the replacement uses the legacy timing fallback
					approveUploadConfirmation(c, uploadApprovalNames(c, dep.ID, w.bindingID))
				case "connection":
					consumer, err := store.GetConsumer(w.ctx, w.app.DB.SQL(), dep.ConsumerID)
					backupOK(t, err)
					conn, err := store.GetConnectionProfile(w.ctx, w.app.DB.SQL(), consumer.ConnectionProfileID)
					backupOK(t, err)
					conn.ID, conn.Name, conn.DeviceIdentity = "conn_resolution_fixture", "replacement fixture", ""
					conn.Port++
					backupOK(t, store.CreateConnectionProfile(w.ctx, w.app.DB.SQL(), conn))
					execUploadFixture(t, w, "UPDATE consumers SET connection_profile_id=? WHERE id=?", conn.ID, dep.ConsumerID)
				case "approval":
					backupOK(t, w.app.Approvals.Revoke(w.ctx, "admin-fixture", grant["id"].(string)))
				case "clock":
					w.clk.StepBack(w.clk.Now().Sub(deadline) + time.Millisecond)
				}
				return nil
			})
			got, reply := c.do("POST", path, map[string]any{"bindingId": w.bindingID, "confirm": true, "attempt": check["attempt"]}, nil)
			if !called.Load() || got != status {
				t.Fatalf("confirmation crossed the changed %s guard: got %d want %d %v", change, got, status, reply)
			}
			places, err := store.ListDeploymentBindings(w.ctx, w.app.DB.SQL(), dep.ID)
			if err != nil || len(places) != 1 || places[0].State != store.BindWriting {
				t.Fatalf("the refusal released the hold: %v (%v)", places, err)
			}
			if patches, _, _, _ := graph.Counts(); patches != 1 {
				t.Fatalf("confirmation sent a Graph write: %d attempts", patches)
			}
		})
	}
}

func TestEntraUploadConfirmationUsesBindingIntent(t *testing.T) {
	w, c, graph, _, consumer := entraDeliveryFixture(t, graphdouble.Options{}, 0)
	w.setPolicy(false)
	w.app.Engine.Policy.MaxAttempts = 2
	graph.FailPatchFor(graph.Apps[0].ID, false)
	pauseBeforeWrite := true
	hookEntraUploadRead(w, func(ctx context.Context, _ adapters.State) error {
		call, _ := engine.NextExternalCall(ctx)
		if pauseBeforeWrite && call.Step == "bind" {
			pauseBeforeWrite = false
			w.clk.Advance(14 * time.Minute)
		}
		return nil
	})
	start := w.clk.Now().Truncate(time.Millisecond)
	submitEntraDelivery(w, c, consumer)
	driveEntraJobs(w)
	dep := w.deploymentFor(consumer)
	if dep.FailureCode != "binding_upload_read_back_pending" || dep.FailureEvidence["canConfirmUploadNotApplied"] != true || dep.FailureEvidence["automaticRollbackHeld"] == true {
		t.Fatalf("the pending cause needs the Entra action even with auto-rollback disabled: %s %v", dep.FailureCode, dep.FailureEvidence)
	}
	path := "/api/v1/deployments/" + dep.ID + "/upload-resolution"
	check := c.must(200, "POST", path, map[string]any{"bindingId": w.bindingID})
	if at := uploadConfirmationDeadline(t, check); at.Sub(start) != 29*time.Minute {
		t.Fatalf("confirmation did not use this binding's write intent: earliest time %v, step began %v", at, start)
	}
	w.clk.Set(start.Add(15 * time.Minute))
	c.must(409, "POST", path, map[string]any{"bindingId": w.bindingID, "confirm": true, "attempt": check["attempt"]})
}

func TestEntraUploadConfirmationUsesLegacyParkTime(t *testing.T) {
	w, c, graph, _, consumer := entraDeliveryFixture(t, graphdouble.Options{}, 0, 2)
	w.app.Engine.Policy.MaxAttempts = 2
	graph.FailPatchFor(graph.Apps[0].ID, false)
	submitEntraDelivery(w, c, consumer)
	driveEntraJobs(w)
	dep := w.deploymentFor(consumer)
	places, err := store.ListDeploymentBindings(w.ctx, w.app.DB.SQL(), dep.ID)
	backupOK(t, err)
	if len(places) != 2 || places[1].State != store.BindPlanned {
		t.Fatalf("expected a sibling without a binding intent record: %v", places)
	}
	// An older server could have left a writing place with only the
	// enclosing step's intent time. Its earlier timestamp is insufficient.
	backupOK(t, store.SetDeploymentBindingState(w.ctx, w.app.DB.SQL(), dep.ID, places[1].Key, store.BindWriting))
	job, err := w.app.Engine.Job(w.ctx, dep.JobID)
	backupOK(t, err)
	check := c.must(200, "POST", "/api/v1/deployments/"+dep.ID+"/upload-resolution", map[string]any{"bindingId": places[1].BindingID})
	if at := uploadConfirmationDeadline(t, check); !at.Equal(job.Updated.Add(15 * time.Minute)) {
		t.Fatalf("older delivery's deadline was not measured from parking: %v (parked %v)", at, job.Updated)
	}
}

func TestDeploymentViewSurvivesUploadEligibilityError(t *testing.T) {
	w, c, _, dep := parkedEntraUpload(t, false)
	execUploadFixture(t, w, "UPDATE jobs SET params='{' WHERE id=?", dep.JobID)
	view := c.must(200, "GET", "/api/v1/deployments/"+dep.ID, nil)
	actions := view["actions"].(map[string]any)
	w.expect(actions["checkUpload"].(map[string]any), "allowed", false)
	w.expect(actions["retire"].(map[string]any), "allowed", false)
	stop := actions["stop"].(map[string]any)
	w.expect(stop, "allowed", false)
	w.expect(stop, "reason", "VERNIMP could not check whether this delivery can be stopped. Review the recorded delivery and its checks before trying again.")
	if !slices.ContainsFunc(strings.Split(w.logs.String(), "\n"), func(line string) bool {
		return strings.Contains(line, "cannot check upload action availability") && strings.Contains(line, dep.ID)
	}) {
		t.Fatal("the upload eligibility error was not logged with the deployment ID")
	}
}
