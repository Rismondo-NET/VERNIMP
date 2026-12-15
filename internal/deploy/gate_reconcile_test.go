package deploy

import (
	"io"
	"log/slog"
	"path/filepath"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters"
	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/engine"
	"github.com/Rismondo-NET/VERNIMP/internal/remote"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/dbfixture"
)

type rollbackCapableFixture struct{ adapters.Adapter }

func (rollbackCapableFixture) Manifest() adapters.Manifest {
	return adapters.Manifest{Type: "test", Capabilities: adapters.Capabilities{CanRollback: true, InProcess: true}}
}

func TestCompensationWaitsForWriteReadBack(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, journalStep, journalState, failedStep string
		wantRollback                                bool
	}{
		{"unconfirmed bind", stepBind, engine.StepUnknown, stepBind, false},
		{"open bind intent", stepBind, engine.StepIntended, stepBind, false},
		{"unconfirmed apply", stepApply, engine.StepUnknown, stepVerify, false},
		{"confirmed bind", stepBind, engine.StepDone, stepVerify, true},
		{"verification read unavailable", stepVerify, engine.StepUnknown, stepVerify, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := t.Context()
			dbPath := filepath.Join(t.TempDir(), "deploy.db")
			dbfixture.Seed(t, dbPath)
			db, err := store.Open(ctx, dbPath)
			if err != nil {
				t.Fatal(err)
			}
			defer db.Close()
			q := db.SQL()
			at := time.Date(2026, 12, 11, 12, 0, 0, 0, time.UTC)
			clk := clock.NewFake(at)
			aud := audit.New(db, clk)
			log := slog.New(slog.NewTextHandler(io.Discard, nil))
			jobs := engine.New(db, clk, aud, log)
			d := &Deployer{DB: db, Clock: clk, Audit: aud, Jobs: jobs, Adapters: adapters.NewRegistry(rollbackCapableFixture{})}
			must := func(err error) {
				t.Helper()
				if err != nil {
					t.Fatal(err)
				}
			}
			must(store.CreateCAProfile(ctx, q, store.CAProfile{ID: "ca", Name: "ca", DirectoryURL: "https://ca.test", Environment: store.EnvLab, Created: at}))
			must(store.CreateCertificate(ctx, q, store.Certificate{ID: "cert", Name: "cert", CAProfileID: "ca", Names: []string{"device.test"},
				KeyPolicy: "ecdsa-p256", Environment: store.EnvLab, Created: at}))
			must(store.CreateVersion(ctx, q, store.Version{ID: "version", CertificateID: "cert", Fingerprint: "fp", Created: at, NotBefore: at, NotAfter: at.Add(time.Hour)}))
			must(store.CreateConnectionProfile(ctx, q, store.ConnectionProfile{ID: "connection", Name: "device", Adapter: "test", Host: "lab.test", Port: 443, Environment: store.EnvLab, Created: at}))
			must(store.CreateConsumer(ctx, q, store.Consumer{ID: "consumer", Name: "device", Adapter: "test", ConnectionProfileID: "connection", Environment: store.EnvLab, Created: at}))
			job, _, err := jobs.Submit(ctx, engine.JobSpec{Kind: Kind, IdempotencyKey: "deliver", Params: map[string]string{ParamDeployment: "delivery"}})
			must(err)
			must(store.CreateDeployment(ctx, q, store.Deployment{ID: "delivery", JobID: job.ID, VersionID: "version", ConsumerID: "consumer",
				CertificateID: "cert", ObjectName: "new", State: StateRunning, Created: at, Updated: at}))
			must(store.CreateDeploymentBinding(ctx, q, store.DeploymentBinding{DeploymentID: "delivery", Key: "service", BindingID: "binding",
				Kind: "service", State: store.BindWriting, Previous: []string{"old"}, Replaces: "old"}))
			_, err = q.ExecContext(ctx, `INSERT INTO steps(job_id,seq,name,state,idempotency_key) VALUES (?,0,?,?,'bind-intent')`, job.ID, tc.journalStep, tc.journalState)
			must(err)

			job.State = engine.JobNeedsAttention
			refusal := cause.With(remote.Errorf(remote.Terminal, "the version expired"), cause.VersionExpired, nil)
			must(d.Finished(ctx, job, tc.failedStep, refusal))
			must(d.Finished(ctx, job, tc.failedStep, refusal)) // finishing can repeat after a crash

			all, err := jobs.Jobs(ctx)
			must(err)
			dep, err := store.GetDeployment(ctx, q, "delivery")
			must(err)
			alerts, err := store.ListAlerts(ctx, q)
			must(err)
			wantState, wantJobs := StateNeedsAttention, 1
			if tc.wantRollback {
				wantState, wantJobs = StateRollingBack, 2
			}
			held, _ := dep.FailureEvidence["automaticRollbackHeld"].(bool)
			if len(all) != wantJobs || dep.State != wantState || (dep.RollbackJobID != "") != tc.wantRollback ||
				dep.FailureCode != cause.VersionExpired || held == tc.wantRollback || len(alerts) != 1 {
				t.Fatalf("jobs=%d delivery=%s rollback=%q cause=%s alerts=%d", len(all), dep.State, dep.RollbackJobID, dep.FailureCode, len(alerts))
			}
		})
	}
}

func TestRejectedConnectionStopsContactAndAuditsOnce(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	dbPath := filepath.Join(t.TempDir(), "credentials.db")
	dbfixture.Seed(t, dbPath)
	db, err := store.Open(ctx, dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	clk := clock.NewFake(time.Date(2026, 12, 11, 12, 0, 0, 0, time.UTC))
	d := &Deployer{DB: db, Clock: clk, Audit: audit.New(db, clk), Adapters: adapters.NewRegistry(rollbackCapableFixture{})}
	const id = "connection"
	if err := store.CreateConnectionProfile(ctx, db.SQL(), store.ConnectionProfile{
		ID: id, Name: "device", Adapter: "test", Host: "lab.test", Port: 443, Environment: store.EnvLab, Created: clk.Now(),
	}); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if err := d.reject(ctx, id, &remote.Error{Kind: remote.Unauthorized, Msg: "credential refused"}); err != nil {
			t.Fatal(err)
		}
	}
	var audited int
	if err := db.SQL().QueryRowContext(ctx, `SELECT count(*) FROM audit_log WHERE action='credential.rejected' AND object_id=?`, id).Scan(&audited); err != nil {
		t.Fatal(err)
	}
	if audited != 1 {
		t.Fatalf("credential rejection was audited %d times", audited)
	}
	if _, err := d.target(ctx, id); remote.KindOf(err) != remote.Terminal || cause.Of(err).Code != cause.CredentialRejected {
		t.Fatalf("want terminal credential refusal without opening the connection, got %v", err)
	}
}

func TestObservedSelectionsRequireAuthoritativeReadBack(t *testing.T) {
	t.Parallel()
	places := []store.DeploymentBinding{{Key: "selected"}, {Key: "empty"}}
	observed := adapters.State{Bindings: map[string][]string{"selected": {"object"}, "empty": {""}}}
	if observedSelections(adapters.Capabilities{}, places, observed, "object") {
		t.Fatal("a blank selection without an explicit confirmation was accepted")
	}
	observed.EmptySelections = map[string]bool{"empty": true}
	if !observedSelections(adapters.Capabilities{}, places, observed, "object") {
		t.Fatal("complete synchronous observations were refused")
	}
	if observedSelections(adapters.Capabilities{AsyncExternalActor: true}, places, observed, "object") ||
		observedSelections(adapters.Capabilities{EventuallyConsistentReadBack: true}, places, observed, "object") {
		t.Fatal("an asynchronous result was interpreted as settled")
	}
	observed.EmptySelections = nil
	places[1].Previous = []string{"previous"}
	observed.Bindings["empty"] = []string{"other"}
	if observedSelections(adapters.Capabilities{}, places, observed, "object") {
		t.Fatal("an unrelated selection was interpreted as the previous one")
	}
	observed.Bindings["empty"] = []string{"previous"}
	if !observedSelections(adapters.Capabilities{}, places, observed, "object") {
		t.Fatal("expected the recorded previous selection to settle the read")
	}
}

type asyncBindFixture struct{ adapters.Adapter }

func (asyncBindFixture) Manifest() adapters.Manifest {
	return adapters.Manifest{Type: "test", Capabilities: adapters.Capabilities{AsyncExternalActor: true}}
}

func TestWorkerBindHasNoFinalReadOnExhaustion(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	dbPath := filepath.Join(t.TempDir(), "worker-bind.db")
	dbfixture.Seed(t, dbPath)
	db, err := store.Open(ctx, dbPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	q := db.SQL()
	at := time.Date(2026, 12, 11, 12, 0, 0, 0, time.UTC)
	d := &Deployer{DB: db, Adapters: adapters.NewRegistry(asyncBindFixture{})}
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(store.CreateCAProfile(ctx, q, store.CAProfile{ID: "ca", Name: "ca", Environment: store.EnvLab, Created: at}))
	must(store.CreateCertificate(ctx, q, store.Certificate{ID: "cert", Name: "cert", CAProfileID: "ca", Names: []string{"device.test"}, KeyPolicy: "ecdsa-p256", Environment: store.EnvLab, Created: at}))
	must(store.CreateVersion(ctx, q, store.Version{ID: "version", CertificateID: "cert", Fingerprint: "fp", Created: at, NotBefore: at, NotAfter: at.Add(time.Hour)}))
	must(store.CreateConnectionProfile(ctx, q, store.ConnectionProfile{ID: "connection", Name: "worker", Adapter: "test", Host: "lab.test", Port: 443, Environment: store.EnvLab, Created: at}))
	must(store.CreateConsumer(ctx, q, store.Consumer{ID: "consumer", Name: "worker", Adapter: "test", ConnectionProfileID: "connection", Environment: store.EnvLab, Created: at}))
	must(store.CreateDeployment(ctx, q, store.Deployment{ID: "delivery", VersionID: "version", ConsumerID: "consumer", CertificateID: "cert", Mode: "deploy", Created: at, Updated: at}))

	job := engine.Job{Params: map[string]string{ParamDeployment: "delivery"}}
	checked := 0
	for _, step := range d.Steps(job) {
		if step.Name != stepBind && step.Name != stepBindControl {
			continue
		}
		checked++
		if allowed, err := step.ReadBackAllowed(ctx, job, false); err != nil || !allowed {
			t.Fatalf("%s should still allow ordinary worker recovery: %t, %v", step.Name, allowed, err)
		}
		if allowed, err := step.ReadBackAllowed(ctx, job, true); err != nil || allowed {
			t.Fatalf("%s should park without a final worker read: %t, %v", step.Name, allowed, err)
		}
	}
	if checked != 2 {
		t.Fatalf("checked %d worker bind steps, want both binding phases", checked)
	}
}
