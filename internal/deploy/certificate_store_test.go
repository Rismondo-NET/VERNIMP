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

type certificateStoreFixture struct{ adapters.Adapter }

func (certificateStoreFixture) Manifest() adapters.Manifest {
	return adapters.Manifest{Type: "test", Capabilities: adapters.Capabilities{CanRollback: true, AsyncExternalActor: true},
		BindingKinds: []adapters.BindingKind{
			{Kind: "store", ReadBackOnly: true, CertificateStore: true},
			{Kind: "service", EndpointOptional: true},
		}}
}

func (certificateStoreFixture) CheckBinding(adapters.Binding) error { return nil }

func storePlaces() []store.DeploymentBinding {
	return []store.DeploymentBinding{
		{DeploymentID: "delivery", Key: "store", BindingID: "b_store", Kind: "store", State: store.BindBound},
		{DeploymentID: "delivery", Key: "service", BindingID: "b_service", Kind: "service",
			State: store.BindBound, Previous: []string{"old"}, Replaces: "old", ReplacesFingerprint: "old"},
	}
}

func TestRestorablePlacesLeaveCertificateStoresAlone(t *testing.T) {
	t.Parallel()
	m := certificateStoreFixture{}.Manifest()
	dep := store.Deployment{ObjectName: "new"}
	places := storePlaces()
	if got := ChangedPlaces(dep, places); len(got) != 2 {
		t.Fatalf("changed places: %v", got)
	}
	got := RestorablePlaces(m, dep, places)
	if len(got) != 1 || got[0].BindingID != "b_service" || !Restorable(m, dep, places) {
		t.Fatalf("restorable places: %v", got)
	}
	if len(places) != 2 || places[0].BindingID != "b_store" {
		t.Fatalf("the caller's places were changed: %v", places)
	}
	if Restorable(m, dep, places[:1]) || len(RestorablePlaces(m, dep, places[:1])) != 0 {
		t.Fatal("a certificate store place was offered for rollback")
	}
}

func TestCompensationNeverTargetsACertificateStore(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name         string
		places       []store.DeploymentBinding
		wantRollback bool
	}{
		{"store only", storePlaces()[:1], false},
		{"store and service", storePlaces(), true},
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
			at := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
			clk := clock.NewFake(at)
			aud := audit.New(db, clk)
			jobs := engine.New(db, clk, aud, slog.New(slog.NewTextHandler(io.Discard, nil)))
			d := &Deployer{DB: db, Clock: clk, Audit: aud, Jobs: jobs, Adapters: adapters.NewRegistry(certificateStoreFixture{})}
			must := func(err error) {
				t.Helper()
				if err != nil {
					t.Fatal(err)
				}
			}
			must(store.CreateCAProfile(ctx, q, store.CAProfile{ID: "ca", Name: "ca", DirectoryURL: "https://ca.test", Environment: store.EnvLab, Created: at}))
			must(store.CreateCertificate(ctx, q, store.Certificate{ID: "cert", Name: "cert", CAProfileID: "ca", Names: []string{"host.test"},
				KeyPolicy: "ecdsa-p256", Environment: store.EnvLab, Created: at}))
			must(store.CreateVersion(ctx, q, store.Version{ID: "version", CertificateID: "cert", Fingerprint: "new", Created: at, NotBefore: at, NotAfter: at.Add(time.Hour)}))
			must(store.CreateConnectionProfile(ctx, q, store.ConnectionProfile{ID: "connection", Name: "host", Adapter: "test", Host: "host.test", Port: 443, Environment: store.EnvLab, Created: at}))
			must(store.CreateConsumer(ctx, q, store.Consumer{ID: "consumer", Name: "host", Adapter: "test", ConnectionProfileID: "connection", Environment: store.EnvLab, Created: at}))
			job, _, err := jobs.Submit(ctx, engine.JobSpec{Kind: Kind, IdempotencyKey: "deliver", Params: map[string]string{ParamDeployment: "delivery"}})
			must(err)
			must(store.CreateDeployment(ctx, q, store.Deployment{ID: "delivery", JobID: job.ID, VersionID: "version", ConsumerID: "consumer",
				CertificateID: "cert", ObjectName: "new", State: StateRunning, Created: at, Updated: at}))
			for _, p := range tc.places {
				must(store.CreateDeploymentBinding(ctx, q, p))
			}
			job.State = engine.JobNeedsAttention
			failed := cause.With(remote.Errorf(remote.Terminal, "the version expired"), cause.VersionExpired, nil)
			must(d.Finished(ctx, job, stepVerify, failed))

			all, err := jobs.Jobs(ctx)
			must(err)
			dep, err := store.GetDeployment(ctx, q, "delivery")
			must(err)
			wantJobs, wantState := 1, StateNeedsAttention
			if tc.wantRollback {
				wantJobs, wantState = 2, StateRollingBack
			}
			if len(all) != wantJobs || dep.State != wantState || (dep.RollbackJobID != "") != tc.wantRollback || dep.FailureCode != cause.VersionExpired {
				t.Fatalf("jobs=%d delivery=%s rollback=%q cause=%s", len(all), dep.State, dep.RollbackJobID, dep.FailureCode)
			}
		})
	}
}
