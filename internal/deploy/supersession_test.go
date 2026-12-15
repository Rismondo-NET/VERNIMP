package deploy

import (
	"context"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters"
	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/dbfixture"
)

func TestSupersedeAuditFailureLeavesTheWriteHoldIntact(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "supersession.db")
	dbfixture.Seed(t, dbPath)
	db, err := store.Open(ctx, dbPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	q := db.SQL()
	clk := clock.NewFake(clock.Real().Now())
	at := clk.Now()
	d := &Deployer{DB: db, Audit: audit.New(db, clk), Clock: clk}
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
	older := store.Deployment{ID: "old", VersionID: "version", ConsumerID: "consumer", CertificateID: "cert", State: StateNeedsAttention, Created: at, Updated: at}
	must(store.CreateDeployment(ctx, q, older))
	newer := older
	newer.ID, newer.State = "new", StateSucceeded
	must(store.CreateDeployment(ctx, q, newer))
	binding := adapters.Binding{Kind: "service"}
	prior := store.DeploymentBinding{DeploymentID: "old", Key: binding.Key(), BindingID: "binding", Kind: binding.Kind, State: store.BindWriting}
	must(store.CreateDeploymentBinding(ctx, q, prior))
	observed := prior
	observed.DeploymentID, observed.State = "new", store.BindBound
	must(store.CreateDeploymentBinding(ctx, q, observed))
	must(d.Audit.RaiseAlert(ctx, q, "consumer", "consumer", ConditionFailed+"cert", "refused write"))

	_, err = q.Exec(`CREATE TRIGGER reject_superseded_audit BEFORE INSERT ON audit_log WHEN NEW.action='deployment.superseded'
		BEGIN SELECT RAISE(ABORT,'test audit failure'); END`)
	must(err)
	if err := d.BackfillSupersessions(ctx); err == nil || !strings.Contains(err.Error(), "test audit failure") {
		t.Fatalf("audit failure was lost: %v", err)
	}
	got, err := store.GetDeployment(ctx, q, "old")
	must(err)
	held, err := store.UnfinishedPlaces(ctx, q, "consumer", "binding")
	must(err)
	alerts, err := store.ListAlerts(ctx, q)
	must(err)
	if got.State != StateNeedsAttention || len(held) != 1 || len(alerts) != 1 || alerts[0].State != "open" {
		t.Fatalf("failed audit changed state: %s, holds: %+v, alerts: %+v", got.State, held, alerts)
	}

	_, err = q.Exec(`DROP TRIGGER reject_superseded_audit`)
	must(err)
	must(d.BackfillSupersessions(ctx))
	hold, err := UnresolvedAtomicWrite(ctx, q, "connection", []adapters.Binding{binding}, "", "")
	must(err)
	if hold != nil {
		t.Fatalf("transferred place still holds the atomic write guard: %v", hold)
	}
}
