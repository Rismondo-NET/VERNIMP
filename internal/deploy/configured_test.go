package deploy

import (
	"path/filepath"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/dbfixture"
)

func TestRecordConfiguredKeepsUnreportedSelections(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	dbPath := filepath.Join(t.TempDir(), "readback.db")
	dbfixture.Seed(t, dbPath)
	db, err := store.Open(ctx, dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	clk := clock.NewFake(time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC))
	at := clk.Now()
	d := &Deployer{DB: db, Clock: clk}
	q := db.SQL()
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
	must(store.CreateDeployment(ctx, q, store.Deployment{ID: "deployment", VersionID: "version", ConsumerID: "consumer", CertificateID: "cert", State: StateSucceeded, Created: at, Updated: at}))
	place := store.DeploymentBinding{DeploymentID: "deployment", Key: "service", BindingID: "binding", Kind: "service", State: store.BindBound, ConfiguredFP: "fp", ConfiguredRead: at}
	must(store.CreateDeploymentBinding(ctx, q, place))
	clk.Advance(time.Minute)
	// An adapter can return a successful read of a native selection without
	// being able to identify a fingerprint, even when the map has a blank entry.
	must(d.recordConfigured(ctx, place.DeploymentID, []store.DeploymentBinding{place}, adapters.State{
		Bindings: map[string][]string{place.Key: {"native-certificate"}}, Fingerprints: map[string]string{place.Key: ""},
	}))
	got, err := store.ListDeploymentBindings(ctx, q, place.DeploymentID)
	must(err)
	if len(got) != 1 || got[0].ConfiguredFP != place.ConfiguredFP || !got[0].ConfiguredRead.Equal(at) {
		t.Fatalf("unknown fingerprint changed the last observation: %+v", got)
	}
}
