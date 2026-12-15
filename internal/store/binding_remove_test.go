package store

import (
	"testing"
	"time"
)

func TestUnfinishedPlacesKeepsOnlyFailedDeliveriesThatChangedSelection(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	q := open(t).SQL()
	at := time.Date(2026, 12, 11, 12, 0, 0, 0, time.UTC)
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(CreateCAProfile(ctx, q, CAProfile{ID: "ca", Name: "ca", Environment: EnvLab, Created: at}))
	must(CreateCertificate(ctx, q, Certificate{ID: "cert", Name: "cert", CAProfileID: "ca", Names: []string{"device.test"},
		KeyPolicy: "ecdsa-p256", Environment: EnvLab, Created: at}))
	must(CreateVersion(ctx, q, Version{ID: "version", CertificateID: "cert", Fingerprint: "fp", Created: at, NotBefore: at, NotAfter: at.Add(time.Hour)}))
	must(CreateConnectionProfile(ctx, q, ConnectionProfile{ID: "connection", Name: "device", Adapter: "test", Host: "lab.test", Port: 443, Environment: EnvLab, Created: at}))
	must(CreateConsumer(ctx, q, Consumer{ID: "consumer", Name: "device", Adapter: "test", ConnectionProfileID: "connection", Environment: EnvLab, Created: at}))
	for id, previous := range map[string]string{"same": "new", "changed": "old"} {
		must(CreateDeployment(ctx, q, Deployment{ID: id, VersionID: "version", ConsumerID: "consumer",
			CertificateID: "cert", ObjectName: "new", Mode: "deploy", State: "failed", Created: at, Updated: at}))
		must(CreateDeploymentBinding(ctx, q, DeploymentBinding{DeploymentID: id, Key: "service", BindingID: "binding",
			Kind: "service", State: BindBound, Previous: []string{previous}}))
	}

	held, err := UnfinishedPlaces(ctx, q, "consumer", "binding")
	must(err)
	if len(held) != 1 || held[0].DeploymentID != "changed" {
		t.Fatalf("want only the failed delivery that changed the selection, got %+v", held)
	}
	_, err = q.ExecContext(ctx, `UPDATE deployments SET state='rolled_back' WHERE id='changed'`)
	must(err)
	held, err = UnfinishedPlaces(ctx, q, "consumer", "binding")
	must(err)
	if len(held) != 0 {
		t.Fatalf("released places remain held: %+v", held)
	}
}
