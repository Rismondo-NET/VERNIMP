package store

import "testing"

func TestObservationUpgradeLeavesLegacyExpiryUnknown(t *testing.T) {
	ctx := t.Context()
	db, err := OpenMigrationReference(ctx, 52, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	cert, at := seedCert(t, db)
	q := db.SQL()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(CreateVersion(ctx, q, Version{ID: "v", CertificateID: cert.ID, Fingerprint: "intended", NotAfter: at}))
	must(CreateConnectionProfile(ctx, q, ConnectionProfile{ID: "p", Name: "p", Adapter: "test", Host: "lab.test", Port: 443, Environment: EnvLab}))
	must(CreateConsumer(ctx, q, Consumer{ID: "c", Name: "c", Adapter: "test", ConnectionProfileID: "p", Environment: EnvLab}))
	must(CreateDeployment(ctx, q, Deployment{ID: "d", VersionID: "v", ConsumerID: "c", CertificateID: cert.ID, Mode: "deploy", Stage: "bound", State: "succeeded"}))
	_, err = q.ExecContext(ctx, `INSERT INTO observations(id,deployment_id,binding_id,host,port,sni,checked_ms,served_leaf_fp)
		VALUES('o','d','b','lab.test',443,'lab.test',1234,'unrelated')`)
	must(err)
	must(db.migrate(ctx))
	history, err := ListObservations(ctx, q, "d")
	must(err)
	if len(history) != 1 || history[0].ServedLeafFP != "unrelated" || !history[0].ServedNotAfter.IsZero() {
		t.Fatal("an old observation must keep its fingerprint without acquiring an inferred expiry")
	}
}
