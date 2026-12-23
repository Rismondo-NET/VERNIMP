package store

import "testing"

func TestObservationUpgradeLeavesLegacyExpiryUnknown(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	db := openReferenceAt(t, ctx, 52)
	defer db.Close()
	cert, at := seedCert(t, db)
	q := db.SQL()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	_, err := q.ExecContext(ctx, `INSERT INTO versions(id,certificate_id,order_id,leaf_pem,chain_pem,key_secret_id,fingerprint,not_before_ms,not_after_ms,serial,created_ms)
		VALUES('v',?,'','','','','intended',0,?,'',0)`, cert.ID, Ms(at))
	must(err)
	must(CreateConnectionProfile(ctx, q, ConnectionProfile{ID: "p", Name: "p", Adapter: "test", Host: "lab.test", Port: 443, Environment: EnvLab}))
	must(CreateConsumer(ctx, q, Consumer{ID: "c", Name: "c", Adapter: "test", ConnectionProfileID: "p", Environment: EnvLab}))
	must(CreateDeployment(ctx, q, Deployment{ID: "d", VersionID: "v", ConsumerID: "c", CertificateID: cert.ID, Mode: "deploy", Stage: "bound", State: "succeeded"}))
	_, err = q.ExecContext(ctx, `INSERT INTO observations(id,deployment_id,binding_id,host,port,sni,checked_ms,served_leaf_fp)
		VALUES('o','d','b','lab.test',443,'lab.test',1234,'unrelated')`)
	must(err)
	must(db.migrate(ctx))
	history, err := ListObservations(ctx, q, "d")
	must(err)
	if len(history) != 1 || history[0].ServedLeafFP != "unrelated" || !history[0].ServedNotAfter.IsZero() || history[0].ServedNames != nil {
		t.Fatal("an old observation must keep its fingerprint without acquiring an inferred expiry")
	}
}
