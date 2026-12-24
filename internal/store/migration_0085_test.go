package store

import "testing"

func TestFirstDeliveryMigrationKeepsExistingPairings(t *testing.T) {
	ctx := t.Context()
	db := openReferenceAt(t, ctx, 83)
	defer db.Close()
	q := db.SQL()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(CreateCAProfile(ctx, q, CAProfile{ID: "ca", Name: "ca", Environment: EnvLab}))
	must(CreateCertificate(ctx, q, Certificate{ID: "cert", Name: "cert", CAProfileID: "ca", Environment: EnvLab}))
	must(CreateConnectionProfile(ctx, q, ConnectionProfile{ID: "conn", Name: "consumer", Adapter: "sample", Environment: EnvLab}))
	must(CreateConsumer(ctx, q, Consumer{ID: "cons", Name: "consumer", ConnectionProfileID: "conn", Adapter: "sample", Environment: EnvLab}))
	migrationFixtures(t, db, `INSERT INTO bindings(id,consumer_id,connection_profile_id,certificate_id,kind,created_ms)
        VALUES('existing','cons','conn','cert','service',0)`)
	must(CreateCertificate(ctx, q, Certificate{ID: "empty", Name: "empty", CAProfileID: "ca", Environment: EnvLab}))
	for _, cert := range []string{"cert", "empty"} {
		_, err := q.ExecContext(ctx, `INSERT INTO versions(id,certificate_id,order_id,leaf_pem,chain_pem,key_secret_id,fingerprint,not_before_ms,not_after_ms,serial,created_ms)
			VALUES(?1,?1,?1,'','','','',0,0,'',0)`, cert)
		must(err)
	}
	for _, id := range []string{"queued", "retry", "empty", "import", "planned"} {
		cert, state, mode := "cert", "queued", "deploy"
		switch id {
		case "empty":
			cert = "empty"
		case "retry":
			state = "needs_attention"
		case "import":
			mode = "import"
		}
		must(CreateDeployment(ctx, q, Deployment{ID: id, JobID: id, VersionID: cert, CertificateID: cert, ConsumerID: "cons", Mode: mode}))
		_, err := q.ExecContext(ctx, `INSERT INTO jobs(id,kind,idempotency_key,subject_type,subject_id,state,params,next_run_ms,created_ms,updated_ms)
			VALUES(?,'deploy',?,'deployment',?,?,json_object('deployment_id',?),0,0,0)`, id, id, id, state, id)
		must(err)
	}
	must(CreateDeploymentBinding(ctx, q, DeploymentBinding{DeploymentID: "planned", BindingID: "existing", Key: "service", Kind: "service", State: BindPlanned}))
	must(db.migrateThrough(ctx, 85, nil))
	migrationFixtures(t, db, `INSERT INTO bindings(id,consumer_id,connection_profile_id,certificate_id,kind,created_ms)
        VALUES('later','cons','conn','cert','other',0)`)
	for id, want := range map[string]string{"queued": "existing", "retry": "existing", "empty": "", "import": "absent", "planned": "absent"} {
		var got, deployment string
		must(q.QueryRowContext(ctx, `SELECT coalesce(json_extract(params,'$.delivery_targets'),'absent'), json_extract(params,'$.deployment_id') FROM jobs WHERE id=?`, id).Scan(&got, &deployment))
		if got != want || deployment != id {
			t.Fatalf("job %s, targets %q, deployment %q", id, got, deployment)
		}
	}
	var first, kind string
	must(q.QueryRowContext(ctx, "SELECT first_delivery, kind FROM bindings WHERE id='existing'").Scan(&first, &kind))
	if first != "" || kind != "service" {
		t.Fatal("migration changed existing delivery behaviour")
	}
	if _, err := q.ExecContext(ctx, "UPDATE bindings SET first_delivery='typo'"); err == nil {
		t.Fatal("invalid first delivery accepted")
	}
}
