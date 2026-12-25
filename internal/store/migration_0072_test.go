package store

import (
	"database/sql"
	"errors"
	"testing"
	"time"
)

// A removal after upgrade must work even when the administrator already
// retired the job on the previous release. Cancel alone is not a retirement.
func TestRetiredConsumerUpgrade(t *testing.T) {
	ctx := t.Context()
	db := openReferenceAt(t, ctx, 71)
	defer db.Close()
	// Deliveries are read with this column of migration 0138.
	migrationFixtures(t, db, `ALTER TABLE deployments ADD COLUMN separated_from TEXT NOT NULL DEFAULT ''`)
	q := db.SQL()
	at := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(CreateCAProfile(ctx, q, CAProfile{ID: "ca", Name: "ca", Environment: EnvLab, Created: at}))
	must(CreateCertificate(ctx, q, Certificate{ID: "cert", Name: "cert", CAProfileID: "ca", Names: []string{"lab.test"}, KeyPolicy: "ecdsa-p256", Environment: EnvLab, Created: at}))
	_, err := q.ExecContext(ctx, `INSERT INTO versions(id,certificate_id,order_id,leaf_pem,chain_pem,key_secret_id,fingerprint,not_before_ms,not_after_ms,serial,created_ms)
		VALUES('v','cert','','','','','fp',?1,?2,'',?1)`, Ms(at), Ms(at.Add(time.Hour)))
	must(err)
	must(CreateConnectionProfile(ctx, q, ConnectionProfile{ID: "conn", Name: "device", Adapter: "test", Host: "lab.test", Port: 443, Environment: EnvLab, Created: at}))
	profile := ConnectionProfile{ID: "former", Name: "former", Adapter: "test", Host: "former.lab.test", Port: 443, Environment: EnvLab, Created: at}
	must(CreateConnectionProfile(ctx, q, profile))
	original := Consumer{ID: "old", Name: "Former site", ConnectionProfileID: profile.ID, Adapter: "test", OwnerTeamID: "team", Environment: EnvLab, Created: at}
	migrationFixtures(t, db, `INSERT INTO teams(id,name) VALUES('team','team')`)
	must(CreateConsumer(ctx, q, original))
	for _, id := range []string{"old", "mixed", "cancel", "running"} {
		if id != "old" {
			c := original
			c.ID, c.Name, c.ConnectionProfileID = id, id, "conn"
			must(CreateConsumer(ctx, q, c))
		}
		d := Deployment{ID: "dep_" + id, JobID: "job_" + id, VersionID: "v", CertificateID: "cert", ConsumerID: id, State: "failed", Created: at, Updated: at}
		must(CreateDeployment(ctx, q, d))
		state := "cancelled"
		if id == "running" {
			state = "running"
		}
		_, err := q.ExecContext(ctx, `INSERT INTO jobs(id,kind,idempotency_key,subject_type,subject_id,state,next_run_ms,created_ms,updated_ms)
            VALUES(?1,'deploy',?1,'deployment',?2,?3,0,0,0)`, d.JobID, d.ID, state)
		must(err)
		if id != "cancel" {
			_, err = q.ExecContext(ctx, `INSERT INTO audit_log(ts_ms,actor,action,object_type,object_id,outcome,prev_hash,hash)
                VALUES(0,'admin','deployment.retired','deployment',?,'ok','','')`, d.ID)
			must(err)
		}
	}
	must(CreateDeployment(ctx, q, Deployment{ID: "successful", VersionID: "v", CertificateID: "cert", ConsumerID: "mixed", State: "succeeded", Stage: "bound", Created: at, Updated: at}))
	must(db.migrateThrough(ctx, 72, nil))
	if _, err := q.ExecContext(ctx, `UPDATE consumers SET connection_profile_id=NULL WHERE id='old'`); err == nil {
		t.Fatal("an active consumer lost its connection")
	}
	// Consumers are read with today's statement, which asks for the periods of 0150.
	_, err = q.ExecContext(ctx, `CREATE TABLE delivery_blackouts(blackout_id TEXT)`)
	must(err)
	live, err := GetConsumer(ctx, q, original.ID)
	must(err)
	if live.ConnectionProfileID != profile.ID {
		t.Fatal("migration changed an active connection")
	}
	for _, id := range []string{"mixed", "cancel", "running"} {
		u, err := GetConsumerUse(ctx, q, id, at)
		must(err)
		if u.Deliveries != 1 {
			t.Fatalf("%s: wrong number of blocking deliveries: %+v", id, u)
		}
		if err := DeleteConsumer(ctx, q, id); err == nil {
			t.Fatalf("removed %s despite another dependency", id)
		}
		_, err = GetConsumer(ctx, q, id)
		must(err)
	}
	u, err := GetConsumerUse(ctx, q, "old", at)
	must(err)
	if u.InUse() {
		t.Fatalf("already retired attempt still holds consumer: %+v", u)
	}
	must(DeleteConsumer(ctx, q, "old"))
	// Removing a consumer never removes its connection. A later, separate
	// deletion must agree with the connection's advertised availability.
	_, err = GetConnectionProfile(ctx, q, profile.ID)
	must(err)
	use, err := GetConnectionUse(ctx, q, profile)
	must(err)
	if use.Consumers {
		t.Fatal("historical consumer still uses its connection")
	}
	must(db.Tx(ctx, func(tx *sql.Tx) error { return DeleteConnectionProfile(ctx, tx, profile.ID) }))
	if _, err := GetConsumer(ctx, q, "old"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("still in inventory: %v", err)
	}
	if err := SetConsumerOwner(ctx, q, "old", ""); !errors.Is(err, ErrNotFound) {
		t.Fatalf("historical team changed: %v", err)
	}
	if err := RenameConsumer(ctx, q, "old", "removed:old", "other"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("historical name changed: %v", err)
	}
	replacement := original
	replacement.ID, replacement.ConnectionProfileID = "new", "conn"
	must(CreateConsumer(ctx, q, replacement))
	if _, err := q.ExecContext(ctx, `INSERT INTO bindings(id,consumer_id,connection_profile_id,certificate_id,kind,created_ms)
        VALUES('bad','old','conn','cert','service',0)`); err == nil {
		t.Fatal("paired a removed consumer")
	}
	if err := CreateDeployment(ctx, q, Deployment{ID: "bad", VersionID: "v", CertificateID: "cert", ConsumerID: "old", Created: at, Updated: at}); err == nil {
		t.Fatal("new work on a removed consumer")
	}
	dep, err := GetDeployment(ctx, q, "dep_old")
	must(err)
	if dep.ConsumerID != "old" || !dep.Retired {
		t.Fatalf("history changed: %+v", dep)
	}
	all, err := ListDeliveryConsumers(ctx, q)
	must(err)
	for _, c := range all {
		if c.ID == "old" && c.Removed && c.Name == original.Name && c.OwnerTeamID == original.OwnerTeamID && c.Paused {
			return
		}
	}
	t.Fatal("original identity lost")
}
