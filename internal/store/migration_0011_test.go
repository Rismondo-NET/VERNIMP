package store

import (
	"fmt"
	"path/filepath"
	"testing"
)

// Migration 0011 gives a host delivery only on evidence that it completed a
// verified delivery: one imported certificate reported ok, in the job of a
// deployment in deploy mode, whose job succeeded and whose stage is verified.
// Every other host falls to inspect, the safe direction. Each case removes
// exactly one of those conditions.
func TestMigration0011ClassifiesHostsOnVerifiedDeliveryEvidenceOnly(t *testing.T) {
	ctx := t.Context()
	ref, err := OpenMigrationReference(ctx, 10, nil)
	if err != nil {
		t.Fatal(err)
	}
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := ref.SQL().ExecContext(ctx, q, args...); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	exec(`INSERT INTO connection_profiles(id,name,adapter,host,port,environment,created_ms) VALUES('con','worker','worker','device.invalid',443,'lab',0)`)
	exec(`INSERT INTO ca_profiles(id,name,directory_url,environment,created_ms) VALUES('ca','CA','','lab',0)`)
	exec(`INSERT INTO certificates(id,name,names,ca_profile_id,key_policy,environment,created_ms) VALUES('crt','cert','[]','ca','{}','lab',0)`)
	exec(`INSERT INTO consumers(id,name,adapter,connection_profile_id,environment,created_ms) VALUES('cn','device','worker','con','lab',0)`)
	exec(`INSERT INTO versions(id,certificate_id,order_id,leaf_pem,chain_pem,key_secret_id,fingerprint,not_before_ms,not_after_ms,serial,created_ms) VALUES('ver','crt','ord','','','','',0,1,'',0)`)
	cases := []struct {
		name                          string
		jobState, mode, stage, status string
		kind, opJob                   string
		want                          string
	}{
		{"verified", "succeeded", "deploy", "verified", "ok", "import_pfx", "same", "deliver"},
		{"imported but not verified", "succeeded", "deploy", "imported", "ok", "import_pfx", "same", "inspect"},
		{"bound but not verified", "succeeded", "deploy", "bound", "ok", "import_pfx", "same", "inspect"},
		{"job did not succeed", "failed", "deploy", "verified", "ok", "import_pfx", "same", "inspect"},
		{"import-only deployment", "succeeded", "import", "verified", "ok", "import_pfx", "same", "inspect"},
		{"import not reported ok", "succeeded", "deploy", "verified", "failed", "import_pfx", "same", "inspect"},
		{"another operation", "succeeded", "deploy", "verified", "ok", "inventory", "same", "inspect"},
		{"operation of another job", "succeeded", "deploy", "verified", "ok", "import_pfx", "other", "inspect"},
	}
	for i, tc := range cases {
		id := fmt.Sprintf("%d", i)
		exec(`INSERT INTO jobs(id,kind,idempotency_key,subject_type,subject_id,state,next_run_ms,created_ms,updated_ms) VALUES('job'||?,'deploy','k'||?,'deployment','dep'||?,?,0,0,0)`, id, id, id, tc.jobState)
		exec(`INSERT INTO jobs(id,kind,idempotency_key,subject_type,subject_id,state,next_run_ms,created_ms,updated_ms) VALUES('other'||?,'deploy','o'||?,'deployment','dep'||?,'succeeded',0,0,0)`, id, id, id)
		exec(`INSERT INTO deployments(id,version_id,consumer_id,certificate_id,stage,state,mode,job_id,created_ms,updated_ms) VALUES('dep'||?,'ver','cn','crt',?,'succeeded',?,'job'||?,0,0)`, id, tc.stage, tc.mode, id)
		exec(`INSERT INTO worker_hosts(id,hostname,address,environment,fingerprint,state,created_ms,csr,connection_id) VALUES('wrk'||?,'h'||?,'127.0.0.1','lab','f'||?,'active',0,X'',NULL)`, id, id, id)
		opJob := "job" + id
		if tc.opJob == "other" {
			opJob = "other" + id
		}
		exec(`INSERT INTO worker_operations(id,call_key,host_id,job_id,delivery_id,state,operation,offered_ms,reported_status) VALUES('op'||?,'call'||?,'wrk'||?,?,'dep'||?,'reported',json_object('kind',?),0,?)`,
			id, id, id, opJob, id, tc.kind, tc.status)
	}
	path := filepath.Join(t.TempDir(), "schema10.db")
	if _, err := ref.SQL().ExecContext(ctx, `VACUUM INTO ?`, path); err != nil {
		t.Fatal(err)
	}
	if err := ref.Close(); err != nil {
		t.Fatal(err)
	}
	db, err := Open(ctx, path) // runs migration 0011
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	for i, tc := range cases {
		var mode string
		if err := db.SQL().QueryRowContext(ctx, `SELECT mode FROM worker_hosts WHERE id=?`, fmt.Sprintf("wrk%d", i)).Scan(&mode); err != nil {
			t.Fatal(err)
		}
		if mode != tc.want {
			t.Errorf("%s: host mode %s, want %s", tc.name, mode, tc.want)
		}
	}
}
