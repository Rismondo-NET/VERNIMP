package store

import "testing"

// Every approval from before gets the policy of its CA at that time, without
// the sign-in to Windows, however it names the CA. The CA keeps its policy.
func TestMigration0159KeepsWhatWasApproved(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	db := openReferenceAt(t, ctx, 157)
	defer db.Close()
	migrationFixtures(t, db, `INSERT INTO ca_profiles(id,name,directory_url,environment,created_ms,source) VALUES
		('plain','Plain','','lab',5,'vernimp'),('logon','Logon','','lab',6,'vernimp'),('public','Public','https://acme.example.test','lab',7,'acme')`)
	migrationFixtures(t, db, `INSERT INTO issuing_ca_profiles VALUES('plain','root','{"ekuTemplate":"tls_server"}'),('logon','root','{"ekuTemplate":"tls_both","allowKerberosLogon":true}')`)
	migrationFixtures(t, db, `INSERT INTO audit_log(ts_ms,actor,action,object_type,object_id,outcome,detail,prev_hash,hash) VALUES(9,'usr_1','ca_profile.template_logon_enabled','ca_profile','logon','ok','{}','','')`)
	migrationFixtures(t, db, `INSERT INTO certificates(id,name,names,ca_profile_id,key_policy,environment,created_ms) VALUES('crt_p','P','[]','plain','{}','lab',1),('crt_l','L','[]','logon','{}','lab',1),('crt_x','X','[]','public','{}','lab',1)`)
	migrationFixtures(t, db, `INSERT INTO jobs(id,kind,idempotency_key,subject_type,subject_id,state,params,next_run_ms,created_ms,updated_ms) VALUES
		('job_l','issue','k1','certificate','crt_l','succeeded','{}',1,1,1),('job_move','issue','k2','certificate','crt_p','succeeded','{"change":"{\"caProfileId\":\"logon\"}"}',1,1,1)`)
	migrationFixtures(t, db, `INSERT INTO acmes_profiles(id,name,ca_id,environment,policy,created_by) VALUES('acp','A','logon','lab','{}','test')`)
	migrationFixtures(t, db, `INSERT INTO scep_profiles(id,name,ca_id,environment,policy,created_by,created_ms,updated_ms) VALUES('scp','S','plain','lab','{}','test',0,0)`)
	want := map[string]string{}
	for _, a := range []struct{ id, ca, usedBy, objects, want string }{
		{"standing", "logon", "", `[]`, "logon:1"},
		{"certificate", "", "", `[{"type":"certificate","id":"crt_p"}]`, "plain:1"},
		{"job", "", "", `[{"type":"job","id":"job_l"}]`, "logon:1"},
		{"moved", "", "job_move", `[{"type":"certificate","id":"crt_p"}]`, "logon:1"},
		{"acme", "", "", `[{"type":"acme_profile","id":"acp"}]`, "logon:1"},
		{"scep", "", "", `[{"type":"scep_profile","id":"scp"}]`, "plain:1"},
		{"ca", "", "", `[{"type":"ca_profile","id":"plain"}]`, "plain:1"},
		{"public", "", "", `[{"type":"certificate","id":"crt_x"}]`, ""},
		{"none", "", "", `[]`, ""},
	} {
		if _, err := db.SQL().ExecContext(ctx, `INSERT INTO approvals(id,kind,state,action,objects,ca_profile_id,used_by,created_by,created_ms,expires_ms) VALUES(?,'single_use','active','issue',?,?,?,'usr_1',1,2)`, a.id, a.objects, a.ca, a.usedBy); err != nil {
			t.Fatal(a.id, err)
		}
		want[a.id] = a.want
	}
	platformOK(t, db.migrate(ctx))
	for id, want := range want {
		var got string
		if err := db.SQL().QueryRowContext(ctx, `SELECT ca_policy FROM approvals WHERE id=?`, id).Scan(&got); err != nil || got != want {
			t.Errorf("%s has the policy %q, want %q (%v)", id, got, want, err)
		}
	}
	for ca, want := range map[string][]IssuingCAPolicyVersion{
		"plain": {{ID: "plain:1", CAProfileID: "plain", Revision: 1, Policy: `{"ekuTemplate":"tls_server"}`}},
		"logon": {{ID: "logon:2", CAProfileID: "logon", Revision: 2, Policy: `{"ekuTemplate":"tls_both","allowKerberosLogon":true}`, CreatedBy: "usr_1"},
			{ID: "logon:1", CAProfileID: "logon", Revision: 1, Policy: `{"ekuTemplate":"tls_both"}`}},
	} {
		got, err := IssuingCAPolicyVersions(ctx, db.SQL(), ca)
		platformOK(t, err)
		if len(got) != len(want) {
			t.Fatalf("%s has %d versions, want %d", ca, len(got), len(want))
		}
		for i := range got {
			if got[i].Created.IsZero() {
				t.Errorf("%s has no time", got[i].ID)
			}
			got[i].Created = want[i].Created
			if got[i] != want[i] {
				t.Errorf("version %+v, want %+v", got[i], want[i])
			}
		}
	}
}
