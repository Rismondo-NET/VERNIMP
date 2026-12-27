package splitpreflight

import (
	"context"
	"database/sql"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/authn"
	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/dbfixture"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

func fixture(t *testing.T) (*sql.DB, string) {
	t.Helper()
	db, path := storeFixture(t)
	return db.SQL(), path
}

func storeFixture(t *testing.T) (*store.DB, string) {
	t.Helper()
	ctx := t.Context()
	path := filepath.Join(t.TempDir(), "combined.db")
	dbfixture.Seed(t, path)
	db, err := store.OpenExisting(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	clk := clock.NewFake(time.Unix(123, 0))
	if err := store.CreateInstance(ctx, db.SQL(), store.NewID("inst"), clk.Now()); err != nil {
		t.Fatal(err)
	}
	// Exercise the real account writer, not a verifier copied into a fixture.
	svc := authn.New(db, clk, audit.New(db, clk))
	pass := vault.NewSecret([]byte(store.NewID("fixture")))
	defer pass.Zero()
	if _, err := svc.CreateUser(ctx, "system", "keeper", pass, authz.Admin); err != nil {
		t.Fatal("creating synthetic recovery account failed")
	}
	return db, path
}

func exec(t *testing.T, q store.Querier, query string, args ...any) {
	t.Helper()
	if _, err := q.ExecContext(t.Context(), query, args...); err != nil {
		t.Fatal(err)
	}
}

func expect(t *testing.T, q store.Querier, want ...string) {
	t.Helper()
	tx, _ := q.(*sql.Tx)
	if db, ok := q.(*sql.DB); ok {
		tx = transaction(t, db)
		defer tx.Rollback()
	}
	if got := Check(t.Context(), tx); !slices.Equal(got, want) {
		t.Fatalf("blockers %q, want %q", got, want)
	}
}

func transaction(t *testing.T, db *sql.DB) *sql.Tx {
	t.Helper()
	tx, err := db.BeginTx(t.Context(), &sql.TxOptions{ReadOnly: true})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = tx.Rollback() })
	return tx
}

func TestReadOnly(t *testing.T) {
	db, path := fixture(t)
	ro, err := store.OpenReadOnly(t.Context(), path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ro.Close() })
	tx := transaction(t, ro.SQL())
	expect(t, tx)
	exec(t, db, `UPDATE users SET disabled=1`)
	expect(t, tx) // The original snapshot, not a second connection.
	if err := tx.Rollback(); err != nil {
		t.Fatal(err)
	}
	expect(t, tx, "db_evidence_unavailable")
	expect(t, transaction(t, ro.SQL()), "local_admin_missing")
}

// Apply each invented condition independently and discard its transaction.
func scenarios(t *testing.T, db *sql.DB, cases []scenario) {
	t.Helper()
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			tx, err := db.BeginTx(t.Context(), nil)
			if err != nil {
				t.Fatal(err)
			}
			defer tx.Rollback()
			exec(t, tx, c.query)
			if c.code == "" {
				expect(t, tx)
			} else {
				expect(t, tx, c.code)
			}
		})
	}
}

type scenario struct{ name, query, code string }

func TestAttachedSchema(t *testing.T) {
	db, _ := fixture(t)
	tx := transaction(t, db)
	expect(t, tx)
	exec(t, tx, `ATTACH DATABASE ':memory:' AS other`)
	expect(t, tx, "db_evidence_unavailable")
}

func TestMissingEvidence(t *testing.T) {
	db, _ := fixture(t)
	expect(t, nil, "db_evidence_unavailable")
	expect(t, (*sql.Tx)(nil), "db_evidence_unavailable")
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	tx := transaction(t, db)
	if !slices.Equal(Check(ctx, tx), []string{"db_evidence_unavailable"}) {
		t.Fatal("cancelled check did not fail closed")
	}
	if err := tx.Rollback(); err != nil {
		t.Fatal(err)
	}
	scenarios(t, db, []scenario{
		{"shadow-admin", `CREATE TEMP VIEW users AS SELECT * FROM main.users`, "db_evidence_unavailable"},
		{"platform", `UPDATE database_role SET role='platform',preparing=1`, "not_combined"},
		{"tenant", `UPDATE database_role SET role='tenant',tenant_id='cell',platform_instance_id='root'`, "not_combined"},
		{"role-missing", `DELETE FROM database_role`, "not_combined"},
		{"future", `INSERT INTO schema_migrations VALUES(999999,'fixture',0)`, "schema_not_current"},
		{"no-history", `ALTER TABLE schema_migrations RENAME TO fixture_hidden`, "schema_not_current"},
		{"no-instance", `DELETE FROM instance`, "instance_missing"},
		{"blank-instance", `UPDATE instance SET instance_id='  '`, "instance_missing"},
		{"no-update-row", `DELETE FROM platform_updates`, "update_unresolved"},
		{"no-alerts", `ALTER TABLE alerts RENAME TO fixture_hidden`, "db_evidence_unavailable"},
		{"no-metadata", `ALTER TABLE tenant_keys RENAME TO fixture_hidden`, "db_evidence_unavailable"},
		{"no-work-evidence", `ALTER TABLE worker_operations RENAME TO fixture_hidden`, "db_evidence_unavailable"},
	})
}

func TestRecoveryAccount(t *testing.T) {
	db, _ := fixture(t)
	for _, tc := range []struct{ name, change string }{
		{"disabled", `disabled=1`}, {"retired", `retired=1,disabled=1,password_hash=''`},
		{"operator", `role='operator'`}, {"directory", `idp_subject='fixture'`},
		{"partial-directory", `idp_tenant='fixture'`}, {"invalid-name", `username=' bad'`},
		{"scoped", `team_only=1`}, {"requester", `request_only=1`},
		{"empty", `password_hash=''`}, {"malformed", `password_hash='fixture'`},
		{"truncated", `password_hash=substr(password_hash,1,length(password_hash)-1)`},
		{"bad-alphabet", `password_hash=substr(password_hash,1,length(password_hash)-1)||'!'`},
	} {
		scenarios(t, db, []scenario{{tc.name, `UPDATE users SET ` + tc.change, "local_admin_missing"}})
	}
	exec(t, db, `INSERT INTO users(id,username,role,password_hash,disabled,created_ms) VALUES('other','other','admin','',1,1)`)
	expect(t, db)
}

const directory = `INSERT INTO sign_in_settings(id,version,tenant_id,client_id,local_sign_in,active,updated_ms)
	VALUES(1,1,'fixture','fixture','break_glass_only',0,1); INSERT INTO ldap_sign_in(id,version,config,active,session_minutes) VALUES(1,1,'{}',0,60);`

const alert = `INSERT INTO alerts(id,object_type,object_id,condition,state,message,opened_ms,updated_ms)
	VALUES(?, 'system', ?, ?, 'open', 'fixture', 1, 1)`

func TestUnsupportedAndHolds(t *testing.T) {
	db, _ := fixture(t)
	exec(t, db, directory)
	expect(t, db)
	scenarios(t, db, []scenario{
		// The caller checks the sign-in configuration with its credentials.
		{"oidc", `UPDATE sign_in_settings SET active=1`, ""},
		{"saml", `UPDATE sign_in_settings SET active=1,protocol='saml'`, ""},
		{"ldap", `UPDATE ldap_sign_in SET active=1`, ""},
		{"console", `INSERT INTO console_selections VALUES('test.invalid','fixture','v',1)`, ""},
	})
	exec(t, db, alert, "a", "audit", "audit_chain")
	exec(t, db, alert, "r", "restore", "restored")
	exec(t, db, alert, "u", "platform_updates", "update_hold_stuck")
	expect(t, db, "restore_quarantine", "audit_hold", "update_unresolved")
	exec(t, db, `UPDATE alerts SET state='closed'`)
	expect(t, db)
}

func TestSplitMetadata(t *testing.T) {
	db, _ := fixture(t)
	scenarios(t, db, []scenario{
		{"tombstone", `INSERT INTO tenants(id,state,is_default,generation,schema_version,created_ms,state_ms) VALUES('gone','deleted',0,1,1,1,1)`, "split_metadata_present"},
		{"platform-member", `INSERT INTO tenant_members SELECT id,'platform',NULL,'admin',1 FROM users`, "split_metadata_present"},
		{"mapping", `INSERT INTO tenant_role_mappings VALUES('platform',NULL,'ldap','group','g','g','admin',1)`, "split_metadata_present"},
		{"group", `INSERT INTO platform_verified_groups SELECT id,'entra','group','g',1 FROM users`, ""},
		{"set", `INSERT INTO backup_sets VALUES('s','complete',1,1)`, "split_metadata_present"},
		{"session", `INSERT INTO sessions(id_hash,user_id,csrf_hash,created_ms,expires_ms,last_seen_ms) SELECT 'fixture',id,'fixture',1,2,1 FROM users`, ""},
	})
	exec(t, db, `INSERT INTO secrets(id,object_id,purpose,key_version,wrapped_dek,ciphertext,created_ms) VALUES('fixture','platform',?,1,x'',x'',1)`, store.DeviceClaimKeyPurpose)
	expect(t, db, "split_metadata_present")
}

func TestUpdateEvidence(t *testing.T) {
	db, _ := fixture(t)
	exec(t, db, `UPDATE platform_updates SET request_id='req',request_action='install',request_ms=1`)
	expect(t, db, "update_unresolved")
	scenarios(t, db, []scenario{
		{"unconfirmed", `UPDATE platform_updates SET request_resolution='Request unconfirmed'`, "update_unresolved"},
		{"outside-no-evidence", `UPDATE platform_updates SET request_resolution='Installed outside the console'`, "update_unresolved"},
		{"outside", `UPDATE platform_updates SET request_resolution='Installed outside the console',request_installed_version='1.0.0',request_resolved_ms=2`, ""},
		{"checked", `UPDATE platform_updates SET request_resolution='failure_checked',request_resolved_ms=2`, ""},
	})
	exec(t, db, `UPDATE platform_updates SET observed_request=request_id`)
	expect(t, db, "update_unresolved")
	const result = `INSERT INTO audit_log(ts_ms,actor,action,object_type,object_id,outcome,detail,prev_hash,hash)
		VALUES(2,'system:update','update.root_result','system','platform_updates','ok',?,'','fixture')`
	exec(t, db, result, `{"request_id":"old","state":"Update complete"}`)
	expect(t, db, "update_unresolved")
	exec(t, db, result, `{"request_id":"req","state":"Recovery required"}`)
	expect(t, db, "update_unresolved")
	exec(t, db, result, `{"request_id":"req","state":"Ready to install"}`)
	expect(t, db, "update_unresolved")
	scenarios(t, db, []scenario{{"prepared", `UPDATE platform_updates SET request_action='prepare'`, "update_prepared"}})
	exec(t, db, result, `{"request_id":"req","state":"Update complete"}`)
	expect(t, db)
	exec(t, db, result, `not-json`)
	expect(t, db, "db_evidence_unavailable")
}

func TestACMSlotInstanceChange(t *testing.T) {
	ctx := t.Context()
	db, _ := storeFixture(t)
	q := db.SQL()
	exec(t, q, `INSERT INTO connection_profiles(id,name,adapter,host,port,environment,created_ms) VALUES('p','p','test','test.invalid',443,'staging',1)`)
	expect(t, q) // A profile alone has no assigned slot.
	slots := store.ACMSlots{DB: db}
	instance, err := slots.ACMInstanceID(ctx, "p", "assigned")
	if err != nil {
		t.Fatal(err)
	}
	begin := func(slot, tag string, want bool) {
		t.Helper()
		started, err := slots.BeginACMSlot(ctx, "p", slot, tag, "fixture")
		if err != nil || started != want {
			t.Fatalf("begin: started=%t, want %t, error=%v", started, want, err)
		}
	}
	assigned := instance + "/p/assigned"
	begin("assigned", assigned, true)
	expect(t, q) // An import without an answer is carried with its intent.
	if err := slots.ResolveACMSlot(ctx, "p", "assigned", assigned, "fixture-arn"); err != nil {
		t.Fatal(err)
	}
	expect(t, q) // The adapter takes the ARN path before comparing tags.

	rejected := instance + "/p/rejected"
	begin("rejected", rejected, true)
	if err := slots.RejectACMSlot(ctx, "p", "rejected", rejected); err != nil {
		t.Fatal(err)
	}
	expect(t, q)
	// The slot stays bound to the tag it was recorded with. The converted cell
	// has another ID, but its role names the installation it came from.
	begin("rejected", store.NewID("inst")+"/p/rejected", false)
	exec(t, q, `UPDATE instance SET instance_id=?`, store.NewID("inst"))
	exec(t, q, `UPDATE database_role SET role='tenant',tenant_id='cell',platform_instance_id=?`, instance)
	for _, slot := range []string{"assigned", "rejected"} {
		if id, err := slots.ACMInstanceID(ctx, "p", slot); err != nil || id != instance {
			t.Fatal("a recorded slot lost its owner in the converted cell")
		}
	}
	if id, err := slots.ACMInstanceID(ctx, "p", "new"); err != nil || id == instance {
		t.Fatal("a new slot of the cell claimed the installation's tag")
	}
	begin("rejected", rejected, true)
}

func TestCertificateWork(t *testing.T) {
	db, _ := fixture(t)
	exec(t, db, `INSERT INTO jobs(id,kind,idempotency_key,subject_type,subject_id,state,next_run_ms,created_ms,updated_ms)
		VALUES('j','test','test','certificate','c','succeeded',1,1,1);
		INSERT INTO ca_profiles(id,name,directory_url,environment,created_ms) VALUES('ca','ca','','staging',1);
		INSERT INTO certificates(id,name,names,ca_profile_id,key_policy,environment,created_ms) VALUES('c','c','[]','ca','{}','staging',1);
		INSERT INTO versions(id,certificate_id,order_id,leaf_pem,chain_pem,key_secret_id,fingerprint,not_before_ms,not_after_ms,serial,created_ms)
			VALUES('v','c','o','','','','fixture',1,2,'1',1);
		INSERT INTO acme_orders(id,certificate_id,job_id,ca_profile_id,state,key_secret_id,created_ms,updated_ms) VALUES('o','c','j','ca','valid','',1,1);
		INSERT INTO dns_profiles(id,name,provider,credential_secret_id,environment,created_ms) VALUES('dns','dns','test','','staging',1);
		INSERT INTO dns_records(id,order_id,dns_profile_id,name,value,state,created_ms,updated_ms) VALUES('r','o','dns','test.invalid','','removed',1,1);
		INSERT INTO connection_profiles(id,name,adapter,host,port,environment,created_ms) VALUES('p','p','test','test.invalid',443,'staging',1);
		INSERT INTO consumers(id,name,adapter,connection_profile_id,environment,created_ms) VALUES('target','target','test','p','staging',1);
		INSERT INTO deployments(id,version_id,consumer_id,certificate_id,state,created_ms,updated_ms) VALUES('d','v','target','c','succeeded',1,1);
		INSERT INTO deployment_bindings(deployment_id,binding_key,binding_id,kind,state) VALUES('d','test','b','test','verified');
		INSERT INTO teams(id,name) VALUES('t','team');
		INSERT INTO certificate_requests(id,requester_id,team_id,kind,state,environment,production,input,created_ms,updated_ms)
			SELECT 'req',id,'t','renew','done','staging',0,'{}',1,1 FROM users;
		INSERT INTO worker_hosts(id,hostname,address,environment,fingerprint,state,created_ms,csr)
			VALUES('h','test','192.0.2.1','staging','test','active',1,x'');
		INSERT INTO adcs_profiles(ca_profile_id,host_id,ca_config,template,allowed_names,allowed_suffixes,renewal_days)
			VALUES('ca','h','','','[]','[]',1);
		INSERT INTO adcs_requests(job_id,ca_profile_id,key_secret_id,csr_der,state,deadline_ms,submitted_ms)
			VALUES('j','ca','',x'','issued',1,1)`)
	expect(t, db)
	// The job is over: nothing picks these records up again by itself. They are
	// carried undecided, whatever they say.
	scenarios(t, db, []scenario{
		{"order", `UPDATE acme_orders SET state='finalizing'`, ""},
		{"dns", `UPDATE dns_records SET state='created'`, ""},
		{"revoke", `INSERT INTO acme_revocations(version_id,fingerprint,reason,state,requested_ms) VALUES('v','fixture',0,'unknown',1)`, ""},
		{"adcs", `UPDATE adcs_requests SET state='parked'`, ""},
		{"rollback", `UPDATE deployments SET state='rolling_back'`, ""},
		{"unrecognized", `UPDATE deployments SET state='fixture'`, ""},
		{"binding", `UPDATE deployment_bindings SET state='binding'`, ""},
		{"restore", `UPDATE deployment_bindings SET state='restoring'`, ""},
		{"acm", `INSERT INTO acm_slots(connection_id,slot,tag,pending_fingerprint) VALUES('p','slot','tag','fixture')`, ""},
		{"approved", `UPDATE certificate_requests SET state='approved'`, ""},
		{"running", `UPDATE certificate_requests SET state='running'`, ""},
		{"discovery", `INSERT INTO discovery_scan_attempts(job_id,host,port,protocol,intent_ms,outcome) VALUES('j','test.invalid',443,'test',1,'intended')`, ""},
		{"ct", `INSERT INTO discovery_ct_calls(job_id,request_key,intent_ms,outcome) VALUES('j','fixture',1,'intended')`, ""},
		{"open", `UPDATE acme_orders SET state='open',order_url='',finalize_url=''`, ""},
		{"parked", `UPDATE jobs SET state='needs_attention'; UPDATE steps SET state='unknown'`, ""},
	})
	exec(t, db, `UPDATE jobs SET state='queued',kind='issue'`)
	scenarios(t, db, []scenario{
		{"queued", `SELECT 1`, ""},
		{"queued order", `UPDATE acme_orders SET state='finalizing'`, "work_pending"},
		{"queued creating", `UPDATE acme_orders SET state='creating'`, "work_pending"},
		{"queued open", `UPDATE acme_orders SET state='open',order_url='https://ca.example.test/o',finalize_url='https://ca.example.test/f'`, ""},
		{"queued open without links", `UPDATE acme_orders SET state='open'`, "work_pending"},
		{"queued open finalized", `UPDATE acme_orders SET state='open',order_url='https://ca.example.test/o',finalize_url='https://ca.example.test/f',finalize_sent_ms=1`, "work_pending"},
		{"queued dns", `UPDATE dns_records SET state='created'`, "work_pending"},
		{"queued adcs", `UPDATE adcs_requests SET state='submitting'`, "work_pending"},
		{"queued binding", `UPDATE deployments SET job_id='j'; UPDATE deployment_bindings SET state='binding'`, "work_pending"},
		{"queued restore", `UPDATE deployments SET rollback_job_id='j'; UPDATE deployment_bindings SET state='restoring'`, "work_pending"},
	})
}

func TestWorkAndIdleAgents(t *testing.T) {
	db, _ := fixture(t)
	exec(t, db, `INSERT INTO worker_hosts(id,hostname,address,environment,fingerprint,state,created_ms,csr)
		VALUES('h','test','192.0.2.1','staging','test','active',1,x'')`)
	expect(t, db)
	exec(t, db, `INSERT INTO jobs(id,kind,idempotency_key,subject_type,subject_id,state,next_run_ms,created_ms,updated_ms)
		VALUES('j','test','test','host','h','succeeded',1,1,1)`)
	exec(t, db, `INSERT INTO worker_operations(id,call_key,host_id,job_id,state,operation,offered_ms)
		VALUES('op','key','h','j','reported','{}',1)`)
	exec(t, db, `INSERT INTO worker_agent_updates(id,host_id,release,version,sha256,previous_version,automatic,state,created_ms,updated_ms)
		VALUES('u','h','test','test','test','test',0,'succeeded',1,1)`)
	exec(t, db, `INSERT INTO notification_channels(id,name,kind,settings) VALUES('c','test','test','{}')`)
	exec(t, db, `INSERT INTO notification_outbox(id,channel_id,channel_name,event,event_id,payload,actor,state,created_ms,updated_ms)
		VALUES('n','c','test','test','event','{}','test','sent',1,1)`)
	exec(t, db, `INSERT INTO steps(job_id,seq,name,state,idempotency_key) VALUES('j',0,'test','succeeded','test')`)
	exec(t, db, `INSERT INTO service_apply_journal(intent_id,job_id,binding_id,selection,state,intended_ms) VALUES('i','j','b','test','confirmed',1)`)
	expect(t, db)
	states := func(want string, cases map[string][]string) {
		t.Helper()
		for table, states := range cases {
			for _, state := range states {
				scenarios(t, db, []scenario{{table + "/" + state, `UPDATE ` + table + ` SET state='` + state + `'`, want}})
			}
		}
	}
	// Something is on its way right now.
	states("work_pending", map[string][]string{
		"jobs": {"running"}, "worker_agent_updates": {"leased", "downloaded"}, "notification_outbox": {"sending"},
	})
	// What an ended job left behind stays undecided for its operator.
	debris := map[string][]string{
		"steps":                 {"intended", "unknown", "retry", "waiting"},
		"worker_operations":     {"leased", "offered", "unknown"},
		"service_apply_journal": {"intended", "restart"},
	}
	for _, state := range []string{"succeeded", "failed", "cancelled", "needs_attention"} {
		exec(t, db, `UPDATE jobs SET state=?`, state)
		t.Run(state, func(t *testing.T) { states("", debris) })
	}
	states("", map[string][]string{"worker_agent_updates": {"queued", "unknown"}, "notification_outbox": {"pending", "retrying", "unknown"}})
	// A waiting job reads such an outcome back on its next turn, so let it.
	exec(t, db, `UPDATE jobs SET state='queued'`)
	debris["steps"] = []string{"intended", "unknown"}
	t.Run("queued", func(t *testing.T) {
		states("work_pending", debris)
		scenarios(t, db, []scenario{
			{"waiting", `UPDATE steps SET state='waiting',outcome='waiting'`, ""},
			{"retry", `UPDATE steps SET state='retry',outcome='failed_retryable'`, ""},
			{"retry unknown", `UPDATE steps SET state='retry',outcome='unknown'`, "work_pending"},
		})
	})
}

// Every entry names its record, so an administrator knows what to act on.
func TestListUnfinished(t *testing.T) {
	db, _ := fixture(t)
	exec(t, db, `INSERT INTO jobs(id,kind,idempotency_key,subject_type,subject_id,state,next_run_ms,created_ms,updated_ms) VALUES
		('b','deploy','b','consumer','c','running',1,1,1),('a','inspect_host','a','host','h','queued',1,2,1),
		('c','discovery_ct_poll','c','source','s','needs_attention',1,3,1),('d','read_adcs_crl','d','ca_profile','p','queued',1,4,1),
		('e','monitor_probe','e','endpoint','e','queued',1,5,1),('f','discovery_scan','f','discovery','f','running',1,6,1);
		INSERT INTO steps(job_id,seq,name,state,idempotency_key) VALUES('a',0,'read','unknown','a'),('c',0,'poll','unknown','c'),
		('d',0,'read','unknown','d'),('e',0,'probe','intended','e'),('f',0,'scan','intended','f')`)
	list := func(limit int) []Unfinished {
		t.Helper()
		tx := transaction(t, db)
		defer tx.Rollback()
		out, err := ListUnfinished(t.Context(), tx, limit)
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	same := func(a, b Unfinished) bool {
		return a.Next.Equal(b.Next) && a.Kind == b.Kind && a.ID == b.ID && a.Job == b.Job && a.Name == b.Name
	}
	want := []Unfinished{{Kind: WorkRunning, ID: "b", Job: "b", Name: "deploy"}, {Kind: WorkUnconfirmed, ID: "a", Job: "a", Name: "inspect_host", Next: time.UnixMilli(1)}}
	if got := list(10); !slices.EqualFunc(got, want, same) {
		t.Fatalf("unfinished work %v, want %v", got, want)
	}
	if got := list(1); !slices.EqualFunc(got, want[:1], same) {
		t.Fatalf("limited list %v", got)
	}
}
