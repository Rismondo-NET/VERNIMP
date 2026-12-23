package store

import (
	"path/filepath"
	"reflect"
	"slices"
	"testing"
)

func TestADCSAndMonitorMigrationsPreservePopulatedSchemas(t *testing.T) {
	t.Parallel()
	migrations, err := migrationList()
	if err != nil {
		t.Fatal(err)
	}
	// Later migrations need the tables of 0037. The upgrade at the end runs them.
	const latest = 120
	migrations = slices.DeleteFunc(migrations, func(m migration) bool { return m.version > latest })
	for _, tc := range []struct {
		name      string
		remaining int
	}{
		{"fill 0038 after 0037 and 0044", 38},
		{"fill 0037 after 0038 and 0044", 37},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			ctx := t.Context()
			installed := make(map[int]string)
			for _, m := range migrations {
				if m.version != tc.remaining {
					installed[m.version] = m.name
				}
			}
			// Compare the missing migration in isolation, including the case
			// where a database already has certificate template assignments.
			ref := openReferenceAtWithGap(t, ctx, 36, latest, installed)
			t.Cleanup(func() { _ = ref.Close() })

			for _, source := range []string{CASourceACME, CASourceVernimp, CASourceManual, CASourceADCS} {
				if _, err := ref.SQL().ExecContext(ctx, caProfileMigrationFixture, source, source, source); err != nil {
					t.Fatalf("seed %s profile: %v", source, err)
				}
			}
			migrationFixtures(t, ref, templateMigrationFixture)
			tables := []string{"ca_profiles", "certificates", "versions", "jobs", "certificate_templates", "certificate_template_versions"}
			if tc.remaining == 37 {
				migrationFixtures(t, ref, monitorMigrationFixture)
				tables = append(tables, "monitored_endpoints", "monitor_observations", "monitor_policy",
					"manual_certificate_profiles", "manual_certificate_requests")
			} else {
				migrationFixtures(t, ref, adcsMigrationFixture)
				tables = append(tables, "adcs_profiles", "adcs_requests")
			}
			before := make(map[string]migrationRows)
			definitions := make(map[string]migrationRows)
			for _, table := range tables {
				before[table] = readMigrationRows(t, ref, "SELECT * FROM "+table+" ORDER BY rowid")
				if table != "ca_profiles" {
					definitions[table] = readMigrationRows(t, ref, migrationDefinitions, table)
				}
			}

			path := filepath.Join(t.TempDir(), "populated.db")
			if _, err := ref.SQL().ExecContext(ctx, "VACUUM INTO ?", path); err != nil {
				t.Fatal(err)
			}
			db, err := OpenExisting(ctx, path)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = db.Close() })
			// Check the definitions at 0038 before later migrations add columns and indexes.
			if err := db.migrateThrough(ctx, 38, nil); err != nil {
				t.Fatal(err)
			}
			for _, table := range tables {
				got := readMigrationRows(t, db, "SELECT * FROM "+table+" ORDER BY rowid")
				if !reflect.DeepEqual(got, before[table]) {
					t.Errorf("%s rows or columns changed: got %+v, want %+v", table, got, before[table])
				}
				if def, ok := definitions[table]; ok && !reflect.DeepEqual(readMigrationRows(t, db, migrationDefinitions, table), def) {
					t.Errorf("%s table or index definitions changed", table)
				}
			}
			if got := readMigrationRows(t, db, "SELECT version,name FROM schema_migrations WHERE version IN (37,38) ORDER BY version").rows; !reflect.DeepEqual(got, [][]any{
				{int64(37), "0037_adcs.sql"}, {int64(38), "0038_monitor.sql"},
			}) {
				t.Errorf("expected both migrations recorded exactly once, got %v", got)
			}
			if tc.remaining == 37 {
				migrationFixtures(t, db, adcsMigrationFixture)
			} else {
				migrationFixtures(t, db, monitorMigrationFixture)
			}
			if err := db.migrate(ctx); err != nil {
				t.Fatal(err)
			}
			if rows := readMigrationRows(t, db, "PRAGMA foreign_key_check").rows; len(rows) != 0 {
				t.Errorf("upgrade broke foreign keys: %v", rows)
			}
			// 0121: an existing profile keeps its agent, and so does its open request.
			if got := readMigrationRows(t, db, `SELECT a.host_id,a.position,r.host_id,r.passed_agents,p.host_id,h.adcs_permission FROM adcs_profile_agents a
				JOIN adcs_profiles p USING(ca_profile_id) JOIN adcs_requests r USING(ca_profile_id) JOIN worker_hosts h ON h.id=a.host_id`).rows; !reflect.DeepEqual(got, [][]any{{"enroller", int64(0), "enroller", "{}", "enroller", ""}}) {
				t.Errorf("the upgrade lost the agent of an AD CS profile: %v", got)
			}
			if _, err := db.SQL().ExecContext(ctx, caProfileMigrationFixture, "unsupported", "unsupported", "unsupported"); err == nil {
				t.Error("upgrade lost the source constraint")
			}
		})
	}
}

const templateMigrationFixture = `
	INSERT INTO certificate_templates(id,ca_profile_id,name) VALUES('web','vernimp','Web server');
	INSERT INTO certificate_template_versions(id,template_id,version,policy) VALUES('web-v1','web',1,'{}');
	INSERT INTO certificates(id,name,names,ca_profile_id,key_policy,environment,created_ms,template_id,template_version_id,identity)
	VALUES('web_leaf','Web leaf','["web.example.test"]','vernimp','ecdsa-p256','staging',10,'web','web-v1','{"sans":[{"type":"dns","value":"web.example.test"}]}');
`

const caProfileMigrationFixture = "INSERT INTO ca_profiles " +
	"(id,name,source,directory_url,environment,tls_roots_pem,issuer_roots_pem,contact_email,account_url,account_key_secret_id," +
	"allow_loopback,abandoned_orders,status,status_detail,created_ms,catalogue_id,eab_kid,eab_hmac_secret_id,eab_refused) " +
	"VALUES(?,?,?,'https://ca.example.test/dir','staging','TLS roots','issuer roots','owner@example.test','test account','test key reference'," +
	"1,2,'credential_rejected','test refusal',5,'catalogue','test KID','test HMAC reference',1)"

const monitorMigrationFixture = `
	INSERT INTO certificates(id,name,names,ca_profile_id,key_policy,environment,created_ms)
	VALUES('manual_cert','Manual leaf','["manual.example.test"]','manual','ecdsa-p256','staging',10);
	INSERT INTO versions(id,certificate_id,order_id,leaf_pem,chain_pem,key_secret_id,fingerprint,not_before_ms,not_after_ms,serial,created_ms)
	VALUES('manual_version','manual_cert','manual_order','test leaf','test chain','manual_key','fingerprint',5,50,'42',10);
	INSERT INTO jobs(id,kind,idempotency_key,subject_type,subject_id,state,next_run_ms,created_ms,updated_ms)
	VALUES('probe','monitor_probe','test probe','monitored_endpoint','endpoint','succeeded',20,10,20);
	INSERT INTO monitored_endpoints(id,name,host,port,protocol,sni,interval_seconds,thresholds,paused,revision,next_probe_ms,failures,certificate_id)
	VALUES('endpoint','Manual leaf endpoint','manual.example.test',443,'tls','manual.example.test',60,'[14,7]',1,2,20,3,'manual_cert');
	INSERT INTO monitor_observations(endpoint_id,job_id,revision,checked_ms,status,fingerprint,expected_version_id,facts,chain_pem,changed)
	VALUES('endpoint','probe',2,20,'observed','fingerprint','manual_version','{"trusted":true}','test chain',1);
	UPDATE monitor_policy SET expiry_days='[21,10,3]' WHERE id=1;
	INSERT INTO secrets(id,object_id,purpose,key_version,wrapped_dek,ciphertext,created_ms)
	VALUES('manual_key','manual_cert','test key',1,X'01',X'02',11);
	INSERT INTO manual_certificate_profiles(certificate_id,subject,renewal_csr_cancelled_for)
	VALUES('manual_cert','{"commonName":"manual.example.test"}','manual_version');
	INSERT INTO manual_certificate_requests(id,certificate_id,csr_der,key_secret_id,created_ms,version_id,chain_trust,untrusted_acknowledged)
	VALUES('manual_request','manual_cert',X'010203','manual_key',11,'manual_version','untrusted',1);
`

const adcsMigrationFixture = `
	INSERT INTO certificates(id,name,names,ca_profile_id,key_policy,environment,created_ms)
	VALUES('adcs_cert','AD CS leaf','["adcs.example.test"]','adcs-agent','ecdsa-p256','staging',10);
	INSERT INTO worker_hosts(id,hostname,address,environment,fingerprint,state,created_ms,csr)
	VALUES('enroller','enroller.example.test','127.0.0.1','staging','test fingerprint','active',10,X'01');
	INSERT INTO jobs(id,kind,idempotency_key,subject_type,subject_id,state,next_run_ms,created_ms,updated_ms)
	VALUES('adcs_job','issue','test issue','certificate','adcs_cert','needs_attention',20,10,20);
	INSERT INTO adcs_profiles(ca_profile_id,host_id,ca_config,template,allowed_names,allowed_suffixes,renewal_days,allow_client_auth)
	VALUES('adcs-agent','enroller','ca.example.test\Test CA','TestTLS','["adcs.example.test"]','["example.test"]',14,1);
	INSERT INTO adcs_requests(job_id,ca_profile_id,key_secret_id,csr_der,state,request_id,operator_request_id,poll,deadline_ms,submitted_ms,checked_ms)
	VALUES('adcs_job','adcs-agent','adcs_key',X'010203','pending',42,1,2,30,10,20);
`

func migrationFixtures(t *testing.T, db *DB, sql string, args ...any) {
	t.Helper()
	if _, err := db.SQL().ExecContext(t.Context(), sql, args...); err != nil {
		t.Fatal(err)
	}
}

const migrationDefinitions = "SELECT type,name,sql FROM sqlite_schema WHERE tbl_name=? ORDER BY type,name"

type migrationRows struct {
	columns []string
	rows    [][]any
}

func readMigrationRows(t *testing.T, db *DB, sql string, args ...any) migrationRows {
	t.Helper()
	rows, err := db.SQL().QueryContext(t.Context(), sql, args...)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	columns, err := rows.Columns()
	if err != nil {
		t.Fatal(err)
	}
	out := migrationRows{columns: columns}
	for rows.Next() {
		row := make([]any, len(columns))
		dest := make([]any, len(columns))
		for i := range row {
			dest[i] = &row[i]
		}
		if err := rows.Scan(dest...); err != nil {
			t.Fatal(err)
		}
		out.rows = append(out.rows, row)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	return out
}
