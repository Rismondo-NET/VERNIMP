package backup

import (
	"bytes"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/keystore"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

// 0.1.19 used schema 52. Exercise normal recovery and the updater's fallback
// from one pre-upgrade archive without modifying the original instance.
func TestRestoreAndRollbackFromSchema52(t *testing.T) {
	limitBackup(t)
	f := newFixtureAt(t, "", 52)
	const directory = "https://issuer.example.test/acme"
	must(t, store.CreateCAProfile(f.ctx, f.db.SQL(), store.CAProfile{
		ID: "ca_old", Name: "Existing issuer", DirectoryURL: directory, Environment: store.EnvLab, Created: f.clk.Now(),
	}))
	_, err := f.db.SQL().ExecContext(f.ctx, "UPDATE platform_updates SET daily=0,checked_ms=123 WHERE one=1")
	must(t, err)
	// The key of the own CA is proved in the old schema, before the update of it.
	const own = "ca_own"
	must(t, store.CreateCAProfile(f.ctx, f.db.SQL(), store.CAProfile{ID: own, Name: "Own CA", Environment: store.EnvLab, Created: f.clk.Now()}))
	key, err := x509.ParsePKCS8PrivateKey(f.der)
	must(t, err)
	csr, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{}, key)
	must(t, err)
	keyID, err := (&keystore.Keystore{Vault: f.vault, Clock: f.clk}).Put(f.ctx, f.db.SQL(), own, "issuing-ca-key", vault.NewSecret(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: f.der})))
	must(t, err)
	_, err = f.db.SQL().ExecContext(f.ctx, `INSERT INTO issuing_ca_profiles(ca_profile_id,policy) VALUES(?1,'{}');
		INSERT INTO issuing_ca_requests(ca_profile_id,generation,csr_der,key_secret_id,issuer_url,crl_url) VALUES(?1,1,?2,?3,'','')`, own, csr, keyID)
	must(t, err)
	rec, archive, _ := f.make(t, 0)
	check := func(db *store.DB, schema int, quarantine bool) {
		t.Helper()
		version, err := store.SchemaVersion(f.ctx, db.SQL())
		must(t, err)
		held, err := Quarantined(f.ctx, db.SQL())
		must(t, err)
		if version != schema || held != quarantine {
			t.Fatalf("schema %d (want %d), quarantine %t (want %t)", version, schema, held, quarantine)
		}
		history := audit.New(db, f.clk)
		must(t, history.CheckAnchor(f.ctx, rec.ChainHead.Seq, rec.ChainHead.Hash))
		head, err := history.Head(f.ctx)
		must(t, err)
		if head.Seq <= rec.ChainHead.Seq {
			t.Fatal("restore did not extend the archived audit chain")
		}
		var id string
		must(t, db.SQL().QueryRowContext(f.ctx, "SELECT id FROM secrets WHERE object_id='generated-test-key'").Scan(&id))
		ks := keystore.Keystore{Vault: f.vault, Clock: f.clk}
		key, err := ks.Typed(f.ctx, db.SQL(), id, "generated-test-key", keystore.PurposeCertificateKey)
		must(t, err)
		defer key.Zero()
		if !bytes.Equal(key.Reveal(), f.der) {
			t.Fatal("restored key did not match the generated key")
		}
	}
	opt := RestoreOptions{Database: filepath.Join(t.TempDir(), "recovered.db"), From: archive, KEKFile: f.keyPath, Clock: f.clk}
	_, err = Restore(f.ctx, opt)
	must(t, err)
	restored, err := store.Open(f.ctx, opt.Database)
	must(t, err)
	defer restored.Close()
	latest, err := store.LatestSchemaVersion()
	must(t, err)
	check(restored, latest, true)
	ca, err := store.GetCAProfile(f.ctx, restored.SQL(), "ca_old")
	must(t, err)
	if ca.PrivateDirectory || ca.DirectoryURL != directory || ca.Environment != store.EnvLab {
		t.Fatal("migration changed an existing issuer's directory or network classification")
	}
	var daily bool
	var revision, repository string
	must(t, restored.SQL().QueryRowContext(f.ctx, "SELECT daily,policy_revision,check_repository FROM platform_updates WHERE one=1").Scan(&daily, &revision, &repository))
	if daily || revision == "" || repository != "" {
		t.Fatal("expected preserved policy, a new revision and no inferred repository")
	}

	opt.Database = filepath.Join(t.TempDir(), "rollback.db")
	_, err = RestoreUpdate(f.ctx, opt, f.id, "test")
	must(t, err)
	rollback, err := store.OpenSnapshot(f.ctx, opt.Database)
	must(t, err)
	defer rollback.Close()
	check(rollback, 52, false)
}

func TestRestoreSchema21KeepsAgentUpdateCancellationCause(t *testing.T) {
	limitBackup(t)
	f := newFixtureAt(t, "", 21)
	_, err := f.db.SQL().Exec(`INSERT INTO worker_hosts(id,hostname,address,environment,fingerprint,state,created_ms,csr)
		VALUES('wrk_restore','restore.lab','192.0.2.7','lab','restore-fp','active',0,X'')`)
	must(t, err)
	for _, entry := range []struct{ id, state string }{{"wau_restore", "queued"}, {"wau_history", "cancelled"}} {
		_, err := f.db.SQL().Exec(`INSERT INTO worker_agent_updates(id,host_id,release,version,sha256,previous_version,automatic,state,created_ms,updated_ms)
			VALUES(?,'wrk_restore','1.2.3','1.2.3',?,'1.2.2',0,?,0,0)`, entry.id, strings.Repeat("a", 64), entry.state)
		must(t, err)
	}
	must(t, f.aud.Append(f.ctx, audit.Event{Actor: "admin", Action: "worker.agent_update_queued",
		ObjectType: "worker_host", ObjectID: "wrk_restore", Detail: map[string]any{"update": "wau_restore"}}))
	_, archive, _ := f.make(t, 0)
	dst := filepath.Join(t.TempDir(), "restored.db")
	_, err = Restore(f.ctx, RestoreOptions{Database: dst, From: archive, KEKFile: f.keyPath, Clock: f.clk})
	must(t, err)
	db, err := store.Open(f.ctx, dst)
	must(t, err)
	defer db.Close()
	for id, want := range map[string]string{"wau_restore": "agent_update_cancelled_restore", "wau_history": "agent_update_cancelled_legacy"} {
		var state, code string
		must(t, db.SQL().QueryRow(`SELECT state,cause_code FROM worker_agent_updates WHERE id=?`, id).Scan(&state, &code))
		if state != "cancelled" || code != want {
			t.Errorf("update %s: got %s %s, want cancelled %s", id, state, code, want)
		}
	}
	var auditCause string
	must(t, db.SQL().QueryRow(`SELECT json_extract(detail,'$.cause_code') FROM audit_log
		WHERE action='worker.agent_update_cancelled' AND json_extract(detail,'$.update')='wau_restore'`).Scan(&auditCause))
	if auditCause != "agent_update_cancelled_restore" {
		t.Fatalf("restore audit cause: %q", auditCause)
	}
	var policy string
	must(t, db.SQL().QueryRow(`SELECT production_default FROM worker_agent_update_policy WHERE id=1`).Scan(&policy))
	if policy != "manual" {
		t.Fatalf("schema-0021 restore enabled automatic production updates: %q", policy)
	}
}

func TestRestorePausesProductionRolloutIncludingAutomaticOverrides(t *testing.T) {
	limitBackup(t)
	f := newFixture(t, "")
	_, err := f.db.SQL().Exec(`INSERT INTO worker_hosts(id,hostname,address,environment,fingerprint,state,created_ms,csr,production_agent_update_override)
		VALUES('wrk_restore','restore.prod','192.0.2.7','production','restore-fp','active',0,X'','automatic')`)
	must(t, err)
	_, archive := f.pack(t)
	dst := filepath.Join(t.TempDir(), "restored.db")
	_, err = Restore(f.ctx, RestoreOptions{Database: dst, From: archive, KEKFile: f.keyPath, Clock: f.clk})
	must(t, err)
	db, err := store.Open(f.ctx, dst)
	must(t, err)
	defer db.Close()
	var policy, override string
	must(t, db.SQL().QueryRow(`SELECT production_default,production_agent_update_override FROM worker_agent_update_policy,worker_hosts WHERE worker_hosts.id='wrk_restore'`).Scan(&policy, &override))
	if policy != "manual" || override != "manual" {
		t.Fatalf("restore retained automatic production authority: default=%q override=%q", policy, override)
	}
	var before, after, host string
	must(t, db.SQL().QueryRow(`SELECT json_extract(detail,'$.before.default'),json_extract(detail,'$.after.default'),
		json_extract(detail,'$.before.automatic_override_hosts[0]') FROM audit_log
		WHERE actor='system:restore' AND action='worker.production_agent_update_policy_set'`).Scan(&before, &after, &host))
	if before != "automatic" || after != "manual" || host != "wrk_restore" {
		t.Fatalf("restore policy audit: before=%q after=%q host=%q", before, after, host)
	}
}

func TestM4MigrationRekeysUnfinishedDeviceJobs(t *testing.T) {
	limitBackup(t)
	ctx := t.Context()
	ref, err := store.OpenMigrationReference(ctx, 4, nil)
	must(t, err)
	_, err = ref.SQL().Exec(`INSERT INTO connection_profiles(id,name,adapter,host,port,environment,created_ms,device_identity)
 VALUES('prof-old','Old','example','192.0.2.1',443,'lab',0,'example:old');
 INSERT INTO jobs(id,idempotency_key,kind,subject_type,subject_id,lock_key,state,next_run_ms,created_ms,updated_ms)
 VALUES('active','one','deploy','deployment','old-missing','device:example:old','needs_attention',0,0,0),
 ('completed','two','deploy','deployment','old-missing','device:example:old','succeeded',0,0,0),
 ('unknown','three','rollback','deployment','old-missing','device:example:missing','running',0,0,0),
 ('new','four','deploy','deployment','old-missing','connection:prof-old','queued',0,0,0)`)
	must(t, err)
	path := filepath.Join(t.TempDir(), "old.db")
	_, err = ref.SQL().Exec(`VACUUM INTO ?`, path)
	must(t, err)
	must(t, ref.Close())
	db, err := store.Open(ctx, path)
	must(t, err)
	defer db.Close()
	for job, want := range map[string]string{"active": "connection:prof-old", "completed": "device:example:old", "unknown": "device:example:missing", "new": "connection:prof-old"} {
		var got string
		must(t, db.SQL().QueryRow(`SELECT lock_key FROM jobs WHERE id=?`, job).Scan(&got))
		if got != want {
			t.Errorf("job %s key=%q, want %q", job, got, want)
		}
	}
}

func TestMigration30HaltsPreviouslyRolledBackProductionReleases(t *testing.T) {
	limitBackup(t)
	f := newFixtureAt(t, "", 29)
	for _, environment := range []string{"production", "lab"} {
		_, err := f.db.SQL().Exec(`INSERT INTO worker_hosts(id,hostname,address,environment,fingerprint,state,created_ms,csr)
			VALUES(?,?,?,?,?,'active',0,X'')`, "wrk_"+environment, environment+".test", "192.0.2.7", environment, environment+"-fp")
		must(t, err)
	}
	want := strings.Repeat("a", 64)
	for _, item := range []struct {
		id, host, digest string
		at               int
	}{{"wau_first", "wrk_production", want, 5}, {"wau_second", "wrk_production", want, 10},
		{"wau_lab", "wrk_lab", strings.Repeat("b", 64), 1}} {
		_, err := f.db.SQL().Exec(`INSERT INTO worker_agent_updates(id,host_id,release,version,sha256,previous_version,automatic,state,created_ms,updated_ms)
			VALUES(?,?,'1.2.3','1.2.3',?,'1.2.2',0,'rolled_back',0,?)`, item.id, item.host, item.digest, item.at)
		must(t, err)
	}
	_, err := f.db.SQL().Exec(`INSERT INTO worker_agent_updates(id,host_id,release,version,sha256,previous_version,automatic,state,created_ms,updated_ms)
		VALUES('wau_unknown','wrk_production','1.2.3','1.2.3',?,'1.2.2',0,'unknown',0,20)`, want)
	must(t, err)
	dst := filepath.Join(t.TempDir(), "upgrade.db")
	_, err = f.db.SQL().Exec(`VACUUM INTO ?`, dst)
	must(t, err)
	db, err := store.Open(f.ctx, dst)
	must(t, err)
	defer db.Close()
	var version, digest, update string
	var backfilled, stall bool
	var total int
	must(t, db.SQL().QueryRow(`SELECT COUNT(*) FROM production_agent_release_halts`).Scan(&total))
	if total != 1 {
		t.Fatalf("production-only rollback halt backfill: %d rows", total)
	}
	must(t, db.SQL().QueryRow(`SELECT version,sha256,update_id,backfilled FROM production_agent_release_halts`).Scan(&version, &digest, &update, &backfilled))
	if version != "1.2.3" || digest != want || update != "wau_first" || !backfilled {
		t.Fatalf("wrong backfilled halt: %q %q %q backfilled=%t", version, digest, update, backfilled)
	}
	must(t, db.SQL().QueryRow(`SELECT slot_stall_on_upgrade FROM worker_agent_updates WHERE id='wau_unknown'`).Scan(&stall))
	if !stall {
		t.Fatal("an existing unknown trial will not alert on upgrade")
	}
}

func TestMigration30AndRestorePreserveExplicitOff(t *testing.T) {
	limitBackup(t)
	f := newFixtureAt(t, "", 29)
	_, err := f.db.SQL().Exec(`INSERT INTO worker_hosts(id,hostname,address,environment,fingerprint,state,created_ms,csr,agent_update_policy)
		VALUES('wrk_off','off.prod','192.0.2.7','production','off-fp','active',0,X'','off')`)
	must(t, err)
	dst := filepath.Join(t.TempDir(), "upgrade.db")
	_, err = f.db.SQL().Exec(`VACUUM INTO ?`, dst)
	must(t, err)
	_, archive, _ := f.make(t, 0)
	restored := filepath.Join(t.TempDir(), "restored.db")
	_, err = Restore(f.ctx, RestoreOptions{Database: restored, From: archive, KEKFile: f.keyPath, Clock: f.clk})
	must(t, err)
	for _, path := range []string{dst, restored} {
		db, err := store.Open(f.ctx, path)
		must(t, err)
		var override string
		must(t, db.SQL().QueryRow(`SELECT production_agent_update_override FROM worker_hosts WHERE id='wrk_off'`).Scan(&override))
		must(t, db.Close())
		if override != "off" {
			t.Fatalf("%s changed legacy Off to %q", filepath.Base(path), override)
		}
	}
}

func TestMigration30OnlyHonorsRestoreAfterAgentUpdates(t *testing.T) {
	t.Parallel()
	var (
		f         fixture
		installed map[int]string
	)
	withBackupSlot(func() {
		f = newFixtureAt(t, "", 28)
		rows, err := f.db.SQL().Query(`SELECT version,name FROM schema_migrations WHERE version NOT IN (17,21,22)`)
		must(t, err)
		installed = map[int]string{}
		for rows.Next() {
			var version int
			var name string
			must(t, rows.Scan(&version, &name))
			installed[version] = name
		}
		must(t, rows.Err())
		must(t, rows.Close())
	})
	const update = "worker.agent_update_queued"
	const restore = "backup.restored"
	for _, tc := range []struct {
		name, want string
		actions    []string
	}{
		{"before_agent_updates", "automatic", []string{restore}},
		{"agent_updates_after_restore", "automatic", []string{restore, update}},
		{"restore_after_agent_updates", "manual", []string{update, restore}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			limitBackup(t)
			ctx := t.Context()
			ref, err := store.OpenMigrationReference(ctx, 28, installed)
			must(t, err)
			defer ref.Close()
			aud := audit.New(ref, f.clk)
			for _, action := range tc.actions {
				actor := "system"
				if action == restore {
					actor = "system:restore"
				}
				must(t, aud.Append(ctx, audit.Event{Actor: actor, Action: action, ObjectType: "instance", ObjectID: "test"}))
			}
			path := filepath.Join(t.TempDir(), "upgrade.db")
			_, err = ref.SQL().Exec(`VACUUM INTO ?`, path)
			must(t, err)
			db, err := store.Open(ctx, path)
			must(t, err)
			defer db.Close()
			var got string
			must(t, db.SQL().QueryRow(`SELECT production_default FROM worker_agent_update_policy`).Scan(&got))
			if got != tc.want {
				t.Fatalf("production default after migration = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestRestorePreservesOffDefaultAndHostOverride(t *testing.T) {
	limitBackup(t)
	f := newFixture(t, "")
	_, err := f.db.SQL().Exec(`UPDATE worker_agent_update_policy SET production_default='off';
		INSERT INTO worker_hosts(id,hostname,address,environment,fingerprint,state,created_ms,csr,production_agent_update_override)
		VALUES('wrk_off','off.prod','192.0.2.7','production','off-fp','active',0,X'','off')`)
	must(t, err)
	_, archive := f.pack(t)
	dst := filepath.Join(t.TempDir(), "restored.db")
	_, err = Restore(f.ctx, RestoreOptions{Database: dst, From: archive, KEKFile: f.keyPath, Clock: f.clk})
	must(t, err)
	db, err := store.Open(f.ctx, dst)
	must(t, err)
	defer db.Close()
	var policy, override string
	must(t, db.SQL().QueryRow(`SELECT production_default,production_agent_update_override
		FROM worker_agent_update_policy,worker_hosts WHERE worker_hosts.id='wrk_off'`).Scan(&policy, &override))
	if policy != "off" || override != "off" {
		t.Fatalf("restore changed Off: default=%q override=%q", policy, override)
	}
	var changes int
	must(t, db.SQL().QueryRow(`SELECT COUNT(*) FROM audit_log
		WHERE action='worker.production_agent_update_policy_set' AND actor='system:restore'`).Scan(&changes))
	if changes != 0 {
		t.Fatalf("an unchanged Off policy was reported as changed by restore: %d events", changes)
	}
}
