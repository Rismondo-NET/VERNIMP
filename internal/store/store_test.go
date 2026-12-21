package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/clock"
)

var emptySchemaBytes = sync.OnceValues(func() ([]byte, error) {
	snaps, err := referenceSnapshots()
	if err != nil {
		return nil, err
	}
	return emptySchemaFrom(snaps)
})

func emptySchemaFrom(snaps map[int][]byte) ([]byte, error) {
	latest, err := LatestSchemaVersion()
	if err != nil {
		return nil, err
	}
	dir, err := os.MkdirTemp("", "vernimp-store-schema-")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(dir)
	path := filepath.Join(dir, "empty.db")
	if raw, ok := snaps[latest]; ok {
		if err := os.WriteFile(path, raw, 0o600); err != nil {
			return nil, err
		}
	}
	db, err := Open(context.Background(), path)
	if err != nil {
		return nil, err
	}
	if err := db.Close(); err != nil {
		return nil, err
	}
	return os.ReadFile(path)
}

// referenceSnapshots builds one sequential migration chain once per test binary
// and snapshots clean empty database bytes at the pre-migration schema versions
// needed by migration tests. Each test copies its snapshot to an isolated file
// and executes its target migration and all subsequent migrations for real.
var referenceSnapshots = sync.OnceValues(func() (map[int][]byte, error) {
	latest, err := LatestSchemaVersion()
	if err != nil {
		return nil, err
	}
	want := []int{
		10, 13, 15, 18, 30, 36, 41, 43, 52, 53, 57, 60, 62, 63, 64, 65, 66, 67, 68, 69,
		71, 79, 81, 82, 83, 93, 94,
	}
	if latest > want[len(want)-1] {
		want = append(want, latest)
	}
	return buildReferenceSnapshots(want)
})

func buildReferenceSnapshots(want []int) (map[int][]byte, error) {
	ctx := context.Background()
	dir, err := os.MkdirTemp("", "vernimp-store-refs-")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(dir)
	h, err := sql.Open("sqlite", "file::memory:?_pragma=foreign_keys(1)")
	if err != nil {
		return nil, err
	}
	defer h.Close()
	h.SetMaxOpenConns(1)
	db := &DB{sql: h}
	out := make(map[int][]byte, len(want))
	for _, v := range want {
		if err := db.migrateThrough(ctx, v, nil); err != nil {
			return nil, err
		}
		snap := filepath.Join(dir, fmt.Sprintf("v%04d.db", v))
		if _, err := db.SQL().ExecContext(ctx, `VACUUM INTO ?`, snap); err != nil {
			return nil, err
		}
		raw, err := os.ReadFile(snap)
		if err != nil {
			return nil, err
		}
		out[v] = raw
	}
	return out, nil
}

func seedReferenceFile(t *testing.T, version int, path string) {
	t.Helper()
	snaps, err := referenceSnapshots()
	if err != nil {
		t.Fatal(err)
	}
	raw, ok := snaps[version]
	if !ok {
		t.Fatalf("no cached reference snapshot for version %d", version)
	}
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
}

func openReferenceAt(t *testing.T, ctx context.Context, version int) *DB {
	t.Helper()
	snaps, err := referenceSnapshots()
	if err != nil {
		t.Fatal(err)
	}
	raw, ok := snaps[version]
	if !ok {
		db, err := OpenMigrationReference(ctx, version, nil)
		if err != nil {
			t.Fatal(err)
		}
		return db
	}
	path := filepath.Join(t.TempDir(), fmt.Sprintf("ref-%04d.db", version))
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	db, err := openSQLite(ctx, path, url.Values{"_pragma": {"foreign_keys(1)", "journal_mode(MEMORY)", "synchronous(OFF)"}})
	if err != nil {
		t.Fatal(err)
	}
	db.sql.SetMaxOpenConns(1)
	return db
}

func openReferenceAtWithGap(t *testing.T, ctx context.Context, baseVersion, through int, installed map[int]string) *DB {
	t.Helper()
	db := openReferenceAt(t, ctx, baseVersion)
	if err := db.migrateThrough(ctx, through, installed); err != nil {
		_ = db.Close()
		t.Fatal(err)
	}
	return db
}

func open(t *testing.T) *DB {
	t.Helper()
	data, err := emptySchemaBytes()
	if err != nil {
		t.Fatal(err)
	}
	return openStoreImage(t, data)
}

func openStoreImage(t *testing.T, data []byte) *DB {
	t.Helper()
	path := filepath.Join(t.TempDir(), "v.db")
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	db, err := Open(context.Background(), path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	return db
}

func TestMigrationsAreIdempotentAcrossReopen(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "v.db")
	db, err := Open(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	_ = db.Close()
	db, err = Open(ctx, path)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	defer db.Close()
	migrations, err := migrationList()
	if err != nil {
		t.Fatal(err)
	}
	if len(migrations) < 2 {
		t.Fatal("test needs multiple embedded migrations")
	}
	var n int
	if err := db.SQL().QueryRow(`SELECT COUNT(*) FROM schema_migrations`).Scan(&n); err != nil || n != len(migrations) {
		t.Fatalf("migrations applied %d times (%v), want %d", n, err, len(migrations))
	}
	for _, m := range migrations {
		var name string
		if err := db.SQL().QueryRow(`SELECT name FROM schema_migrations WHERE version=?`, m.version).Scan(&name); err != nil || name != m.name {
			t.Fatalf("migration %d: got %q (%v), want %s", m.version, name, err, m.name)
		}
	}
	var mode string
	_ = db.SQL().QueryRow(`PRAGMA journal_mode`).Scan(&mode)
	if mode != "wal" {
		t.Fatalf("journal mode %q, want wal", mode)
	}
}

func TestUpgradeThrough0041PreservesExistingObjectsWhenAddingTeamsAndRequests(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	path := filepath.Join(t.TempDir(), "pre-teams.db")
	seedReferenceFile(t, 41, path)
	before, err := openSQLite(ctx, path, url.Values{
		"_pragma": {"foreign_keys(1)", "journal_mode(WAL)"}, "_txlock": {"immediate"},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer before.Close()
	fixtures := []string{
		`INSERT INTO users(id,username,password_hash,role,created_ms) VALUES('usr_admin','operator','test-hash','admin',1)`,
		`INSERT INTO ca_profiles(id,name,directory_url,environment,created_ms) VALUES('ca_existing','Lab CA','https://ca.example.test/directory','lab',1)`,
		`INSERT INTO connection_profiles(id,name,adapter,host,port,environment,created_ms) VALUES('con_existing','Lab connection','fixture','lab.example.test',443,'lab',1)`,
		`INSERT INTO certificates(id,name,names,ca_profile_id,key_policy,environment,created_ms) VALUES('crt_existing','Existing certificate','["node.example.test"]','ca_existing','ecdsa-p256','lab',1)`,
		`INSERT INTO consumers(id,name,adapter,connection_profile_id,environment,created_ms) VALUES('csm_existing','Existing consumer','fixture','con_existing','lab',1)`,
		`INSERT INTO approvals(id,kind,state,action,objects,certificate_id,created_by,created_ms,expires_ms) VALUES('apr_existing','single_use','active','issue','[{"type":"certificate","id":"crt_existing"}]','crt_existing','usr_admin',1,100001)`,
		`INSERT INTO mcp_tokens(id,token_hash,name,user_id,created_by,created_ms) VALUES('mcpt_existing',zeroblob(32),'Existing token','usr_admin','usr_admin',1)`,
	}
	for _, stmt := range fixtures {
		if _, err := before.SQL().ExecContext(ctx, stmt); err != nil {
			t.Fatal(err)
		}
	}
	if err := before.Close(); err != nil {
		t.Fatal(err)
	}
	after, err := Open(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	defer after.Close()
	q := after.SQL()
	if version, err := SchemaVersion(ctx, q); err != nil || version < 43 {
		t.Fatalf("post-upgrade version = %d (%v)", version, err)
	}
	cert, err := GetCertificate(ctx, q, "crt_existing")
	if err != nil || cert.OwnerTeamID != "" || cert.Name != "Existing certificate" || len(cert.Names) != 1 || cert.Names[0] != "node.example.test" {
		t.Fatalf("existing certificate changed during upgrade: %+v (%v)", cert, err)
	}
	consumer, err := GetConsumer(ctx, q, "csm_existing")
	if err != nil || consumer.OwnerTeamID != "" || consumer.Name != "Existing consumer" || consumer.ConnectionProfileID != "con_existing" {
		t.Fatalf("existing consumer changed during upgrade: %+v (%v)", consumer, err)
	}
	var state, action, object string
	if err := q.QueryRowContext(ctx, `SELECT state,action,json_extract(objects,'$[0].id') FROM approvals WHERE id='apr_existing'`).Scan(&state, &action, &object); err != nil ||
		state != "active" || action != "issue" || object != cert.ID {
		t.Fatalf("existing approval changed during upgrade: %q, %q, %q (%v)", state, action, object, err)
	}
	var role, grants string
	if err := q.QueryRowContext(ctx, `SELECT global_role,team_grants FROM mcp_tokens WHERE id='mcpt_existing'`).Scan(&role, &grants); err != nil || role != "admin" || grants != "[]" {
		t.Fatalf("existing token got role %q and grants %q (%v)", role, grants, err)
	}
	if _, err := q.ExecContext(ctx, `INSERT INTO teams(id,name) VALUES('team_new','New team')`); err != nil {
		t.Fatal(err)
	}
	if err := InsertCertificateRequest(ctx, q, CertificateRequest{ID: "req_new", RequesterID: "usr_admin", TeamID: "team_new",
		Kind: RequestRenew, State: RequestSubmitted, Environment: EnvLab, Input: RequestInput{CertificateID: cert.ID}}); err != nil {
		t.Fatal(err)
	}
	if req, err := GetCertificateRequest(ctx, q, "req_new"); err != nil || req.Input.CertificateID != cert.ID || req.RequesterHasTeamGrant {
		t.Fatalf("upgraded store could not use existing certificate in the portal: %+v (%v)", req, err)
	}
}

func TestOpenFillsACMEMigrationGapAfterMonitoring(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	path := filepath.Join(t.TempDir(), "pre-acme.db")
	migrations, err := migrationList()
	if err != nil {
		t.Fatal(err)
	}
	installed := make(map[int]string)
	for _, m := range migrations {
		if m.version <= 38 && m.version != 31 {
			installed[m.version] = m.name
		}
	}
	for _, version := range []int{34, 35, 38} {
		if installed[version] == "" {
			t.Fatalf("fixture is missing migration %04d", version)
		}
	}

	// Reproduce a file-backed main database before M19 was installed.
	seedReferenceFile(t, 30, path)
	before, err := openSQLite(ctx, path, url.Values{
		"_pragma": {"foreign_keys(1)", "journal_mode(WAL)"},
		"_txlock": {"immediate"},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = before.Close() })
	if err := before.migrateThrough(ctx, 38, installed); err != nil {
		t.Fatal(err)
	}
	var missing int
	if err := before.SQL().QueryRowContext(ctx, "SELECT COUNT(*) FROM schema_migrations WHERE version=31").Scan(&missing); err != nil || missing != 0 {
		t.Fatalf("fixture already has migration 0031: count=%d, error=%v", missing, err)
	}
	if version, err := SchemaVersion(ctx, before.SQL()); err != nil || version != 38 {
		t.Fatalf("fixture schema version = %d, want 38 (%v)", version, err)
	}
	const customExpiry = "[45,14,7]"
	if _, err := before.SQL().ExecContext(ctx, "UPDATE monitor_policy SET expiry_days=? WHERE id=1", customExpiry); err != nil {
		t.Fatal(err)
	}
	if err := before.Close(); err != nil {
		t.Fatal(err)
	}

	after, err := Open(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	defer after.Close()
	installed[31] = "0031_acme_server.sql"
	for _, version := range []int{31, 34, 35, 38} {
		var name string
		if err := after.SQL().QueryRowContext(ctx, "SELECT name FROM schema_migrations WHERE version=?", version).Scan(&name); err != nil || name != installed[version] {
			t.Fatalf("migration %04d = %q, want %q (%v)", version, name, installed[version], err)
		}
	}
	for _, table := range []string{"acmes_profiles", "acmes_enrollment_grants", "csr_request_results"} {
		var exists bool
		if err := after.SQL().QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE type='table' AND name=?)", table).Scan(&exists); err != nil || !exists {
			t.Fatalf("migration 0031 table %s exists = %v (%v)", table, exists, err)
		}
	}
	var expiry string
	if err := after.SQL().QueryRowContext(ctx, "SELECT expiry_days FROM monitor_policy WHERE id=1").Scan(&expiry); err != nil || expiry != customExpiry {
		t.Fatalf("monitoring policy after gap fill = %q, want %q (%v)", expiry, customExpiry, err)
	}
}

func TestRenewalMigrationClearsOnlyTheLegacyDefault(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "upgrade.db")
	h, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()
	init, err := migrationFS.ReadFile("migrations/0001_init.sql")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := h.ExecContext(ctx, string(init)+`
		CREATE TABLE schema_migrations (version INTEGER PRIMARY KEY, name TEXT NOT NULL, applied_ms INTEGER NOT NULL);
		INSERT INTO schema_migrations VALUES(1,'0001_init.sql',0);`); err != nil {
		t.Fatal(err)
	}
	old, _ := seedCert(t, &DB{sql: h})
	explicit := old
	explicit.ID, explicit.Name, explicit.RenewBeforeDays = NewID("crt"), "explicit", 25
	if err := insertLegacyCertificate(ctx, h, explicit); err != nil {
		t.Fatal(err)
	}
	if err := h.Close(); err != nil {
		t.Fatal(err)
	}
	db, err := Open(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	for _, want := range []Certificate{{ID: old.ID}, explicit} {
		got, err := GetCertificate(ctx, db.SQL(), want.ID)
		if err != nil || got.RenewBeforeDays != want.RenewBeforeDays {
			t.Fatalf("%s override after migration: %d, want %d (%v)", want.ID, got.RenewBeforeDays, want.RenewBeforeDays, err)
		}
	}
	policy, err := GetPolicy(ctx, db.SQL())
	if err != nil || policy.ApprovalNoticeDays != 7 {
		t.Fatalf("notice policy after migration: %d (%v)", policy.ApprovalNoticeDays, err)
	}
}

func seedCert(t *testing.T, db *DB) (Certificate, time.Time) {
	t.Helper()
	ctx := context.Background()
	now := clock.Real().Now()
	caID := NewID("ca")
	dns := DNSProfile{ID: NewID("dns"), Name: "dns", Provider: "p", CredentialSecretID: "s", Environment: EnvLab, Created: now}
	// Only the columns of the first schema: migration tests seed an old database.
	if _, err := db.SQL().ExecContext(ctx, `INSERT INTO ca_profiles(id,name,directory_url,environment,created_ms) VALUES(?,'ca','https://x',?,?)`,
		caID, EnvLab, Ms(now)); err != nil {
		t.Fatal(err)
	}
	if err := CreateDNSProfile(ctx, db.SQL(), dns); err != nil {
		t.Fatal(err)
	}
	c := Certificate{ID: NewID("crt"), Name: "c", Names: []string{"a.test"}, CAProfileID: caID, DNSProfileIDs: []string{dns.ID}, KeyPolicy: "ecdsa-p256", RenewBeforeDays: 30, Environment: EnvLab, Created: now}
	if err := insertLegacyCertificate(ctx, db.SQL(), c); err != nil {
		t.Fatal(err)
	}
	return c, now
}

// Migration fixtures use the version-one columns even when today's helper
// writes fields added by later migrations.
func insertLegacyCertificate(ctx context.Context, q Querier, c Certificate) error {
	_, err := q.ExecContext(ctx, `INSERT INTO certificates
		(id,name,names,ca_profile_id,dns_profile_ids,key_policy,renew_before_days,paused,environment,created_ms)
		VALUES(?,?,?,?,?,?,?,?,?,?)`,
		c.ID, c.Name, jsonString(c.Names), c.CAProfileID, jsonString(c.DNSProfileIDs), c.KeyPolicy, c.RenewBeforeDays, b2i(c.Paused), c.Environment, Ms(c.Created))
	return err
}

func TestOneOpenOrderPerCertificate(t *testing.T) {
	t.Parallel()
	db := open(t)
	ctx := context.Background()
	c, now := seedCert(t, db)
	ins := func(id, state string) error {
		_, err := db.SQL().ExecContext(ctx, `INSERT INTO acme_orders(id,certificate_id,job_id,ca_profile_id,state,key_secret_id,created_ms,updated_ms) VALUES(?,?,?,?,?,?,?,?)`,
			id, c.ID, "job", c.CAProfileID, state, "k", Ms(now), Ms(now))
		return err
	}
	if err := ins("o1", "open"); err != nil {
		t.Fatal(err)
	}
	if err := ins("o2", "creating"); !IsUnique(err) {
		t.Fatalf("second open order must violate the partial unique index, got %v", err)
	}
	if _, err := db.SQL().ExecContext(ctx, `UPDATE acme_orders SET state='abandoned' WHERE id='o1'`); err != nil {
		t.Fatal(err)
	}
	if err := ins("o3", "creating"); err != nil {
		t.Fatalf("an abandoned order must not block a new one: %v", err)
	}
	if err := ins("o4", "valid"); err != nil {
		t.Fatalf("finished orders are not limited: %v", err)
	}
}

func TestAlertsOpenOnceAndUpdateInPlace(t *testing.T) {
	t.Parallel()
	db := open(t)
	ctx := context.Background()
	now := clock.Real().Now()
	opened, err := RaiseAlert(ctx, db.SQL(), "deployment", "d1", "stale", "first", now)
	if err != nil || !opened {
		t.Fatalf("first raise: %v %v", opened, err)
	}
	opened, err = RaiseAlert(ctx, db.SQL(), "deployment", "d1", "stale", "second", now)
	if err != nil || opened {
		t.Fatalf("second raise must update in place: %v %v", opened, err)
	}
	al, _ := ListAlerts(ctx, db.SQL())
	if len(al) != 1 || al[0].Occurrences != 2 || al[0].Message != "second" {
		t.Fatalf("alerts: %+v", al)
	}
	if closed, err := CloseAlert(ctx, db.SQL(), "deployment", "d1", "stale", now); err != nil || !closed {
		t.Fatalf("closing an open alert: %v %v", closed, err)
	}
	if closed, _ := CloseAlert(ctx, db.SQL(), "deployment", "d1", "stale", now); closed {
		t.Fatal("closing a closed alert reports a change")
	}
	opened, _ = RaiseAlert(ctx, db.SQL(), "deployment", "d1", "stale", "again", now)
	if !opened {
		t.Fatal("a closed alert re-opens")
	}
}

func TestBootstrapTokenIsSingleUse(t *testing.T) {
	t.Parallel()
	db := open(t)
	ctx := context.Background()
	now := clock.Real().Now()
	if err := SetBootstrap(ctx, db.SQL(), "hash", now.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if ok, _ := UseBootstrap(ctx, db.SQL(), now); !ok {
		t.Fatal("first use must succeed")
	}
	if ok, _ := UseBootstrap(ctx, db.SQL(), now); ok {
		t.Fatal("second use must fail")
	}
	// a used token cannot be replaced by a new one
	_ = SetBootstrap(ctx, db.SQL(), "other", now.Add(time.Hour))
	b, _ := GetBootstrap(ctx, db.SQL())
	if b.TokenHash != "hash" || !b.Used {
		t.Fatalf("used bootstrap token was overwritten: %+v", b)
	}
}

func TestNotFoundAndConflict(t *testing.T) {
	t.Parallel()
	db := open(t)
	ctx := context.Background()
	if _, err := GetCertificate(ctx, db.SQL(), "nope"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected ErrNotFound, got %v", err)
	}
	now := clock.Real().Now()
	u := User{ID: NewID("usr"), Username: "a", PasswordHash: "h", Role: "admin", Created: now}
	if err := CreateUser(ctx, db.SQL(), u); err != nil {
		t.Fatal(err)
	}
	u.ID = NewID("usr")
	if err := CreateUser(ctx, db.SQL(), u); !errors.Is(err, ErrConflict) {
		t.Fatalf("expected ErrConflict, got %v", err)
	}
}

// Migration 0016 leaves the profiles that existed without a catalogue entry and
// without an External Account Binding credential, and otherwise as they were.
func TestMigration0016LeavesExistingProfilesAlone(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	db := openReferenceAt(t, ctx, 15)
	t.Cleanup(func() { _ = db.Close() })
	if _, err := db.SQL().ExecContext(ctx, `INSERT INTO ca_profiles(id,name,directory_url,environment,account_url,account_key_secret_id,created_ms)
		VALUES('ca_old','old','https://ca.example.test/dir','production','https://ca.example.test/acct/1','sec_k',5)`); err != nil {
		t.Fatal(err)
	}
	if err := db.migrate(ctx); err != nil {
		t.Fatal(err)
	}
	got, err := GetCAProfile(ctx, db.SQL(), "ca_old")
	if err != nil {
		t.Fatal(err)
	}
	if got.CatalogueID != "" || got.EABKid != "" || got.EABSecretID != "" || got.AccountURL != "https://ca.example.test/acct/1" ||
		got.AccountKeySecretID != "sec_k" || got.Status != StatusOK {
		t.Errorf("after the migration: %+v", got)
	}
	// A profile with an account takes no other credential.
	set, err := SetCAEAB(ctx, db.SQL(), "ca_old", "kid", "sec_e")
	if err != nil || set {
		t.Errorf("EAB replaced on a registered profile: %v %v", set, err)
	}
}
