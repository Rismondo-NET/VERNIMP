package splitrecovery

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/keystore"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/idfixture"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

type directoryFixture struct {
	db *store.DB
	v  *vault.Vault
	p  Prepared
	// IDs of the synthetic accounts, by fixture name.
	users map[string]string
}

// directoryProjectionFixture stages the preparing platform Q of a console
// conversion with Microsoft Entra sign-in, as PrepareMigrationAccess leaves it:
// several local accounts (a second enabled admin, a disabled admin, a viewer and
// a retired account), two external accounts without static membership, the
// original settings with their sealed credentials and the app-role mappings
// derived from them, including the admin mapping for the platform.
func directoryProjectionFixture(t *testing.T, protocol string) directoryFixture {
	t.Helper()
	ctx, db, v := t.Context(), cellInventoryDB(t), intentVault(t, 3)
	p, box, _ := redundantTestBoxes(t, v)
	i := p.Intent
	clk := clock.NewFake(time.Unix(1700000000, 0))
	keys := keystore.Keystore{Vault: v, Clock: clk}
	projectionOK(t, keys.CheckKEK(ctx, db))
	tx := cellInventoryTx(t, db.SQL())
	projectionOK(t, store.SetDatabaseRole(ctx, tx, store.DatabaseRole{Role: "combined"}, store.DatabaseRole{Role: "platform", Preparing: true}))
	projectionOK(t, store.CreateInstance(ctx, tx, i.InstallationID, clk.Now()))
	version, err := store.LatestSchemaVersion()
	projectionOK(t, err)
	projectionOK(t, store.CreateTenant(ctx, tx, store.Tenant{ID: i.TenantID, Name: i.TenantName, Default: true, SchemaVersion: version, Created: clk.Now()}))
	projectionOK(t, store.CreateTenantKey(ctx, tx, i.TenantID, 1, box, clk.Now()))

	f := directoryFixture{db: db, v: v, users: map[string]string{}}
	flag := func(b bool) int {
		if b {
			return 1
		}
		return 0
	}
	type account struct {
		name, role                  string
		disabled, retired, platform bool
		subject                     string
	}
	for _, a := range []account{
		{name: "first", role: "admin", platform: true},
		{name: "deputy", role: "admin", platform: true},
		{name: "paused", role: "admin", disabled: true},
		{name: "reader", role: "viewer"},
		{name: "former", role: "admin", disabled: true, retired: true},
		{name: "entra", role: "viewer", subject: idfixture.UUID(503)},
		{name: "guest", role: "viewer", disabled: true, subject: idfixture.UUID(504)},
	} {
		id := store.NewID("usr")
		if a.name == "first" {
			id = i.AdminID
		}
		f.users[a.name] = id
		// A synthetic verifier in the stored argon2id shape, never a real hash.
		password, tenant, username := `'$argon2id$v=19$m=65536,t=2,p=4$'||substr(hex(randomblob(11)),1,22)||'$'||substr(hex(randomblob(22)),1,43)`, "", a.name
		if a.retired || a.subject != "" {
			password = `''`
		}
		if a.subject != "" {
			tenant, username = idfixture.UUID(501), "entra:"+idfixture.UUID(501)+":"+a.subject
		}
		_, err = tx.ExecContext(ctx, `INSERT INTO users(id,username,role,password_hash,disabled,retired,idp_tenant,idp_subject,display_name,created_ms)
			VALUES(?,?,?,`+password+`,?,?,?,?,?,1)`, id, username, a.role, flag(a.disabled), flag(a.retired), tenant, a.subject, strings.ToUpper(a.name))
		projectionOK(t, err)
		if a.retired || a.subject != "" {
			continue // No static membership: retired, or granted by mappings.
		}
		projectionOK(t, store.CreateTenantMember(ctx, tx, store.TenantMember{UserID: id, Role: a.role, Target: i.TenantID, Created: clk.Now()}))
		if a.platform {
			projectionOK(t, store.CreateTenantMember(ctx, tx, store.TenantMember{UserID: id, Role: "admin", Target: store.PlatformTarget, Created: clk.Now()}))
		}
	}
	put := func(object, purpose string) string {
		var data [32]byte
		defer clear(data[:])
		_, err := rand.Read(data[:])
		projectionOK(t, err)
		value := vault.NewSecret(data[:])
		defer value.Zero()
		id, err := keys.Put(ctx, tx, object, purpose, value)
		projectionOK(t, err)
		return id
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO internal_ca VALUES(1,'synthetic','ca',?,1,2,1)`, put("internal-ca", "internal-ca-key"))
	projectionOK(t, err)
	_, err = tx.ExecContext(ctx, `INSERT INTO console_certificate VALUES(1,'[]','synthetic',?,'1','console',1,2,1)`, put("console-certificate", "console-key"))
	projectionOK(t, err)

	settings := store.SignInSettings{Version: 7, TenantID: idfixture.UUID(501), LocalSignIn: "all",
		Active: true, SessionMinutes: 60, Protocol: protocol, Updated: clk.Now()}
	if protocol == store.SignInProtocolOIDC {
		// The active certificate credential, sealed; no rotation is pending.
		settings.ClientID = idfixture.UUID(502)
		settings.SecretID, settings.CertificatePEM = put("sign-in", "sign_in_certificate"), "synthetic active certificate"
	} else {
		settings.LoginLabel, settings.SAMLEntityID, settings.SAMLSigningCertificate = "Fixture", "urn:example:vernimp-fixture", "synthetic signing certificate"
	}
	projectionOK(t, store.PutSignInSettings(ctx, tx, settings))
	for _, m := range []struct{ value, role string }{
		{"VERNIMP.Viewer", "viewer"}, {"VERNIMP.Operator", "operator"}, {"VERNIMP.Admin", "admin"},
	} {
		mapping := store.TenantRoleMapping{DirectoryClaim: store.DirectoryClaim{Source: "entra", Kind: "app_role", Value: m.value},
			Target: i.TenantID, DisplayName: m.value, Role: m.role, Created: clk.Now()}
		projectionOK(t, store.CreateTenantRoleMapping(ctx, tx, mapping))
		if m.role == "admin" {
			mapping.Target = store.PlatformTarget
			projectionOK(t, store.CreateTenantRoleMapping(ctx, tx, mapping))
		}
	}
	log := audit.New(db, clk)
	projectionOK(t, log.AppendTx(ctx, tx, audit.Event{Actor: "system", Action: "platform.preparing", ObjectType: "instance", ObjectID: i.InstallationID}))
	projectionOK(t, log.AppendTx(ctx, tx, audit.Event{Actor: i.AdminID, Action: "access.prepared", ObjectType: "tenant", ObjectID: i.TenantID,
		Detail: map[string]any{"directoryMigration": true}}))
	projectionOK(t, tx.Commit())
	p.PlatformHead, err = log.Head(ctx)
	projectionOK(t, err)
	f.p = p
	return f
}

var directoryProtocols = []string{store.SignInProtocolOIDC, "saml"}

func TestPlatformAccessMode(t *testing.T) {
	db, err := sql.Open("sqlite", ":memory:")
	projectionOK(t, err)
	t.Cleanup(func() { _ = db.Close() })
	tx := cellInventoryTx(t, db)
	cellInventoryExec(t, tx, `CREATE TABLE main.audit_log(seq INTEGER PRIMARY KEY, detail)`)
	for detail, want := range map[string]int{
		`'{}'`: 0, `'{"directoryMigration":true}'`: 1, `'{"directoryMigration":false}'`: -1,
		`'{"directoryMigration": true}'`: -1, `' {}'`: -1, `CAST('{}' AS BLOB)`: -1, `NULL`: -1,
		`'{"directoryMigration":true,"x":1}'`: -1,
	} {
		cellInventoryExec(t, tx, `DELETE FROM main.audit_log; INSERT INTO main.audit_log VALUES(1,'{}'),(2,`+detail+`)`)
		directory, ok := platformAccessMode(t.Context(), tx)
		if got := map[bool]int{false: 0, true: 1}[directory]; !ok && want != -1 || ok && got != want {
			t.Fatalf("unexpected access mode for %s", detail)
		}
	}
	cellInventoryExec(t, tx, `DELETE FROM main.audit_log WHERE seq=2`)
	if _, ok := platformAccessMode(t.Context(), tx); ok {
		t.Fatal("accepted a missing access event")
	}
}

func TestPlatformInventoryMACDirectorySchema(t *testing.T) {
	// The directory inventory classifies every table exactly once, like Q.
	f := directoryProjectionFixture(t, store.SignInProtocolOIDC)
	tx := projectionReader(t, f.db)
	tables, empty := preparingInventoryTables(true)
	local, localEmpty := preparingInventoryTables(false)
	if len(tables)+len(empty) != len(local)+len(localEmpty) || len(tables) != len(local)+2 {
		t.Fatal("the directory inventory must only move two tables out of the empty set")
	}
	seen := map[string]bool{"sqlite_sequence": true}
	for _, table := range tables {
		if seen[table.name] {
			t.Fatalf("duplicate table %s", table.name)
		}
		seen[table.name] = true
	}
	for _, name := range empty {
		if seen[name] || name == "sign_in_settings" || name == "tenant_role_mappings" {
			t.Fatalf("misclassified table %s", name)
		}
		seen[name] = true
	}
	var count int
	projectionOK(t, tx.QueryRowContext(t.Context(), `SELECT count(*) FROM main.sqlite_schema WHERE type='table'`).Scan(&count))
	if count != len(seen) {
		t.Fatal("unclassified schema table")
	}
	// The local descriptors are unchanged, so earlier Q evidence still matches.
	for n, table := range preparingTables() {
		if table != local[n] {
			t.Fatal("changed the local-only inventory")
		}
	}
}

func TestPlatformInventoryMACDirectory(t *testing.T) {
	for _, protocol := range directoryProtocols {
		t.Run(protocol, func(t *testing.T) {
			f := directoryProjectionFixture(t, protocol)
			ctx := t.Context()
			reader := projectionReader(t, f.db)
			tag := inventoryTag(t, reader, f.v, f.p)
			if tag != inventoryTag(t, projectionReader(t, f.db), f.v, f.p) || tag == inventoryTag(t, reader, intentVault(t, 3), f.p) {
				t.Fatal("directory MAC not stable or not installation keyed")
			}
			writer := cellInventoryTx(t, f.db.SQL())
			if got := platformWriterTag(t, writer, f.v, f.p); !hmac.Equal(got[:], tag[:]) {
				t.Fatal("the unchanged directory Q reader and writer disagree")
			}
			if protocol == "saml" {
				// A SAML test marker names no credential and changes no count.
				cellInventoryExec(t, writer, `UPDATE main.sign_in_settings SET tested_secret_id='saml:'||lower(hex(randomblob(32)))`)
				if marked := platformWriterTag(t, writer, f.v, f.p); hmac.Equal(marked[:], tag[:]) {
					t.Fatal("the settings change was not observed")
				}
			}
			projectionOK(t, writer.Rollback())
			// A local stream over the same rows uses another key and requires
			// the settings, mappings and credentials to be absent.
			h := hmac.New(sha256.New, make([]byte, 32))
			if preparingInventory(ctx, reader, f.p, f.v.CurrentVersion(), false, h) {
				t.Fatal("a directory Q passed as a local-only inventory")
			}
		})
	}
}

func TestPlatformInventoryMACDirectoryRejects(t *testing.T) {
	f := directoryProjectionFixture(t, store.SignInProtocolOIDC)
	u, tenant := f.users, f.p.Intent.TenantID
	for name, statement := range map[string]string{
		"external tenant member":  `INSERT INTO main.tenant_members VALUES('` + u["entra"] + `','` + tenant + `','` + tenant + `','viewer',1)`,
		"external platform admin": `INSERT INTO main.tenant_members VALUES('` + u["entra"] + `','platform',NULL,'admin',1)`,
		"retired member":          `INSERT INTO main.tenant_members VALUES('` + u["former"] + `','` + tenant + `','` + tenant + `','admin',1)`,
		"admin left off platform": `DELETE FROM main.tenant_members WHERE user_id='` + u["deputy"] + `' AND target='platform'`,
		"disabled admin platform": `INSERT INTO main.tenant_members VALUES('` + u["paused"] + `','platform',NULL,'admin',1)`,
		"changed tenant role":     `UPDATE main.tenant_members SET role='operator' WHERE user_id='` + u["reader"] + `'`,
		"lost tenant role":        `DELETE FROM main.tenant_members WHERE user_id='` + u["paused"] + `'`,
		"verified time kept":      `UPDATE main.users SET directory_verified_ms=1 WHERE id='` + u["entra"] + `'`,
		"external password":       `UPDATE main.users SET password_hash=lower(hex(randomblob(48))) WHERE id='` + u["guest"] + `'`,
		"local with directory":    `UPDATE main.users SET idp_tenant='` + idfixture.UUID(501) + `' WHERE id='` + u["reader"] + `'`,
		"directory login":         `UPDATE main.users SET idp_login='fixture' WHERE id='` + u["entra"] + `'`,
		"platform mapping alone":  `DELETE FROM main.tenant_role_mappings WHERE target<>'platform' AND role='admin'`,
		"admin mapping alone":     `DELETE FROM main.tenant_role_mappings WHERE target='platform'`,
		"platform viewer mapping": `INSERT INTO main.tenant_role_mappings VALUES('platform',NULL,'entra','app_role','VERNIMP.Viewer','VERNIMP.Viewer','admin',1)`,
		"ldap mapping":            `INSERT INTO main.tenant_role_mappings VALUES('` + tenant + `','` + tenant + `','ldap','group','fixture','Fixture','viewer',1)`,
		"missing credential":      `DELETE FROM main.secrets WHERE id=(SELECT secret_id FROM main.sign_in_settings)`,
		"extra credential": `INSERT INTO main.secrets SELECT 'sec_fixture_extra',object_id,purpose,key_version,wrapped_dek,ciphertext,created_ms
			FROM main.secrets WHERE id=(SELECT secret_id FROM main.sign_in_settings)`,
		"foreign credential": `UPDATE main.sign_in_settings SET tested_secret_id=(SELECT id FROM main.secrets WHERE purpose='console-key')`,
		"no settings":        `DELETE FROM main.sign_in_settings`,
		"verified group":     `INSERT INTO main.platform_verified_groups VALUES('` + u["entra"] + `','entra','group','fixture',1)`,
	} {
		t.Run(name, func(t *testing.T) {
			tx := cellInventoryTx(t, f.db.SQL())
			cellInventoryExec(t, tx, statement)
			refusePlatformWriter(t, t.Context(), tx, f.v, f.p)
			projectionOK(t, tx.Rollback())
		})
	}
	// The original rows still produce a MAC after every rejected change.
	_ = inventoryTag(t, projectionReader(t, f.db), f.v, f.p)
}

func TestPlatformInventoryMACLocalRejectsSettings(t *testing.T) {
	// A local-only access event never admits sign-in settings or mappings.
	db, v, p := projectionFixture(t)
	for name, statement := range map[string]string{
		"settings": `INSERT INTO main.sign_in_settings(id,version,tenant_id,client_id,local_sign_in,updated_ms)
			VALUES(1,1,'` + idfixture.UUID(501) + `','` + idfixture.UUID(502) + `','all',1)`,
		"mapping": `INSERT INTO main.tenant_role_mappings VALUES('` + p.Intent.TenantID + `','` + p.Intent.TenantID + `','entra','app_role','VERNIMP.Viewer','VERNIMP.Viewer','viewer',1)`,
	} {
		t.Run(name, func(t *testing.T) {
			tx := cellInventoryTx(t, db.SQL())
			cellInventoryExec(t, tx, statement)
			refusePlatformWriter(t, t.Context(), tx, v, p)
			projectionOK(t, tx.Rollback())
		})
	}
}

func TestActivePlatformInventoryMACDirectory(t *testing.T) {
	f := directoryProjectionFixture(t, store.SignInProtocolOIDC)
	ctx, flip := t.Context(), testFlip(t).FlipHead
	q := inventoryTag(t, projectionReader(t, f.db), f.v, f.p)
	tx := activePlatformTx(t, f.db)
	appendActivation(t, f.db, tx, activationEvent(f.p, flip))
	want := activeTag(t, tx, f.v, f.p, flip)
	if want == q {
		t.Fatal("A reused the Q observation")
	}
	for name, statement := range map[string]string{
		"verified group": `INSERT INTO main.platform_verified_groups VALUES('` + f.users["entra"] + `','entra','app_role','VERNIMP.Viewer',1)`,
		"lost mapping":   `DELETE FROM main.tenant_role_mappings WHERE target='platform'`,
		"lost settings":  `DELETE FROM main.sign_in_settings`,
	} {
		t.Run(name, func(t *testing.T) {
			cellInventoryExec(t, tx, `SAVEPOINT fixture; `+statement)
			refuseActiveTag(t, ctx, tx, f.v, f.p, flip)
			cellInventoryExec(t, tx, `ROLLBACK TO fixture; RELEASE fixture`)
		})
	}
	if activeTag(t, tx, f.v, f.p, flip) != want {
		t.Fatal("savepoint rollback changed A")
	}
	projectionOK(t, tx.Commit())
	if got := activeTag(t, projectionReader(t, f.db), f.v, f.p, flip); !hmac.Equal(got[:], want[:]) {
		t.Fatal("writer and fresh reader disagree at directory A")
	}
}

func TestCheckMigratedCellInventoryDirectory(t *testing.T) {
	db := cellInventoryDB(t)
	cellInventoryExec(t, db.SQL(), `DELETE FROM main.agent_console_address; DELETE FROM main.platform_updates;
		INSERT INTO main.users(id,username,password_hash,role,created_ms) VALUES('a','first','','admin',1);
		INSERT INTO main.users(id,username,password_hash,role,idp_tenant,idp_subject,display_name,created_ms)
		VALUES('b','entra','','viewer','`+idfixture.UUID(501)+`','`+idfixture.UUID(503)+`','ENTRA',2)`)
	t.Run("identities", func(t *testing.T) { checkCellInventory(t, cellInventoryTx(t, db.SQL()), true) })
	for name, statement := range map[string]string{
		"verified time": `UPDATE main.users SET directory_verified_ms=1 WHERE id='b'`,
		"credential": `INSERT INTO main.secrets(id,object_id,purpose,key_version,wrapped_dek,ciphertext,created_ms)
			VALUES('sec_fixture','sign-in','sign_in_certificate',1,randomblob(60),randomblob(60),1)`,
		"renamed credential": `INSERT INTO main.secrets(id,object_id,purpose,key_version,wrapped_dek,ciphertext,created_ms)
			VALUES('sec_fixture','fixture','sign_in_certificate',1,randomblob(60),randomblob(60),1)`,
	} {
		t.Run(name, func(t *testing.T) {
			tx := cellInventoryTx(t, db.SQL())
			cellInventoryExec(t, tx, statement)
			checkCellInventory(t, tx, false)
		})
	}
}

func TestDirectoryPlanProjection(t *testing.T) {
	ctx := t.Context()
	db, v := cellInventoryDB(t), intentVault(t, 3)
	keys := keystore.Keystore{Vault: v, Clock: clock.NewFake(time.Unix(1700000000, 0))}
	projectionOK(t, keys.CheckKEK(ctx, db))
	tx := cellInventoryTx(t, db.SQL())
	put := func() string {
		var data [32]byte
		defer clear(data[:])
		_, err := rand.Read(data[:])
		projectionOK(t, err)
		value := vault.NewSecret(data[:])
		defer value.Zero()
		id, err := keys.Put(ctx, tx, "sign-in", "sign_in_certificate", value)
		projectionOK(t, err)
		return id
	}
	if _, _, err := directoryPlanProjection(ctx, tx, strings.Repeat("a", 64)); err == nil {
		t.Fatal("planned a directory conversion without settings")
	}
	projectionOK(t, store.PutSignInSettings(ctx, tx, store.SignInSettings{Version: 3, TenantID: idfixture.UUID(501), ClientID: idfixture.UUID(502),
		LocalSignIn: "all", Active: true, SessionMinutes: 60, SecretID: put(), CertificatePEM: "synthetic", Updated: time.Unix(1700000000, 0)}))
	digest := func() (string, int64) {
		t.Helper()
		d, n, err := directoryPlanProjection(ctx, tx, strings.Repeat("a", 64))
		if err != nil || len(d) != 64 {
			t.Fatal("expected a directory plan projection")
		}
		return d, n
	}
	first, n := digest()
	if again, _ := digest(); again != first || n != 1 {
		t.Fatal("directory plan not stable")
	}
	if other, _, err := directoryPlanProjection(ctx, tx, strings.Repeat("b", 64)); err != nil || other == first {
		t.Fatal("directory plan does not bind the access commitment")
	}
	for name, statement := range map[string]string{
		"settings":   `UPDATE main.sign_in_settings SET version=version+1`,
		"envelope":   `UPDATE main.secrets SET created_ms=created_ms+1 WHERE purpose='sign_in_certificate'`,
		"pending":    `UPDATE main.sign_in_settings SET pending_secret_id=secret_id`, // Same credential, still one row.
		"role rules": `UPDATE main.sign_in_settings SET role_sources='{"AppRoles":true,"Groups":[]}'`,
	} {
		t.Run(name, func(t *testing.T) {
			cellInventoryExec(t, tx, `SAVEPOINT fixture; `+statement)
			if changed, _, err := directoryPlanProjection(ctx, tx, strings.Repeat("a", 64)); err != nil || changed == first {
				t.Fatal("directory plan missed a planned input")
			}
			cellInventoryExec(t, tx, `ROLLBACK TO fixture; RELEASE fixture`)
		})
	}
	for name, statement := range map[string]string{
		"missing":    `UPDATE main.sign_in_settings SET tested_secret_id='sec_fixture_missing'`,
		"foreign":    `UPDATE main.secrets SET purpose='console-key' WHERE purpose='sign_in_certificate'`,
		"wrong text": `UPDATE main.sign_in_settings SET certificate_pem=CAST(certificate_pem AS BLOB)`,
	} {
		t.Run(name, func(t *testing.T) {
			cellInventoryExec(t, tx, `SAVEPOINT fixture; `+statement)
			if _, _, err := directoryPlanProjection(ctx, tx, strings.Repeat("a", 64)); err == nil {
				t.Fatal("directory plan accepted an unresolved or foreign credential")
			}
			cellInventoryExec(t, tx, `ROLLBACK TO fixture; RELEASE fixture`)
		})
	}
	if again, _ := digest(); again != first {
		t.Fatal("savepoint rollback changed the directory plan")
	}
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	if _, _, err := directoryPlanProjection(cancelled, tx, strings.Repeat("a", 64)); err == nil {
		t.Fatal("accepted a cancelled plan projection")
	}
}
