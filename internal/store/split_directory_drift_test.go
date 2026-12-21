package store

import (
	"context"
	"database/sql"
	"fmt"
	"strings"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/testutil/idfixture"
)

func TestReadSplitDirectoryInputs(t *testing.T) {
	source, target, id := splitPolicyPair(t)
	ctx := t.Context()
	reader := splitUsersReader(t, source)
	zero := SplitDirectoryInventory{}
	for _, wrong := range []string{"", "inst_bad", NewID("inst")} {
		checkDirectoryInventory(t, reader, wrong, zero, ErrConflict)
	}
	checkDirectoryInventory(t, splitUsersReader(t, target), id, zero, ErrConflict)
	checkDirectoryInventory(t, inventoryTx(t, source.SQL()), id, zero, ErrConflict)
	ended := splitUsersReader(t, source)
	platformOK(t, ended.Rollback())
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	refuse := func(c context.Context, tx *sql.Tx, provider string) {
		t.Helper()
		if got, err := ReadSplitDirectory(c, tx, id, provider); err != ErrConflict || got != zero {
			t.Fatal("expected neutral refusal without partial inventory")
		}
	}
	refuse(nil, reader, "entra")
	refuse(canceled, reader, "entra")
	refuse(ctx, nil, "entra")
	refuse(ctx, ended, "entra")
	for _, invalid := range []string{"", "local", LDAPIdentityTenant, " padded", "bad\x00source"} {
		refuse(ctx, reader, invalid)
	}
	for name, setup := range map[string]string{
		"ignored":  `PRAGMA ignore_check_constraints=ON`,
		"users":    `CREATE TEMP VIEW users AS SELECT * FROM main.users`,
		"settings": `CREATE TEMP TABLE sign_in_settings(v)`,
		"other":    `CREATE TEMP TABLE unrelated(v)`,
	} {
		t.Run(name, func(t *testing.T) {
			tx := splitUsersReader(t, source)
			// Change only connection-local state on a disposable mode=ro reader.
			_, err := tx.ExecContext(ctx, `PRAGMA query_only=OFF; `+setup+`; PRAGMA query_only=ON`)
			platformOK(t, err)
			if !inactiveCheck(ctx, tx, `PRAGMA query_only`) {
				t.Fatal("fixture reader not query-only")
			}
			checkDirectoryInventory(t, tx, id, zero, ErrConflict)
		})
	}
	checkDirectoryInventory(t, reader, id, SplitDirectoryInventory{Mode: SplitDirectoryAbsent}, nil)
}

func TestReadSplitDirectoryDrift(t *testing.T) {
	for name, setup := range map[string]string{
		"platform":           `UPDATE database_role SET role='platform'`,
		"tenant":             `UPDATE database_role SET role='tenant',tenant_id='t',platform_instance_id='i'`,
		"preparing":          `UPDATE database_role SET preparing=1`,
		"link":               `UPDATE database_role SET tenant_id=''`,
		"duplicate-role":     `INSERT INTO database_role(singleton,role) VALUES(2,'combined')`,
		"missing-instance":   `DELETE FROM instance`,
		"other-instance":     `UPDATE instance SET instance_id='inst_'||lower(hex(randomblob(12)))`,
		"duplicate-instance": `INSERT INTO instance VALUES(2,'fixture',1)`,
		"platform-mapping":   `INSERT INTO tenant_role_mappings VALUES('platform',NULL,'ldap','group','g','g','admin',1)`,
		"unexpected-table":   `CREATE TABLE extra_mapping(v)`,
		"view":               `ALTER TABLE users RENAME TO original; CREATE VIEW users AS SELECT * FROM original`,
		"column":             `ALTER TABLE team_member_sources ADD COLUMN other TEXT`,
		"generated":          `ALTER TABLE sign_in_settings ADD COLUMN other AS (1)`,
		"renamed":            `ALTER TABLE verified_team_groups RENAME COLUMN principal TO other`,
		"missing":            `ALTER TABLE sign_in_flows RENAME TO other`,
		"singleton":          `UPDATE sign_in_settings SET id=2`,
		"extra":              `INSERT INTO sign_in_settings(id,version,tenant_id,client_id,local_sign_in,updated_ms) VALUES(2,1,'','','all',1)`,
		"protocol":           `UPDATE sign_in_settings SET protocol='SAML'`,
		"local":              `UPDATE sign_in_settings SET local_sign_in='unknown'`,
		"active":             `UPDATE sign_in_settings SET active=2`,
		"session":            `UPDATE sign_in_settings SET session_minutes=4`,
		"version":            `UPDATE sign_in_settings SET version=1.5`,
		"tenant-id":          `UPDATE sign_in_settings SET tenant_id=?`,
		"certificate":        `UPDATE sign_in_settings SET saml_signing_certificate=zeroblob(1)`,
		"entity-nul":         `UPDATE sign_in_settings SET saml_entity_id=char(0)`,
		"reference":          `UPDATE sign_in_settings SET pending_secret_id=zeroblob(0)`,
		"test":               `UPDATE sign_in_settings SET tested_secret_id='saml:'||lower(hex(zeroblob(32)))||char(0)`,
		"flow":               splitAccessFlow + `UPDATE sign_in_flows SET credential_id=zeroblob(0)`,
		"ldap":               clearLDAPFixture + `; UPDATE ldap_sign_in SET active=-1`,
		"bind":               clearLDAPFixture + `; UPDATE ldap_sign_in SET bind_secret_id=zeroblob(0)`,
		"role-blob":          `UPDATE sign_in_settings SET role_sources=CAST('null' AS BLOB)`,
		"role-size":          `UPDATE sign_in_settings SET role_sources=hex(zeroblob(16385))`,
	} {
		t.Run(name, func(t *testing.T) {
			source, id := directorySourceFixture(t)
			platformOK(t, PutSignInSettings(t.Context(), source.SQL(), samlInventoryFixture()))
			var args []any
			if name == "tenant-id" {
				args = []any{idfixture.UUID(0)}
			}
			migrationFixtures(t, source, `PRAGMA ignore_check_constraints=ON; `+setup+`; PRAGMA ignore_check_constraints=OFF`, args...)
			checkDirectoryInventory(t, splitUsersReader(t, source), id, SplitDirectoryInventory{}, ErrConflict)
		})
	}
}

func TestReadSplitDirectoryRelationshipDrift(t *testing.T) {
	for name, setup := range map[string]string{
		"subject": `UPDATE users SET idp_subject='invalid' WHERE id='x'`,
		"tenant":  `UPDATE users SET idp_tenant='' WHERE id='x'`,
		"duplicate": `DROP INDEX users_identity; INSERT INTO users(id,username,password_hash,role,created_ms,idp_tenant,idp_subject)
			SELECT 'y','other','','admin',1,idp_tenant,idp_subject FROM users WHERE id='x'`,
		"combined-identity":  `UPDATE users SET password_hash='inert' WHERE id='x'`,
		"login":              `UPDATE users SET idp_login='fixture' WHERE id='x'`,
		"verification":       `UPDATE users SET directory_verified_ms=1.5 WHERE id='x'`,
		"local-verification": `UPDATE users SET directory_verified_ms=1 WHERE id='f'`,
		"local-verifier":     `UPDATE users SET password_hash='' WHERE id='a'`,
		"retired":            `UPDATE users SET disabled=0 WHERE id='c'`,
		"disabled":           `UPDATE users SET disabled=-1 WHERE id='x'`,
		"unknown-role":       `UPDATE users SET role='other' WHERE id='x'`,
		"two-roles":          `UPDATE users SET team_only=1,request_only=1 WHERE id='x'`,
		"scoped-admin":       `UPDATE users SET team_only=1 WHERE id='a'`,
		"source":             `UPDATE team_member_sources SET source='other'`,
		"access":             `UPDATE team_member_sources SET access='other'`,
		"unknown-team":       `UPDATE team_member_sources SET team_id='missing'`,
		"group":              `UPDATE team_member_sources SET principal='bad'`,
		"empty-principal":    `UPDATE team_member_sources SET source='ldap',principal=''`,
		"external-local":     `INSERT INTO team_member_sources VALUES('t','local','x','read')`,
		"missing-local":      `INSERT INTO team_member_sources VALUES('t','local','none','read')`,
		"local-cache":        `UPDATE verified_team_groups SET user_id='a'`,
		"orphan-cache":       `UPDATE verified_team_groups SET user_id='missing'`,
		"other-cache":        `UPDATE verified_team_groups SET source='ldap'`,
		"cache-id":           `UPDATE verified_team_groups SET principal='` + directoryGroup + `'||char(0)`,
	} {
		t.Run(name, func(t *testing.T) {
			source, id := directorySourceFixture(t)
			platformOK(t, PutSignInSettings(t.Context(), source.SQL(), samlInventoryFixture()))
			migrationFixtures(t, source, splitUsersFixture+`;
				INSERT INTO users(id,username,password_hash,role,created_ms,idp_tenant,idp_subject)
				VALUES('x','fixture:external','','viewer',1,'`+directoryTenant+`','`+directoryOther+`');
				INSERT INTO teams(id,name) VALUES('t','Fixture');
				INSERT INTO team_member_sources VALUES('t','entra','`+directoryGroup+`','read');
				INSERT INTO verified_team_groups VALUES('x','entra','`+directoryGroup+`');`)
			before := splitUsersReader(t, source)
			if _, err := ReadSplitDirectory(t.Context(), before, id, "entra"); err != nil {
				t.Fatal("invalid baseline for relationship drift")
			}
			if got, err := ReadSplitDirectory(t.Context(), before, id, "other"); err != ErrConflict || got != (SplitDirectoryInventory{}) {
				t.Fatal("mismatched provider accepted")
			}
			// Only the disposable fixture writer can introduce orphan rows.
			migrationFixtures(t, source, `PRAGMA foreign_keys=OFF; PRAGMA ignore_check_constraints=ON; `+setup+`;
				PRAGMA ignore_check_constraints=OFF; PRAGMA foreign_keys=ON`)
			checkDirectoryInventory(t, splitUsersReader(t, source), id, SplitDirectoryInventory{}, ErrConflict)
		})
	}
}

func TestReadSplitDirectoryRoleRules(t *testing.T) {
	source, id := directorySourceFixture(t)
	s := samlInventoryFixture()
	s.Roles = &EntraRoles{AppRoles: true, GroupMapping: true}
	for i := 1; i <= 32; i++ {
		s.Roles.Groups = append(s.Roles.Groups, GroupRole{Group: fmt.Sprintf("%08x-0000-0000-0000-000000000001", i),
			DisplayName: strings.Repeat("界", 100), Role: "viewer"})
	}
	platformOK(t, PutSignInSettings(t.Context(), source.SQL(), s))
	want := SplitDirectoryInventory{Mode: SplitDirectorySAMLInactive, TenantConfigured: true, BreakGlassOnly: true,
		SAMLEntityPresent: true, SAMLSigningCertPresent: true, AppRoles: true, GroupMapping: true, GroupRoles: SplitDirectoryRoleCounts{Viewer: 32}}
	checkDirectoryInventory(t, splitUsersReader(t, source), id, want, nil)
	valid := GroupRole{Group: directoryGroup, DisplayName: "Fixture", Role: "admin"}
	s.Roles.Groups = append(s.Roles.Groups, valid)
	bad := func(guid, label, role string) string {
		return JSONString(EntraRoles{GroupMapping: true, Groups: []GroupRole{valid, {Group: guid, DisplayName: label, Role: role}}})
	}
	for name, raw := range map[string]string{
		"too-many":     JSONString(s.Roles),
		"invalid":      `{`,
		"missing":      `{"appRoles":true}`,
		"additional":   `{"appRoles":true,"groupMapping":false,"groups":[],"new":true}`,
		"repeated":     `{"appRoles":false,"appRoles":true,"groupMapping":false,"groups":[]}`,
		"alias":        `{"AppRoles":true,"groupMapping":false,"groups":[]}`,
		"noncanonical": ` null`,
		"disabled":     JSONString(EntraRoles{}),
		"empty":        JSONString(EntraRoles{GroupMapping: true}),
		"duplicate":    bad(directoryGroup, "Other", "operator"),
		"uppercase":    bad("A"+directoryOther[1:], "Other", "admin"),
		"zero":         bad(idfixture.UUID(0), "Other", "admin"),
		"short":        bad("other", "Other", "viewer"),
		"empty-label":  bad(directoryOther, "", "viewer"),
		"padded":       bad(directoryOther, " Other", "viewer"),
		"control":      bad(directoryOther, "x\ny", "viewer"),
		"length":       bad(directoryOther, strings.Repeat("界", 101), "viewer"),
		"unknown-role": bad(directoryOther, "Other", "owner"),
	} {
		t.Run(name, func(t *testing.T) {
			_, err := source.SQL().ExecContext(t.Context(), `UPDATE sign_in_settings SET role_sources=?`, raw)
			platformOK(t, err)
			checkDirectoryInventory(t, splitUsersReader(t, source), id, SplitDirectoryInventory{}, ErrConflict)
		})
	}
}
