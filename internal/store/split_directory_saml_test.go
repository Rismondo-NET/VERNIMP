package store

import (
	"context"
	"database/sql"
	"testing"
)

func checkSAMLClass(t *testing.T, tx *sql.Tx, id string, want SplitSAMLCompatibility) {
	t.Helper()
	before := transientChanges(t, tx)
	got, err := CheckSplitSAMLCompatibility(t.Context(), tx, id, cellTestDirectory)
	var wantErr error
	if want == SplitSAMLUnknown {
		wantErr = ErrConflict
	}
	if got != want || err != wantErr || transientChanges(t, tx) != before {
		t.Fatalf("unexpected SAML class or mutation: class=%d want=%d conflict=%t", got, want, err == ErrConflict)
	}
}

func activeSAMLSource(t *testing.T) (*DB, string) {
	t.Helper()
	db, id := open(t), NewID("inst")
	platformOK(t, CreateInstance(t.Context(), db.SQL(), id, T(1)))
	migrationFixtures(t, db, splitUsersFixture)
	s := samlInventoryFixture()
	s.Active = true
	platformOK(t, PutSignInSettings(t.Context(), db.SQL(), s))
	return db, id
}

func TestCheckSplitSAMLCompatibilityModes(t *testing.T) {
	ctx := t.Context()
	source, target, id := splitPolicyPair(t)
	migrationFixtures(t, source, splitUsersFixture)
	checkSAMLClass(t, splitUsersReader(t, target), id, SplitSAMLUnknown)
	checkSAMLClass(t, splitUsersReader(t, source), id, SplitSAMLNotActive)
	s := samlInventoryFixture()
	put := func(want SplitSAMLCompatibility) {
		t.Helper()
		platformOK(t, PutSignInSettings(ctx, source.SQL(), s))
		checkSAMLClass(t, splitUsersReader(t, source), id, want)
	}
	put(SplitSAMLNotActive)
	s.Active = true
	put(SplitSAMLActiveCandidate) // legacy role policy and inert public metadata
	pinned := splitUsersReader(t, source)
	checkSAMLClass(t, pinned, id, SplitSAMLActiveCandidate)
	s.Protocol, s.ClientID = SignInProtocolOIDC, directoryOther
	put(SplitSAMLNotActive) // saved SAML fields do not select the protocol
	s.Active = false
	put(SplitSAMLNotActive)
	s.Protocol, s.Active = SignInProtocolSAML, true
	put(SplitSAMLActiveMixed)
	checkSAMLClass(t, pinned, id, SplitSAMLActiveCandidate) // caller must ensure freshness
}

var samlFixtureUser = `INSERT INTO users(id,username,password_hash,role,created_ms,idp_tenant,idp_subject)
	VALUES('external','fixture:external','','viewer',2,'` + directoryTenant + `','` + directoryOther + `');`

func TestCheckSplitSAMLCompatibilityDoesNotAdmit(t *testing.T) {
	ctx := t.Context()
	db, id := activeSAMLSource(t)
	s := samlInventoryFixture()
	s.Active, s.LocalSignIn = true, LocalSignInAll
	s.Roles = &EntraRoles{GroupMapping: true, Groups: []GroupRole{{Group: directoryGroup, DisplayName: "Fixture", Role: "viewer"}}}
	platformOK(t, PutSignInSettings(ctx, db.SQL(), s))
	migrationFixtures(t, db, samlFixtureUser+`UPDATE users SET disabled=1 WHERE id='external';
		INSERT INTO teams(id,name) VALUES('t','Fixture');
		INSERT INTO team_member_sources VALUES('t','entra','`+directoryGroup+`','read');
		INSERT INTO verified_team_groups VALUES('external','entra','`+directoryGroup+`');`)
	tx := splitUsersReader(t, db)
	checkSAMLClass(t, tx, id, SplitSAMLActiveCandidate)
	if CheckSplitUsers(ctx, tx) != ErrConflict {
		t.Fatal("settings candidate must not admit external accounts to local staging")
	}
}

func TestCheckSplitSAMLCompatibilityMixed(t *testing.T) {
	for name, setup := range map[string]string{
		"client":                `UPDATE sign_in_settings SET client_id='fixture'`,
		"current-cert":          `UPDATE sign_in_settings SET certificate_pem='inert'`,
		"pending-cert":          `UPDATE sign_in_settings SET pending_certificate_pem='inert'`,
		"current-ref":           `UPDATE sign_in_settings SET secret_id='fixture'`,
		"pending-ref":           `UPDATE sign_in_settings SET pending_secret_id='fixture'`,
		"dormant-ldap":          clearLDAPFixture,
		"active-ldap":           clearLDAPFixture + `; UPDATE ldap_sign_in SET active=1,bind_secret_id='fixture'`,
		"ldap-user":             samlFixtureUser + `UPDATE users SET idp_tenant='ldap' WHERE id='external'`,
		"ldap-team":             `INSERT INTO teams(id,name) VALUES('t','Fixture'); INSERT INTO team_member_sources VALUES('t','ldap','cn=fixture','read')`,
		"other-issuer-disabled": samlFixtureUser + `UPDATE users SET disabled=1,idp_tenant='` + directoryGroup + `' WHERE id='external'`,
		"mixed-and-incomplete":  clearLDAPFixture + `; UPDATE sign_in_settings SET saml_entity_id=''`,
	} {
		t.Run(name, func(t *testing.T) {
			db, id := activeSAMLSource(t)
			migrationFixtures(t, db, setup)
			checkSAMLClass(t, splitUsersReader(t, db), id, SplitSAMLActiveMixed)
		})
	}
}

func TestCheckSplitSAMLCompatibilityBlocked(t *testing.T) {
	for name, setup := range map[string]string{
		"tenant":             `UPDATE sign_in_settings SET tenant_id=''`,
		"entity":             `UPDATE sign_in_settings SET saml_entity_id=' '`,
		"certificate":        `UPDATE sign_in_settings SET saml_signing_certificate=char(9,10)`,
		"no-local-admin":     `UPDATE users SET disabled=1 WHERE role='admin'`,
		"test-marker":        `UPDATE sign_in_settings SET tested_secret_id='saml:'||lower(hex(zeroblob(32)))`,
		"test-other":         `UPDATE sign_in_settings SET tested_secret_id='fixture'`,
		"test-time-only":     `UPDATE sign_in_settings SET tested_ms=1`,
		"test-subject-only":  `UPDATE sign_in_settings SET tested_subject='` + directoryOther + `'`,
		"test-redirect-only": `UPDATE sign_in_settings SET tested_redirect_uri='https://fixture.invalid/'`,
		"flow":               splitAccessFlow,
		"flow-marker":        splitAccessFlow + `UPDATE sign_in_flows SET credential_id='saml:'||lower(hex(zeroblob(32)))`,
		"flow-other":         splitAccessFlow + `UPDATE sign_in_flows SET credential_id='fixture'`,
		"unmapped-cache":     samlFixtureUser + `INSERT INTO verified_team_groups VALUES('external','entra','` + directoryGroup + `')`,
	} {
		t.Run(name, func(t *testing.T) {
			db, id := activeSAMLSource(t)
			migrationFixtures(t, db, setup)
			checkSAMLClass(t, splitUsersReader(t, db), id, SplitSAMLActiveBlocked)
		})
	}
}

func TestCheckSplitSAMLCompatibilityDrift(t *testing.T) {
	for name, setup := range map[string]string{
		"label-blob":      `UPDATE sign_in_settings SET login_label=zeroblob(0)`,
		"label-nul":       `UPDATE sign_in_settings SET login_label='fixture'||char(0)`,
		"updated-type":    `UPDATE sign_in_settings SET updated_ms=1.5`,
		"updated-zero":    `UPDATE sign_in_settings SET updated_ms=0`,
		"roles":           `UPDATE sign_in_settings SET role_sources='{}'`,
		"settings-layout": `ALTER TABLE sign_in_settings ADD COLUMN extra TEXT`,
		"mixed-invalid":   clearLDAPFixture + `; UPDATE sign_in_settings SET saml_entity_id=char(0)`,
	} {
		t.Run(name, func(t *testing.T) {
			db, id := activeSAMLSource(t)
			migrationFixtures(t, db, setup)
			checkSAMLClass(t, splitUsersReader(t, db), id, SplitSAMLUnknown)
		})
	}
}

func TestCheckSplitSAMLCompatibilityReader(t *testing.T) {
	ctx := t.Context()
	db, id := activeSAMLSource(t)
	tx := splitUsersReader(t, db)
	checkSAMLClass(t, tx, id, SplitSAMLActiveCandidate)
	checkSAMLClass(t, tx, NewID("inst"), SplitSAMLUnknown)
	refuse := func(c context.Context, q *sql.Tx, source string) {
		t.Helper()
		if got, err := CheckSplitSAMLCompatibility(c, q, id, source); got != SplitSAMLUnknown || err != ErrConflict {
			t.Fatal("expected neutral refusal")
		}
	}
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	refuse(canceled, tx, cellTestDirectory)
	refuse(nil, tx, cellTestDirectory)
	refuse(ctx, nil, cellTestDirectory)
	refuse(ctx, tx, "local")
	platformOK(t, tx.Rollback())
	refuse(ctx, tx, cellTestDirectory)
	for _, pragma := range []string{"query_only=OFF", "read_uncommitted=ON", "defer_foreign_keys=ON", "ignore_check_constraints=ON"} {
		t.Run(pragma, func(t *testing.T) {
			reader := splitUsersReader(t, db)
			_, err := reader.ExecContext(ctx, `PRAGMA `+pragma)
			platformOK(t, err)
			checkSAMLClass(t, reader, id, SplitSAMLUnknown)
		})
	}
	writer := inventoryTx(t, db.SQL())
	_, err := writer.ExecContext(ctx, `UPDATE sign_in_settings SET version=version+1; PRAGMA query_only=ON`)
	platformOK(t, err)
	checkSAMLClass(t, writer, id, SplitSAMLUnknown)
	platformOK(t, writer.Rollback())
	checkSAMLClass(t, splitUsersReader(t, db), id, SplitSAMLActiveCandidate)
}
