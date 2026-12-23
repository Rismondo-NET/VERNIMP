package store

import (
	"database/sql"
	"reflect"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/testutil/idfixture"
)

// Invented directory IDs and inert placeholders. No certificates or logins.
var (
	directoryTenant = idfixture.UUID(1)
	directoryGroup  = idfixture.UUID(2)
	directoryOther  = idfixture.UUID(3)
)

func directorySourceFixture(t *testing.T) (*DB, string) {
	t.Helper()
	source, id := open(t), NewID("inst")
	platformOK(t, CreateInstance(t.Context(), source.SQL(), id, T(1)))
	return source, id
}

func samlInventoryFixture() SignInSettings {
	return SignInSettings{Version: 4, Protocol: SignInProtocolSAML, TenantID: directoryTenant,
		SAMLEntityID: "https://fixture.invalid/example", SAMLSigningCertificate: "inert-public-placeholder",
		LocalSignIn: LocalSignInBreakGlass, SessionMinutes: DefaultSessionMinutes, Updated: T(9)}
}

func checkDirectoryInventory(t *testing.T, tx *sql.Tx, id string, want SplitDirectoryInventory, wantErr error) {
	t.Helper()
	n := transientChanges(t, tx)
	got, err := ReadSplitDirectory(t.Context(), tx, id, "entra")
	after := transientChanges(t, tx)
	if err != wantErr || got != want || n != after {
		t.Fatalf("unexpected directory categories or write: conflict=%t changed=%t", err == ErrConflict, n != after)
	}
}

func TestReadSplitDirectoryAggregateOnly(t *testing.T) {
	var check func(reflect.Type)
	check = func(typ reflect.Type) {
		for i := range typ.NumField() {
			field := typ.Field(i).Type
			if field.Kind() == reflect.Struct {
				check(field)
			} else if field != reflect.TypeOf(false) && field != reflect.TypeOf(int64(0)) && field != reflect.TypeOf(SplitDirectoryUnknown) {
				t.Fatal("directory result must contain only counts, flags and protocol mode")
			}
		}
	}
	check(reflect.TypeOf(SplitDirectoryInventory{}))
}

func TestReadSplitDirectoryModes(t *testing.T) {
	ctx := t.Context()
	source, id := directorySourceFixture(t)
	pinned := splitUsersReader(t, source)
	absent := SplitDirectoryInventory{Mode: SplitDirectoryAbsent}
	checkDirectoryInventory(t, pinned, id, absent, nil)
	s := samlInventoryFixture()
	platformOK(t, PutSignInSettings(ctx, source.SQL(), s))
	want := SplitDirectoryInventory{Mode: SplitDirectorySAMLInactive, TenantConfigured: true, BreakGlassOnly: true,
		SAMLEntityPresent: true, SAMLSigningCertPresent: true, LegacyAppRoles: true, AppRoles: true}
	checkDirectoryInventory(t, splitUsersReader(t, source), id, want, nil)
	s.Active = true
	s.Roles = &EntraRoles{AppRoles: true, Groups: []GroupRole{{Group: directoryGroup, DisplayName: "Saved", Role: "admin"}}}
	platformOK(t, PutSignInSettings(ctx, source.SQL(), s))
	want.Mode, want.LegacyAppRoles, want.GroupRoles.Admin = SplitDirectorySAMLActive, false, 1
	checkDirectoryInventory(t, splitUsersReader(t, source), id, want, nil)
	// The inactive issuer's details remain after switching protocols.
	s.Protocol, s.Active, s.ClientID = SignInProtocolOIDC, false, directoryOther
	platformOK(t, PutSignInSettings(ctx, source.SQL(), s))
	want.Mode, want.Unresolved.OIDCSettings, want.Unresolved.OIDCClient = SplitDirectoryOIDCInactive, true, true
	checkDirectoryInventory(t, splitUsersReader(t, source), id, want, nil)
	s.Active = true
	platformOK(t, PutSignInSettings(ctx, source.SQL(), s))
	want.Mode = SplitDirectoryOIDCActive
	checkDirectoryInventory(t, splitUsersReader(t, source), id, want, nil)
	s.Protocol, s.TenantID = SignInProtocolSAML, ""
	platformOK(t, PutSignInSettings(ctx, source.SQL(), s))
	want.Mode, want.TenantConfigured = SplitDirectorySAMLActive, false
	want.Unresolved.OIDCSettings, want.Unresolved.IncompleteSAML = false, true
	checkDirectoryInventory(t, splitUsersReader(t, source), id, want, nil)
	checkDirectoryInventory(t, pinned, id, absent, nil)
}

func TestReadSplitDirectoryMappings(t *testing.T) {
	ctx := t.Context()
	source, id := directorySourceFixture(t)
	s := samlInventoryFixture()
	s.Active, s.LocalSignIn = true, LocalSignInAll
	s.Roles = &EntraRoles{GroupMapping: true}
	roles := []string{"viewer", "operator", "admin", TeamOnlyRole, RequestOnlyRole}
	for i, role := range roles {
		guid := string(rune('a'+i)) + directoryGroup[1:]
		s.Roles.Groups = append(s.Roles.Groups, GroupRole{Group: guid, DisplayName: "Fixture", Role: role})
		u := User{ID: NewID("usr"), Username: "fixture:" + guid, IDPTenant: directoryTenant, IDPSubject: guid,
			Role: role, Disabled: i == 1, Created: T(4)}
		if i == 2 {
			u.IDPTenant = directoryOther
		}
		platformOK(t, CreateUser(ctx, source.SQL(), u))
	}
	platformOK(t, PutSignInSettings(ctx, source.SQL(), s))
	migrationFixtures(t, source, splitUsersFixture+`;
		INSERT INTO users(id,username,password_hash,role,created_ms,idp_tenant,idp_subject,idp_login)
		VALUES('x','fixture:ldap','','viewer',2,'ldap','fixture-subject','fixture');
		UPDATE users SET directory_verified_ms=3 WHERE idp_tenant='`+directoryTenant+`';
		INSERT INTO teams(id,name) VALUES('one','One'),('two','Two');
		INSERT INTO team_member_sources VALUES('one','local','a','manage'),('one','entra','`+directoryGroup+`','read'),
		('two','entra','`+directoryGroup+`','manage'),('two','ldap','cn=example','read');
		INSERT INTO verified_team_groups SELECT id,'entra','`+directoryGroup+`' FROM users WHERE team_only=1 AND idp_subject<>'';
		INSERT INTO verified_team_groups VALUES('x','ldap','cn=example'),('x','ldap','cn=previous');`)
	counts := SplitDirectoryRoleCounts{Admin: 1, Operator: 1, Viewer: 1, Scoped: 1, Requester: 1}
	want := SplitDirectoryInventory{Mode: SplitDirectorySAMLActive, TenantConfigured: true, SAMLEntityPresent: true, SAMLSigningCertPresent: true,
		GroupMapping: true, GroupRoles: counts, LocalUsers: 6, EnabledLocalAdmins: 1, RetiredUsers: 1,
		MatchingEntraUsers: 4, OtherEntraUsers: 1, LDAPUsers: 1, EntraRoles: counts, DisabledExternalUsers: 1, DirectoryVerifications: 4,
		LocalTeamSources: 1, EntraTeamSources: 2, LDAPTeamSources: 1, VerifiedEntraGroups: 1, VerifiedLDAPGroups: 2,
		Unresolved: SplitDirectoryUnresolved{UnmappedVerifiedGroups: 1}}
	reader := splitUsersReader(t, source)
	checkDirectoryInventory(t, reader, id, want, nil)
	if CheckSplitUsers(ctx, reader) != ErrConflict {
		t.Fatal("directory inventory must not admit external users to local staging")
	}
}

func TestReadSplitDirectoryMarkerDoesNotAdmit(t *testing.T) {
	ctx := t.Context()
	source := open(t)
	migrationFixtures(t, source, splitAuthorityCA+splitAuthorityConsole+secretPlanProbe)
	id := NewID("inst")
	_, err := source.SQL().ExecContext(ctx, `UPDATE instance SET instance_id=?`, id)
	platformOK(t, err)
	platformOK(t, PutSignInSettings(ctx, source.SQL(), samlInventoryFixture()))
	if _, err := ReadSplitSecretPlan(ctx, splitUsersReader(t, source)); err != nil {
		t.Fatal("expected supported reference baseline")
	}
	migrationFixtures(t, source, `UPDATE sign_in_settings SET tested_secret_id='saml:'||lower(hex(zeroblob(32)))`)
	reader := splitUsersReader(t, source)
	checkDirectoryInventory(t, reader, id, SplitDirectoryInventory{Mode: SplitDirectorySAMLInactive,
		TenantConfigured: true, BreakGlassOnly: true, SAMLEntityPresent: true, SAMLSigningCertPresent: true,
		LegacyAppRoles: true, AppRoles: true, Unresolved: SplitDirectoryUnresolved{SAMLTestMarkers: 1, TestRecords: 1}}, nil)
	if _, err := ReadSplitSecretPlan(ctx, reader); err != nil {
		t.Fatal("the marker of an earlier test names no credential")
	}
	migrationFixtures(t, source, `UPDATE sign_in_settings SET tested_secret_id='saml:short'`)
	if plan, err := ReadSplitSecretPlan(ctx, splitUsersReader(t, source)); err != ErrConflict || plan != nil {
		t.Fatal("inventory must not allow a populated sign-in reference")
	}
}

func TestReadSplitDirectoryUnresolved(t *testing.T) {
	source, id := directorySourceFixture(t)
	migrationFixtures(t, source, `INSERT INTO teams(id,name) VALUES('t','Fixture');
		INSERT INTO team_member_sources VALUES('t','entra','`+directoryGroup+`','read');`)
	want := SplitDirectoryInventory{Mode: SplitDirectoryAbsent, EntraTeamSources: 1, Unresolved: SplitDirectoryUnresolved{UnboundEntraTeamSources: 1}}
	checkDirectoryInventory(t, splitUsersReader(t, source), id, want, nil)
	s := samlInventoryFixture()
	s.SecretID, s.PendingSecretID, s.CertificatePEM, s.PendingCertificatePEM = "fixture-a", "fixture-b", "inert", "inert"
	s.SAMLSigningCertificate = "\r\n \t"
	platformOK(t, PutSignInSettings(t.Context(), source.SQL(), s))
	migrationFixtures(t, source, clearLDAPFixture+`; UPDATE ldap_sign_in SET active=1,bind_secret_id='fixture';
		UPDATE sign_in_settings SET tested_secret_id='saml:'||lower(hex(zeroblob(32)));
		`+splitAccessFlow+`UPDATE sign_in_flows SET credential_id='saml:'||lower(hex(zeroblob(32)));`)
	want.Mode, want.TenantConfigured, want.BreakGlassOnly, want.SAMLEntityPresent = SplitDirectorySAMLInactive, true, true, true
	want.LegacyAppRoles, want.AppRoles = true, true
	want.Unresolved = SplitDirectoryUnresolved{IncompleteSAML: true, LDAPSettings: true, LDAPActive: true, LDAPBindRefs: 1,
		OIDCCertificate: true, PendingOIDCCertificate: true, CurrentKeyRefs: 1, PendingKeyRefs: 1, TestRecords: 1, SAMLTestMarkers: 1, Flows: 1, SAMLFlowMarkers: 1}
	checkDirectoryInventory(t, splitUsersReader(t, source), id, want, nil)
	migrationFixtures(t, source, `UPDATE sign_in_settings SET tested_secret_id='saml:short'; UPDATE sign_in_flows SET credential_id='fixture';`)
	want.Unresolved.SAMLTestMarkers, want.Unresolved.SAMLFlowMarkers = 0, 0
	want.Unresolved.OtherTestRefs, want.Unresolved.OtherFlowRefs = 1, 1
	checkDirectoryInventory(t, splitUsersReader(t, source), id, want, nil)
}
