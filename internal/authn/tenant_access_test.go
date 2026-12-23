package authn

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/authn/entraid"
	"github.com/Rismondo-NET/VERNIMP/internal/authn/ldap"
	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/netguard"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/ldapdouble"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/samldouble"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

const (
	accessDirectory = "00000000-0000-4000-8000-000000000011"
	accessGuest     = "00000000-0000-4000-8000-000000000012"
	accessGroup     = "00000000-0000-4000-8000-000000000013"
)

func accessOK(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}
func accessConfig(s *Service, protocol string) store.SignInSettings {
	return store.SignInSettings{TenantID: accessDirectory, Version: 1, Protocol: protocol, Active: true, Updated: s.Clock.Now(), SessionMinutes: 60, LocalSignIn: store.LocalSignInAll, Roles: &store.EntraRoles{GroupMapping: true, AppRoles: true, Groups: []store.GroupRole{{Group: accessGroup, DisplayName: "Assigned operators", Role: "operator"}}}}
}
func preparing(t *testing.T, s *Service) {
	t.Helper()
	accessOK(t, store.SetDatabaseRole(t.Context(), s.DB.SQL(), store.DatabaseRole{Role: "combined"}, store.DatabaseRole{Role: "platform", Preparing: true}))
}
func prepareAccess(t *testing.T, s *Service) {
	t.Helper()
	preparing(t, s)
	accessOK(t, s.PrepareTenantAccess(t.Context(), "first", "First"))
}
func fixtureChange(context.Context, *sql.Tx, string, string, bool) error { return nil }
func TestAccessPreparationAtomicAndRepeatable(t *testing.T) {
	ctx := t.Context()
	s, _ := newService(t)
	q := s.DB.SQL()
	admin, _ := orderInstallAccount(t, s, authz.Admin)
	cfg := accessConfig(s, store.SignInProtocolOIDC)
	for i := 1; i < 32; i++ {
		cfg.Roles.Groups = append(cfg.Roles.Groups, store.GroupRole{Group: fmt.Sprintf("00000000-0000-4000-8001-%012d", i), DisplayName: "Readers", Role: "viewer"})
	}
	accessOK(t, store.PutSignInSettings(ctx, q, cfg))
	if !errors.Is(s.PrepareTenantAccess(ctx, "first", "First"), store.ErrConflict) {
		t.Fatal("prepared a live combined file")
	}
	preparing(t, s)
	assertEmpty := func() {
		t.Helper()
		for _, table := range []string{"tenants", "tenant_members", "tenant_role_mappings"} {
			var n int
			accessOK(t, q.QueryRowContext(ctx, "SELECT count(*) FROM "+table).Scan(&n))
			if n != 0 {
				t.Fatalf("partial conversion of %s", table)
			}
		}
	}
	if !errors.Is(s.PrepareTenantAccess(ctx, "first", "First"), store.ErrConflict) {
		t.Fatal("truncated excess grants")
	}
	assertEmpty()
	cfg.Roles.Groups = cfg.Roles.Groups[:1]
	accessOK(t, store.PutSignInSettings(ctx, q, cfg))
	_, err := q.ExecContext(ctx, `CREATE TRIGGER interrupt_conversion BEFORE INSERT ON tenant_role_mappings WHEN NEW.kind='group' BEGIN SELECT RAISE(ABORT,'fixture interrupted'); END`)
	accessOK(t, err)
	if err := s.PrepareTenantAccess(ctx, "first", "First"); err == nil || !strings.Contains(err.Error(), "fixture interrupted") {
		t.Fatalf("expected interruption: %v", err)
	}
	assertEmpty()
	_, err = q.ExecContext(ctx, `DROP TRIGGER interrupt_conversion`)
	accessOK(t, err)
	for range 2 {
		accessOK(t, s.PrepareTenantAccess(ctx, "first", "First"))
	}
	rows, err := store.ListTenantRoleMappings(ctx, q, "first")
	accessOK(t, err)
	if len(rows) != 4 || rows[3].DisplayName != "Assigned operators" {
		t.Fatal("missing converted labels or app roles")
	}
	root, err := store.ListTenantRoleMappings(ctx, q, store.PlatformTarget)
	accessOK(t, err)
	if len(root) != 1 || root[0].Value != entraid.RoleAdmin {
		t.Fatal("wrong platform grants")
	}
	accessOK(t, s.RemoveMapping(ctx, admin.ID, "first", rows[3].DirectoryClaim, fixtureChange))
	accessOK(t, s.PrepareTenantAccess(ctx, "first", "First"))
	rows, err = store.ListTenantRoleMappings(ctx, q, "first")
	accessOK(t, err)
	if len(rows) != 3 {
		t.Fatal("retry resurrected grant")
	}
	if !errors.Is(s.PrepareTenantAccess(ctx, "other", "Other"), store.ErrConflict) {
		t.Fatal("changed default identity")
	}
	f := Federation{Service: s}
	if !errors.Is(f.Configure(ctx, admin.ID, "", "", "", 0, nil, EntraOptions{}), store.ErrConflict) {
		t.Fatal("legacy save after conversion")
	}
}

func TestAccessRestrictionTransition(t *testing.T) {
	ctx := t.Context()
	s, clk := newService(t)
	q := s.DB.SQL()
	root, password := orderInstallAccount(t, s, authz.Admin)
	cfg := accessConfig(s, store.SignInProtocolOIDC)
	cfg.Roles.GroupMapping = false // saved for later, not an active grant
	accessOK(t, store.PutSignInSettings(ctx, q, cfg))
	accessOK(t, store.SetUserDisabled(ctx, q, root.ID, true))
	preparing(t, s)
	if err := s.PrepareTenantAccess(ctx, "first", "First"); !errors.Is(err, ErrSignInConflict) {
		t.Fatalf("prepared without recovery: %v", err)
	}
	accessOK(t, store.SetUserDisabled(ctx, q, root.ID, false))
	accessOK(t, s.PrepareTenantAccess(ctx, "first", "First"))
	rows, err := store.ListTenantRoleMappings(ctx, q, "first")
	accessOK(t, err)
	if len(rows) != 3 {
		t.Fatal("inactive source became a grant")
	}
	tenant, err := s.CreateUser(ctx, root.ID, "tenant-only", password, authz.Admin)
	accessOK(t, err)
	f := Federation{Service: s}
	if err := f.Deactivate(ctx, tenant.ID); !errors.Is(err, authz.ErrRole) {
		t.Fatalf("tenant admin changed provider: %v", err)
	}
	for _, u := range []store.User{root, tenant} {
		_, err := s.Login(ctx, u.Username, password, "fixture")
		accessOK(t, err)
		accessOK(t, store.CreateMCPToken(ctx, q, store.MCPToken{ID: store.NewID("mcp"), Name: "fixture", UserID: u.ID, CreatedBy: u.ID, Created: clk.Now()}, sha256.Sum256([]byte(store.NewID("fixture")))))
	}
	cfg.LocalSignIn = store.LocalSignInBreakGlass
	accessOK(t, s.DB.Tx(ctx, func(tx *sql.Tx) error {
		if err := store.PutSignInSettings(ctx, tx, cfg); err != nil {
			return err
		}
		return f.restrict(ctx, tx, cfg)
	}))
	for _, u := range []store.User{root, tenant} {
		var sessions, tokens int
		accessOK(t, q.QueryRowContext(ctx, `SELECT (SELECT count(*) FROM sessions WHERE user_id=?), (SELECT count(*) FROM mcp_tokens WHERE user_id=? AND revoked_ms IS NULL)`, u.ID, u.ID).Scan(&sessions, &tokens))
		want := 0
		if u.ID == root.ID {
			want = 1
		}
		if sessions != want || tokens != want {
			t.Fatal("restriction did not retain only recovery credentials")
		}
	}
}

func TestAccessLocalRecovery(t *testing.T) {
	ctx := t.Context()
	s, _ := newService(t)
	q := s.DB.SQL()
	root, password := orderInstallAccount(t, s, authz.Admin)
	cfg := accessConfig(s, store.SignInProtocolOIDC)
	cfg.LocalSignIn = store.LocalSignInBreakGlass
	accessOK(t, store.PutSignInSettings(ctx, q, cfg))
	prepareAccess(t, s)
	tenant, err := s.CreateUser(ctx, root.ID, "tenant-admin", password, authz.Admin)
	accessOK(t, err)
	if _, err := s.Login(ctx, tenant.Username, password, "fixture"); !errors.Is(err, ErrBreakGlassOnly) {
		t.Fatalf("tenant admin passed break glass: %v", err)
	}
	if err := CheckMCPAccount(ctx, q, store.MCPIdentity{User: tenant}, 1, s.Clock.Now()); !errors.Is(err, ErrSession) {
		t.Fatalf("MCP policy: %v", err)
	}
	rootSession, err := s.Login(ctx, root.Username, password, "fixture")
	accessOK(t, err)
	if err := s.RemoveMember(ctx, tenant.ID, "first", root.ID, fixtureChange); !errors.Is(err, authz.ErrRole) {
		t.Fatalf("tenant admin managed grants: %v", err)
	}
	if err := s.RemoveMember(ctx, root.ID, store.PlatformTarget, root.ID, fixtureChange); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("removed last platform admin: %v", err)
	}
	if _, err := s.SetDisabled(ctx, tenant.ID, root.ID, true, nil); !errors.Is(err, ErrLastAdmin) {
		t.Fatalf("disabled last platform admin: %v", err)
	}
	for _, action := range []string{ChangeRole, RetireAccount, ResetPassword} {
		if _, err := s.ChangeLocal(ctx, tenant, "", action, root.ID, "viewer", vault.Secret{}, nil); !errors.Is(err, ErrLastAdmin) {
			t.Fatalf("%s last platform admin: %v", action, err)
		}
	}
	accessOK(t, store.CreateTenantMember(ctx, q, store.TenantMember{UserID: tenant.ID, Target: store.PlatformTarget, Role: "admin", Created: s.Clock.Now()}))
	_, err = s.SetDisabled(ctx, root.ID, tenant.ID, true, nil)
	accessOK(t, err)
	if !errors.Is(s.CheckSetDisabled(ctx, root.ID, true), ErrLastAdmin) {
		t.Fatal("disabled root counted as fallback")
	}
	_, err = s.SetDisabled(ctx, root.ID, tenant.ID, false, nil)
	accessOK(t, err)
	accessOK(t, s.RemoveMember(ctx, root.ID, store.PlatformTarget, tenant.ID, fixtureChange))
	if _, err := s.Login(ctx, tenant.Username, password, "fixture"); !errors.Is(err, ErrBreakGlassOnly) {
		t.Fatal("tenant role restored platform sign-in")
	}
	// A second enabled, projected administrator may be demoted and retired.
	accessOK(t, store.CreateTenantMember(ctx, q, store.TenantMember{UserID: tenant.ID, Target: store.PlatformTarget, Role: "admin", Created: s.Clock.Now()}))
	approve := func(*sql.Tx, bool) error { return nil }
	_, err = s.ChangeLocal(ctx, root, rootSession.Token, ChangeRole, tenant.ID, "viewer", vault.Secret{}, approve)
	accessOK(t, err)
	members, err := store.LocalMemberships(ctx, q, tenant.ID)
	accessOK(t, err)
	if len(members) != 1 || members[0].Target != "first" || members[0].Role != "viewer" {
		t.Fatal("stale grants after demotion")
	}
	_, err = s.ChangeLocal(ctx, root, rootSession.Token, RetireAccount, tenant.ID, "", vault.Secret{}, approve)
	accessOK(t, err)
	members, err = store.LocalMemberships(ctx, q, tenant.ID)
	accessOK(t, err)
	if len(members) != 0 {
		t.Fatal("retired member retained assignments")
	}
}

func addSecond(t *testing.T, s *Service, c store.DirectoryClaim) {
	t.Helper()
	ctx := t.Context()
	q := s.DB.SQL()
	now := s.Clock.Now()
	accessOK(t, store.CreateTenant(ctx, q, store.Tenant{ID: "second", Name: "Second", Created: now, SchemaVersion: 98}))
	accessOK(t, store.CreateTenantRoleMapping(ctx, q, store.TenantRoleMapping{Target: "second", DirectoryClaim: c, DisplayName: "Second only", Role: "admin", Created: now}))
}
func checkAccess(t *testing.T, s *Service, u store.User, n int, first, second authz.Role) {
	t.Helper()
	ctx := t.Context()
	q := s.DB.SQL()
	rows, err := store.ListPlatformVerifiedGroups(ctx, q, u.ID)
	accessOK(t, err)
	a, err := storedAccess(ctx, q, u)
	accessOK(t, err)
	if len(rows) != n || u.Role != string(first) || a.RoleFor("first") != first || a.RoleFor("second") != second || a.RoleFor(store.PlatformTarget) != "" {
		t.Fatalf("bad projection or snapshot: %d facts, roles %v", len(rows), a)
	}
}
func TestOIDCTargetsAndFacts(t *testing.T) {
	ctx := t.Context()
	s, _ := newService(t)
	q := s.DB.SQL()
	f := Federation{Service: s}
	root, _ := orderInstallAccount(t, s, authz.Admin)
	cfg := accessConfig(s, store.SignInProtocolOIDC)
	accessOK(t, store.PutSignInSettings(ctx, q, cfg))
	who := entraid.Identity{Tenant: accessDirectory, Subject: accessGuest, Groups: []string{strings.ToUpper(accessGroup), accessGroup}, Roles: []string{entraid.RoleViewer}}
	flow := store.SignInFlow{ConfigVersion: 1}
	var out Arrival
	accessOK(t, f.signIn(ctx, flow, who, authz.Operator, true, "fixture", &out))
	uid := out.Session.User.ID
	who.GroupsOverage = true
	cfg.Roles.GroupMapping = false
	accessOK(t, store.PutSignInSettings(ctx, q, cfg))
	legacy, err := entraid.ResolveRole(who, *cfg.Roles)
	accessOK(t, err)
	accessOK(t, f.signIn(ctx, flow, who, legacy.Role, true, "fixture", &out))
	if out.Session.User.Role != "viewer" {
		t.Fatal("combined app-only result changed")
	}
	rows, err := store.ListPlatformVerifiedGroups(ctx, q, uid)
	accessOK(t, err)
	if len(rows) != 1 || rows[0].Kind != "app_role" {
		t.Fatal("partial group list cached")
	}
	cfg.Roles.GroupMapping = true
	accessOK(t, store.PutSignInSettings(ctx, q, cfg))
	prepareAccess(t, s)
	claim := store.DirectoryClaim{Source: SourceDirectory, Kind: "group", Value: accessGroup}
	addSecond(t, s, claim)
	for _, bad := range []entraid.Identity{who, {Tenant: accessDirectory, Subject: accessGuest, Roles: who.Roles}, {Tenant: accessDirectory, Subject: accessGuest, Groups: make([]string, 201)}} {
		if err := f.signIn(ctx, flow, bad, authz.Admin, true, "fixture", &Arrival{}); !errors.Is(err, ErrIncompleteGroups) || !strings.Contains(err.Error(), "Groups assigned to the application") {
			t.Fatalf("OIDC omission: %v", err)
		}
	}
	who.GroupsOverage = false
	accessOK(t, f.signIn(ctx, flow, who, authz.Admin, true, "fixture", &out))
	u := out.Session.User
	if u.ID != uid || u.IDPTenant != who.Tenant || u.IDPSubject != who.Subject {
		t.Fatal("guest identity changed")
	}
	checkAccess(t, s, u, 2, authz.Operator, authz.Admin)
	accessOK(t, s.RemoveMapping(ctx, root.ID, "first", claim, fixtureChange))
	u, err = store.GetUser(ctx, q, uid)
	accessOK(t, err)
	checkAccess(t, s, u, 2, authz.Viewer, authz.Admin)
	accessOK(t, f.signIn(ctx, flow, who, authz.Operator, true, "fixture", &out))
	checkAccess(t, s, out.Session.User, 2, authz.Viewer, authz.Admin)
	who.Groups = []string{}
	accessOK(t, f.signIn(ctx, flow, who, authz.Operator, true, "fixture", &out))
	checkAccess(t, s, out.Session.User, 1, authz.Viewer, "")
	who.Roles = []string{entraid.RoleAdmin}
	accessOK(t, f.signIn(ctx, flow, who, authz.Viewer, true, "fixture", &out))
	a, err := storedAccess(ctx, q, out.Session.User)
	accessOK(t, err)
	if a.RoleFor(store.PlatformTarget) != authz.Admin || a.RoleFor("second") != authz.Admin || a.RoleFor("") != "" {
		t.Fatal("explicit platform grant not applied")
	}
}

func TestSAMLTargetsAndFacts(t *testing.T) {
	ctx := t.Context()
	s, clk := newService(t)
	orderInstallAccount(t, s, authz.Admin)
	f := Federation{Service: s, RedirectURI: "https://console.example.test/api/v1/auth/saml/acs"}
	idp := samldouble.New(t, accessDirectory, clk.Now())
	cfg := accessConfig(s, store.SignInProtocolSAML)
	cfg.SAMLEntityID = "https://console.example.test"
	cfg.SAMLSigningCertificate = idp.CertificatePEM()
	accessOK(t, store.PutSignInSettings(ctx, s.DB.SQL(), cfg))
	prepareAccess(t, s)
	addSecond(t, s, store.DirectoryClaim{Source: SourceDirectory, Kind: "group", Value: accessGroup})
	signIn := func(groups []string, link bool) (Arrival, error) {
		cookie := store.NewID("fixture")
		credential, _ := activeCredential(cfg)
		state := store.NewID("fixture")
		flow := store.SignInFlow{ID: store.NewID("flow"), State: store.FlowPending, StateHash: digest(state), BindingHash: digest(cookie), Purpose: PurposeSignIn, ConfigVersion: cfg.Version, CredentialID: credential, Created: clk.Now(), Expires: clk.Now().Add(time.Minute)}
		accessOK(t, store.CreateSignInFlow(ctx, s.DB.SQL(), flow))
		l := samldouble.Login{RequestID: "_" + derive(cookie, "saml"), EntityID: cfg.SAMLEntityID, ACS: f.RedirectURI, ObjectID: accessGuest, Roles: []string{entraid.RoleViewer}, Groups: groups, GroupsOverage: link, IssueInstant: clk.Now(), AuthnInstant: clk.Now()}
		clk.Advance(time.Second)
		return f.Complete(ctx, Callback{State: state, Cookie: cookie, SAMLResponse: idp.Response(t, l)})
	}
	out, err := signIn([]string{accessGroup}, false)
	accessOK(t, err)
	u := out.Session.User
	if u.IDPTenant != accessDirectory || u.IDPSubject != accessGuest {
		t.Fatal("wrong SAML guest identity")
	}
	if out.Session.ActiveTenantID != "first" || len(out.Session.TenantIDs) != 2 {
		t.Fatal("SAML session missing its tenant selection")
	}
	checkAccess(t, s, u, 2, authz.Operator, authz.Admin)
	for _, link := range []bool{true, false} {
		out, err = signIn(nil, link)
		want := entraid.GroupsMissing
		if link {
			want = entraid.GroupOverage
		}
		if err != nil || out.Problem != want || !strings.Contains(out.RefusalMessage, "Groups assigned to the application") || out.Session != nil {
			t.Fatalf("SAML omission: %v", err)
		}
	}
	checkAccess(t, s, u, 2, authz.Operator, authz.Admin)
	out, err = signIn([]string{"00000000-0000-4000-8000-000000000014"}, false)
	accessOK(t, err)
	checkAccess(t, s, out.Session.User, 2, authz.Viewer, "")
}

func TestLDAPTargetsAndFacts(t *testing.T) {
	ctx := t.Context()
	s, clk := newService(t)
	root, _ := orderInstallAccount(t, s, authz.Admin)
	q := s.DB.SQL()
	server := ldapdouble.Start(t, clk, ldapdouble.Options{})
	f := Federation{Service: s, LDAP: ldap.Client{Clock: clk, Guard: netguard.Guard{Resolver: ldapdouble.Resolver{}, LoopbackForTests: true}}}
	cfg, err := (ldap.Config{Servers: []string{server.Address}, CAPEM: server.CAPEM, BaseDN: ldapdouble.BaseDN, UPNSuffix: "example.test", Mode: ldap.ADUPN, Transport: ldap.LDAPS, Groups: []store.GroupRole{{Group: ldapdouble.GroupDN, DisplayName: "Operators", Role: "operator"}, {Group: ldapdouble.LowerGroupDN, DisplayName: "Readers", Role: "viewer"}}}).Normalize()
	accessOK(t, err)
	pw := vault.SecretString(ldapdouble.Password)
	defer pw.Zero()
	who, err := f.LDAP.Test(ctx, cfg, ldapdouble.Login, pw, vault.Secret{}, nil)
	accessOK(t, err)
	row := store.LDAPSignIn{Version: 1, SessionMinutes: 30, Active: true, Config: store.JSONString(ldapStoredConfig{Config: cfg, GroupIDs: who.GroupIDs})}
	unpinned := row
	unpinned.Config = store.JSONString(ldapStoredConfig{Config: cfg})
	accessOK(t, store.PutLDAPSignIn(ctx, q, unpinned))
	preparing(t, s)
	if err := s.PrepareTenantAccess(ctx, "first", "First"); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("missing pin: %v", err)
	}
	accessOK(t, store.PutLDAPSignIn(ctx, q, row))
	accessOK(t, s.PrepareTenantAccess(ctx, "first", "First"))
	if err := f.ConfigureLDAP(ctx, LDAPAdmin{Actor: root.ID}, nil, cfg, 30, vault.Secret{}, vault.Secret{}); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("LDAP settings replaced authority: %v", err)
	}
	claim := store.DirectoryClaim{Source: SourceLDAP, Kind: "group", Value: who.GroupIDs[ldapdouble.GroupDN]}
	addSecond(t, s, claim)
	session, err := f.LoginLDAP(ctx, ldapdouble.Login, pw, "fixture")
	accessOK(t, err)
	u := session.User
	checkAccess(t, s, u, 1, authz.Operator, authz.Admin)
	facts, err := store.ListPlatformVerifiedGroups(ctx, q, u.ID)
	accessOK(t, err)
	if facts[0].DirectoryClaim != claim || claim.Value == ldapdouble.GroupDN {
		t.Fatal("LDAP did not use pinned identity")
	}
	server.LowerMapped.Store(true)
	session, err = f.LoginLDAP(ctx, ldapdouble.Login, pw, "fixture")
	accessOK(t, err)
	checkAccess(t, s, session.User, 2, authz.Operator, authz.Admin)
	accessOK(t, s.RemoveMapping(ctx, root.ID, "first", claim, fixtureChange))
	session, err = f.LoginLDAP(ctx, ldapdouble.Login, pw, "fixture")
	accessOK(t, err)
	checkAccess(t, s, session.User, 2, authz.Viewer, authz.Admin)
	second, err := s.SwitchTenant(ctx, session.Token, "first", "second")
	accessOK(t, err)
	if second.User.Role != "admin" || second.PlatformAdmin || !second.Expires.Equal(session.Expires) {
		t.Fatal("LDAP switch changed lifetime or resolved the wrong role")
	}
	// A no-role answer for a session that a switch already replaced still
	// ends the replacement session.
	accessOK(t, f.dropLDAPAccess(ctx, row.Version, u.IDPSubject))
	if _, err := s.Authenticate(ctx, second.Token); !errors.Is(err, ErrSession) {
		t.Fatal("late LDAP no-role answer kept the replacement session")
	}
	session, err = f.LoginLDAP(ctx, ldapdouble.Login, pw, "fixture")
	accessOK(t, err)
	if session.ActiveTenantID != "second" || session.User.Role != "admin" {
		t.Fatal("LDAP sign-in after the revocation did not return to the tenant last used")
	}
	second = session
	server.Mapped.Store(false)
	session, err = f.LoginLDAP(ctx, ldapdouble.Login, pw, "fixture")
	accessOK(t, err)
	checkAccess(t, s, session.User, 1, authz.Viewer, "")
	if session.ActiveTenantID != "first" || len(session.TenantIDs) != 1 {
		t.Fatal("LDAP sign-in kept an unavailable tenant")
	}
	if _, err := s.Authenticate(ctx, second.Token); !errors.Is(err, ErrSession) {
		t.Fatal("LDAP session retained a lost group")
	}
	server.LowerMapped.Store(false)
	if _, err := f.LoginLDAP(ctx, ldapdouble.Login, pw, "fixture"); !errors.Is(err, ErrCredentials) {
		t.Fatalf("LDAP without membership: %v", err)
	}
	facts, err = store.ListPlatformVerifiedGroups(ctx, q, u.ID)
	accessOK(t, err)
	if len(facts) != 0 {
		t.Fatal("stale LDAP facts")
	}
}
