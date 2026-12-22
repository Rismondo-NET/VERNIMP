package authn

import (
	"context"
	"database/sql"
	"errors"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/authn/entraid"
	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/idfixture"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/samldouble"
)

// All identities below are synthetic. No account has a password.
var (
	convertedOperator = idfixture.UUID(31)
	convertedAdmin    = idfixture.UUID(32)
	convertedDisabled = idfixture.UUID(33)
	convertedViewer   = idfixture.UUID(34)
	convertedUnknown  = idfixture.UUID(35)
	convertedOther    = idfixture.UUID(36)
)

type convertedFixture struct {
	service *Service
	clk     *clock.Fake
	idp     *samldouble.IdP
	root    store.User
	second  store.User
	off     store.User
	users   map[string]store.User
}

func convertedUser(t *testing.T, s *Service, subject string, role authz.Role) store.User {
	t.Helper()
	u := store.User{ID: store.NewID("usr"), Username: SourceDirectory + ":" + accessDirectory + ":" + subject, Role: string(role),
		Created: s.Clock.Now(), IDPTenant: accessDirectory, IDPSubject: subject, DisplayName: "Synthetic " + string(role)}
	accessOK(t, store.CreateUser(t.Context(), s.DB.SQL(), u))
	return u
}

func convertedLocal(t *testing.T, s *Service, name string, role authz.Role) store.User {
	t.Helper()
	u := store.User{ID: store.NewID("usr"), Username: name, Role: string(role), Created: s.Clock.Now()}
	accessOK(t, store.CreateUser(t.Context(), s.DB.SQL(), u))
	return u
}

// The offline copy starts with exactly one journal row, so preparation is
// the second, as the conversion writes it.
func prepareConverted(t *testing.T, withSettings bool) convertedFixture {
	t.Helper()
	ctx := t.Context()
	s, clk := newService(t)
	q := s.DB.SQL()
	f := convertedFixture{service: s, clk: clk, users: map[string]store.User{}}
	f.root = convertedLocal(t, s, "root", authz.Admin)
	f.second = convertedLocal(t, s, "second-admin", authz.Admin)
	f.off = convertedLocal(t, s, "off-admin", authz.Admin)
	accessOK(t, store.SetUserDisabled(ctx, q, f.off.ID, true))
	convertedLocal(t, s, "reader", authz.Viewer)
	for subject, role := range map[string]authz.Role{convertedOperator: authz.Operator, convertedAdmin: authz.Admin, convertedDisabled: authz.Operator, convertedViewer: authz.Viewer} {
		f.users[subject] = convertedUser(t, s, subject, role)
	}
	accessOK(t, store.SetUserDisabled(ctx, q, f.users[convertedDisabled].ID, true))
	if withSettings {
		f.idp = samldouble.New(t, accessDirectory, clk.Now())
		cfg := accessConfig(s, store.SignInProtocolSAML)
		cfg.SAMLEntityID = "https://console.example.test"
		cfg.SAMLSigningCertificate = f.idp.CertificatePEM()
		accessOK(t, store.PutSignInSettings(ctx, q, cfg))
	}
	preparing(t, s)
	var head int64
	accessOK(t, q.QueryRowContext(ctx, `SELECT coalesce(max(seq),0) FROM audit_log`).Scan(&head))
	if head == 0 {
		accessOK(t, s.Audit.Append(ctx, audit.Event{Actor: "system", Action: "migration.copied", ObjectType: "platform", ObjectID: "platform"}))
		head = 1
	}
	if head != 1 {
		t.Fatalf("fixture journal head %d, want 1", head)
	}
	return f
}

func TestPrepareAccountMigrationGrants(t *testing.T) {
	ctx := t.Context()
	f := prepareConverted(t, true)
	s, q := f.service, f.service.DB.SQL()
	for _, actor := range []string{"", "missing", f.off.ID, f.users[convertedOperator].ID, f.users[convertedDisabled].ID} {
		if s.PrepareAccountMigration(ctx, splitFirst, "First", actor) == nil {
			t.Fatalf("accepted ineligible administrator %q", actor)
		}
	}
	accessOK(t, s.PrepareAccountMigration(ctx, splitFirst, "First", f.root.ID))
	if !errors.Is(s.PrepareAccountMigration(ctx, splitFirst, "First", f.root.ID), store.ErrConflict) {
		t.Fatal("accepted an existing projection")
	}
	platform, err := store.ListTenantMembers(ctx, q, store.PlatformTarget)
	accessOK(t, err)
	got := map[string]bool{}
	for _, m := range platform {
		got[m.UserID] = m.Role == string(authz.Admin)
	}
	if len(got) != 2 || !got[f.root.ID] || !got[f.second.ID] {
		t.Fatal("platform administrators must be exactly the enabled local administrators")
	}
	first, err := store.ListTenantMembers(ctx, q, splitFirst)
	accessOK(t, err)
	if len(first) != 4 {
		t.Fatalf("first tenant members = %d, want the four local accounts", len(first))
	}
	for _, m := range first {
		for _, u := range f.users {
			if m.UserID == u.ID {
				t.Fatal("static membership for a directory identity")
			}
		}
	}
	tenantMappings, err := store.ListTenantRoleMappings(ctx, q, splitFirst)
	accessOK(t, err)
	platformMappings, err := store.ListTenantRoleMappings(ctx, q, store.PlatformTarget)
	accessOK(t, err)
	if len(tenantMappings) != 4 || len(platformMappings) != 1 || platformMappings[0].Role != string(authz.Admin) || platformMappings[0].Value != entraid.RoleAdmin {
		t.Fatal("mappings must follow PrepareTenantAccess, with the platform administrator mapping")
	}
	var actor, detail string
	accessOK(t, q.QueryRowContext(ctx, `SELECT actor,detail FROM audit_log WHERE seq=2 AND action='access.prepared' AND object_id=?`, splitFirst).Scan(&actor, &detail))
	if actor != f.root.ID || detail != `{"directoryMigration":true}` {
		t.Fatalf("preparation row = %q %q", actor, detail)
	}
}

func TestPrepareAccountMigrationWithoutSignInSettings(t *testing.T) {
	ctx := t.Context()
	f := prepareConverted(t, false)
	q := f.service.DB.SQL()
	if f.service.PrepareAccountMigration(ctx, splitFirst, "First", f.users[convertedAdmin].ID) == nil {
		t.Fatal("accepted directory administrator without active sign-in settings")
	}
	accessOK(t, f.service.PrepareAccountMigration(ctx, splitFirst, "First", f.root.ID))
	var detail string
	accessOK(t, q.QueryRowContext(ctx, `SELECT detail FROM audit_log WHERE seq=2 AND action='access.prepared'`).Scan(&detail))
	if detail != `{}` {
		t.Fatalf("detail without sign-in settings = %q", detail)
	}
	// The old API keeps its single named platform administrator.
	g := prepareConverted(t, true)
	accessOK(t, g.service.PrepareMigrationAccess(ctx, splitFirst, "First", g.root.ID))
	members, err := store.ListTenantMembers(ctx, g.service.DB.SQL(), store.PlatformTarget)
	accessOK(t, err)
	if len(members) != 1 || members[0].UserID != g.root.ID {
		t.Fatal("PrepareMigrationAccess changed")
	}
	if _, ok := convertedTarget(ctx, g.service.DB.SQL()); ok {
		t.Fatal("a preparing copy or the old API must not mark a converted profile")
	}
}

type convertedLive struct {
	convertedFixture
	fed    Federation
	checks int
}

func (f convertedFixture) activate(t *testing.T) *convertedLive {
	t.Helper()
	ctx := t.Context()
	accessOK(t, f.service.PrepareAccountMigration(ctx, splitFirst, "First", f.root.ID))
	split := splitSAMLFixture{service: f.service, clk: f.clk, idp: f.idp, root: f.root, platformID: store.NewID("inst")}
	accessOK(t, store.CreateInstance(ctx, f.service.DB.SQL(), split.platformID, f.clk.Now()))
	first, second := split.activateCells(t)
	split.bindReadyCells(first, second)
	f.service = split.service
	live := &convertedLive{convertedFixture: f, fed: Federation{Service: f.service, RedirectURI: "https://console.example.test" + SignInCallbackPath}}
	if !live.fed.ConvertedDirectory(ctx) {
		t.Fatal("activated converted platform not recognised")
	}
	return live
}

func (l *convertedLive) plan(t *testing.T) ConvertedSignInPlan {
	return ConvertedSignInPlan{Check: func(_ context.Context, _ *sql.Tx, u store.User, a ConvertedAccess) error {
		l.checks++
		if a.DefaultTenant != splitFirst || u.Disabled || !u.External() {
			t.Error("check saw an unverified account")
		}
		return nil
	}}
}

func (l *convertedLive) callback(t *testing.T, subject string, roles, groups []string) (Callback, string) {
	t.Helper()
	start, err := l.fed.StartConvertedSignIn(t.Context())
	accessOK(t, err)
	req := samldouble.ParseRequest(t, start.URL)
	response := l.idp.Response(t, samldouble.Login{RequestID: req.ID, EntityID: req.Issuer, ACS: req.ACS, IssueInstant: l.clk.Now(),
		ObjectID: subject, Roles: roles, Groups: groups})
	l.clk.Advance(time.Second)
	return Callback{Cookie: start.Cookie, State: req.RelayState, SAMLResponse: response}, start.FlowID
}

func TestConvertedSAMLSignInKeepsRoles(t *testing.T) {
	ctx := t.Context()
	l := prepareConverted(t, true).activate(t)
	in, flowID := l.callback(t, convertedOperator, nil, []string{accessGroup})
	// Neither the ordinary callback nor a missing plan may claim this flow.
	if out, _ := l.fed.Complete(ctx, in); out.Session != nil || out.FlowID != "" {
		t.Fatal("ordinary Complete claimed a converted flow")
	}
	if _, err := l.fed.SignInConverted(ctx, in, ConvertedSignInPlan{}); !errors.Is(err, store.ErrConflict) {
		t.Fatal("signed in without the owner's checks")
	}
	out, err := l.fed.SignInConverted(ctx, in, l.plan(t))
	accessOK(t, err)
	if out.Problem != "" || out.Session == nil || out.FlowID != flowID || l.checks != 1 {
		t.Fatalf("operator sign-in = %+v", out)
	}
	if out.Session.ActiveTenantID != splitFirst || out.Session.User.Role != string(authz.Operator) || out.Session.PlatformAdmin {
		t.Fatal("operator lost the first tenant role or gained platform administration")
	}
	u, ts, err := l.service.AuthenticateSession(ctx, out.Session.Token)
	accessOK(t, err)
	if u.ID != l.users[convertedOperator].ID || u.Role != string(authz.Operator) || ts.ActiveTenantID != splitFirst {
		t.Fatal("session lookup changed the converted role")
	}
	if again, _ := l.fed.SignInConverted(ctx, in, l.plan(t)); again.Session != nil {
		t.Fatal("replayed a used flow")
	}
	accessOK(t, l.service.Logout(ctx, out.Session.Token, u.ID))
	if _, _, err := l.service.AuthenticateSession(ctx, out.Session.Token); !errors.Is(err, ErrSession) {
		t.Fatal("session survived logout")
	}

	// A grant only in another tenant must not reuse the original role.
	version, err := store.LatestSchemaVersion()
	accessOK(t, err)
	accessOK(t, store.CreateTenant(ctx, l.service.DB.SQL(), store.Tenant{ID: splitSecond, Name: "Second", Created: l.clk.Now(), SchemaVersion: version}))
	accessOK(t, store.CreateTenantRoleMapping(ctx, l.service.DB.SQL(), store.TenantRoleMapping{
		Target: splitSecond, DisplayName: "Readers", Role: "viewer", Created: l.clk.Now(),
		DirectoryClaim: store.DirectoryClaim{Source: SourceDirectory, Kind: "group", Value: convertedOther},
	}))
	in, _ = l.callback(t, convertedOperator, nil, []string{convertedOther})
	out, err = l.fed.SignInConverted(ctx, in, l.plan(t))
	accessOK(t, err)
	if out.Session == nil || out.Session.ActiveTenantID != splitSecond || out.Session.User.Role != "viewer" || out.Session.PlatformAdmin || len(out.Session.TenantIDs) != 1 {
		t.Fatal("secondary grant leaked or lost access")
	}

	in, _ = l.callback(t, convertedAdmin, []string{entraid.RoleAdmin}, []string{accessGroup})
	out, err = l.fed.SignInConverted(ctx, in, l.plan(t))
	accessOK(t, err)
	if out.Session == nil || out.Session.User.Role != string(authz.Admin) || !out.Session.PlatformAdmin || out.Session.ActiveTenantID != splitFirst {
		t.Fatalf("verified administrator = %+v", out)
	}
}

func TestConvertedSAMLSignInRefusals(t *testing.T) {
	ctx := t.Context()
	l := prepareConverted(t, true).activate(t)
	q := l.service.DB.SQL()
	users := func() int {
		var n int
		accessOK(t, q.QueryRowContext(ctx, `SELECT count(*) FROM users`).Scan(&n))
		return n
	}
	before := users()
	cases := []struct {
		name, subject string
		roles, groups []string
		problem       string
	}{
		{"missing identity", convertedUnknown, nil, []string{accessGroup}, entraid.NoRole},
		{"disabled", convertedDisabled, nil, []string{accessGroup}, entraid.AccountDisabled},
		{"projection mismatch", convertedViewer, nil, []string{accessGroup}, entraid.NoRole},
		{"unassigned", convertedOperator, nil, []string{convertedOther}, entraid.NoRole},
	}
	for _, c := range cases {
		in, _ := l.callback(t, c.subject, c.roles, c.groups)
		out, err := l.fed.SignInConverted(ctx, in, l.plan(t))
		accessOK(t, err)
		if out.Session != nil || out.Problem != c.problem {
			t.Fatalf("%s: arrival %+v", c.name, out)
		}
		if u, ok := l.users[c.subject]; ok {
			groups, err := store.ListPlatformVerifiedGroups(ctx, q, u.ID)
			accessOK(t, err)
			var sessions int
			accessOK(t, q.QueryRowContext(ctx, `SELECT count(*) FROM sessions WHERE user_id=?`, u.ID).Scan(&sessions))
			if len(groups) != 0 || sessions != 0 {
				t.Fatalf("%s: refused identity kept authority", c.name)
			}
		}
	}
	if users() != before || l.checks != 0 {
		t.Fatal("a refusal created an account or reached the owner's checks")
	}
	// A failing owner check refuses without a session or snapshot.
	in, _ := l.callback(t, convertedOperator, nil, []string{accessGroup})
	out, _ := l.fed.SignInConverted(ctx, in, ConvertedSignInPlan{Check: func(context.Context, *sql.Tx, store.User, ConvertedAccess) error { return store.ErrConflict }})
	groups, err := store.ListPlatformVerifiedGroups(ctx, q, l.users[convertedOperator].ID)
	accessOK(t, err)
	if out.Session != nil || out.Problem != entraid.Internal || len(groups) != 0 {
		t.Fatal("failed owner check still signed in")
	}
}
