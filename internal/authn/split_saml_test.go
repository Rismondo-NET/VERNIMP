package authn

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/authn/entraid"
	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/samldouble"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

const (
	splitFirst   = "tenant_000000000000000000000001"
	splitSecond  = "tenant_000000000000000000000003"
	splitMissing = "tenant_000000000000000000000002"
)

// This is an authn fixture, not the offline migration: application preflight
// deliberately blocks installations with directory settings or accounts.
type splitSAMLFixture struct {
	service    *Service
	clk        *clock.Fake
	idp        *samldouble.IdP
	root       store.User
	local      vault.Secret
	platformID string
}

func prepareSplitSAML(t *testing.T) splitSAMLFixture {
	t.Helper()
	f := prepareSplitSAMLBase(t)
	f.platformID = store.NewID("inst")
	accessOK(t, store.CreateInstance(t.Context(), f.service.DB.SQL(), f.platformID, f.clk.Now()))
	return f
}

func prepareSplitSAMLBase(t *testing.T) splitSAMLFixture {
	t.Helper()
	ctx := t.Context()
	s, clk := newService(t)
	root, local := orderInstallAccount(t, s, authz.Admin)
	idp := samldouble.New(t, accessDirectory, clk.Now())
	cfg := accessConfig(s, store.SignInProtocolSAML)
	cfg.SAMLEntityID = "https://console.example.test"
	cfg.SAMLSigningCertificate = idp.CertificatePEM()
	accessOK(t, store.PutSignInSettings(ctx, s.DB.SQL(), cfg))
	preparing(t, s)
	accessOK(t, s.PrepareMigrationAccess(ctx, splitFirst, "First", root.ID))
	version, err := store.SchemaVersion(ctx, s.DB.SQL())
	accessOK(t, err)
	accessOK(t, store.CreateTenant(ctx, s.DB.SQL(), store.Tenant{ID: splitSecond, Name: "Second", Created: clk.Now(), SchemaVersion: version}))
	return splitSAMLFixture{service: s, clk: clk, idp: idp, root: root, local: local}
}

func (f *splitSAMLFixture) activate(t *testing.T) splitCell {
	t.Helper()
	first, second := f.activateCells(t)
	return f.bindReadyCells(first, second)
}

func (f splitSAMLFixture) bindReadyCells(first, second splitCell) splitCell {
	ready := func() bool { return true }
	f.service.Audit.BindTenantJournals(map[string]audit.TenantJournal{
		splitFirst:  {Writer: first.Audit, Generation: 1, Default: true, Ready: ready},
		splitSecond: {Writer: second.Audit, Generation: 1, Ready: ready},
	})
	return second
}

// Return both fresh cells so the caller can bind its own admission policy
// without constructing and then discarding a second copy of the default cell.
func (f *splitSAMLFixture) activateCells(t *testing.T) (splitCell, splitCell) {
	t.Helper()
	return f.activatePlatform(t, f.service.DB, f.service.Audit)
}

// splitCell is a tenant of the fixture. Its role mappings are rows of the platform.
type splitCell struct {
	Platform   *Service
	Target     string
	Generation int
	DB         *store.DB
	Audit      *audit.Writer
}

func (c splitCell) AddMapping(ctx context.Context, m store.TenantRoleMapping) error {
	m.Created = c.Platform.Clock.Now()
	return store.CreateTenantRoleMapping(ctx, c.Platform.DB.SQL(), m)
}

func (c splitCell) RemoveMapping(ctx context.Context, claim store.DirectoryClaim) error {
	return store.RemoveTenantRoleMapping(ctx, c.Platform.DB.SQL(), c.Target, claim)
}

func (f *splitSAMLFixture) activatePlatform(t *testing.T, platform *store.DB, writer *audit.Writer) (splitCell, splitCell) {
	t.Helper()
	ctx := t.Context()
	accessOK(t, store.SetDatabaseRole(ctx, platform.SQL(), store.DatabaseRole{Role: "platform", Preparing: true}, store.DatabaseRole{Role: "platform"}))
	f.service = NewPlatform(platform, f.clk, writer)
	target, err := f.service.sessionProjection(ctx, platform.SQL())
	accessOK(t, err)
	if !f.service.PlatformOnly() || target != splitFirst {
		t.Fatal("expected an active platform-only service")
	}
	cell := func(id string) splitCell {
		db := newServiceDB(t)
		accessOK(t, store.SetDatabaseRole(ctx, db.SQL(), store.DatabaseRole{Role: "combined"},
			store.DatabaseRole{Role: "tenant", TenantID: id, PlatformInstanceID: f.platformID}))
		return splitCell{Platform: f.service, Target: id, Generation: 1, DB: db, Audit: audit.New(db, f.clk)}
	}
	return cell(splitFirst), cell(splitSecond)
}

// Parse the locally generated redirect without following it. Both service
// modes receive the same kind of signed answer through their own fresh flow.
func (f splitSAMLFixture) guest(t *testing.T, role string) (Arrival, error) {
	t.Helper()
	ctx := t.Context()
	fed := Federation{Service: f.service, RedirectURI: "https://console.example.test" + SignInCallbackPath}
	start, err := fed.StartSignIn(ctx)
	if err != nil {
		t.Fatal("could not start synthetic SAML sign-in")
	}
	req := samldouble.ParseRequest(t, start.URL)
	if req.ACS != fed.RedirectURI || req.Issuer != "https://console.example.test" || req.ForceAuthn || req.RelayState == "" {
		t.Fatal("unexpected SAML sign-in request")
	}
	response := f.idp.Response(t, samldouble.Login{
		RequestID: req.ID, EntityID: req.Issuer, ACS: req.ACS, IssueInstant: f.clk.Now(),
		ObjectID: accessGuest, Roles: []string{role}, Groups: []string{accessGroup},
	})
	f.clk.Advance(time.Second)
	out, err := fed.Complete(ctx, Callback{Cookie: start.Cookie, State: req.RelayState, SAMLResponse: response})
	if out.FlowID != start.FlowID || out.Purpose != PurposeSignIn {
		t.Fatal("callback did not finish the original sign-in flow")
	}
	return out, err
}

// Characterize the current boundary until there is a split directory writer.
func TestSplitSAMLPlatformCallback(t *testing.T) {
	ctx := t.Context()
	f := prepareSplitSAML(t)
	f.activate(t)
	out, err := f.guest(t, entraid.RoleViewer)
	if !errors.Is(err, ErrSession) || out.Session != nil || out.Problem != entraid.Internal {
		t.Fatal("expected the active platform to refuse the prepared-copy callback")
	}
	q := f.service.DB.SQL()
	flow, err := store.GetSignInFlow(ctx, q, out.FlowID)
	accessOK(t, err)
	if flow.State != store.FlowFailed || flow.Problem != entraid.Internal {
		t.Fatal("platform did not record the failed flow")
	}
	if _, err := store.GetUserByIdentity(ctx, q, accessDirectory, accessGuest); !errors.Is(err, store.ErrNotFound) {
		t.Fatal("unexpected guest after failed callback")
	}
	var rows int
	accessOK(t, q.QueryRowContext(ctx, `SELECT (SELECT count(*) FROM sessions) + (SELECT count(*) FROM platform_verified_groups)`).Scan(&rows))
	if rows != 0 {
		t.Fatal("failed callback left sessions or directory facts")
	}

	// Positive control: the same platform and journals support local login.
	local, err := f.service.Login(ctx, f.root.Username, f.local, "fixture")
	accessOK(t, err)
	if !local.PlatformAdmin || local.Projected || local.ActiveTenantID != splitFirst || !slices.Equal(local.TenantIDs, []string{splitFirst, splitSecond}) {
		t.Fatal("unexpected initial local platform session")
	}
	next, err := f.service.SwitchTenant(ctx, local.Token, splitFirst, splitSecond)
	accessOK(t, err)
	user, bound, err := f.service.AuthenticateSession(ctx, next.Token)
	accessOK(t, err)
	if user.ID != f.root.ID || user.Role != string(authz.Admin) || !bound.PlatformAdmin || bound.Projected || bound.ActiveTenantID != splitSecond || len(user.TeamGrants) != 0 {
		t.Fatal("local platform session was not bound to the second tenant")
	}
}

func (f splitSAMLFixture) checkGuestAccess(t *testing.T, u store.User, n int, first, second authz.Role) {
	t.Helper()
	ctx, q := t.Context(), f.service.DB.SQL()
	rows, err := store.ListPlatformVerifiedGroups(ctx, q, u.ID)
	accessOK(t, err)
	grants, err := storedAccess(ctx, q, u)
	accessOK(t, err)
	if len(rows) != n || u.Role != string(first) || grants.RoleFor(splitFirst) != first ||
		grants.RoleFor(splitSecond) != second || grants.RoleFor(store.PlatformTarget) != "" {
		t.Fatal("unexpected split guest facts, projection or authority")
	}
}

func TestSplitSAMLGuestMappings(t *testing.T) {
	ctx := t.Context()
	f := prepareSplitSAML(t)
	// Obtain actual verified facts in the supported preparation fixture. Do
	// not carry its session across the change of database role.
	out, err := f.guest(t, entraid.RoleViewer)
	if err != nil || out.Session == nil {
		t.Fatal("prepared SAML sign-in failed")
	}
	guest := out.Session.User
	if guest.IDPTenant != accessDirectory || guest.IDPSubject != accessGuest || guest.Role != string(authz.Operator) || out.Session.PlatformAdmin {
		t.Fatal("unexpected prepared guest or effective role")
	}
	accessOK(t, f.service.Logout(ctx, out.Session.Token, guest.ID))
	second := f.activate(t)
	q := f.service.DB.SQL()
	u, err := store.GetUserByIdentity(ctx, q, accessDirectory, accessGuest)
	accessOK(t, err)
	if u.ID != guest.ID {
		t.Fatal("guest identity changed")
	}
	members, err := store.LocalMemberships(ctx, q, u.ID)
	accessOK(t, err)
	if len(members) != 0 {
		t.Fatal("guest acquired a local membership")
	}
	f.checkGuestAccess(t, u, 2, authz.Operator, "")
	group := store.DirectoryClaim{Source: SourceDirectory, Kind: "group", Value: accessGroup}
	viewer := store.DirectoryClaim{Source: SourceDirectory, Kind: "app_role", Value: entraid.RoleViewer}
	add := func(claim store.DirectoryClaim, role authz.Role) {
		t.Helper()
		accessOK(t, second.AddMapping(ctx, store.TenantRoleMapping{Target: splitSecond, DirectoryClaim: claim, DisplayName: "Second role", Role: string(role)}))
	}
	add(viewer, authz.Viewer)
	add(group, authz.Admin)
	f.checkGuestAccess(t, u, 2, authz.Operator, authz.Admin)
	// Exercise only the role selector, not a platform SAML session.
	selected := u
	choice, err := enter(ctx, q, &selected, splitFirst, splitSecond, false)
	accessOK(t, err)
	if !slices.Equal(choice.TenantIDs, []string{splitFirst, splitSecond}) || choice.ActiveTenantID != splitSecond || choice.PlatformAdmin || selected.Role != string(authz.Admin) {
		t.Fatal("wrong tenant selection or platform authority")
	}
	accessOK(t, second.RemoveMapping(ctx, group))
	f.checkGuestAccess(t, u, 2, authz.Operator, authz.Viewer)
	accessOK(t, second.RemoveMapping(ctx, viewer))
	f.checkGuestAccess(t, u, 2, authz.Operator, "")
	if _, err := enter(ctx, q, &u, splitFirst, splitSecond, false); !errors.Is(err, ErrSession) {
		t.Fatal("selection still accepted the removed target")
	}
}

func TestSplitSAMLNamedAdminAndSuspension(t *testing.T) {
	ctx := t.Context()
	f := prepareSplitSAML(t)
	out, err := f.guest(t, entraid.RoleAdmin)
	if err != nil || out.Session == nil {
		t.Fatal("prepared sign-in with admin app role failed")
	}
	guest := out.Session.User
	accessOK(t, f.service.Logout(ctx, out.Session.Token, guest.ID))
	second := f.activate(t)
	q := f.service.DB.SQL()
	f.checkGuestAccess(t, guest, 2, authz.Admin, "")
	accessOK(t, second.AddMapping(ctx, store.TenantRoleMapping{
		Target: splitSecond, DisplayName: "Second readers", Role: string(authz.Viewer),
		DirectoryClaim: store.DirectoryClaim{Source: SourceDirectory, Kind: "group", Value: accessGroup},
	}))
	f.checkGuestAccess(t, guest, 2, authz.Admin, authz.Viewer)
	accessOK(t, store.ChangeTenantState(ctx, q, splitFirst, "active", "suspended", f.clk.Now()))
	selected, err := enter(ctx, q, &guest, splitFirst, "", true)
	accessOK(t, err)
	if selected.PlatformAdmin || selected.ActiveTenantID != splitSecond || !slices.Equal(selected.TenantIDs, []string{splitSecond}) || guest.Role != string(authz.Viewer) {
		t.Fatal("the default tenant's admin role followed the guest into the second tenant")
	}
	accessOK(t, store.ChangeTenantState(ctx, q, splitSecond, "active", "suspended", f.clk.Now()))
	if _, err := enter(ctx, q, &guest, splitFirst, "", true); !errors.Is(err, ErrCredentials) {
		t.Fatal("no active tenant should remain selectable")
	}
}
