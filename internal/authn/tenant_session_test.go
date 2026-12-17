package authn

import (
	"crypto/hmac"
	"database/sql"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/authn/entraid"
	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

func TestTenantSessionRotationAndRollback(t *testing.T) {
	ctx := t.Context()
	s, clk := newService(t)
	q := s.DB.SQL()
	root, pass := orderInstallAccount(t, s, authz.Admin)
	prepareAccess(t, s)
	accessOK(t, store.CreateTenant(ctx, q, store.Tenant{ID: "second", Name: "Second", Created: clk.Now(), SchemaVersion: 98}))
	login := func() Session {
		t.Helper()
		v, err := s.LoginWithChoices(ctx, root.Username, pass, "fixture", LoginChoices{OrderInstall: true, Renewal: true, HostAdoption: true})
		accessOK(t, err)
		return v
	}
	old, other := login(), login()
	ordinary := New(s.DB, clk, s.Audit)
	if _, err := ordinary.Authenticate(ctx, old.Token); !errors.Is(err, ErrSession) {
		t.Fatal("ordinary service accepted a prepared fixture session")
	}
	if _, err := ordinary.SwitchTenant(ctx, old.Token, "first", "second"); !errors.Is(err, ErrSession) {
		t.Fatal("ordinary service switched a prepared fixture session")
	}
	if _, err := ordinary.Login(ctx, root.Username, pass, "fixture"); !errors.Is(err, ErrSession) {
		t.Fatal("ordinary service started a tenant session without preparation")
	}
	if !old.PlatformAdmin || !old.Projected || old.ActiveTenantID != "first" || !slices.Equal(old.TenantIDs, []string{"first", "second"}) {
		t.Fatal("platform admin did not enter the first sorted active tenant")
	}
	_, err := s.RememberConfirmation(ctx, old.Token, root, "password")
	accessOK(t, err)
	before, err := store.GetSession(ctx, q, digest(old.Token))
	accessOK(t, err)
	for _, v := range []Session{old, other} {
		for _, state := range []string{store.FlowPending, store.FlowExchanging, store.FlowConfirmed, store.FlowUsed} {
			accessOK(t, store.CreateSignInFlow(ctx, q, store.SignInFlow{ID: store.NewID("flow"), StateHash: digest(store.NewID("state")), BindingHash: digest(store.NewID("binding")), Purpose: PurposeApproval, UserID: root.ID, SessionHash: digest(v.Token), Request: `{"name":"fixture"}`, State: state, Created: clk.Now(), Expires: clk.Now().Add(time.Minute)}))
		}
	}
	checkFlows := func(v Session, open int) {
		t.Helper()
		var n, used int
		accessOK(t, q.QueryRowContext(ctx, `SELECT count(*),count(*) FILTER(WHERE state='used') FROM sign_in_flows WHERE session_hash=?`, digest(v.Token)).Scan(&n, &used))
		if n != open+1 || used != 1 {
			t.Fatalf("flow counts: total %d, used %d", n, used)
		}
	}
	checkProofs := func(v Session, want bool) {
		t.Helper()
		choices, err := s.SessionConfirmations(ctx, q, v.Token, root)
		accessOK(t, err)
		proof, err := s.RecentConfirmation(ctx, q, v.Token, root)
		accessOK(t, err)
		for _, p := range []Confirmation{choices.OrderInstall, choices.Renewal, choices.HostAdoption, proof} {
			if p.At.IsZero() == want {
				t.Fatalf("confirmation state mismatch; want available=%t", want)
			}
		}
	}
	clk.Advance(10 * time.Second)
	_, err = q.ExecContext(ctx, `CREATE TRIGGER fail_switch BEFORE INSERT ON audit_log WHEN NEW.action='session.tenant_switched' BEGIN SELECT RAISE(ABORT,'fixture failure'); END`)
	accessOK(t, err)
	if v, err := s.SwitchTenant(ctx, old.Token, "first", "second"); err == nil || v.Token != "" {
		t.Fatal("failed audit returned a replacement")
	}
	checkProofs(old, true)
	checkFlows(old, 3)
	_, err = q.ExecContext(ctx, `DROP TRIGGER fail_switch`)
	accessOK(t, err)
	next, err := s.SwitchTenant(ctx, old.Token, "first", "second")
	accessOK(t, err)
	if next.ActiveTenantID != "second" || next.Projected || hmac.Equal([]byte(next.Token), []byte(old.Token)) || CheckCSRF(next.Token, old.CSRF) || !CheckCSRF(next.Token, next.CSRF) {
		t.Fatal("incorrect binding or rotation")
	}
	if _, err := s.Authenticate(ctx, old.Token); !errors.Is(err, ErrSession) {
		t.Fatal("old session still valid")
	}
	checkFlows(old, 0)
	checkFlows(other, 3)
	checkProofs(next, false)
	_, err = s.Authenticate(ctx, other.Token)
	accessOK(t, err)
	after, err := store.GetSession(ctx, q, digest(next.Token))
	accessOK(t, err)
	if !after.Created.Equal(before.Created) || !after.Expires.Equal(before.Expires) || !after.LastSeen.Equal(clk.Now()) {
		t.Fatal("rotation changed session lifetime or failed to record activity")
	}
	var n int
	accessOK(t, q.QueryRowContext(ctx, `SELECT count(*) FROM audit_log WHERE action='session.tenant_switched' AND actor=? AND object_id='second' AND json_extract(detail,'$.from')='first'`, root.ID).Scan(&n))
	if n != 1 {
		t.Fatalf("got %d committed switches", n)
	}
	accessOK(t, s.Logout(ctx, next.Token, root.ID))
	if login().ActiveTenantID != "second" {
		t.Fatal("logout lost last authorized selection")
	}
	accessOK(t, store.ChangeTenantState(ctx, q, "second", "active", "suspended", clk.Now()))
	if v := login(); v.ActiveTenantID != "first" || len(v.TenantIDs) != 1 {
		t.Fatal("suspended preference was not discarded")
	}
}

func TestTenantSessionFreshMembershipAndRevocation(t *testing.T) {
	ctx := t.Context()
	s, clk := newService(t)
	q := s.DB.SQL()
	orderInstallAccount(t, s, authz.Admin)
	u, pass := orderInstallAccount(t, s, authz.Viewer)
	prepareAccess(t, s)
	accessOK(t, store.CreateTenant(ctx, q, store.Tenant{ID: "second", Name: "Second", SchemaVersion: 98, Created: clk.Now()}))
	v, err := s.Login(ctx, u.Username, pass, "fixture")
	accessOK(t, err)
	if v.PlatformAdmin || !slices.Equal(v.TenantIDs, []string{"first"}) {
		t.Fatal("member saw another tenant")
	}
	for _, to := range []string{"", "first", "second", "missing", store.PlatformTarget} {
		if _, err := s.SwitchTenant(ctx, v.Token, "first", to); !errors.Is(err, store.ErrNotFound) {
			t.Fatalf("invalid destination %q: %v", to, err)
		}
	}
	member := store.TenantMember{UserID: u.ID, Target: "second", Role: "operator", Created: clk.Now()}
	accessOK(t, store.CreateTenantMember(ctx, q, member))
	next, err := s.SwitchTenant(ctx, v.Token, "first", "second")
	accessOK(t, err)
	if next.User.Role != "operator" || next.Projected || next.PlatformAdmin || len(next.User.TeamGrants) != 0 {
		t.Fatal("wrong effective role or grants")
	}
	// Mutate only the membership, without PR 8's proactive session cleanup.
	accessOK(t, store.RemoveTenantMember(ctx, q, u.ID, "second"))
	if _, err := s.Authenticate(ctx, next.Token); !errors.Is(err, ErrSession) {
		t.Fatal("lost membership was not enforced")
	}
	accessOK(t, store.CreateTenantMember(ctx, q, member))
	if _, err := s.Authenticate(ctx, next.Token); !errors.Is(err, ErrSession) {
		t.Fatal("regrant revived the previous session")
	}
	accessOK(t, store.RemoveTenantMember(ctx, q, u.ID, "first"))
	v, err = s.Login(ctx, u.Username, pass, "fixture")
	accessOK(t, err)
	if v.ActiveTenantID != "second" || v.User.Role != "operator" || len(v.TenantIDs) != 1 {
		t.Fatal("non-default membership not honored")
	}
	accessOK(t, store.ChangeTenantState(ctx, q, "second", "active", "suspended", clk.Now()))
	if _, err := s.Authenticate(ctx, v.Token); !errors.Is(err, ErrSession) {
		t.Fatal("suspended tenant still active")
	}
	if _, err := s.Login(ctx, u.Username, pass, "fixture"); !errors.Is(err, ErrCredentials) {
		t.Fatal("signed in without an active membership")
	}
}

func TestTenantSessionConcurrentSwitchAndUnavailableTargets(t *testing.T) {
	ctx := t.Context()
	s, clk := newService(t)
	q := s.DB.SQL()
	u, pass := orderInstallAccount(t, s, authz.Admin)
	prepareAccess(t, s)
	for _, id := range []string{"second", "third"} {
		accessOK(t, store.CreateTenant(ctx, q, store.Tenant{ID: id, Name: id, SchemaVersion: 98, Created: clk.Now()}))
	}
	accessOK(t, store.ChangeTenantState(ctx, q, "third", "active", "suspended", clk.Now()))
	accessOK(t, store.ChangeTenantState(ctx, q, "third", "suspended", "deleting", clk.Now()))
	clk.Advance(31 * 24 * time.Hour)
	accessOK(t, s.DB.Tx(ctx, func(tx *sql.Tx) error { return store.TombstoneTenant(ctx, tx, "third", clk.Now()) }))
	v, err := s.Login(ctx, u.Username, pass, "fixture")
	accessOK(t, err)
	accessOK(t, store.ChangeTenantState(ctx, q, "second", "active", "suspended", clk.Now()))
	for _, to := range []string{"second", "third", "unknown"} {
		if _, err := s.SwitchTenant(ctx, v.Token, "first", to); !errors.Is(err, store.ErrNotFound) {
			t.Fatal("platform admin entered unavailable tenant")
		}
	}
	accessOK(t, store.ChangeTenantState(ctx, q, "second", "suspended", "active", clk.Now()))
	results := make(chan error, 2)
	for range 2 {
		go func() {
			_, err := s.SwitchTenant(ctx, v.Token, "first", "second")
			results <- err
		}()
	}
	a, b := <-results, <-results
	if !(a == nil && errors.Is(b, ErrSession) || b == nil && errors.Is(a, ErrSession)) {
		t.Fatalf("want one switch and one refusal, got %v, %v", a, b)
	}
}

func TestTenantSessionDirectoryGuest(t *testing.T) {
	ctx := t.Context()
	s, clk := newService(t)
	q := s.DB.SQL()
	orderInstallAccount(t, s, authz.Admin)
	cfg := accessConfig(s, store.SignInProtocolOIDC)
	accessOK(t, store.PutSignInSettings(ctx, q, cfg))
	prepareAccess(t, s)
	claim := store.DirectoryClaim{Source: SourceDirectory, Kind: "group", Value: accessGroup}
	addSecond(t, s, claim)
	f := Federation{Service: s}
	who := entraid.Identity{Tenant: accessDirectory, Subject: accessGuest, Groups: []string{accessGroup}}
	flow := store.SignInFlow{ConfigVersion: cfg.Version}
	var out Arrival
	accessOK(t, f.signIn(ctx, flow, who, authz.Operator, true, "fixture", &out))
	v := out.Session
	if v.ActiveTenantID != "first" || v.User.Role != "operator" {
		t.Fatal("directory member did not enter first tenant")
	}
	clk.Advance(time.Minute)
	next, err := s.SwitchTenant(ctx, v.Token, "first", "second")
	accessOK(t, err)
	if next.User.Role != "admin" || next.PlatformAdmin || next.Projected || !next.Expires.Equal(v.Expires) {
		t.Fatal("tenant-specific directory role or expiry lost")
	}
	stale := store.SignInFlow{SessionHash: digest(v.Token), UserID: v.User.ID, ConfigVersion: cfg.Version, Purpose: PurposeApproval}
	if err := f.confirmed(ctx, stale, who, authz.Operator, true); err == nil {
		t.Fatal("delayed confirmation accepted")
	}
	_, err = s.Authenticate(ctx, next.Token)
	accessOK(t, err)
	// A no-role answer revokes although the session that asked is gone.
	if err := f.confirmed(ctx, stale, who, "", false); err == nil {
		t.Fatal("delayed no-role answer accepted")
	}
	if _, err := s.Authenticate(ctx, next.Token); !errors.Is(err, ErrSession) {
		t.Fatal("no-role answer kept the replacement session")
	}
	accessOK(t, store.RemoveTenantRoleMapping(ctx, q, "first", claim))
	accessOK(t, f.signIn(ctx, flow, who, authz.Operator, true, "fixture", &out))
	if out.Session.ActiveTenantID != "second" || out.Session.User.Role != "admin" || out.Session.Projected || len(out.Session.TenantIDs) != 1 {
		t.Fatal("non-default guest assignment lost or applied to the default cell")
	}
	accessOK(t, store.RemoveTenantRoleMapping(ctx, q, "second", claim))
	if _, err := s.Authenticate(ctx, out.Session.Token); !errors.Is(err, ErrSession) {
		t.Fatal("removed directory mapping remained effective")
	}
}
