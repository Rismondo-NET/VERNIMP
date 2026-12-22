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

// tenantActs is a converted installation with two tenants and an Entra
// administrator of both, signed in to the first.
type tenantActs struct {
	fed           Federation
	s             *Service
	clk           *clock.Fake
	idp           *samldouble.IdP
	first, second TenantAccess
	user          store.User
	token         string
}

var otherAdmin = idfixture.UUID(37)

func newTenantActs(t *testing.T) *tenantActs {
	t.Helper()
	ctx := t.Context()
	f := prepareConverted(t, true)
	convertedUser(t, f.service, otherAdmin, authz.Admin)
	accessOK(t, f.service.PrepareAccountMigration(ctx, splitFirst, "First", f.root.ID))
	split := splitSAMLFixture{service: f.service, clk: f.clk, idp: f.idp, root: f.root, platformID: store.NewID("inst")}
	accessOK(t, store.CreateInstance(ctx, f.service.DB.SQL(), split.platformID, f.clk.Now()))
	first, second := split.activateCells(t)
	split.bindReadyCells(first, second)
	version, err := store.LatestSchemaVersion()
	accessOK(t, err)
	q := split.service.DB.SQL()
	accessOK(t, store.CreateTenant(ctx, q, store.Tenant{ID: splitSecond, Name: "Second", Created: f.clk.Now(), SchemaVersion: version}))
	accessOK(t, store.CreateTenantRoleMapping(ctx, q, store.TenantRoleMapping{Target: splitSecond, DisplayName: "Second admins", Role: "admin", Created: f.clk.Now(),
		DirectoryClaim: store.DirectoryClaim{Source: SourceDirectory, Kind: "group", Value: convertedOther}}))
	a := &tenantActs{s: split.service, clk: f.clk, idp: f.idp, first: first, second: second,
		fed: Federation{Service: split.service, RedirectURI: "https://console.example.test" + SignInCallbackPath}}
	start, err := a.fed.StartConvertedSignIn(ctx)
	out, err := a.fed.SignInConverted(ctx, a.answer(t, start, err, samldouble.Login{ObjectID: convertedAdmin}),
		ConvertedSignInPlan{Check: func(context.Context, *sql.Tx, store.User, ConvertedAccess) error { return nil }})
	accessOK(t, err)
	if out.Session == nil {
		t.Fatalf("administrator could not sign in: %s", out.Problem)
	}
	a.user, a.token = out.Session.User, out.Session.Token
	if out.Session.ActiveTenantID != splitFirst {
		t.Fatal("unexpected first tenant")
	}
	return a
}

func (a *tenantActs) answer(t *testing.T, start Departure, err error, login samldouble.Login) Callback {
	t.Helper()
	accessOK(t, err)
	req := samldouble.ParseRequest(t, start.URL)
	login.RequestID, login.EntityID, login.ACS, login.IssueInstant = req.ID, req.Issuer, req.ACS, a.clk.Now()
	if login.Roles == nil {
		login.Roles = []string{entraid.RoleAdmin}
	}
	if login.Groups == nil {
		login.Groups = []string{accessGroup, convertedOther}
	}
	response := a.idp.Response(t, login)
	a.clk.Advance(time.Second)
	return Callback{Cookie: start.Cookie, State: req.RelayState, SAMLResponse: response, Source: "192.0.2.10"}
}

func (a *tenantActs) action(request string) TenantAction {
	return TenantAction{TenantID: splitFirst, Purpose: PurposeApproval, Action: "deliver", Request: map[string]string{"object": request}}
}

// confirmed runs one Microsoft confirmation of an action to its end.
func (a *tenantActs) confirmed(t *testing.T, act TenantAction, login samldouble.Login) Arrival {
	t.Helper()
	start, err := a.fed.StartTenantConfirmation(t.Context(), a.user, a.token, act)
	out, handled, err := a.fed.ConfirmConverted(t.Context(), a.answer(t, start, err, login))
	accessOK(t, err)
	if !handled || out.FlowID != start.FlowID || out.Session != nil {
		t.Fatalf("confirmation ended as %+v", out)
	}
	return out
}

func (a *tenantActs) project(t *testing.T) {
	t.Helper()
	accessOK(t, a.s.ProjectTenantUser(t.Context(), a.token, splitFirst, a.first.DB, a.first.Audit, func(context.Context, *sql.Tx) error { return nil }))
}

func refusedAs(err error, code string) bool {
	got, ok := ProblemCode(err)
	return ok && got == code
}

func TestTenantConfirmationWithMicrosoft(t *testing.T) {
	ctx := t.Context()
	a := newTenantActs(t)
	a.project(t)
	spend := func(flow, token string, u store.User, act TenantAction) (*TenantProof, error) {
		return a.fed.SpendTenantConfirmation(ctx, flow, token, u, act, "192.0.2.10")
	}
	flow := a.confirmed(t, a.action("one"), samldouble.Login{ObjectID: convertedAdmin}).FlowID
	status, err := a.fed.Flow(ctx, flow, a.user, a.token)
	accessOK(t, err)
	if status.Status != store.FlowConfirmed || status.Request != `{"object":"one"}` {
		t.Fatalf("the console cannot continue the action: %+v", status)
	}
	// Every other object, purpose, tenant or session leaves the proof unspent.
	other, purpose, tenant := a.action("two"), a.action("one"), a.action("one")
	purpose.Purpose, tenant.TenantID = PurposeAdministration, splitSecond
	for name, act := range map[string]TenantAction{"object": other, "purpose": purpose} {
		if p, err := spend(flow, a.token, a.user, act); p != nil || !refusedAs(err, ProblemConfirmation) {
			t.Fatalf("other %s: %v", name, err)
		}
	}
	if p, err := spend(flow, a.token, a.user, tenant); p != nil || !errors.Is(err, ErrSession) {
		t.Fatalf("other tenant: %v", err)
	}
	if p, err := spend(flow, "another-session", a.user, a.action("one")); p != nil || !errors.Is(err, ErrSession) {
		t.Fatalf("other session: %v", err)
	}
	proof, err := spend(flow, a.token, a.user, a.action("one"))
	accessOK(t, err)
	if proof.Method != SourceDirectory || proof.Reused || proof.ID == "" {
		t.Fatalf("proof %+v", proof.Confirmation)
	}
	if p, err := spend(flow, a.token, a.user, a.action("one")); p != nil || !refusedAs(err, ProblemConfirmation) {
		t.Fatalf("second use: %v", err)
	}
	// One tenant transaction may act on it, and only one, even when the first
	// rolls back.
	stop := errors.New("stop")
	if err := a.first.DB.Tx(ctx, func(tx *sql.Tx) error {
		return errors.Join(proof.Check(ctx, tx), proof.Check(ctx, tx), stop)
	}); err == nil || err.Error() != "stop" {
		t.Fatalf("first transaction: %v", err)
	}
	if err := a.first.DB.Tx(ctx, func(tx *sql.Tx) error { return proof.Check(ctx, tx) }); !errors.Is(err, ErrSession) {
		t.Fatalf("second transaction: %v", err)
	}
	if err := (&TenantProof{service: a.s}).Check(ctx, a.first.DB.SQL()); !errors.Is(err, ErrSession) {
		t.Fatal("checked outside a transaction")
	}
	rows, err := a.s.Audit.Rows(ctx, 0, 200)
	accessOK(t, err)
	last := audit.Row{}
	for _, r := range rows {
		if r.Action == "session.reauthenticate" && r.Outcome == audit.OutcomeOK {
			last = r
		}
	}
	if last.Detail["tenant"] != splitFirst || last.Detail["confirms"] != "deliver" || last.Detail["confirmationId"] != proof.ID {
		t.Fatalf("platform journal: %v", last.Detail)
	}
}

func TestTenantConfirmationRefusals(t *testing.T) {
	ctx := t.Context()
	t.Run("another person", func(t *testing.T) {
		a := newTenantActs(t)
		if out := a.confirmed(t, a.action("one"), samldouble.Login{ObjectID: otherAdmin}); out.Problem != entraid.OtherAccount {
			t.Fatalf("got %q", out.Problem)
		}
	})
	t.Run("role withdrawn", func(t *testing.T) {
		a := newTenantActs(t)
		out := a.confirmed(t, a.action("one"), samldouble.Login{ObjectID: convertedAdmin, Roles: []string{entraid.RoleViewer}, Groups: []string{convertedOther}})
		if out.Problem != entraid.NoRole {
			t.Fatalf("got %q", out.Problem)
		}
		if _, _, err := a.s.AuthenticateSession(ctx, a.token); !errors.Is(err, ErrSession) {
			t.Fatal("the session survived a withdrawn role")
		}
	})
	t.Run("expired", func(t *testing.T) {
		a := newTenantActs(t)
		flow := a.confirmed(t, a.action("one"), samldouble.Login{ObjectID: convertedAdmin}).FlowID
		a.clk.Advance(ConfirmationLifetime + time.Minute)
		if p, err := a.fed.SpendTenantConfirmation(ctx, flow, a.token, a.user, a.action("one"), ""); p != nil || !refusedAs(err, ProblemConfirmation) {
			t.Fatalf("got %v", err)
		}
	})
	t.Run("tenant restored meanwhile", func(t *testing.T) {
		a := newTenantActs(t)
		flow := a.confirmed(t, a.action("one"), samldouble.Login{ObjectID: convertedAdmin}).FlowID
		_, err := a.s.DB.SQL().ExecContext(ctx, `UPDATE tenants SET generation=2 WHERE id=?`, splitFirst)
		accessOK(t, err)
		if p, err := a.fed.SpendTenantConfirmation(ctx, flow, a.token, a.user, a.action("one"), ""); p != nil || !refusedAs(err, ProblemConfirmation) {
			t.Fatalf("got %v", err)
		}
	})
	t.Run("tenant switched", func(t *testing.T) {
		a := newTenantActs(t)
		flow := a.confirmed(t, a.action("one"), samldouble.Login{ObjectID: convertedAdmin}).FlowID
		next, err := a.s.SwitchTenant(ctx, a.token, splitFirst, splitSecond)
		accessOK(t, err)
		act := a.action("one")
		act.TenantID = splitSecond
		if p, err := a.fed.SpendTenantConfirmation(ctx, flow, next.Token, a.user, act, ""); p != nil || !refusedAs(err, ProblemConfirmation) {
			t.Fatalf("got %v", err)
		}
	})
	t.Run("ordinary callbacks", func(t *testing.T) {
		a := newTenantActs(t)
		start, err := a.fed.StartTenantConfirmation(ctx, a.user, a.token, a.action("one"))
		in := a.answer(t, start, err, samldouble.Login{ObjectID: convertedAdmin})
		if out, _ := a.fed.Complete(ctx, in); out.FlowID != "" || out.Session != nil {
			t.Fatal("the ordinary callback claimed a tenant confirmation")
		}
		plan := ConvertedSignInPlan{Check: func(context.Context, *sql.Tx, store.User, ConvertedAccess) error { return nil }}
		if out, _ := a.fed.SignInConverted(ctx, in, plan); out.FlowID != "" || out.Session != nil {
			t.Fatal("a confirmation created a session")
		}
		wrong := in
		wrong.Cookie = "another browser"
		if out, handled, err := a.fed.ConfirmConverted(ctx, wrong); !handled || err != nil || out.Problem == "" || out.FlowID != "" {
			t.Fatal("another browser finished the confirmation")
		}
		if out, _, err := a.fed.ConfirmConverted(ctx, in); err != nil || out.Problem != "" {
			t.Fatalf("the right browser: %v %q", err, out.Problem)
		}
		if out, _, _ := a.fed.ConfirmConverted(ctx, in); out.Problem == "" {
			t.Fatal("the answer was accepted twice")
		}
	})
}

// The proof was spent and the person loses access before the tenant commits.
func TestTenantProofLosesToWithdrawal(t *testing.T) {
	ctx := t.Context()
	for name, withdraw := range map[string]func(a *tenantActs){
		"signed out": func(a *tenantActs) { accessOK(t, a.s.Logout(ctx, a.token, a.user.ID)) },
		"disabled":   func(a *tenantActs) { accessOK(t, store.SetUserDisabled(ctx, a.s.DB.SQL(), a.user.ID, true)) },
		"disabled in the tenant first": func(a *tenantActs) {
			accessOK(t, store.SetUserDisabled(ctx, a.first.DB.SQL(), a.user.ID, true))
		},
		"tenant suspended": func(a *tenantActs) {
			_, err := a.s.DB.SQL().ExecContext(ctx, `UPDATE tenants SET state='suspended' WHERE id=?`, splitFirst)
			accessOK(t, err)
		},
		"tenant restored": func(a *tenantActs) {
			_, err := a.s.DB.SQL().ExecContext(ctx, `UPDATE tenants SET generation=2 WHERE id=?`, splitFirst)
			accessOK(t, err)
		},
	} {
		t.Run(name, func(t *testing.T) {
			a := newTenantActs(t)
			a.project(t)
			flow := a.confirmed(t, a.action("one"), samldouble.Login{ObjectID: convertedAdmin}).FlowID
			proof, err := a.fed.SpendTenantConfirmation(ctx, flow, a.token, a.user, a.action("one"), "")
			accessOK(t, err)
			withdraw(a)
			if err := a.first.DB.Tx(ctx, func(tx *sql.Tx) error { return proof.Check(ctx, tx) }); err == nil {
				t.Fatal("acted after access was withdrawn")
			}
		})
	}
}

// Two answers for one confirmation arrive together: one is admitted.
func TestTenantConfirmationConcurrentUse(t *testing.T) {
	a := newTenantActs(t)
	flow := a.confirmed(t, a.action("one"), samldouble.Login{ObjectID: convertedAdmin}).FlowID
	const n = 6
	won := make(chan bool, n)
	for range n {
		go func() {
			p, err := a.fed.SpendTenantConfirmation(t.Context(), flow, a.token, a.user, a.action("one"), "")
			won <- err == nil && p != nil
		}()
	}
	total := 0
	for range n {
		if <-won {
			total++
		}
	}
	if total != 1 {
		t.Fatalf("%d requests used one confirmation", total)
	}
}
