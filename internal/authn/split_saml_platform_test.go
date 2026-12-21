package authn

import (
	"database/sql"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/authn/entraid"
	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/idfixture"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/samldouble"
)

var splitOtherGroup = idfixture.UUID(14)

type checkedSAML struct {
	fed        Federation
	cfg        store.SignInSettings
	flow       store.SignInFlow
	who        entraid.Identity
	platformID string
}

func (f splitSAMLFixture) pendingSAML(t *testing.T, l samldouble.Login) (Federation, store.SignInFlow, Callback) {
	t.Helper()
	ctx := t.Context()
	fed := Federation{Service: f.service, RedirectURI: "https://console.example.test" + SignInCallbackPath}
	start, err := fed.StartSignIn(ctx)
	accessOK(t, err)
	req := samldouble.ParseRequest(t, start.URL)
	flow, err := store.GetSignInFlow(ctx, fed.db(), start.FlowID)
	accessOK(t, err)
	if flow.BindingHash != digest(start.Cookie) || flow.StateHash != digest(req.RelayState) {
		t.Fatal("fixture did not match the pending exchange")
	}
	l.RequestID, l.EntityID, l.ACS = req.ID, req.Issuer, req.ACS
	if l.ObjectID == "" {
		l.ObjectID = accessGuest
	}
	l.IssueInstant = f.clk.Now()
	in := Callback{Cookie: start.Cookie, State: req.RelayState, SAMLResponse: f.idp.Response(t, l)}
	f.clk.Advance(time.Second)
	return fed, flow, in
}

// Exercise the existing verifier locally. Stop at the boundary after the
// browser-bound exchange has been claimed, without changing Complete.
func (f splitSAMLFixture) checked(t *testing.T, l samldouble.Login) checkedSAML {
	t.Helper()
	ctx := t.Context()
	fed, flow, in := f.pendingSAML(t, l)
	claimed, err := store.ClaimSignInFlow(ctx, fed.db(), flow.ID, f.clk.Now())
	if err != nil || !claimed {
		t.Fatal("could not claim synthetic exchange")
	}
	cfg, err := fed.Settings(ctx)
	accessOK(t, err)
	who, err := fed.identity(ctx, cfg, flow, in)
	if err != nil {
		t.Fatal("synthetic SAML verification failed")
	}
	return checkedSAML{fed, cfg, flow, who, f.platformID}
}

func (c checkedSAML) decision(t *testing.T, pending ...SAMLCellGeneration) (samlPlatformDecision, error) {
	t.Helper()
	return c.fed.platformSAML(t.Context(), c.cfg, c.flow, c.who, c.platformID, pending)
}

func (c checkedSAML) run(t *testing.T) error {
	t.Helper()
	_, err := c.decision(t)
	return err
}

func (c checkedSAML) state(t *testing.T, state, problem string) {
	t.Helper()
	flow, err := store.GetSignInFlow(t.Context(), c.fed.db(), c.flow.ID)
	accessOK(t, err)
	if flow.State != state || flow.Problem != problem || !flow.AuthTime.IsZero() || flow.Result != "" {
		t.Fatal("unexpected exchange outcome")
	}
}

func samlCount(t *testing.T, q store.Querier, query string, args ...any) int {
	t.Helper()
	var count int
	accessOK(t, q.QueryRowContext(t.Context(), query, args...).Scan(&count))
	return count
}

// Seed only synthetic account state, never a session from a prepared copy.
func (f splitSAMLFixture) oldGuest(t *testing.T) store.User {
	t.Helper()
	return f.oldGuestFor(t, accessGuest)
}

func (f splitSAMLFixture) oldGuestFor(t *testing.T, subject string) store.User {
	t.Helper()
	ctx := t.Context()
	now := f.clk.Now()
	u := store.User{ID: store.NewID("usr"), Username: SourceDirectory + ":" + accessDirectory + ":" + subject,
		IDPTenant: accessDirectory, IDPSubject: subject, Created: now, DisplayName: "Earlier", Role: string(authz.Operator)}
	s := f.service
	accessOK(t, s.DB.Tx(ctx, func(tx *sql.Tx) error {
		if err := store.CreateUser(ctx, tx, u); err != nil {
			return err
		}
		if err := s.snapshot(ctx, tx, u.ID, []store.DirectoryClaim{{Source: SourceDirectory, Kind: "group", Value: accessGroup}}); err != nil {
			return err
		}
		return store.RecordDirectoryVerification(ctx, tx, u.ID, now)
	}))
	return u
}

func TestSplitSAMLWriterCandidate(t *testing.T) {
	ctx := t.Context()
	f := prepareSplitSAML(t)
	second := f.activate(t)
	q := f.service.DB.SQL()
	c := f.checked(t, samldouble.Login{Name: "Current", Groups: []string{splitOtherGroup}, Roles: []string{entraid.RoleViewer}})
	// This assignment was not present at verification time.
	accessOK(t, second.AddMapping(ctx, f.root.ID, store.TenantRoleMapping{Target: splitSecond, DisplayName: "Readers", Role: string(authz.Admin),
		DirectoryClaim: store.DirectoryClaim{Source: SourceDirectory, Kind: "group", Value: splitOtherGroup}}))
	// Only the second authorized journal is ready; the first tenant's
	// projection must not be the authority for this fallback.
	f.service.Audit.BindTenantJournals(map[string]audit.TenantJournal{
		splitSecond: {Writer: second.Audit, Generation: second.Generation, Ready: func() bool { return true }},
	})
	for _, existing := range []bool{false, true} {
		var old store.User
		if existing {
			old = f.oldGuest(t)
		}
		// Observe the candidate in the same writer, then force outer rollback.
		err := f.service.DB.Tx(ctx, func(tx *sql.Tx) error {
			claims, err := entraClaims(c.cfg.Protocol, c.who, true)
			if err != nil {
				return err
			}
			role, err := signInRole(ctx, tx, splitFirst, claims, "")
			if err != nil || role != authz.Viewer {
				return errors.New("wrong default projection")
			}
			staged, err := c.fed.stagePlatformSAML(ctx, tx, splitFirst, old, c.who, claims, role, nil)
			if err != errSAMLCellRights || staged.ActiveTenantID != splitSecond || staged.Role != authz.Admin {
				return errors.New("expected the unresolved cell boundary")
			}
			u, err := store.GetUserByIdentity(ctx, tx, accessDirectory, accessGuest)
			if err != nil || u.Role != string(authz.Viewer) || u.DisplayName != "Current" || (existing && u.ID != old.ID) {
				return errors.New("wrong staged directory identity")
			}
			rows, err := store.ListPlatformVerifiedGroups(ctx, tx, u.ID)
			if err != nil || len(rows) != 2 || rows[0].Value != entraid.RoleViewer || rows[1].Value != splitOtherGroup {
				return errors.New("facts were not completely replaced")
			}
			choice, err := enter(ctx, tx, &u, splitFirst, splitSecond, false)
			if err != nil || choice.PlatformAdmin || choice.Projected || u.Role != string(authz.Admin) || len(u.TeamGrants) != 0 || !slices.Equal(choice.TenantIDs, []string{splitFirst, splitSecond}) {
				return errors.New("wrong staged tenant authority")
			}
			return errSAMLCellRights
		})
		if err != errSAMLCellRights {
			t.Fatal(err)
		}
		if !existing && samlCount(t, q, `SELECT count(*) FROM users WHERE idp_subject<>''`) != 0 {
			t.Fatal("candidate escaped rollback")
		}
	}
	if c.run(t) != errSAMLCellRights {
		t.Fatal("ready journals are not proof of current cell rights")
	}
	c.state(t, store.FlowFailed, entraid.Internal)
	u, err := store.GetUserByIdentity(ctx, q, accessDirectory, accessGuest)
	accessOK(t, err)
	if u.DisplayName != "Earlier" || u.Role != string(authz.Operator) || samlCount(t, q, `SELECT count(*) FROM sessions`) != 0 ||
		samlCount(t, q, `SELECT count(*) FROM audit_log WHERE action='user.role_changed' OR action='session.tenant_entered'`) != 0 {
		t.Fatal("candidate changes or a successful session escaped the savepoint")
	}
	if samlCount(t, second.DB.SQL(), `SELECT count(*) FROM audit_log WHERE action='session.tenant_entered'`) != 0 {
		t.Fatal("a refused candidate wrote a cell intent")
	}
}

func TestSplitSAMLWriterRefusals(t *testing.T) {
	for _, tc := range []struct {
		name  string
		login samldouble.Login
		code  string
		want  error
	}{
		{"missing", samldouble.Login{Roles: []string{entraid.RoleAdmin}}, entraid.GroupsMissing, ErrIncompleteGroups},
		{"overage", samldouble.Login{GroupsOverage: true}, entraid.GroupOverage, ErrIncompleteGroups},
		{"no assignment", samldouble.Login{Groups: []string{splitOtherGroup}}, entraid.NoRole, nil},
		{"ready", samldouble.Login{Groups: []string{accessGroup}}, entraid.Internal, errSAMLCellRights},
		{"offline", samldouble.Login{Groups: []string{accessGroup}}, entraid.Internal, errSAMLCellUnavailable},
		{"suspended", samldouble.Login{Groups: []string{accessGroup}}, entraid.Internal, errSAMLCellUnavailable},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := t.Context()
			f := prepareSplitSAML(t)
			f.activate(t)
			q := f.service.DB.SQL()
			c := f.checked(t, tc.login)
			switch tc.name {
			case "offline":
				f.service.Audit.BindTenantJournals(map[string]audit.TenantJournal{})
			case "suspended":
				accessOK(t, store.ChangeTenantState(ctx, q, splitFirst, "active", "suspended", f.clk.Now()))
			}
			err := c.run(t)
			if err == nil || (tc.want != nil && !errors.Is(err, tc.want)) {
				t.Fatal("wrong refusal")
			}
			c.state(t, store.FlowFailed, tc.code)
			if code, _ := ProblemCode(c.run(t)); code != entraid.Expired {
				t.Fatal("completed exchange not rejected")
			}
			if samlCount(t, q, `SELECT (SELECT count(*) FROM users WHERE idp_subject<>'')+(SELECT count(*) FROM sessions)+(SELECT count(*) FROM platform_verified_groups)`) != 0 ||
				samlCount(t, q, `SELECT count(*) FROM audit_log WHERE action='session.sign_in' AND outcome=? AND json_extract(detail,'$.reason')=?`, audit.OutcomeDenied, tc.code) != 1 {
				t.Fatal("refusal left access or did not record exactly one denial")
			}
		})
	}
}
