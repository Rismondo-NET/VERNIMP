package authn

import (
	"database/sql"
	"errors"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/authn/entraid"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/samldouble"
)

// Inert database rows only, with no browser or reusable credential.
func (f splitSAMLFixture) outstanding(t *testing.T, u store.User) {
	t.Helper()
	ctx := t.Context()
	q := f.service.DB.SQL()
	now := f.clk.Now()
	accessOK(t, store.CreateSession(ctx, q, store.Session{UserID: u.ID, IDHash: digest(store.NewID("fixture")),
		CSRFHash: digest(store.NewID("fixture")), Created: now, LastSeen: now, Expires: now.Add(time.Minute)}))
	accessOK(t, store.CreateSignInFlow(ctx, q, store.SignInFlow{ID: store.NewID("fixture"), UserID: u.ID, State: store.FlowPending,
		Purpose: PurposeApproval, StateHash: digest(store.NewID("fixture")), Created: now, Expires: now.Add(time.Minute)}))
	cfg, err := store.GetSignInSettings(ctx, q)
	accessOK(t, err)
	cfg.TestedSubject, cfg.Tested = u.IDPSubject, now
	accessOK(t, store.PutSignInSettings(ctx, q, cfg))
}

func (f splitSAMLFixture) checkOutstanding(t *testing.T, u store.User, want int) {
	t.Helper()
	q := f.service.DB.SQL()
	if samlCount(t, q, `SELECT count(*) FROM sessions WHERE user_id=?`, u.ID) != want ||
		samlCount(t, q, `SELECT count(*) FROM sign_in_flows WHERE user_id=?`, u.ID) != want ||
		samlCount(t, q, `SELECT count(*) FROM users WHERE id=? AND directory_verified_ms IS NOT NULL`, u.ID) != want ||
		samlCount(t, q, `SELECT count(*) FROM platform_verified_groups WHERE user_id=?`, u.ID) != want ||
		samlCount(t, q, `SELECT count(*) FROM sign_in_settings WHERE tested_subject=?`, u.IDPSubject) != want {
		t.Fatal("inconsistent platform invalidation")
	}
}

func TestSplitSAMLWriterQuarantine(t *testing.T) {
	for _, tc := range []struct {
		name    string
		login   samldouble.Login
		problem string
	}{
		{"loss", samldouble.Login{Groups: []string{splitOtherGroup}}, entraid.NoRole},
		{"missing", samldouble.Login{Roles: []string{entraid.RoleAdmin}}, entraid.GroupsMissing},
		{"disabled", samldouble.Login{Groups: []string{accessGroup}}, entraid.AccountDisabled},
		{"partial", samldouble.Login{Groups: []string{splitOtherGroup}, Roles: []string{entraid.RoleViewer}}, entraid.Internal},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := t.Context()
			f := prepareSplitSAML(t)
			f.activate(t)
			u := f.oldGuest(t)
			f.outstanding(t, u)
			f.checkOutstanding(t, u, 1)
			local, err := f.service.Login(ctx, f.root.Username, f.local, "fixture")
			accessOK(t, err)
			c := f.checked(t, tc.login)
			if tc.name == "disabled" {
				accessOK(t, store.SetUserDisabled(ctx, f.service.DB.SQL(), u.ID, true))
			}
			if err := c.run(t); err == nil || (tc.name == "partial" && err != errSAMLCellRights) {
				t.Fatal("unexpected quarantine result")
			}
			c.state(t, store.FlowFailed, tc.problem)
			f.checkOutstanding(t, u, 0)
			left, err := storedAccess(ctx, f.service.DB.SQL(), u)
			accessOK(t, err)
			if len(left) != 0 {
				t.Fatal("old snapshot still grants access")
			}
			if current, _, err := f.service.AuthenticateSession(ctx, local.Token); err != nil || current.ID != f.root.ID {
				t.Fatal("unrelated local platform session affected")
			}
		})
	}
}

func TestSplitSAMLWriterStaleCell(t *testing.T) {
	ctx := t.Context()
	f := prepareSplitSAML(t)
	second := f.activate(t)
	u := f.oldGuest(t)
	f.outstanding(t, u)
	accessOK(t, second.DB.Tx(ctx, func(tx *sql.Tx) error {
		if err := store.CreateUser(ctx, tx, u); err != nil {
			return err
		}
		if err := store.CreateTeam(ctx, tx, store.Team{ID: "fixture", Name: "Fixture"}); err != nil {
			return err
		}
		if err := store.ReplaceTeamMemberSources(ctx, tx, "fixture", []store.TeamMemberSource{{Source: SourceDirectory, Principal: accessGroup, Access: "manage"}}); err != nil {
			return err
		}
		return store.ReplaceVerifiedTeamGroups(ctx, tx, u.ID, SourceDirectory, []string{accessGroup})
	}))
	c := f.checked(t, samldouble.Login{Groups: []string{splitOtherGroup}})
	claim := store.DirectoryClaim{Source: SourceDirectory, Kind: "group", Value: splitOtherGroup}
	accessOK(t, second.AddMapping(ctx, f.root.ID, store.TenantRoleMapping{Target: splitSecond, DisplayName: "Readers", Role: "viewer", DirectoryClaim: claim}))
	if c.run(t) != errSAMLCellRights {
		t.Fatal("only remaining target has unresolved team rights")
	}
	c.state(t, store.FlowFailed, entraid.Internal)
	f.checkOutstanding(t, u, 0)
	grants, err := store.TeamGrants(ctx, second.DB.SQL(), u)
	accessOK(t, err)
	if len(grants) != 1 || grants[0].Access != "manage" || samlCount(t, second.DB.SQL(), `SELECT count(*) FROM audit_log WHERE action='session.tenant_entered'`) != 0 {
		t.Fatal("the isolated platform writer must not touch the cell")
	}
	// Removal between verification and the writer must prevent even staging.
	c = f.checked(t, samldouble.Login{Groups: []string{splitOtherGroup}})
	accessOK(t, second.RemoveMapping(ctx, f.root.ID, claim))
	if code, _ := ProblemCode(c.run(t)); code != entraid.NoRole {
		t.Fatal("assignment removal was not observed under the writer lock")
	}
}

func TestSplitSAMLWriterAtomicFailure(t *testing.T) {
	for _, tc := range []struct{ name, trigger string }{
		{"audit", `CREATE TRIGGER fail_denial BEFORE INSERT ON audit_log WHEN NEW.action='session.sign_in' BEGIN SELECT RAISE(ABORT,'fixture failure'); END`},
		{"flow", `CREATE TRIGGER miss_finish BEFORE UPDATE ON sign_in_flows WHEN NEW.state='failed' BEGIN SELECT RAISE(IGNORE); END`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := t.Context()
			f := prepareSplitSAML(t)
			f.activate(t)
			u := f.oldGuest(t)
			f.outstanding(t, u)
			c := f.checked(t, samldouble.Login{Groups: []string{splitOtherGroup}})
			q := f.service.DB.SQL()
			_, err := q.ExecContext(ctx, tc.trigger)
			accessOK(t, err)
			err = c.run(t)
			if _, refusal := ProblemCode(err); err == nil || refusal || (tc.name == "flow" && !errors.Is(err, store.ErrConflict)) {
				t.Fatal("failed transaction reported a committed denial")
			}
			c.state(t, store.FlowExchanging, "")
			f.checkOutstanding(t, u, 1)
			if samlCount(t, q, `SELECT count(*) FROM audit_log WHERE action='session.sign_in'`) != 0 {
				t.Fatal("denial escaped rollback")
			}
		})
	}
}

func TestSplitSAMLWriterBindings(t *testing.T) {
	ctx := t.Context()
	f := prepareSplitSAML(t)
	prepared := f.service
	before := f.checked(t, samldouble.Login{Groups: []string{accessGroup}})
	before.fed.Service = NewPlatform(prepared.DB, f.clk, prepared.Audit)
	if !errors.Is(before.run(t), ErrSession) {
		t.Fatal("platform-only service accepted a preparing database")
	}
	before.state(t, store.FlowExchanging, "")
	accessOK(t, store.FinishSignInFlow(ctx, prepared.DB.SQL(), before.flow.ID, store.FlowFailed, entraid.Internal, time.Time{}))
	f.activate(t)
	q := f.service.DB.SQL()
	u := f.oldGuest(t)
	f.outstanding(t, u)
	c := f.checked(t, samldouble.Login{Groups: []string{splitOtherGroup}})
	wrong := c
	wrong.fed.Service = prepared
	if !errors.Is(wrong.run(t), ErrSession) {
		t.Fatal("accepted combined service binding")
	}
	for _, tc := range []struct {
		name, code string
		change     func(*checkedSAML)
	}{
		{"purpose", entraid.Expired, func(x *checkedSAML) { x.flow.Purpose = PurposeApproval }},
		{"binding", entraid.Expired, func(x *checkedSAML) { x.flow.BindingHash = digest(store.NewID("fixture")) }},
		{"directory", entraid.WrongTenant, func(x *checkedSAML) { x.who.Tenant = splitOtherGroup }},
		{"subject", entraid.TokenIdentity, func(x *checkedSAML) { x.who.Subject = "" }},
		{"protocol", entraid.SettingsChanged, func(x *checkedSAML) { x.cfg.Protocol = store.SignInProtocolOIDC }},
		{"audience", entraid.SettingsChanged, func(x *checkedSAML) { x.cfg.SAMLEntityID += "/other" }},
		{"certificate", entraid.SettingsChanged, func(x *checkedSAML) { x.cfg.SAMLSigningCertificate = "" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			x := c
			tc.change(&x)
			if code, _ := ProblemCode(x.run(t)); code != tc.code {
				t.Fatal("mismatched exchange not refused")
			}
		})
	}
	changed := c.cfg
	changed.Version++
	accessOK(t, store.PutSignInSettings(ctx, q, changed))
	if code, _ := ProblemCode(c.run(t)); code != entraid.SettingsChanged {
		t.Fatal("changed settings not observed")
	}
	c.state(t, store.FlowExchanging, "")
	c = f.checked(t, samldouble.Login{Groups: []string{splitOtherGroup}})
	f.clk.Advance(c.flow.Expires.Sub(f.clk.Now()))
	if code, _ := ProblemCode(c.run(t)); code != entraid.Expired {
		t.Fatal("deadline must be exclusive")
	}
	c.state(t, store.FlowExchanging, "")
	f.checkOutstanding(t, u, 1)
}
