package authn

import (
	"context"
	"database/sql"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/samldouble"
)

type platformLoginSite struct {
	splitSAMLFixture
	fed        *Federation
	cells      map[string]TenantAccess
	checks     int
	authorized map[string]bool
}

func newPlatformLogin(t *testing.T, target string) *platformLoginSite {
	t.Helper()
	f, a, b := guestCells(t)
	return bindPlatformLogin(t, target, f, a, b)
}

func bindPlatformLogin(t *testing.T, target string, f splitSAMLFixture, a, b TenantAccess) *platformLoginSite {
	t.Helper()
	f.bindReadyCells(a, b)
	p := &platformLoginSite{splitSAMLFixture: f, fed: &Federation{Service: f.service, RedirectURI: "https://console.example.test" + SignInCallbackPath}, cells: map[string]TenantAccess{splitFirst: a, splitSecond: b}}
	ctx := t.Context()
	accessOK(t, f.service.Audit.Append(ctx, audit.Event{Actor: "system", Action: "fixture.platform"}))
	for _, c := range p.cells {
		accessOK(t, store.CreateInstance(ctx, c.DB.SQL(), store.NewID("inst"), f.clk.Now()))
		accessOK(t, c.Audit.Append(ctx, audit.Event{Actor: "system", Action: "fixture.cell"}))
	}
	db := p.service.DB.SQL()
	_, err := db.ExecContext(ctx, "DELETE FROM tenant_role_mappings")
	accessOK(t, err)
	role := authz.Viewer
	if target == store.PlatformTarget {
		role = authz.Admin
	}
	if target != "" {
		f.lossMapping(t, target, splitOtherGroup, role)
	}
	cfg, err := store.GetSignInSettings(ctx, db)
	accessOK(t, err)
	cfg.Roles = &store.EntraRoles{GroupMapping: true, Groups: []store.GroupRole{{Group: splitOtherGroup, DisplayName: "Fixture", Role: string(role)}}}
	accessOK(t, store.PutSignInSettings(ctx, db, cfg))
	return p
}

func (p *platformLoginSite) plan(t *testing.T) SplitSAMLSignInPlan {
	t.Helper()
	head, err := p.service.Audit.Head(t.Context())
	accessOK(t, err)
	return SplitSAMLSignInPlan{PlatformHead: head, Check: func(ctx context.Context, tx *sql.Tx, target SAMLRevocationTarget, u store.User, authorized string) error {
		p.checks++
		if p.authorized == nil {
			p.authorized = map[string]bool{}
		}
		p.authorized[authorized] = true
		c := p.cells[target.TenantID]
		if !IsSplitSAMLUser(u) || u.IDPTenant != accessDirectory || u.IDPSubject != accessGuest || target.Generation != 1 || target.PlatformInstanceID != p.platformID || !p.service.Audit.MatchesTenant(ctx, tx, target.TenantID, c.DB, c.Audit) {
			return store.ErrConflict
		}
		r, err := store.OpenReadOnly(ctx, c.DB.Path())
		if err != nil {
			return err
		}
		defer r.Close()
		return r.Tx(ctx, func(ct *sql.Tx) error {
			id, _, err := store.GetInstance(ctx, ct)
			if err != nil || samlCount(t, ct, "SELECT count(*) FROM users WHERE username=?", u.Username) != 0 {
				return store.ErrConflict
			}
			b := store.SplitCellDirectoryBinding{CellInstanceID: id, PlatformInstanceID: p.platformID, TenantID: target.TenantID, UserID: u.ID, Source: SourceDirectory, IDPTenant: u.IDPTenant, IDPSubject: u.IDPSubject}
			return store.CheckSplitCellDirectoryAbsent(ctx, ct, b, SourceDirectory)
		})
	}}
}

func (p *platformLoginSite) answer(t *testing.T, groups ...string) Callback {
	t.Helper()
	start, err := p.fed.StartSplitSAML(t.Context())
	accessOK(t, err)
	req := samldouble.ParseRequest(t, start.URL)
	p.clk.Advance(time.Second)
	l := samldouble.Login{RequestID: req.ID, EntityID: req.Issuer, ACS: req.ACS, ObjectID: accessGuest, Name: "Guest", Groups: groups, IssueInstant: p.clk.Now(), SignBoth: true}
	return Callback{State: req.RelayState, Cookie: start.Cookie, SAMLResponse: p.idp.Response(t, l)}
}

func (p *platformLoginSite) login(t *testing.T) *Session {
	t.Helper()
	out, err := p.fed.SignInSplitSAML(t.Context(), p.answer(t, splitOtherGroup), p.plan(t))
	if err != nil || out.Problem != "" || out.Session == nil || out.Purpose != PurposeSignIn {
		t.Fatalf("expected login after %d cell checks", p.checks)
	}
	return out.Session
}

func TestSplitSAMLPlatformLogin(t *testing.T) {
	t.Parallel()
	for _, target := range []string{splitFirst, splitSecond, store.PlatformTarget} {
		t.Run(target, func(t *testing.T) {
			ctx := t.Context()
			p := newPlatformLogin(t, target)
			d, err := p.fed.VerifySplitSAML(ctx, p.answer(t, splitOtherGroup))
			accessOK(t, err)
			other := d
			out, err := d.SignIn(ctx, p.fed, p.plan(t))
			if err != nil || out.Problem != "" || out.Session == nil || p.checks != 2 {
				t.Fatalf("initial sign-in refused after %d checks", p.checks)
			}
			// Every cell is checked, each with the verified grant's target.
			if len(p.authorized) != 1 || !p.authorized[target] {
				t.Fatal("cell checks did not receive the verified grant target")
			}
			if again, err := other.SignIn(ctx, p.fed, p.plan(t)); err != store.ErrConflict || again.Session != nil {
				t.Fatal("duplicate login")
			}
			if err := other.Consume(ctx, p.fed, nil, nil); err != store.ErrConflict {
				t.Fatal("claimed again")
			}
			u, b, err := p.service.AuthenticateSession(ctx, out.Session.Token)
			accessOK(t, err)
			if !IsSplitSAMLUser(u) || len(u.TeamGrants) != 0 || b.Projected {
				t.Fatal("unexpected projection")
			}
			if target == store.PlatformTarget {
				if !b.PlatformAdmin || len(b.TenantIDs) != 2 || u.Role != "admin" {
					t.Fatal("missing explicit platform assignment")
				}
				switched, err := p.service.SwitchTenant(ctx, out.Session.Token, b.ActiveTenantID, splitSecond)
				accessOK(t, err)
				if switched.ActiveTenantID != splitSecond || switched.User.Role != "admin" {
					t.Fatal("unavailable administrator switch")
				}
			} else {
				if b.PlatformAdmin || len(b.TenantIDs) != 1 || b.ActiveTenantID != target || u.Role != "viewer" {
					t.Fatal("excess access")
				}
				sibling := splitFirst
				if sibling == target {
					sibling = splitSecond
				}
				if _, err := p.service.SwitchTenant(ctx, out.Session.Token, target, sibling); err == nil {
					t.Fatal("crossed tenant boundary")
				}
			}
			if p.login(t).User.ID != u.ID || p.checks != 4 || samlCount(t, p.service.DB.SQL(), "SELECT count(*) FROM audit_log WHERE action=?", platformSAMLRegistered) != 1 {
				t.Fatal("repeat login changed account")
			}
			for _, c := range p.cells {
				if samlCount(t, c.DB.SQL(), "SELECT count(*) FROM users") != 0 {
					t.Fatal("wrote cell account")
				}
			}
			if samlCount(t, p.cells[b.ActiveTenantID].DB.SQL(), "SELECT count(*) FROM audit_log WHERE actor=? AND action='session.tenant_entered' AND outcome='intended'", u.ID) < 1 {
				t.Fatal("missing cell intent")
			}
		})
	}
}
