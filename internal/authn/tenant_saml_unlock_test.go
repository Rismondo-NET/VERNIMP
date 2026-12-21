package authn

import (
	"context"
	"database/sql"
	"encoding/json"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/authn/entraid"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/samldouble"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

func TestTenantSAMLUnlockSubject(t *testing.T) {
	t.Parallel()
	zero := strings.Map(func(r rune) rune {
		if r == '-' {
			return r
		}
		return '0'
	}, accessGuest)
	upper := accessGuest[:len(accessGuest)-1] + "A"
	for _, body := range []string{`null`, `""`, `true`, `[]`, `"not-an-id"`, `"` + zero + `"`, `"` + upper + `"`, `"` + accessGuest + `","unlockSubject":"` + accessGuest + `"`} {
		if json.Unmarshal([]byte(`{"unlockSubject":`+body+`}`), &TenantSAMLConfig{}) == nil {
			t.Fatal("invalid or duplicate subject accepted")
		}
	}
	var cfg TenantSAMLConfig
	accessOK(t, json.Unmarshal([]byte(`{"unlockSubject":"`+accessGuest+`"}`), &cfg))
	if cfg.UnlockSubject != accessGuest {
		t.Fatal("subject not pinned")
	}
}

func unlockSite(t *testing.T, target string) (*platformLoginSite, Session, TenantSAMLConfig) {
	t.Helper()
	f := prepareSplitSAML(t)
	a, b := f.activateCells(t)
	p := bindPlatformLogin(t, target, f, a, b)
	t.Cleanup(func() { p.local.Zero() })
	local, err := p.service.Login(t.Context(), p.root.Username, p.local, "192.0.2.9")
	accessOK(t, err)
	cfg, err := store.GetSignInSettings(t.Context(), p.service.DB.SQL())
	accessOK(t, err)
	return p, local, TenantSAMLConfig{TenantID: accessDirectory, UnlockSubject: accessGuest, ExpectedVersion: cfg.Version}
}

func (p *platformLoginSite) withdraw(t *testing.T, groups ...string) {
	t.Helper()
	out, err := p.fed.SignInSplitSAML(t.Context(), p.answer(t, groups...), p.plan(t))
	if err != nil || out.Problem != entraid.NoRole || out.Session != nil {
		t.Fatal("expected a committed withdrawal")
	}
}

func TestSplitSAMLPlatformUnlock(t *testing.T) {
	t.Parallel()
	for _, target := range []string{splitSecond, store.PlatformTarget} {
		t.Run(target, func(t *testing.T) {
			ctx := t.Context()
			p, local, in := unlockSite(t, target)
			db := p.service.DB.SQL()
			prev := p.login(t)
			if err := p.fed.ConfigureTenantSAML(ctx, prev.Token, prev.ActiveTenantID, "192.0.2.9", p.local, in); err != ErrSession {
				t.Fatal("directory actor accepted")
			}
			p.withdraw(t, accessGroup)
			pending := p.answer(t, splitOtherGroup)
			claimed, err := p.fed.VerifySplitSAML(ctx, p.answer(t, splitOtherGroup))
			accessOK(t, err)
			before, err := store.GetSignInSettings(ctx, db)
			accessOK(t, err)
			head, err := p.service.Audit.Head(ctx)
			accessOK(t, err)
			race := make(chan error, 2)
			start := make(chan struct{})
			for range 2 {
				go func() {
					<-start
					race <- p.fed.ConfigureTenantSAML(ctx, local.Token, local.ActiveTenantID, "192.0.2.9", p.local, in)
				}()
			}
			close(start)
			a, b := <-race, <-race
			if !(a == nil && b == store.ErrConflict || b == nil && a == store.ErrConflict) {
				t.Fatalf("expected one successful unlock, got %v and %v", a, b)
			}
			got, err := store.GetSignInSettings(ctx, db)
			accessOK(t, err)
			before.Version++
			before.Updated = p.clk.Now()
			if !reflect.DeepEqual(before, got) {
				t.Fatal("policy changed beyond the epoch")
			}
			end, err := p.service.Audit.Head(ctx)
			accessOK(t, err)
			var detail string
			accessOK(t, db.QueryRowContext(ctx, `SELECT detail FROM audit_log WHERE actor=? AND action=? AND object_id=? AND seq=?`, p.root.ID, platformSAMLUnlocked, prev.User.ID, end.Seq).Scan(&detail))
			if end.Seq != head.Seq+2 || strings.Contains(detail, accessGuest) || strings.Contains(detail, accessDirectory) || strings.Contains(detail, splitOtherGroup) {
				t.Fatal("unexpected unlock audit")
			}
			if samlCount(t, db, "SELECT count(*) FROM sessions WHERE user_id=?", prev.User.ID) != 0 || samlCount(t, db, "SELECT count(*) FROM platform_verified_groups WHERE user_id=?", prev.User.ID) != 0 {
				t.Fatal("unlock granted access directly")
			}
			if _, _, err := p.service.AuthenticateSession(ctx, prev.Token); err != ErrSession {
				t.Fatal("old session survived")
			}
			if out, err := p.fed.SignInSplitSAML(ctx, pending, p.plan(t)); err == nil || out.Session != nil {
				t.Fatal("old pending response accepted")
			}
			if out, err := claimed.SignIn(ctx, p.fed, p.plan(t)); err == nil || out.Session != nil {
				t.Fatal("old verified response accepted")
			}
			// A new flow cannot reuse authentication from the instant of release.
			fresh, err := p.fed.StartSplitSAML(ctx)
			accessOK(t, err)
			req := samldouble.ParseRequest(t, fresh.URL)
			p.clk.Advance(time.Second)
			l := samldouble.Login{RequestID: req.ID, EntityID: req.Issuer, ACS: req.ACS, ObjectID: accessGuest, Name: "Guest", Groups: []string{splitOtherGroup}, IssueInstant: p.clk.Now(), AuthnInstant: got.Updated, SignBoth: true}
			response := Callback{State: req.RelayState, Cookie: fresh.Cookie, SAMLResponse: p.idp.Response(t, l)}
			if out, err := p.fed.SignInSplitSAML(ctx, response, p.plan(t)); err == nil || out.Session != nil {
				t.Fatal("stale authentication accepted")
			}
			current := p.login(t)
			user, session, err := p.service.AuthenticateSession(ctx, current.Token)
			accessOK(t, err)
			if user.ID != prev.User.ID || user.Role != prev.User.Role || session.PlatformAdmin != prev.PlatformAdmin || session.ActiveTenantID != prev.ActiveTenantID {
				t.Fatal("identity or authority changed")
			}
			p.withdraw(t, splitOtherGroup, accessGroup)
			accessOK(t, store.SetUserDisabled(ctx, db, user.ID, false))
			p.withdraw(t, splitOtherGroup)
			in.ExpectedVersion++
			accessOK(t, p.fed.ConfigureTenantSAML(ctx, local.Token, local.ActiveTenantID, "192.0.2.9", p.local, in))
			p.withdraw(t, splitOtherGroup, accessGroup)
		})
	}
}

func TestSplitSAMLPlatformUnlockReject(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	p, local, in := unlockSite(t, splitSecond)
	db := p.service.DB.SQL()
	prev := p.login(t)
	attempt := func(req TenantSAMLConfig) error {
		return p.fed.ConfigureTenantSAML(ctx, local.Token, local.ActiveTenantID, "192.0.2.9", p.local, req)
	}
	if attempt(in) != store.ErrConflict {
		t.Fatal("enabled account accepted")
	}
	accessOK(t, store.SetUserDisabled(ctx, db, prev.User.ID, true))
	if attempt(in) != store.ErrConflict {
		t.Fatal("disabled bit without denial accepted")
	}
	p.withdraw(t, accessGroup)
	if err := p.fed.ConfigureTenantSAML(ctx, local.Token, local.ActiveTenantID, "192.0.2.9", vault.Secret{}, in); err != ErrCredentials {
		t.Fatal("unconfirmed password accepted")
	}
	head, err := p.service.Audit.Head(ctx)
	accessOK(t, err)
	for _, change := range []func(*TenantSAMLConfig){
		func(c *TenantSAMLConfig) { c.TenantID = accessGuest },
		func(c *TenantSAMLConfig) { c.UnlockSubject = accessDirectory },
		func(c *TenantSAMLConfig) { c.ExpectedVersion-- },
		func(c *TenantSAMLConfig) { c.Disable = true },
		func(c *TenantSAMLConfig) { c.EntityID = "https://other.example.test" },
		func(c *TenantSAMLConfig) { c.SigningCertificate = "invalid" },
		func(c *TenantSAMLConfig) { c.Groups = []TenantSAMLGroup{} },
	} {
		req := in
		change(&req)
		if attempt(req) != store.ErrConflict {
			t.Fatal("unbound or mixed request accepted")
		}
	}
	observed, drift := false, false
	p.service.Audit.Observe(func(ctx context.Context, tx *sql.Tx, e audit.Event, _ time.Time) error {
		if drift {
			if e.Action == "directory.saml_platform_configured" {
				observed = true
				_, err := tx.ExecContext(ctx, "UPDATE users SET disabled=disabled WHERE id=?", prev.User.ID)
				return err
			}
			return nil
		}
		if e.Action == platformSAMLUnlocked {
			observed = true
			return store.ErrConflict
		}
		return nil
	})
	if attempt(in) != store.ErrConflict || !observed {
		t.Fatal("unlock audit failure ignored")
	}
	observed, drift = false, true
	if attempt(in) != store.ErrConflict || !observed {
		t.Fatal("extra writer changes ignored")
	}
	got, err := p.service.Audit.Head(ctx)
	accessOK(t, err)
	cfg, err := store.GetSignInSettings(ctx, db)
	accessOK(t, err)
	if got != head || cfg.Version != in.ExpectedVersion || samlCount(t, db, "SELECT count(*) FROM users WHERE id=? AND disabled=1", prev.User.ID) != 1 {
		t.Fatal("partial recovery survived rollback")
	}
}
