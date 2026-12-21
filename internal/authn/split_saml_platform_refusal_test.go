package authn

import (
	"context"
	"crypto/rand"
	"database/sql"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/authn/entraid"
	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/samldouble"
)

func TestSplitSAMLPlatformWithdrawal(t *testing.T) {
	t.Parallel()
	for _, mode := range []string{"loss", "two groups", "missing", "mapping", "mcp", "untrusted", "changed rights", "old flow"} {
		t.Run(mode, func(t *testing.T) {
			ctx := t.Context()
			p := newPlatformLogin(t, store.PlatformTarget)
			prev := p.login(t)
			db := p.service.DB.SQL()
			id := prev.User.ID
			old := p.answer(t, splitOtherGroup)
			in := p.answer(t, accessGroup)
			switch mode {
			case "old flow": // A positive assertion issued before the loss is spent last.
			case "untrusted":
				in.SAMLResponse = "!"
			case "two groups":
				in = p.answer(t, splitOtherGroup, accessGroup)
			case "missing":
				in = p.answer(t)
			case "mapping":
				p.lossMapping(t, splitFirst, splitOtherGroup, authz.Viewer)
				in = p.answer(t, splitOtherGroup)
			case "changed rights":
				_, err := db.ExecContext(ctx, "UPDATE tenant_role_mappings SET target=?,tenant_id=?,role='viewer'", splitSecond, splitSecond)
				accessOK(t, err)
				in = p.answer(t, splitOtherGroup)
			case "mcp":
				var key [32]byte
				_, err := rand.Read(key[:])
				accessOK(t, err)
				accessOK(t, store.CreateMCPToken(ctx, db, store.MCPToken{ID: store.NewID("mcp"), Name: "fixture", UserID: id, CreatedBy: id, Created: p.clk.Now()}, key))
				accessOK(t, store.RecordDirectoryVerification(ctx, db, id, p.clk.Now()))
				accessOK(t, store.CreateSignInFlow(ctx, db, store.SignInFlow{ID: store.NewID("sfl"), UserID: id, SessionHash: digest(prev.Token), State: store.FlowPending, Purpose: PurposeApproval, StateHash: digest(store.NewID("fixture")), Created: p.clk.Now(), Expires: p.clk.Now().Add(time.Minute)}))
				accessOK(t, p.service.DB.Tx(ctx, func(tx *sql.Tx) error {
					return store.ReplaceVerifiedTeamGroups(ctx, tx, id, SourceDirectory, []string{splitOtherGroup})
				}))
			}
			out, err := p.fed.SignInSplitSAML(ctx, in, p.plan(t))
			if mode == "untrusted" {
				if err != store.ErrConflict || out.Session != nil {
					t.Fatal("untrusted response accepted")
				}
				_, _, err = p.service.AuthenticateSession(ctx, prev.Token)
				accessOK(t, err)
				return
			}
			if err != nil || out.Session != nil || out.Problem != entraid.NoRole || p.checks != 2 {
				t.Fatal("expected durable denial")
			}
			if _, _, err := p.service.AuthenticateSession(ctx, prev.Token); err != ErrSession {
				t.Fatal("old session survived")
			}
			if samlCount(t, db, "SELECT count(*) FROM users WHERE id=? AND disabled=1 AND directory_verified_ms IS NULL", id) != 1 {
				t.Fatal("account remained enabled")
			}
			for _, q := range []string{"sessions WHERE user_id=?", "platform_verified_groups WHERE user_id=?", "verified_team_groups WHERE user_id=?", "mcp_tokens WHERE revoked_ms IS NULL AND user_id=?", "sign_in_flows WHERE user_id=?"} {
				if samlCount(t, db, "SELECT count(*) FROM "+q, id) != 0 {
					t.Fatal("authority remained after denial")
				}
			}
			accessOK(t, store.SetUserDisabled(ctx, db, id, false))
			in = p.answer(t, splitOtherGroup)
			if mode == "old flow" {
				in = old
			}
			out, err = p.fed.SignInSplitSAML(ctx, in, p.plan(t))
			if err != nil || out.Session != nil || out.Problem != entraid.NoRole {
				t.Fatal("denied identity re-entered")
			}
		})
	}
}

func TestSplitSAMLPlatformGate(t *testing.T) {
	t.Parallel()
	for _, mode := range []string{"legacy", "forged username", "cell", "same name", "stale anchor", "unknown work", "no check", "bad callback", "dml", "observer", "registration observer", "late trigger", "disabled", "wrong generation", "two targets", "lost cookie", "guest work"} {
		t.Run(mode, func(t *testing.T) {
			ctx := t.Context()
			p := newPlatformLogin(t, splitSecond)
			db := p.service.DB.SQL()
			answer := p.answer(t, splitOtherGroup)
			plan := p.plan(t)
			u := store.User{ID: store.NewID("usr"), Username: platformSAMLName(accessDirectory, accessGuest), IDPTenant: accessDirectory, IDPSubject: accessGuest, Role: "viewer", DisplayName: "Guest", Created: p.clk.Now()}
			var sqlChange string
			switch mode {
			case "legacy", "forged username":
				if mode == "legacy" {
					u.Username = SourceDirectory + ":" + accessDirectory + ":" + accessGuest
				}
				accessOK(t, store.CreateUser(ctx, db, u))
			case "cell", "same name":
				if mode == "same name" {
					u.IDPSubject = accessDirectory
				}
				accessOK(t, store.CreateUser(ctx, p.cells[splitFirst].DB.SQL(), u))
			case "stale anchor":
				accessOK(t, p.service.Audit.Append(ctx, audit.Event{Actor: "system", Action: "fixture.next"}))
			case "guest work", "unknown work":
				action := SAMLGuestPreparedAction
				if mode == "unknown work" {
					action = SAMLRevocationAction
				}
				accessOK(t, p.service.Audit.Append(ctx, audit.Event{Actor: "system", Action: action}))
				plan = p.plan(t)
			case "no check":
				plan.Check = nil
			case "bad callback":
				plan.Check = func(context.Context, *sql.Tx, SAMLRevocationTarget, store.User, string) error {
					return store.ErrConflict
				}
			case "dml":
				plan.Check = func(ctx context.Context, tx *sql.Tx, t SAMLRevocationTarget, u store.User, _ string) error {
					_, err := tx.ExecContext(ctx, "UPDATE users SET disabled=1")
					return err
				}
			case "observer":
				sqlChange = "CREATE TRIGGER drift AFTER INSERT ON audit_log WHEN NEW.action='session.sign_in' BEGIN UPDATE users SET disabled=1; END"
			case "registration observer":
				sqlChange = "CREATE TRIGGER drift AFTER INSERT ON audit_log WHEN NEW.action='directory.saml_platform_registered' BEGIN UPDATE users SET disabled=1 WHERE idp_subject=''; END"
			case "late trigger":
				sqlChange = "CREATE TRIGGER last BEFORE UPDATE ON sign_in_flows WHEN NEW.state='used' BEGIN SELECT RAISE(IGNORE); END"
			case "disabled":
				sqlChange = "UPDATE sign_in_settings SET active=0"
			case "wrong generation":
				sqlChange = "UPDATE tenants SET generation=generation+1 WHERE is_default=0"
			case "two targets":
				p.lossMapping(t, splitFirst, splitOtherGroup, authz.Viewer)
			case "lost cookie":
				answer.Cookie = ""
			}
			if sqlChange != "" {
				_, err := db.ExecContext(ctx, sqlChange)
				accessOK(t, err)
			}
			out, err := p.fed.SignInSplitSAML(ctx, answer, plan)
			if out.Session != nil || (err == nil && out.Problem == "") {
				t.Fatal("unsafe admission")
			}
			if samlCount(t, db, "SELECT count(*) FROM sessions") != 0 || samlCount(t, db, "SELECT count(*) FROM audit_log WHERE action=?", platformSAMLRegistered) != 0 || samlCount(t, db, "SELECT count(*) FROM users WHERE disabled=1") != 0 {
				t.Fatal("failed admission persisted grants")
			}
		})
	}
}

func TestSplitSAMLPlatformSessionDrift(t *testing.T) {
	t.Parallel()
	for _, mode := range []string{"modified role", "missing registration", "legacy username", "deleted groups", "extra membership", "mixed mapping", "suspended"} {
		t.Run(mode, func(t *testing.T) {
			ctx := t.Context()
			p := newPlatformLogin(t, splitSecond)
			session := p.login(t)
			db := p.service.DB.SQL()
			id := session.User.ID
			switch mode {
			case "modified role":
				_, err := db.ExecContext(ctx, "UPDATE users SET role='admin' WHERE id=?", id)
				accessOK(t, err)
			case "missing registration":
				_, err := db.ExecContext(ctx, "UPDATE users SET created_ms=created_ms+1 WHERE id=?", id)
				accessOK(t, err)
			case "legacy username":
				_, err := db.ExecContext(ctx, "UPDATE users SET username=? WHERE id=?", SourceDirectory+":"+accessDirectory+":"+accessGuest, id)
				accessOK(t, err)
			case "deleted groups":
				_, err := db.ExecContext(ctx, "DELETE FROM platform_verified_groups WHERE user_id=?", id)
				accessOK(t, err)
			case "extra membership":
				accessOK(t, store.CreateTenantMember(ctx, db, store.TenantMember{UserID: id, Target: splitFirst, Role: string(authz.Admin), Created: p.clk.Now()}))
			case "mixed mapping":
				p.lossMapping(t, store.PlatformTarget, splitOtherGroup, authz.Admin)
			case "suspended":
				accessOK(t, store.ChangeTenantState(ctx, db, splitSecond, "active", "suspended", p.clk.Now()))
				if out, err := p.fed.SignInSplitSAML(ctx, p.answer(t, splitOtherGroup), p.plan(t)); err != store.ErrConflict || out.Session != nil {
					t.Fatal("suspended assignment accepted")
				}
				if samlCount(t, db, "SELECT count(*) FROM users WHERE id=? AND disabled=0", id) != 1 {
					t.Fatal("temporary suspension disabled account")
				}
			}
			if _, _, err := p.service.AuthenticateSession(ctx, session.Token); err != ErrSession {
				t.Fatal("session survived drift")
			}
			if samlCount(t, db, "SELECT count(*) FROM sessions WHERE user_id=?", id) != 0 {
				t.Fatal("session was not cleared")
			}
		})
	}
}

func TestSplitSAMLPlatformRotation(t *testing.T) {
	t.Parallel()
	for _, mode := range []string{"same", "entity", "target", "unrecorded", "old session retained"} {
		t.Run(mode, func(t *testing.T) {
			p := newPlatformLogin(t, splitSecond)
			ctx := t.Context()
			prev := p.login(t)
			old := p.answer(t, splitOtherGroup)
			p.clk.Advance(time.Second)
			p.idp = samldouble.New(t, accessDirectory, p.clk.Now())
			accessOK(t, p.service.DB.Tx(ctx, func(tx *sql.Tx) error {
				cfg, err := store.GetSignInSettings(ctx, tx)
				if err != nil {
					return err
				}
				cfg.SAMLSigningCertificate = p.idp.CertificatePEM()
				cfg.Version++
				cfg.Updated = p.clk.Now()
				if mode == "entity" {
					cfg.SAMLEntityID += "/other"
				}
				if err = store.PutSignInSettings(ctx, tx, cfg); err != nil {
					return err
				}
				if mode != "old session retained" {
					if err = store.DeleteDirectorySessions(ctx, tx); err != nil {
						return err
					}
				}
				if err = store.ReplacePlatformVerifiedGroups(ctx, tx, prev.User.ID, nil, p.clk.Now()); err != nil {
					return err
				}
				target := splitSecond
				if mode == "target" {
					target = splitFirst
				}
				if _, err = tx.ExecContext(ctx, "UPDATE tenant_role_mappings SET target=?,tenant_id=?,created_ms=?", target, target, store.Ms(p.clk.Now())); err != nil {
					return err
				}
				if mode == "unrecorded" {
					return nil
				}
				return p.service.Audit.AppendTx(ctx, tx, audit.Event{Actor: p.root.ID, Action: "directory.saml_platform_configured", ObjectType: "platform", Detail: map[string]any{"version": cfg.Version, "active": true, "assignments": 1}})
			}))
			if oldResult, err := p.fed.SignInSplitSAML(ctx, old, p.plan(t)); err != store.ErrConflict || oldResult.Session != nil {
				t.Fatal("stale configuration accepted")
			}
			out, err := p.fed.SignInSplitSAML(ctx, p.answer(t, splitOtherGroup), p.plan(t))
			accessOK(t, err)
			if mode == "same" {
				if out.Session == nil || out.Session.User.ID != prev.User.ID || out.Session.User.Role != "viewer" || out.Session.ActiveTenantID != splitSecond {
					t.Fatal("identical grant failed rotation")
				}
			} else if out.Session != nil || out.Problem == "" {
				t.Fatal("changed authority accepted")
			}
			if _, _, err := p.service.AuthenticateSession(ctx, prev.Token); err != ErrSession {
				t.Fatal("stale session survived rotation")
			}
		})
	}
}
