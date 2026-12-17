package authn_test

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/approval"
	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/authn"
	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/dbfixture"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

type revocationFixture struct {
	auth       *authn.Service
	approvals  *approval.Service
	root, user store.User
	session    authn.Session
	claim      store.DirectoryClaim
}

func mustAccess(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}
func newRevocation(t *testing.T, external bool) *revocationFixture {
	t.Helper()
	ctx := t.Context()
	path := filepath.Join(t.TempDir(), "access.db")
	dbfixture.Seed(t, path)
	db, err := store.Open(ctx, path)
	mustAccess(t, err)
	t.Cleanup(func() { db.Close() })
	q := db.SQL()
	clk := clock.NewFake(time.Date(2026, 10, 1, 12, 0, 0, 0, time.UTC))
	writer := audit.New(db, clk)
	f := &revocationFixture{auth: authn.New(db, clk, writer), approvals: &approval.Service{DB: db, Clock: clk, Audit: writer}}
	pw := vault.SecretString(store.NewID("fixture"))
	defer pw.Zero()
	f.root, err = f.auth.CreateUser(ctx, "system", "recovery", pw, authz.Admin)
	mustAccess(t, err)
	mustAccess(t, store.SetDatabaseRole(ctx, q, store.DatabaseRole{Role: "combined"}, store.DatabaseRole{Role: "platform", Preparing: true}))
	mustAccess(t, f.auth.PrepareTenantAccess(ctx, "first", "First"))
	if external {
		f.user = store.User{ID: store.NewID("usr"), Username: "directory-user", Role: "admin", IDPTenant: "00000000-0000-4000-8000-000000000017", IDPSubject: "00000000-0000-4000-8000-000000000016", Created: clk.Now()}
		mustAccess(t, store.CreateUser(ctx, q, f.user))
		f.claim = store.DirectoryClaim{Source: "entra", Kind: "group", Value: "00000000-0000-4000-8000-000000000015"}
		mustAccess(t, store.CreateTenantRoleMapping(ctx, q, store.TenantRoleMapping{DirectoryClaim: f.claim, Target: "first", Role: "admin", DisplayName: "Approvers", Created: clk.Now()}))
		mustAccess(t, db.Tx(ctx, func(tx *sql.Tx) error {
			return store.ReplacePlatformVerifiedGroups(ctx, tx, f.user.ID, []store.DirectoryClaim{f.claim}, clk.Now())
		}))
		mustAccess(t, store.CreateSession(ctx, q, store.Session{IDHash: store.NewID("fixture"), CSRFHash: store.NewID("fixture"), UserID: f.user.ID, Created: clk.Now(), LastSeen: clk.Now(), Expires: clk.Now().Add(time.Hour)}))
	} else {
		f.user, err = f.auth.CreateUser(ctx, f.root.ID, "approver", pw, authz.Admin)
		mustAccess(t, err)
		f.session, err = f.auth.Login(ctx, f.user.Username, pw, "fixture")
		mustAccess(t, err)
	}
	mustAccess(t, store.CreateCAProfile(ctx, q, store.CAProfile{ID: "ca", Name: "Lab", DirectoryURL: "https://ca.example.test/directory", Environment: store.EnvLab, Created: clk.Now()}))
	mustAccess(t, store.CreateCertificate(ctx, q, store.Certificate{ID: "cert", Name: "Lab", Names: []string{"host.example.test"}, CAProfileID: "ca", Environment: store.EnvLab, KeyPolicy: "ecdsa-p256", Created: clk.Now()}))
	return f
}
func (f *revocationFixture) create(ctx context.Context) error {
	_, err := f.approvals.Create(ctx, f.user.ID, approval.CreateInput{Kind: approval.SingleUse, Action: approval.ActionIssue, Objects: []approval.Ref{{Type: "certificate", ID: "cert"}}})
	return err
}
func (f *revocationFixture) remove(ctx context.Context, change authn.AccessChange) error {
	if f.user.External() {
		return f.auth.RemoveMapping(ctx, f.root.ID, "first", f.claim, change)
	}
	return f.auth.RemoveMember(ctx, f.root.ID, "first", f.user.ID, change)
}
func (f *revocationFixture) changed(ctx context.Context, tx *sql.Tx, actor, id string, revoke bool) error {
	_, err := f.approvals.ApproverChanged(ctx, tx, actor, id, revoke)
	return err
}
func (f *revocationFixture) count(t *testing.T, query string, want int) {
	t.Helper()
	var n int
	mustAccess(t, f.auth.DB.SQL().QueryRowContext(t.Context(), query).Scan(&n))
	if n != want {
		t.Fatalf("%s: got %d, want %d", query, n, want)
	}
}
func TestAccessRemovalAtomic(t *testing.T) {
	for name, external := range map[string]bool{"membership": false, "mapping": true} {
		t.Run(name, func(t *testing.T) {
			ctx := t.Context()
			f := newRevocation(t, external)
			q := f.auth.DB.SQL()
			now := f.auth.Clock.Now()
			id := f.user.ID
			mustAccess(t, f.create(ctx))
			_, err := q.ExecContext(ctx, `INSERT INTO approvals(id,kind,state,certificate_id,created_by,created_ms,expires_ms) VALUES ('standing','standing','active','cert',?,?,?),('spent','single_use','used','cert',?,?,?)`, id, store.Ms(now), store.Ms(now.Add(time.Hour)), id, store.Ms(now), store.Ms(now.Add(time.Hour)))
			mustAccess(t, err)
			mustAccess(t, store.CreateMCPToken(ctx, q, store.MCPToken{ID: store.NewID("mcp"), Name: "fixture", UserID: id, CreatedBy: id, Created: now}, sha256.Sum256([]byte(store.NewID("fixture")))))
			for _, state := range []string{store.FlowPending, store.FlowExchanging, store.FlowConfirmed, store.FlowUsed} {
				mustAccess(t, store.CreateSignInFlow(ctx, q, store.SignInFlow{ID: store.NewID("flow"), StateHash: store.NewID("fixture"), BindingHash: store.NewID("fixture"), Purpose: authn.PurposeApproval, UserID: id, State: state, Created: now, Expires: now.Add(time.Minute)}))
			}
			check := func(removed int) {
				t.Helper()
				f.count(t, `SELECT count(*) FROM users WHERE disabled=1`, removed)
				f.count(t, `SELECT count(*) FROM approvals WHERE kind='single_use' AND state='active'`, 1-removed)
				f.count(t, `SELECT count(*) FROM approvals WHERE state='revoked'`, removed)
				f.count(t, `SELECT count(*) FROM approvals WHERE id='spent' AND state='used'`, 1)
				f.count(t, `SELECT count(*) FROM approvals WHERE id='standing' AND state='active'`, 1)
				f.count(t, `SELECT count(*) FROM alerts WHERE object_id='standing' AND condition='approver_disabled' AND state='open'`, removed)
				f.count(t, `SELECT count(*) FROM sessions`, 1-removed)
				f.count(t, `SELECT count(*) FROM mcp_tokens WHERE revoked_ms IS NOT NULL`, removed)
				f.count(t, `SELECT count(*) FROM sign_in_flows WHERE state<>'used'`, 3*(1-removed))
				f.count(t, `SELECT count(*) FROM sign_in_flows WHERE state='used'`, 1)
			}
			stop := errors.New("fixture rollback")
			err = f.remove(ctx, func(ctx context.Context, tx *sql.Tx, actor, user string, revoke bool) error {
				if err := f.changed(ctx, tx, actor, user, revoke); err != nil {
					return err
				}
				return stop
			})
			if !errors.Is(err, stop) {
				t.Fatalf("expected rollback: %v", err)
			}
			check(0)
			mustAccess(t, f.remove(ctx, f.changed))
			check(1)
			if _, err := f.auth.SetDisabled(ctx, f.root.ID, id, false, nil); !errors.Is(err, store.ErrConflict) {
				t.Fatalf("enabled a projection without a grant: %v", err)
			}
			mustAccess(t, f.auth.DB.Tx(ctx, func(tx *sql.Tx) error { return f.changed(ctx, tx, f.root.ID, id, true) }))
			check(1)
		})
	}
}

func TestAccessRemovalSurvivingGrants(t *testing.T) {
	ctx := t.Context()
	f := newRevocation(t, true)
	q := f.auth.DB.SQL()
	now := f.auth.Clock.Now()
	second := store.DirectoryClaim{Source: "entra", Kind: "app_role", Value: "Fixture.Admin"}
	reader := store.DirectoryClaim{Source: "entra", Kind: "app_role", Value: "Fixture.Reader"}
	for _, c := range []store.DirectoryClaim{f.claim, second} {
		mustAccess(t, store.CreateTenantRoleMapping(ctx, q, store.TenantRoleMapping{DirectoryClaim: c, Target: store.PlatformTarget, DisplayName: "Recovery", Role: "admin", Created: now}))
	}
	mustAccess(t, store.CreateTenantRoleMapping(ctx, q, store.TenantRoleMapping{DirectoryClaim: reader, Target: "first", DisplayName: "Readers", Role: "viewer", Created: now}))
	mustAccess(t, f.auth.DB.Tx(ctx, func(tx *sql.Tx) error {
		return store.ReplacePlatformVerifiedGroups(ctx, tx, f.user.ID, []store.DirectoryClaim{f.claim, second, reader}, now)
	}))
	mustAccess(t, f.create(ctx))
	mustAccess(t, f.auth.RemoveMapping(ctx, f.root.ID, store.PlatformTarget, second, f.changed))
	f.count(t, `SELECT count(*) FROM sessions`, 1)
	mustAccess(t, f.auth.RemoveMapping(ctx, f.root.ID, store.PlatformTarget, f.claim, f.changed))
	f.count(t, `SELECT count(*) FROM sessions`, 0)
	f.count(t, `SELECT count(*) FROM approvals WHERE state='active'`, 1)
	mustAccess(t, f.remove(ctx, f.changed))
	f.count(t, `SELECT count(*) FROM users WHERE role='viewer' AND disabled=0`, 1)
	f.count(t, `SELECT count(*) FROM approvals WHERE state='revoked'`, 1)
}

// Pause the first writer inside its immediate transaction. Both admissions
// use the same session and the real confirmation check, never a timer.
func TestAccessRemovalAgainstApproval(t *testing.T) {
	for name, approvalFirst := range map[string]bool{"approval-first": true, "removal-first": false} {
		t.Run(name, func(t *testing.T) {
			ctx := t.Context()
			f := newRevocation(t, false)
			locked, otherStarted := make(chan struct{}), make(chan struct{})
			admission, removal := make(chan error, 1), make(chan error, 1)
			admit := func() {
				if !approvalFirst {
					close(otherStarted)
				}
				admission <- f.create(approval.WithConfirmation(ctx, authn.Confirmation{At: f.auth.Clock.Now()}, func(ctx context.Context, q store.Querier) error {
					if approvalFirst {
						close(locked)
						<-otherStarted
					}
					ok, err := f.auth.ConfirmationSessionValid(ctx, q, f.session.Token, f.user)
					if err != nil {
						return err
					}
					if !ok {
						return authn.ErrSession
					}
					return nil
				}))
			}
			remove := func() {
				if approvalFirst {
					close(otherStarted)
				}
				removal <- f.remove(ctx, func(ctx context.Context, tx *sql.Tx, actor, user string, revoke bool) error {
					if !approvalFirst {
						close(locked)
						<-otherStarted
					}
					return f.changed(ctx, tx, actor, user, revoke)
				})
			}
			if approvalFirst {
				go admit()
			} else {
				go remove()
			}
			select {
			case <-locked:
			case err := <-admission:
				t.Fatalf("approval missed lock barrier: %v", err)
			case err := <-removal:
				t.Fatalf("removal missed lock barrier: %v", err)
			}
			if approvalFirst {
				go remove()
			} else {
				go admit()
			}
			removeErr, admitErr := <-removal, <-admission
			mustAccess(t, removeErr)
			if approvalFirst {
				mustAccess(t, admitErr)
				f.count(t, `SELECT count(*) FROM approvals WHERE state='revoked'`, 1)
			} else if !errors.Is(admitErr, authn.ErrSession) {
				t.Fatalf("stale confirmation: %v", admitErr)
			}
			f.count(t, `SELECT count(*) FROM approvals WHERE state='active'`, 0)
		})
	}
}
