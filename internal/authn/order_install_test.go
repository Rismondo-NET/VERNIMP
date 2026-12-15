package authn

import (
	"context"
	"database/sql"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/authn/ldap"
	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

func orderInstallAccount(t *testing.T, s *Service, role authz.Role) (store.User, vault.Secret) {
	t.Helper()
	password := vault.SecretString(store.NewID("test"))
	t.Cleanup(password.Zero)
	u, err := s.CreateUser(t.Context(), "system", string(role), password, role)
	if err != nil {
		t.Fatal(err)
	}
	return u, password
}

func checkLoginConfirmations(t *testing.T, s *Service, session Session, at time.Time) {
	t.Helper()
	want := Confirmation{}
	if !at.IsZero() {
		want = Confirmation{Method: "session_login", At: at, Reused: true}
	}
	got, err := s.OrderInstallConfirmation(t.Context(), s.DB.SQL(), session.Token, session.User)
	if err != nil || got != want {
		t.Fatalf("order and installation confirmation = %+v, %v, want %+v", got, err, want)
	}
	renewal, err := s.RenewalConfirmation(t.Context(), s.DB.SQL(), session.Token, session.User)
	if err != nil || renewal != want {
		t.Fatalf("renewal confirmation = %+v, %v, want %+v", renewal, err, want)
	}
}

func TestOrderInstallChoiceIsPerAdminSessionOnly(t *testing.T) {
	t.Parallel()
	s, clk := newService(t)
	ctx := t.Context()
	u, password := orderInstallAccount(t, s, authz.Admin)
	ordinary, err := s.Login(ctx, u.Username, password, "test")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.RememberConfirmation(ctx, ordinary.Token, u, "password"); err != nil {
		t.Fatal(err)
	}
	created := clk.Now()
	chosen, err := s.LoginWithConfirmations(ctx, u.Username, password, "test", true, true)
	if err != nil {
		t.Fatal(err)
	}
	checkLoginConfirmations(t, s, chosen, created)
	checkLoginConfirmations(t, s, ordinary, time.Time{})
	if proof, err := s.RecentConfirmation(ctx, s.DB.SQL(), chosen.Token, u); err != nil || !proof.At.IsZero() {
		t.Fatalf("sign-in opened the recent approval window: %+v, %v", proof, err)
	}
	rows, _, err := s.Audit.Recent(ctx, 2)
	if err != nil || len(rows) != 2 || rows[0].Action != "session.sign_in" || rows[0].Actor != u.ID ||
		rows[0].Detail["orderInstallConfirm"] != true || rows[1].Detail["orderInstallConfirm"] == true ||
		rows[0].Detail["renewalConfirm"] != true || rows[1].Detail["renewalConfirm"] == true {
		t.Fatalf("the audit did not distinguish the two sign-ins: %v", err)
	}
	viewer, viewerPassword := orderInstallAccount(t, s, authz.Viewer)
	limited, err := s.LoginWithConfirmations(ctx, viewer.Username, viewerPassword, "test", true, true)
	if err != nil || limited.choices.any() {
		t.Fatalf("a non-admin should receive an ordinary session: %v", err)
	}
	checkLoginConfirmations(t, s, limited, time.Time{})
	for _, invalid := range []store.User{
		{ID: viewer.ID, Role: u.Role},
		{ID: u.ID, Role: viewer.Role},
		{ID: u.ID, Role: u.Role, Disabled: true},
		{ID: u.ID, Role: u.Role, IDPTenant: SourceLDAP, IDPSubject: "other"},
		{ID: u.ID, Role: u.Role, IDPTenant: "directory", IDPSubject: "other"},
	} {
		checkLoginConfirmations(t, s, Session{Token: chosen.Token, User: invalid}, time.Time{})
	}
	clk.Advance(RecentConfirmationLifetime + time.Minute)
	checkLoginConfirmations(t, s, chosen, created)
	if err := s.Logout(ctx, chosen.Token, u.ID); err != nil {
		t.Fatal(err)
	}
	checkLoginConfirmations(t, s, chosen, time.Time{})
}

func TestOrderInstallChoiceRequiresLiveSession(t *testing.T) {
	t.Parallel()
	s, clk := newService(t)
	ctx := t.Context()
	u, password := orderInstallAccount(t, s, authz.Admin)
	created := clk.Now()
	session, err := s.LoginWithConfirmations(ctx, u.Username, password, "test", true, true)
	if err != nil {
		t.Fatal(err)
	}
	clk.StepBack(time.Millisecond)
	checkLoginConfirmations(t, s, session, time.Time{})
	clk.Set(created.Add(SessionIdle))
	checkLoginConfirmations(t, s, session, created)
	if _, err := s.Authenticate(ctx, session.Token); err != nil {
		t.Fatal(err)
	}
	clk.StepBack(time.Minute)
	checkLoginConfirmations(t, s, session, time.Time{})
	clk.Set(created.Add(2*SessionIdle + time.Millisecond))
	checkLoginConfirmations(t, s, session, time.Time{})
	if _, err := s.Authenticate(ctx, session.Token); !errors.Is(err, ErrSession) {
		t.Fatalf("idle session: %v", err)
	}
	clk.StepBack(time.Minute)
	checkLoginConfirmations(t, s, session, time.Time{})
}

// Exercise the session transaction with synthetic results of a verified bind.
func TestOrderInstallLDAPChoiceFollowsCurrentDirectoryRoleAndPolicy(t *testing.T) {
	t.Parallel()
	s, clk := newService(t)
	ctx := t.Context()
	f := Federation{Service: s}
	settings := LDAPSettings{LDAPSignIn: store.LDAPSignIn{Version: 1, Active: true, SessionMinutes: 20}}
	if err := store.PutLDAPSignIn(ctx, s.DB.SQL(), settings.LDAPSignIn); err != nil {
		t.Fatal(err)
	}
	signIn := func(role authz.Role, request bool) Session {
		t.Helper()
		who := ldap.Identity{Subject: "subject", Login: "admin@example.test"}
		who.Role = role
		session, err := f.openLDAPSession(ctx, settings, who, "test", LoginChoices{OrderInstall: request, Renewal: request})
		if err != nil {
			t.Fatal(err)
		}
		return session
	}
	created := clk.Now()
	first := signIn(authz.Admin, true)
	checkLoginConfirmations(t, s, first, created)
	checkLoginConfirmations(t, s, signIn(authz.Viewer, true), time.Time{})
	checkLoginConfirmations(t, s, first, time.Time{})
	checkLoginConfirmations(t, s, signIn(authz.Admin, false), time.Time{})
	checkLoginConfirmations(t, s, first, time.Time{})
	second := signIn(authz.Admin, true)
	checkLoginConfirmations(t, s, second, created)
	clk.Advance(20 * time.Minute)
	checkLoginConfirmations(t, s, second, time.Time{})
	third := signIn(authz.Admin, true)
	settings.SessionMinutes = 5
	if err := store.PutLDAPSignIn(ctx, s.DB.SQL(), settings.LDAPSignIn); err != nil {
		t.Fatal(err)
	}
	clk.Advance(5 * time.Minute)
	checkLoginConfirmations(t, s, third, time.Time{})

	fourth := signIn(authz.Admin, true)
	checkLoginConfirmations(t, s, fourth, clk.Now())
	if err := s.DB.Tx(ctx, func(tx *sql.Tx) error {
		if err := store.SetUserDisabled(ctx, tx, fourth.User.ID, true); err != nil {
			return err
		}
		proof, renewal, err := s.LoginConfirmations(ctx, tx, fourth.Token, fourth.User)
		if err != nil {
			return err
		}
		if !proof.At.IsZero() || !renewal.At.IsZero() {
			return errors.New("the check missed a disable in the action's transaction")
		}
		return store.SetUserDisabled(ctx, tx, fourth.User.ID, false)
	}); err != nil {
		t.Fatal(err)
	}
	checkLoginConfirmations(t, s, fourth, time.Time{})
}

func TestOrderInstallFailedSignInLeavesNoSession(t *testing.T) {
	t.Parallel()
	s, _ := newService(t)
	ctx := t.Context()
	u, password := orderInstallAccount(t, s, authz.Admin)
	if _, err := s.LoginWithConfirmations(ctx, u.Username, vault.Secret{}, "test", true, true); !errors.Is(err, ErrCredentials) {
		t.Fatalf("missing password: %v", err)
	}
	failed := errors.New("audit projection refused")
	s.Audit.Observe(func(context.Context, *sql.Tx, audit.Event, time.Time) error { return failed })
	session, err := s.LoginWithConfirmations(ctx, u.Username, password, "test", true, true)
	if !errors.Is(err, failed) || session.Token != "" {
		t.Fatalf("failed transaction returned a session or the wrong error: %v", err)
	}
	var count int
	if err := s.DB.SQL().QueryRowContext(ctx, "SELECT count(*) FROM sessions").Scan(&count); err != nil || count != 0 {
		t.Fatalf("failed sign-in persisted %d sessions: %v", count, err)
	}
}

func TestRenewalConfirmationClearsOnIdentityChange(t *testing.T) {
	t.Parallel()
	s, clk := newService(t)
	ctx := t.Context()
	u, password := orderInstallAccount(t, s, authz.Admin)
	login, err := s.LoginWithConfirmations(ctx, u.Username, password, "test", false, true)
	if err != nil {
		t.Fatal(err)
	}
	orders, renewal, err := s.LoginConfirmations(ctx, s.DB.SQL(), login.Token, u)
	if err != nil || !orders.At.IsZero() || !renewal.At.Equal(clk.Now()) {
		t.Fatalf("independent renewal-only choice: %+v, %+v, %v", orders, renewal, err)
	}
	// Even restoring the old hash cannot resurrect the previous choice.
	if err := s.DB.Tx(ctx, func(tx *sql.Tx) error {
		for _, hash := range []string{"", u.PasswordHash} {
			if _, err := tx.ExecContext(ctx, "UPDATE users SET password_hash=? WHERE id=?", hash, u.ID); err != nil {
				return err
			}
		}
		proof, err := s.RenewalConfirmation(ctx, tx, login.Token, u)
		if !proof.At.IsZero() {
			t.Error("password change missed before commit")
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
	checkLoginConfirmations(t, s, login, time.Time{})
}

func TestRenewalConfirmationUpgradePreservesOnlyExplicitChoices(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	old, err := store.OpenMigrationReference(ctx, 60, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer old.Close()
	if _, err := old.SQL().ExecContext(ctx, `INSERT INTO users (id, username, password_hash, role, created_ms)
		VALUES ('usr_fixture','admin','','admin',1);
		INSERT INTO sessions (id_hash,user_id,csrf_hash,created_ms,expires_ms,last_seen_ms,order_install_confirm)
		VALUES ('fixture','usr_fixture','fixture',1,100,1,1);`); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "upgrade.db")
	if _, err := old.SQL().ExecContext(ctx, "VACUUM INTO ?", path); err != nil {
		t.Fatal(err)
	}
	db, err := store.Open(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	var orders, renewal bool
	if err := db.SQL().QueryRowContext(ctx, `SELECT order_install_confirm, renewal_confirm FROM sessions WHERE id_hash='fixture'`).
		Scan(&orders, &renewal); err != nil || !orders || renewal {
		t.Fatalf("pre-upgrade session has new choices: orders=%t renewal=%t err=%v", orders, renewal, err)
	}
}
