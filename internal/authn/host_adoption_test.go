package authn

import (
	"database/sql"
	"errors"
	"fmt"
	"path/filepath"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/authn/ldap"
	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

// adoptionAccount creates a uniquely named account, so a test can hold
// several of one role.
func adoptionAccount(t *testing.T, s *Service, role authz.Role) (store.User, vault.Secret) {
	t.Helper()
	password := vault.SecretString(store.NewID("test"))
	t.Cleanup(password.Zero)
	u, err := s.CreateUser(t.Context(), "system", store.NewID(string(role)), password, role)
	if err != nil {
		t.Fatal(err)
	}
	return u, password
}

// wantChoices builds the expected lookup for a session signed in at at.
func wantChoices(c LoginChoices, at time.Time) SessionConfirmations {
	proof := Confirmation{Method: "session_login", At: at, Reused: true}
	var out SessionConfirmations
	if c.OrderInstall {
		out.OrderInstall = proof
	}
	if c.Renewal {
		out.Renewal = proof
	}
	if c.HostAdoption {
		out.HostAdoption = proof
	}
	return out
}

// checkChoices compares every lookup, old and new, with want.
func checkChoices(t *testing.T, s *Service, q store.Querier, session Session, want SessionConfirmations) {
	t.Helper()
	ctx := t.Context()
	all, err := s.SessionConfirmations(ctx, q, session.Token, session.User)
	if err != nil || all != want {
		t.Fatalf("session confirmations = %+v, %v, want %+v", all, err, want)
	}
	adoption, err := s.HostAdoptionConfirmation(ctx, q, session.Token, session.User)
	if err != nil || adoption != want.HostAdoption {
		t.Fatalf("host adoption confirmation = %+v, %v, want %+v", adoption, err, want.HostAdoption)
	}
	orders, err := s.OrderInstallConfirmation(ctx, q, session.Token, session.User)
	if err != nil || orders != want.OrderInstall {
		t.Fatalf("order and installation confirmation = %+v, %v, want %+v", orders, err, want.OrderInstall)
	}
	renewal, err := s.RenewalConfirmation(ctx, q, session.Token, session.User)
	if err != nil || renewal != want.Renewal {
		t.Fatalf("renewal confirmation = %+v, %v, want %+v", renewal, err, want.Renewal)
	}
	legacyOrders, legacyRenewal, err := s.LoginConfirmations(ctx, q, session.Token, session.User)
	if err != nil || legacyOrders != want.OrderInstall || legacyRenewal != want.Renewal {
		t.Fatalf("legacy confirmations = %+v, %+v, %v, want %+v", legacyOrders, legacyRenewal, err, want)
	}
}

func storedAdoption(t *testing.T, q store.Querier, token string) bool {
	t.Helper()
	var adoption bool
	if err := q.QueryRowContext(t.Context(), `SELECT host_adoption_confirm FROM sessions WHERE id_hash=?`, digest(token)).Scan(&adoption); err != nil {
		t.Fatal(err)
	}
	return adoption
}

// Every combination is stored and reported exactly as chosen; no choice
// implies another, and the audit of the sign-in names each one.
func TestHostAdoptionChoiceIsIndependentOfOtherChoices(t *testing.T) {
	t.Parallel()
	s, clk := newService(t)
	ctx := t.Context()
	u, password := adoptionAccount(t, s, authz.Admin)
	for mask := range 8 {
		c := LoginChoices{OrderInstall: mask&1 != 0, Renewal: mask&2 != 0, HostAdoption: mask&4 != 0}
		t.Run(fmt.Sprintf("orders=%t,renewal=%t,adoption=%t", c.OrderInstall, c.Renewal, c.HostAdoption), func(t *testing.T) {
			clk.Advance(time.Second)
			at := clk.Now()
			session, err := s.LoginWithChoices(ctx, u.Username, password, "test", c)
			if err != nil {
				t.Fatal(err)
			}
			checkChoices(t, s, s.DB.SQL(), session, wantChoices(c, at))
			if storedAdoption(t, s.DB.SQL(), session.Token) != c.HostAdoption {
				t.Fatal("stored host adoption choice differs from the request")
			}
			if proof, err := s.RecentConfirmation(ctx, s.DB.SQL(), session.Token, u); err != nil || !proof.At.IsZero() {
				t.Fatalf("sign-in opened the recent approval window: %+v, %v", proof, err)
			}
			rows, _, err := s.Audit.Recent(ctx, 1)
			if err != nil || len(rows) != 1 || rows[0].Action != "session.sign_in" || rows[0].Actor != u.ID {
				t.Fatalf("sign-in audit: %v", err)
			}
			for key, chosen := range map[string]bool{"orderInstallConfirm": c.OrderInstall, "renewalConfirm": c.Renewal, "hostAdoptionConfirm": c.HostAdoption} {
				if (rows[0].Detail[key] == true) != chosen {
					t.Fatalf("audit detail %s = %v, want %t", key, rows[0].Detail[key], chosen)
				}
			}
		})
	}
}

// Callers that predate the flag (old clients, the two-boolean sign-in, the
// plain sign-in) never obtain host adoption, whatever else they chose.
func TestHostAdoptionNeverComesFromOrderInstallOrOldSignIns(t *testing.T) {
	t.Parallel()
	s, clk := newService(t)
	ctx := t.Context()
	u, password := adoptionAccount(t, s, authz.Admin)
	at := clk.Now()
	legacy, err := s.LoginWithConfirmations(ctx, u.Username, password, "test", true, true)
	if err != nil {
		t.Fatal(err)
	}
	checkChoices(t, s, s.DB.SQL(), legacy, wantChoices(LoginChoices{OrderInstall: true, Renewal: true}, at))
	plain, err := s.Login(ctx, u.Username, password, "test")
	if err != nil {
		t.Fatal(err)
	}
	checkChoices(t, s, s.DB.SQL(), plain, SessionConfirmations{})
	if storedAdoption(t, s.DB.SQL(), legacy.Token) || storedAdoption(t, s.DB.SQL(), plain.Token) {
		t.Fatal("an old sign-in stored host adoption")
	}
	if _, err := s.RememberConfirmation(ctx, legacy.Token, u, "password"); err != nil {
		t.Fatal(err)
	}
	checkChoices(t, s, s.DB.SQL(), legacy, wantChoices(LoginChoices{OrderInstall: true, Renewal: true}, at))
}

// Only a local or mapped LDAP administrator can hold the choice, and only for
// the user, role and identity that signed in.
func TestHostAdoptionChoiceIsForTheSigningAdminOnly(t *testing.T) {
	t.Parallel()
	s, _ := newService(t)
	ctx := t.Context()
	adoptOnly := LoginChoices{HostAdoption: true}
	for _, role := range []authz.Role{authz.Viewer, authz.Operator} {
		u, password := adoptionAccount(t, s, role)
		session, err := s.LoginWithChoices(ctx, u.Username, password, "test", adoptOnly)
		if err != nil || session.choices.any() {
			t.Fatalf("%s should receive an ordinary session: %v", role, err)
		}
		checkChoices(t, s, s.DB.SQL(), session, SessionConfirmations{})
		if storedAdoption(t, s.DB.SQL(), session.Token) {
			t.Fatalf("%s session stored host adoption", role)
		}
	}
	admin, password := adoptionAccount(t, s, authz.Admin)
	if _, err := s.LoginWithChoices(ctx, admin.Username, vault.Secret{}, "test", adoptOnly); !errors.Is(err, ErrCredentials) {
		t.Fatalf("missing password: %v", err)
	}
	var count int
	if err := s.DB.SQL().QueryRowContext(ctx, "SELECT count(*) FROM sessions WHERE host_adoption_confirm=1").Scan(&count); err != nil || count != 0 {
		t.Fatalf("refused sign-in stored %d adoption sessions: %v", count, err)
	}
	session, err := s.LoginWithChoices(ctx, admin.Username, password, "test", adoptOnly)
	if err != nil {
		t.Fatal(err)
	}
	other, _ := adoptionAccount(t, s, authz.Admin)
	for _, invalid := range []store.User{
		{ID: other.ID, Role: admin.Role},
		{ID: admin.ID, Role: string(authz.Viewer)},
		{ID: admin.ID, Role: admin.Role, Disabled: true},
		{ID: admin.ID, Role: admin.Role, IDPTenant: store.LDAPIdentityTenant, IDPSubject: "other"},
		{ID: admin.ID, Role: admin.Role, IDPTenant: "directory", IDPSubject: "other"},
	} {
		checkChoices(t, s, s.DB.SQL(), Session{Token: session.Token, User: invalid}, SessionConfirmations{})
	}
	checkChoices(t, s, s.DB.SQL(), Session{Token: "", User: admin}, SessionConfirmations{})
	checkChoices(t, s, s.DB.SQL(), Session{Token: session.Token + "x", User: admin}, SessionConfirmations{})
}

// The choice lasts no longer than the session: idle, expired, logged out or
// observed with a clock that went backwards, it is gone.
func TestHostAdoptionChoiceRequiresLiveSession(t *testing.T) {
	t.Parallel()
	s, clk := newService(t)
	ctx := t.Context()
	u, password := adoptionAccount(t, s, authz.Admin)
	created := clk.Now()
	session, err := s.LoginWithChoices(ctx, u.Username, password, "test", LoginChoices{HostAdoption: true})
	if err != nil {
		t.Fatal(err)
	}
	want := wantChoices(LoginChoices{HostAdoption: true}, created)
	clk.StepBack(time.Millisecond)
	checkChoices(t, s, s.DB.SQL(), session, SessionConfirmations{})
	clk.Set(created.Add(SessionIdle))
	checkChoices(t, s, s.DB.SQL(), session, want)
	clk.Set(created.Add(SessionIdle + time.Millisecond))
	checkChoices(t, s, s.DB.SQL(), session, SessionConfirmations{})

	clk.Set(created.Add(time.Minute))
	if _, err := s.DB.SQL().ExecContext(ctx, `UPDATE sessions SET expires_ms=? WHERE id_hash=?`, store.Ms(clk.Now()), digest(session.Token)); err != nil {
		t.Fatal(err)
	}
	checkChoices(t, s, s.DB.SQL(), session, SessionConfirmations{})

	at := clk.Now()
	fresh, err := s.LoginWithChoices(ctx, u.Username, password, "test", LoginChoices{HostAdoption: true})
	if err != nil {
		t.Fatal(err)
	}
	checkChoices(t, s, s.DB.SQL(), fresh, wantChoices(LoginChoices{HostAdoption: true}, at))
	if err := s.Logout(ctx, fresh.Token, u.ID); err != nil {
		t.Fatal(err)
	}
	checkChoices(t, s, s.DB.SQL(), fresh, SessionConfirmations{})
}

// Any change to who the user is clears the choice for good, and restoring the
// old value does not bring it back. Unrelated users and columns keep theirs.
func TestHostAdoptionChoiceClearsOnUserChange(t *testing.T) {
	t.Parallel()
	s, clk := newService(t)
	ctx := t.Context()
	bystander, bystanderPassword := adoptionAccount(t, s, authz.Admin)
	all := LoginChoices{OrderInstall: true, Renewal: true, HostAdoption: true}
	bystanderAt := clk.Now()
	kept, err := s.LoginWithChoices(ctx, bystander.Username, bystanderPassword, "test", all)
	if err != nil {
		t.Fatal(err)
	}
	for _, change := range []struct{ column, value string }{
		{"role", string(authz.Viewer)},
		{"disabled", "1"},
		{"team_only", "1"},
		{"request_only", "1"},
		{"idp_tenant", "other"},
		{"idp_subject", "other"},
		{"password_hash", ""},
	} {
		t.Run(change.column, func(t *testing.T) {
			u, password := adoptionAccount(t, s, authz.Admin)
			at := clk.Now()
			session, err := s.LoginWithChoices(ctx, u.Username, password, "test", LoginChoices{HostAdoption: true})
			if err != nil {
				t.Fatal(err)
			}
			checkChoices(t, s, s.DB.SQL(), session, wantChoices(LoginChoices{HostAdoption: true}, at))
			if err := s.DB.Tx(ctx, func(tx *sql.Tx) error {
				var old any
				if err := tx.QueryRowContext(ctx, "SELECT "+change.column+" FROM users WHERE id=?", u.ID).Scan(&old); err != nil {
					return err
				}
				for _, v := range []any{change.value, old} {
					if _, err := tx.ExecContext(ctx, "UPDATE users SET "+change.column+"=? WHERE id=?", v, u.ID); err != nil {
						return err
					}
				}
				// The action's own transaction already sees the cleared choice.
				if proof, err := s.HostAdoptionConfirmation(ctx, tx, session.Token, u); err != nil || !proof.At.IsZero() {
					return fmt.Errorf("change missed before commit: %+v, %v", proof, err)
				}
				return nil
			}); err != nil {
				t.Fatal(err)
			}
			checkChoices(t, s, s.DB.SQL(), session, SessionConfirmations{})
			if storedAdoption(t, s.DB.SQL(), session.Token) {
				t.Fatal("trigger left the stored choice set")
			}
		})
	}
	u, password := adoptionAccount(t, s, authz.Admin)
	at := clk.Now()
	session, err := s.LoginWithChoices(ctx, u.Username, password, "test", LoginChoices{HostAdoption: true})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.DB.SQL().ExecContext(ctx, "UPDATE users SET display_name='renamed' WHERE id=?", u.ID); err != nil {
		t.Fatal(err)
	}
	checkChoices(t, s, s.DB.SQL(), session, wantChoices(LoginChoices{HostAdoption: true}, at))
	checkChoices(t, s, s.DB.SQL(), kept, wantChoices(all, bystanderAt))
}

// Exercise the session transaction with synthetic results of a verified bind.
func TestHostAdoptionLDAPChoiceFollowsDirectoryRoleAndPolicy(t *testing.T) {
	t.Parallel()
	s, clk := newService(t)
	ctx := t.Context()
	f := Federation{Service: s}
	settings := LDAPSettings{LDAPSignIn: store.LDAPSignIn{Version: 1, Active: true, SessionMinutes: 20}}
	if err := store.PutLDAPSignIn(ctx, s.DB.SQL(), settings.LDAPSignIn); err != nil {
		t.Fatal(err)
	}
	signIn := func(role authz.Role, c LoginChoices) Session {
		t.Helper()
		who := ldap.Identity{Subject: "subject", Login: "admin@example.test"}
		who.Role = role
		session, err := f.openLDAPSession(ctx, settings, who, "test", c)
		if err != nil {
			t.Fatal(err)
		}
		return session
	}
	adoptOnly := LoginChoices{HostAdoption: true}
	at := clk.Now()
	first := signIn(authz.Admin, adoptOnly)
	checkChoices(t, s, s.DB.SQL(), first, wantChoices(adoptOnly, at))
	legacy := signIn(authz.Admin, LoginChoices{OrderInstall: true})
	checkChoices(t, s, s.DB.SQL(), legacy, wantChoices(LoginChoices{OrderInstall: true}, at))
	checkChoices(t, s, s.DB.SQL(), first, wantChoices(adoptOnly, at))
	viewer := signIn(authz.Viewer, adoptOnly)
	if viewer.choices.any() {
		t.Fatal("a viewer mapping kept a sign-in choice")
	}
	checkChoices(t, s, s.DB.SQL(), viewer, SessionConfirmations{})
	checkChoices(t, s, s.DB.SQL(), first, SessionConfirmations{})
	second := signIn(authz.Admin, adoptOnly)
	checkChoices(t, s, s.DB.SQL(), second, wantChoices(adoptOnly, clk.Now()))
	settings.SessionMinutes = 5
	if err := store.PutLDAPSignIn(ctx, s.DB.SQL(), settings.LDAPSignIn); err != nil {
		t.Fatal(err)
	}
	clk.Advance(5 * time.Minute)
	checkChoices(t, s, s.DB.SQL(), second, SessionConfirmations{})
}

// Sessions from before migration 0071 keep exactly the choices they made and
// gain no host adoption; the column refuses anything but 0 or 1.
func TestHostAdoptionUpgradePreservesOnlyPreviousChoices(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	old, err := store.OpenMigrationReference(ctx, 70, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer old.Close()
	clk := clock.NewFake(time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC))
	now := store.Ms(clk.Now())
	tokens := map[string][2]bool{"both": {true, true}, "orders": {true, false}, "renewal": {false, true}, "none": {false, false}}
	if _, err := old.SQL().ExecContext(ctx, `INSERT INTO users (id, username, password_hash, role, created_ms)
		VALUES ('usr_fixture','admin','fixture','admin',1)`); err != nil {
		t.Fatal(err)
	}
	for token, c := range tokens {
		if _, err := old.SQL().ExecContext(ctx, `INSERT INTO sessions (id_hash,user_id,csrf_hash,created_ms,expires_ms,last_seen_ms,order_install_confirm,renewal_confirm)
			VALUES (?,'usr_fixture','fixture',?,?,?,?,?)`, digest(token), now, store.Ms(clk.Now().Add(time.Hour)), now, c[0], c[1]); err != nil {
			t.Fatal(err)
		}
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
	s := New(db, clk, audit.New(db, clk))
	u, err := store.GetUser(ctx, db.SQL(), "usr_fixture")
	if err != nil {
		t.Fatal(err)
	}
	for token, c := range tokens {
		if storedAdoption(t, db.SQL(), token) {
			t.Fatalf("pre-upgrade session %q gained host adoption", token)
		}
		checkChoices(t, s, db.SQL(), Session{Token: token, User: u},
			wantChoices(LoginChoices{OrderInstall: c[0], Renewal: c[1]}, clk.Now()))
	}
	if _, err := db.SQL().ExecContext(ctx, `UPDATE sessions SET host_adoption_confirm=2 WHERE id_hash=?`, digest("both")); err == nil {
		t.Fatal("host_adoption_confirm accepted a value other than 0 or 1")
	}
	var triggers int
	if err := db.SQL().QueryRowContext(ctx, `SELECT count(*) FROM sqlite_master WHERE type='trigger' AND name='sessions_clear_host_adoption_on_user_change'`).Scan(&triggers); err != nil || triggers != 1 {
		t.Fatalf("clearing trigger missing: %d, %v", triggers, err)
	}
}
