package authn

import (
	"database/sql"
	"errors"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/authn/entraid"
	"github.com/Rismondo-NET/VERNIMP/internal/authn/ldap"
	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/samldouble"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

func orderInstallAccount(t *testing.T, s *Service, role authz.Role) (store.User, vault.Secret) {
	t.Helper()
	password := vault.SecretString(store.NewID("test"))
	t.Cleanup(password.Zero)
	u, err := s.CreateUser(t.Context(), "system", string(role), password, role)
	accessOK(t, err)
	return u, password
}

func stands(t *testing.T, s *Service, q store.Querier, v Session, again string) Confirmation {
	t.Helper()
	c, err := s.StandingConfirmation(t.Context(), q, v.Token, v.User, again)
	accessOK(t, err)
	return c
}

func confirmAgainIs(t *testing.T, s *Service, value string) {
	t.Helper()
	accessOK(t, store.SetConfirmAgain(t.Context(), s.DB.SQL(), value))
}

func TestASignInConfirmsLaterActions(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	s, clk := newService(t)
	q := s.DB.SQL()
	for _, role := range []authz.Role{authz.Admin, authz.Operator, authz.Viewer, authz.Requester, authz.Scoped} {
		u, password := orderInstallAccount(t, s, role)
		at := clk.Now()
		v, err := s.Login(ctx, u.Username, password, "test")
		accessOK(t, err)
		if got, want := stands(t, s, q, v, ""), (Confirmation{Method: "password", At: at, SignIn: true, Reused: true, Until: at.Add(time.Hour)}); got != want {
			t.Fatalf("%s: %+v, want %+v", role, got, want)
		}
		clk.Advance(20 * time.Minute)
		at = clk.Now()
		if _, err := s.RememberConfirmation(ctx, v.Token, v.User, "password"); err != nil {
			t.Fatal(err)
		}
		if got := stands(t, s, q, v, ""); got.SignIn || !got.At.Equal(at) {
			t.Fatalf("a later confirmation does not count instead: %+v", got)
		}
	}
}

func TestHowLongAConfirmationCounts(t *testing.T) {
	t.Parallel()
	s, clk := newService(t)
	u, password := orderInstallAccount(t, s, authz.Admin)
	for _, c := range []struct {
		installation, tenant string
		want                 time.Duration
	}{
		{"", "", time.Hour}, {"always", "", 0}, {"15m", "", 15 * time.Minute}, {"1h", "", time.Hour}, {"8h", "", 8 * time.Hour},
		{"session", "", SessionLifetime},
		// A tenant may ask more often than the installation, never less.
		{"8h", "15m", 15 * time.Minute}, {"session", "always", 0}, {"15m", "session", 15 * time.Minute}, {"always", "8h", 0}, {"", "8h", time.Hour},
	} {
		start := clk.Now()
		confirmAgainIs(t, s, c.installation)
		v, err := s.Login(t.Context(), u.Username, password, "test")
		accessOK(t, err)
		if stood := !stands(t, s, s.DB.SQL(), v, c.tenant).At.IsZero(); stood != (c.want > 0) {
			t.Fatalf("%q in the installation, %q in the tenant: counts at once: %t", c.installation, c.tenant, stood)
		}
		if c.want == 0 || c.want == SessionLifetime {
			continue // the session itself ends then
		}
		for clk.Now().Before(start.Add(c.want - time.Millisecond)) {
			clk.Set(minTime(clk.Now().Add(SessionIdle/2), start.Add(c.want-time.Millisecond)))
			_, err := s.Authenticate(t.Context(), v.Token) // keeps the session in use
			accessOK(t, err)
		}
		if stands(t, s, s.DB.SQL(), v, c.tenant).At.IsZero() {
			t.Fatalf("%+v: ended too early", c)
		}
		clk.Advance(time.Millisecond)
		if got := stands(t, s, s.DB.SQL(), v, c.tenant); !got.At.IsZero() {
			t.Fatalf("%+v: still counts: %+v", c, got)
		}
	}
	if err := store.SetConfirmAgain(t.Context(), s.DB.SQL(), "2h"); err == nil {
		t.Fatal("the store took a value that does not exist")
	}
}

func minTime(a, b time.Time) time.Time {
	if a.Before(b) {
		return a
	}
	return b
}

// Each case ends the proof of one session. The check runs in a transaction
// that has not committed yet, as an action's own check does.
func TestWhatEndsAConfirmation(t *testing.T) {
	t.Parallel()
	exec := func(query string, args ...any) func(*testing.T, *Service, *sql.Tx, Session) {
		return func(t *testing.T, _ *Service, tx *sql.Tx, v Session) {
			_, err := tx.ExecContext(t.Context(), query, append(args, v.User.ID)...)
			accessOK(t, err)
		}
	}
	for name, end := range map[string]func(*testing.T, *Service, *sql.Tx, Session){
		"disabled":   exec(`UPDATE users SET disabled=1 WHERE id=?`),
		"lower role": exec(`UPDATE users SET role='viewer' WHERE id=?`),
		"other role and back": func(t *testing.T, s *Service, tx *sql.Tx, v Session) {
			exec(`UPDATE users SET role='viewer' WHERE id=?`)(t, s, tx, v)
			exec(`UPDATE users SET role='admin' WHERE id=?`)(t, s, tx, v)
		},
		"disabled and back": func(t *testing.T, s *Service, tx *sql.Tx, v Session) {
			exec(`UPDATE users SET disabled=1 WHERE id=?`)(t, s, tx, v)
			exec(`UPDATE users SET disabled=0 WHERE id=?`)(t, s, tx, v)
		},
		"changed password": exec(`UPDATE users SET password_hash='other' WHERE id=?`),
		"another person":   exec(`UPDATE users SET idp_tenant='directory',idp_subject='other' WHERE id=?`),
		"ended session":    exec(`DELETE FROM sessions WHERE user_id=?`),
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s, _ := newService(t)
			u, password := orderInstallAccount(t, s, authz.Admin)
			v, err := s.Login(t.Context(), u.Username, password, "test")
			accessOK(t, err)
			accessOK(t, s.DB.Tx(t.Context(), func(tx *sql.Tx) error {
				if stands(t, s, tx, v, "").At.IsZero() {
					t.Fatal("does not count to begin with")
				}
				end(t, s, tx, v)
				if got := stands(t, s, tx, v, ""); !got.At.IsZero() {
					t.Fatalf("still counts: %+v", got)
				}
				return nil
			}))
		})
	}
}

func TestAConfirmationIsForOnePersonAndSession(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	s, clk := newService(t)
	q := s.DB.SQL()
	u, password := orderInstallAccount(t, s, authz.Admin)
	first, err := s.Login(ctx, u.Username, password, "test")
	accessOK(t, err)
	clk.Advance(SessionIdle)
	second, err := s.Login(ctx, u.Username, password, "test")
	accessOK(t, err)
	_, err = s.Authenticate(ctx, first.Token)
	accessOK(t, err)
	clk.Advance(SessionIdle)
	confirmAgainIs(t, s, "1h")
	for _, v := range []Session{first, second} {
		_, err = s.Authenticate(ctx, v.Token)
		accessOK(t, err)
	}
	if !stands(t, s, q, first, "").At.IsZero() || stands(t, s, q, second, "").At.IsZero() {
		t.Fatal("one session uses the sign-in of the other")
	}
	other, _ := orderInstallAccount(t, s, authz.Operator)
	changed := u
	changed.Role = string(authz.Operator)
	for name, v := range map[string]Session{
		"other account": {Token: second.Token, User: other}, "other role": {Token: second.Token, User: changed},
		"no session": {User: u}, "unknown session": {Token: "vmcp_not-a-session", User: u},
	} {
		if got := stands(t, s, q, v, ""); !got.At.IsZero() {
			t.Fatalf("%s: %+v", name, got)
		}
	}
	accessOK(t, s.Logout(ctx, second.Token, u.ID))
	if !stands(t, s, q, second, "").At.IsZero() {
		t.Fatal("counts after signing out")
	}
}

func TestAConfirmationNeedsAKnownAgeAndALiveSession(t *testing.T) {
	t.Parallel()
	s, clk := newService(t)
	confirmAgainIs(t, s, "session")
	u, password := orderInstallAccount(t, s, authz.Admin)
	start := clk.Now()
	v, err := s.Login(t.Context(), u.Username, password, "test")
	accessOK(t, err)
	check := func(why string, want bool) {
		t.Helper()
		if got := !stands(t, s, s.DB.SQL(), v, "").At.IsZero(); got != want {
			t.Fatalf("%s: counts: %t", why, got)
		}
	}
	clk.StepBack(time.Millisecond)
	check("clock set back", false)
	clk.Set(start.Add(SessionIdle))
	check("session about to end", true)
	clk.Advance(time.Millisecond)
	check("idle session", false)
}

// Microsoft may answer a sign-in from its own session. Only the time it names
// for the person's sign-in counts.
func TestWhatAMicrosoftSignInProves(t *testing.T) {
	t.Parallel()
	s, clk := newService(t)
	orderInstallAccount(t, s, authz.Admin)
	cfg := accessConfig(s, store.SignInProtocolOIDC)
	accessOK(t, store.PutSignInSettings(t.Context(), s.DB.SQL(), cfg))
	f := Federation{Service: s}
	now := clk.Now()
	for name, c := range map[string]struct{ said, want time.Time }{
		"just now":                 {now, now},
		"half an hour ago":         {now.Add(-30 * time.Minute), now.Add(-30 * time.Minute)},
		"this morning":             {now.Add(-5 * time.Hour), time.Time{}},
		"not said":                 {time.Time{}, time.Time{}},
		"clock of Microsoft leads": {now.Add(time.Minute), now},
	} {
		var out Arrival
		who := entraid.Identity{Tenant: accessDirectory, Subject: accessGuest, AuthTime: c.said}
		accessOK(t, f.signIn(t.Context(), store.SignInFlow{ConfigVersion: cfg.Version}, who, authz.Admin, true, "fixture", &out))
		got := stands(t, s, s.DB.SQL(), *out.Session, "")
		if !got.At.Equal(c.want) || !c.want.IsZero() && (!got.SignIn || got.Method != SourceDirectory) {
			t.Errorf("%s: %+v, want %s", name, got, c.want)
		}
	}
}

func TestAnLDAPSignInConfirms(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	s, clk := newService(t)
	confirmAgainIs(t, s, "session")
	f := Federation{Service: s}
	settings := LDAPSettings{LDAPSignIn: store.LDAPSignIn{Version: 1, Active: true, SessionMinutes: 20}}
	accessOK(t, store.PutLDAPSignIn(ctx, s.DB.SQL(), settings.LDAPSignIn))
	who := ldap.Identity{Subject: "subject", Login: "admin@example.test", Role: authz.Admin}
	v, err := f.openLDAPSession(ctx, settings, who, "test")
	accessOK(t, err)
	if got := stands(t, s, s.DB.SQL(), v, ""); !got.SignIn || got.Method != SourceLDAP || !got.At.Equal(clk.Now()) {
		t.Fatalf("%+v", got)
	}
	// Whatever the setting says, the session policy of the directory bounds it.
	settings.SessionMinutes = 5
	accessOK(t, store.PutLDAPSignIn(ctx, s.DB.SQL(), settings.LDAPSignIn))
	clk.Advance(5 * time.Minute)
	if got := stands(t, s, s.DB.SQL(), v, ""); !got.At.IsZero() {
		t.Fatalf("counts beyond the directory's session: %+v", got)
	}
	if valid, err := s.ConfirmationSessionValid(ctx, s.DB.SQL(), v.Token, v.User); err != nil || valid {
		t.Fatalf("shorter policy missed at a new confirmation: %t, %v", valid, err)
	}
	settings.Active = false
	accessOK(t, store.PutLDAPSignIn(ctx, s.DB.SQL(), settings.LDAPSignIn))
	if f.LDAPUnchanged(ctx, v.User, "") {
		t.Fatal("a directory that is off vouched for a person")
	}
}

// The platform holds the proof, the tenant the action. Both records name the
// same confirmation, and the tenant's setting can only shorten it.
func TestTenantReusesAConfirmation(t *testing.T) {
	ctx := t.Context()
	a := newTenantActs(t)
	a.project(t)
	spend := func(again string) *TenantProof {
		t.Helper()
		p, err := a.s.SpendStanding(ctx, a.token, a.user, a.action("one"), "192.0.2.10", again)
		accessOK(t, err)
		return p
	}
	check := func(p *TenantProof) error {
		return a.first.DB.Tx(ctx, func(tx *sql.Tx) error { return p.Check(ctx, tx) })
	}
	p := spend("")
	if p == nil {
		t.Fatal("the sign-in at Microsoft does not count")
	}
	if !p.Reused || !p.SignIn || p.Method != SourceDirectory || p.ID == "" {
		t.Fatalf("%+v", p.Confirmation)
	}
	accessOK(t, check(p))
	if check(p) == nil {
		t.Fatal("one use admitted two transactions")
	}
	var joined int
	accessOK(t, a.s.DB.SQL().QueryRowContext(ctx, `SELECT count(*) FROM audit_log WHERE action='session.reauthenticate' AND outcome='ok' AND actor=?
		AND json_extract(detail,'$.confirmationId')=? AND json_extract(detail,'$.reused')=1 AND json_extract(detail,'$.at_sign_in')=1
		AND json_extract(detail,'$.confirmed_ms')=?`, a.user.ID, p.ID, store.Ms(p.At)).Scan(&joined))
	if joined != 1 {
		t.Fatalf("the platform recorded the reused proof %d times", joined)
	}
	if spend("always") != nil {
		t.Fatal("the tenant asks every time, but an earlier proof counted")
	}
	// The setting of the tenant is read again where the action is written.
	p = spend("")
	accessOK(t, store.SetConfirmAgain(ctx, a.first.DB.SQL(), "always"))
	if err := check(p); !errors.Is(err, ErrConfirmAgain) {
		t.Fatalf("stricter setting missed: %v", err)
	}
	accessOK(t, store.SetConfirmAgain(ctx, a.first.DB.SQL(), "session"))
	a.clk.Advance(59 * time.Minute)
	if p, err := a.s.SpendStanding(ctx, "another-session", a.user, a.action("one"), "192.0.2.10", ""); p != nil || !errors.Is(err, ErrSession) {
		t.Fatalf("another session: %v", err)
	}
}

func TestTenantReuseEndsWhileTheActionRuns(t *testing.T) {
	ctx := t.Context()
	a := newTenantActs(t)
	a.project(t)
	confirmAgainIs(t, a.s, "15m")
	p, err := a.s.SpendStanding(ctx, a.token, a.user, a.action("one"), "192.0.2.10", "")
	accessOK(t, err)
	if p == nil {
		t.Fatal("the sign-in does not count")
	}
	// The tenant's own longer setting changes nothing.
	accessOK(t, store.SetConfirmAgain(ctx, a.first.DB.SQL(), "session"))
	a.clk.Set(p.Until)
	if _, err := a.s.DB.SQL().ExecContext(ctx, `UPDATE sessions SET last_seen_ms=? WHERE id_hash=?`, store.Ms(a.clk.Now()), digest(a.token)); err != nil {
		t.Fatal(err)
	}
	if err := a.first.DB.Tx(ctx, func(tx *sql.Tx) error { return p.Check(ctx, tx) }); !errors.Is(err, ErrConfirmAgain) {
		t.Fatalf("ran out before the write: %v", err)
	}
	// A new confirmation of one action counts for the next one, too.
	flow := a.confirmed(t, a.action("one"), samldouble.Login{ObjectID: convertedAdmin}).FlowID
	_, err = a.fed.SpendTenantConfirmation(ctx, flow, a.token, a.user, a.action("one"), "192.0.2.10")
	accessOK(t, err)
	p, err = a.s.SpendStanding(ctx, a.token, a.user, a.action("two"), "192.0.2.10", "")
	accessOK(t, err)
	if p == nil || p.SignIn {
		t.Fatal("the confirmation does not count for the next action")
	}
}

// A clock that was set back ends the proof, also when the clock has caught up
// again. The person stays signed in and can confirm anew.
func TestAClockSetBackEndsAConfirmation(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	s, clk := newService(t)
	u, password := orderInstallAccount(t, s, authz.Admin)
	v, err := s.Login(ctx, u.Username, password, "test")
	accessOK(t, err)
	clk.StepBack(20 * time.Minute)
	_, err = s.Authenticate(ctx, v.Token)
	accessOK(t, err)
	clk.Advance(21 * time.Minute)
	_, err = s.Authenticate(ctx, v.Token)
	accessOK(t, err)
	if got := stands(t, s, s.DB.SQL(), v, ""); !got.At.IsZero() {
		t.Fatalf("counts again: %+v", got)
	}
	_, err = s.RememberConfirmation(ctx, v.Token, v.User, "password")
	accessOK(t, err)
	if stands(t, s, s.DB.SQL(), v, "").At.IsZero() {
		t.Fatal("a new confirmation does not count")
	}
}

func TestAClockSetBackEndsAConfirmationInATenant(t *testing.T) {
	ctx := t.Context()
	a := newTenantActs(t)
	user := func() {
		t.Helper()
		_, _, err := a.s.AuthenticateSession(ctx, a.token)
		accessOK(t, err)
	}
	user()
	a.clk.StepBack(10 * time.Minute)
	user()
	a.clk.Advance(11 * time.Minute)
	user()
	if got, err := a.s.StandingConfirmation(ctx, a.s.DB.SQL(), a.token, a.user, ""); err != nil || !got.At.IsZero() {
		t.Fatalf("counts again: %+v, %v", got, err)
	}
}
