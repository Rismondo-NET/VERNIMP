package authn

import (
	"context"
	"encoding/base64"
	"fmt"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/dbfixture"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

// newServiceDB gives each caller its own file and pool. Journal-only cells
// need the normal store setup but no password-authenticating Service.
func newServiceDB(t *testing.T) *store.DB {
	t.Helper()
	dbPath := filepath.Join(t.TempDir(), "v.db")
	dbfixture.Seed(t, dbPath)
	db, err := store.Open(context.Background(), dbPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	return db
}

func newServiceClock() *clock.Fake {
	return clock.NewFake(time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC))
}

// Journal fixtures need a real writer. Construct a full Service only where used.
type journalFixture struct {
	DB    *store.DB
	Clock *clock.Fake
	Audit *audit.Writer
}

func newTestJournal(t *testing.T) journalFixture {
	t.Helper()
	db, clk := newServiceDB(t), newServiceClock()
	return journalFixture{db, clk, audit.New(db, clk)}
}

func (j journalFixture) service() *Service {
	return New(j.DB, j.Clock, j.Audit)
}

func newService(t *testing.T) (*Service, *clock.Fake) {
	t.Helper()
	j := newTestJournal(t)
	return j.service(), j.Clock
}

func TestMissingPasswordVerification(t *testing.T) {
	s, _ := newService(t)
	password := vault.SecretString(store.NewID("test"))
	real, err := s.hash(password)
	if err != nil || !s.verify(real, password) {
		t.Fatal("local password verification failed")
	}
	parts := strings.Split(s.dummy, "$")
	other := strings.Split(NewPlatform(s.DB, s.Clock, s.Audit).dummy, "$")
	if len(parts) != 6 || len(other) != 6 || !strings.HasPrefix(real, strings.Join(parts[:4], "$")+"$") {
		t.Fatal("different password verification parameters")
	}
	for i, length := range []int{argonSaltLen, argonKeyLen} {
		value, err := base64.RawStdEncoding.DecodeString(parts[i+4])
		if err != nil || len(value) != length || parts[i+4] == other[i+4] {
			t.Fatal("invalid or reused comparison data")
		}
	}
	// Observe the same Argon2 slot acquisition as a real password check,
	// without relying on elapsed time. Release the verifier after it runs.
	s.hashing = make(chan struct{})
	done := make(chan bool, 1)
	go func() { done <- s.verify(s.dummy, password) }()
	select {
	case <-done:
		t.Fatal("missing password bypassed the hashing limit")
	case <-s.hashing:
		s.hashing <- struct{}{}
	}
	if <-done {
		t.Fatal("random comparison value matched")
	}
	// Even a forced match cannot authenticate an unknown user or a
	// directory identity that has no local password.
	s.hashing = make(chan struct{}, 4)
	s.dummy = real
	if _, err := s.DB.SQL().ExecContext(t.Context(), `INSERT INTO users(id,username,password_hash,role,created_ms,idp_tenant,idp_subject)
		VALUES('guest','guest','','viewer',1,'tenant','subject')`); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"unknown", "guest"} {
		session, err := s.Login(t.Context(), name, password, "192.0.2.1")
		if err != ErrCredentials || session.Token != "" {
			t.Fatal("missing password did not deny login")
		}
	}
	var count int
	if err := s.DB.SQL().QueryRowContext(t.Context(), "SELECT count(*) FROM sessions").Scan(&count); err != nil || count != 0 {
		t.Fatal("unexpected session after denial")
	}
}

// Naming many accounts must not make the server forget that one account is
// being attacked.
func TestSprayingNamesDoesNotResetTheSlowdownOfAnAccount(t *testing.T) {
	t.Parallel()
	s, clk := newService(t)
	for i := 0; i < freeAttempts+2; i++ {
		s.count(false, signInAttempt("victim", "198.51.100.1"))
	}
	slowed := func() bool {
		s.mu.Lock()
		defer s.mu.Unlock()
		f := s.failures[signInAttempt("victim", "198.51.100.1").tight]
		return f != nil && f.n >= freeAttempts
	}
	if !slowed() {
		t.Fatal("setup: the account is not slowed down")
	}
	for i := 0; i < 3*maxFailureKeys; i++ {
		s.count(false, signInAttempt(fmt.Sprintf("spray-%d", i), fmt.Sprintf("10.%d.%d.%d", i>>16&255, i>>8&255, i&255)))
	}
	if !slowed() {
		t.Error("the slowdown of the account was lost")
	}
	s.mu.Lock()
	n := len(s.failures)
	s.mu.Unlock()
	if n > maxFailureKeys {
		t.Errorf("%d entries, the bound is %d", n, maxFailureKeys)
	}
	// A success clears the account, and quiet time clears the rest.
	s.count(true, signInAttempt("victim", "198.51.100.1"))
	if slowed() {
		t.Error("a success did not clear the count")
	}
	clk.Advance(failureMemory + time.Minute)
	s.count(false, signInAttempt("late", "198.51.100.2"))
	s.mu.Lock()
	f := s.failures["user:late"]
	s.mu.Unlock()
	if f == nil || f.n != 1 {
		t.Errorf("late failure: %+v", f)
	}
}

// Whoever guesses slows themselves down, and the people who know their password
// go on: behind the same address, and at their own address when the guesses
// come from elsewhere.
func TestGuessingSlowsDownOnlyWhoGuesses(t *testing.T) {
	t.Parallel()
	s, clk := newService(t)
	const office, away = "198.51.100.1", "203.0.113.9"
	wait := func(a attempt) time.Duration {
		s.mu.Lock()
		before := clk.Now()
		s.mu.Unlock()
		done := make(chan error, 1)
		go func() { done <- s.slow(t.Context(), a) }()
		for {
			select {
			case err := <-done:
				if err != nil {
					t.Error(err)
				}
				return clk.Now().Sub(before)
			default:
				if clk.Waiters() > 0 {
					clk.Advance(time.Second)
				}
				runtime.Gosched()
			}
		}
	}
	known := signInAttempt("clerk", office)
	s.count(true, known)
	for range freeAttempts {
		s.count(false, signInAttempt("guessed", office))
	}
	if wait(signInAttempt("guessed", office)) == 0 {
		t.Error("the guessed account is not slowed down")
	}
	if wait(signInAttempt("newcomer", office)) != 0 || wait(signInAttempt("guessed", away)) != 0 {
		t.Error("a few guesses slow down others behind the address, or the account elsewhere")
	}
	// Many accounts, one try each.
	for i := range wideAttempts {
		s.count(false, signInAttempt(fmt.Sprintf("spray-%d", i), office))
	}
	if wait(signInAttempt("next", office)) == 0 {
		t.Error("one try per account from one address is not slowed down")
	}
	if wait(known) != 0 {
		t.Error("somebody who signed in here before pays for the guesses of others")
	}
	// Somebody with an account cannot clear what they did.
	s.count(true, signInAttempt("insider", office))
	if wait(signInAttempt("next", office)) == 0 {
		t.Error("a sign-in of one's own clears the count of the address")
	}
	// Many addresses, one account.
	for i := range wideAttempts {
		s.count(false, signInAttempt("clerk", fmt.Sprintf("192.0.2.%d", i)))
	}
	if wait(signInAttempt("clerk", away)) == 0 {
		t.Error("one account guessed from many addresses is not slowed down")
	}
	if wait(known) != 0 {
		t.Error("guesses from elsewhere slow down the person at the usual address")
	}
	// Confirmations are apart, in both directions.
	if wait(confirmAttempt("usr_clerk")) != 0 {
		t.Error("failed sign-ins slow down confirmations")
	}
	for range freeAttempts {
		s.count(false, confirmAttempt("usr_clerk"))
	}
	if wait(confirmAttempt("usr_clerk")) == 0 || wait(known) != 0 || wait(confirmAttempt("usr_other")) != 0 {
		t.Error("failed confirmations are not counted for this account alone")
	}
	// Mistyped passwords of a day do not add up.
	s, clk = newService(t)
	for i := range 3 * wideAttempts {
		s.count(false, signInAttempt(fmt.Sprintf("person-%d", i), office))
		clk.Advance(wideMemory)
	}
	if wait(signInAttempt("next", office)) != 0 {
		t.Error("the ordinary mistakes of a day slow an address down")
	}
}

// A failure a minute is forgotten as fast as it comes, whatever the seconds.
func TestTheDecayKeepsPartsOfAFailure(t *testing.T) {
	t.Parallel()
	s, clk := newService(t)
	left := func() float64 {
		s.mu.Lock()
		defer s.mu.Unlock()
		n, _ := s.failures[signInAttempt("next", "198.51.100.1").wide[1]].at(clk.Now())
		return n
	}
	for i := range 60 {
		clk.Advance(wideMemory - time.Second)
		s.count(false, signInAttempt(fmt.Sprintf("person-%d", i), "198.51.100.1"))
	}
	if n := left(); n < 1 || n > 2.1 {
		t.Errorf("%v failures are left after one every %s, want about 2", n, wideMemory-time.Second)
	}
	before := left()
	clk.Advance(-24 * time.Hour)
	if n := left(); n < before || n > before+1 {
		t.Errorf("a clock that was set back made %v failures out of %v", n, before)
	}
}

func TestFailuresAreForgottenAfterAQuietHour(t *testing.T) {
	t.Parallel()
	s, clk := newService(t)
	for i := 0; i < freeAttempts+3; i++ {
		s.count(false, signInAttempt("a", "198.51.100.1"))
	}
	clk.Advance(failureMemory + time.Second)
	if err := s.slow(context.Background(), signInAttempt("a", "198.51.100.1")); err != nil {
		t.Fatal(err)
	}
	if clk.Waiters() != 0 {
		t.Error("an old failure still slowed the sign-in")
	}
	s.count(false, signInAttempt("a", "198.51.100.1"))
	s.mu.Lock()
	n := s.failures[signInAttempt("a", "198.51.100.1").tight].n
	s.mu.Unlock()
	if n != 1 {
		t.Errorf("count after a quiet hour: %v", n)
	}
}
