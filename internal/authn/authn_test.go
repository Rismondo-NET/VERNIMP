package authn

import (
	"context"
	"fmt"
	"path/filepath"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/dbfixture"
)

func newService(t *testing.T) (*Service, *clock.Fake) {
	t.Helper()
	dbPath := filepath.Join(t.TempDir(), "v.db")
	dbfixture.Seed(t, dbPath)
	db, err := store.Open(context.Background(), dbPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	clk := clock.NewFake(time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC))
	return New(db, clk, audit.New(db, clk)), clk
}

// Naming many accounts must not make the server forget that one account is
// being attacked.
func TestSprayingNamesDoesNotResetTheSlowdownOfAnAccount(t *testing.T) {
	t.Parallel()
	s, clk := newService(t)
	for i := 0; i < freeAttempts+2; i++ {
		s.count(false, "user:victim", "source:198.51.100.1")
	}
	slowed := func() bool {
		s.mu.Lock()
		defer s.mu.Unlock()
		f := s.failures["user:victim"]
		return f != nil && f.n >= freeAttempts
	}
	if !slowed() {
		t.Fatal("setup: the account is not slowed down")
	}
	for i := 0; i < 3*maxFailureKeys; i++ {
		s.count(false, fmt.Sprintf("user:spray-%d", i), fmt.Sprintf("source:10.%d.%d.%d", i>>16&255, i>>8&255, i&255))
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
	s.count(true, "user:victim")
	if slowed() {
		t.Error("a success did not clear the count")
	}
	clk.Advance(failureMemory + time.Minute)
	s.count(false, "user:late")
	s.mu.Lock()
	f := s.failures["user:late"]
	s.mu.Unlock()
	if f == nil || f.n != 1 {
		t.Errorf("late failure: %+v", f)
	}
}

func TestFailuresAreForgottenAfterAQuietHour(t *testing.T) {
	t.Parallel()
	s, clk := newService(t)
	for i := 0; i < freeAttempts+3; i++ {
		s.count(false, "user:a")
	}
	clk.Advance(failureMemory + time.Second)
	if err := s.slow(context.Background(), "user:a"); err != nil {
		t.Fatal(err)
	}
	if clk.Waiters() != 0 {
		t.Error("an old failure still slowed the sign-in")
	}
	s.count(false, "user:a")
	s.mu.Lock()
	n := s.failures["user:a"].n
	s.mu.Unlock()
	if n != 1 {
		t.Errorf("count after a quiet hour: %d", n)
	}
}
