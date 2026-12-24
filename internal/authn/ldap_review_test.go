package authn

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/authn/ldap"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

func TestLDAPSignInUsesCanonicalAccountSlowdown(t *testing.T) {
	t.Parallel()
	s, clk := newService(t)
	f := &Federation{Service: s}
	const source = "192.0.2.1"
	cfg, err := json.Marshal(ldap.Config{Mode: ldap.ADUPN, UPNSuffix: "example.test"})
	if err != nil {
		t.Fatal(err)
	}
	if err := store.PutLDAPSignIn(t.Context(), s.DB.SQL(), store.LDAPSignIn{Version: 1, Config: string(cfg), Active: true, SessionMinutes: 60}); err != nil {
		t.Fatal(err)
	}
	// Count the qualified spelling. The short spelling is the same account.
	for range freeAttempts {
		s.count(false, (&Federation{Service: &Service{}}).ldapAttempt(store.LDAPIdentityTenant, "alice@example.test", source))
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	password := vault.SecretString("deliberately wrong")
	defer password.Zero()
	done := make(chan error, 1)
	go func() {
		_, err := f.LoginLDAP(ctx, "Alice", password, source)
		done <- err
	}()
	limit := clock.Real().After(time.Minute)
	for clk.Waiters() == 0 {
		select {
		case <-limit:
			t.Fatal("LDAP sign-in neither ended nor reached the account slowdown within a minute")
		case err := <-done:
			t.Fatalf("LDAP sign-in skipped the account slowdown: %v", err)
		case <-clock.Real().After(time.Millisecond):
		}
	}
	cancel()
	select {
	case <-limit:
		t.Fatal("LDAP sign-in went on after the request ended")
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("the slowdown went on after the request ended: %v", err)
		}
	}
}
