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
	s, _ := newService(t)
	f := &Federation{Service: s}
	const source = "192.0.2.1"
	cfg, err := json.Marshal(ldap.Config{Mode: ldap.ADUPN, UPNSuffix: "example.test"})
	if err != nil {
		t.Fatal(err)
	}
	if err := store.PutLDAPSignIn(t.Context(), s.DB.SQL(), store.LDAPSignIn{Version: 1, Config: string(cfg), Active: true, SessionMinutes: 60}); err != nil {
		t.Fatal(err)
	}
	// Count the qualified spelling. The short spelling must wait even
	// when it comes from a different source address.
	for range freeAttempts {
		s.count(false, (&Federation{Service: &Service{}}).ldapAttemptKeys(store.LDAPIdentityTenant, "alice@example.test", source)...)
	}
	ctx, cancel := clock.WithTimeout(t.Context(), 30*time.Millisecond)
	defer cancel()
	password := vault.SecretString("deliberately wrong")
	defer password.Zero()
	if _, err := f.LoginLDAP(ctx, "Alice", password, "192.0.2.2"); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("LDAP sign-in skipped the account slowdown: %v", err)
	}
}
