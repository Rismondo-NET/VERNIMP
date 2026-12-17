package dnsprovider

import (
	"errors"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

func TestProviderThatAlwaysUsesThePlatformIdentityIsDropped(t *testing.T) {
	built := 0
	r := NewRegistry(
		Definition{ID: "sample-platform", RequiresPlatformIdentity: true},
		Definition{ID: "sample-plain", New: func(vault.Secret, Env) (Provider, error) { built++; return nil, nil }},
	)
	if r.ForTenant(true) != r {
		t.Fatal("default tenant must keep the registry")
	}
	tenant := r.ForTenant(false)
	if _, err := tenant.Lookup("sample-platform"); err == nil {
		t.Fatal("tenant reached a provider that uses the server's identity")
	}
	plain, err := tenant.Lookup("sample-plain")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := plain.New(vault.SecretString("{}"), Env{}); err != nil || built != 1 {
		t.Fatalf("plain provider: %v", err)
	}
	if err := plain.CheckFields(vault.SecretString("{}")); errors.Is(err, ErrPlatformIdentity) {
		t.Fatal("plain provider refused")
	}
}
