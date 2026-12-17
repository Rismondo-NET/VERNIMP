package azuredns

import (
	"context"
	"errors"
	"slices"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/dnsprovider"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

// All identifiers are invented.
const base = `"subscription_id":"00000000-0000-4000-8000-000000000001","resource_group":"sample-rg","tenant_id":"00000000-0000-4000-8000-000000000002","client_id":"00000000-0000-4000-8000-000000000003"`

func TestManagedIdentityIsDefaultTenantOnly(t *testing.T) {
	all := dnsprovider.NewRegistry(Definition())
	def, err := all.ForTenant(true).Lookup(ID)
	if err != nil {
		t.Fatal(err)
	}
	scoped, err := all.ForTenant(false).Lookup(ID)
	if err != nil {
		t.Fatal(err)
	}
	managed := vault.SecretString(`{` + base + `,"authentication":"managed-identity"}`)
	if !def.UsesPlatformIdentity(managed) {
		t.Fatal("managed identity not recognised")
	}
	if err := def.CheckFields(managed); err != nil {
		t.Fatalf("default tenant refused managed identity: %v", err)
	}
	// A tenant administrator cannot select the server's identity, in any
	// spelling encoding/json would accept.
	for _, cred := range []string{
		`{` + base + `,"authentication":"managed-identity"}`,
		`{` + base + `,"Authentication":"managed-identity"}`,
		`{` + base + `,"authentication":"certificate","AUTHENTICATION":"managed-identity"}`,
		`{` + base + `,"authentication":7}`,
		`not json`,
	} {
		secret := vault.SecretString(cred)
		if !scoped.UsesPlatformIdentity(secret) {
			t.Errorf("%s: not treated as the server's identity", cred)
		}
		if err := scoped.CheckFields(secret); !errors.Is(err, dnsprovider.ErrPlatformIdentity) {
			t.Errorf("%s: CheckFields %v", cred, err)
		}
		if _, err := scoped.New(secret, dnsprovider.Env{}); !errors.Is(err, dnsprovider.ErrPlatformIdentity) {
			t.Errorf("%s: New %v", cred, err)
		}
	}
	// The other modes, and the default (certificate), stay available.
	for _, cred := range []string{`{` + base + `,"authentication":"client-secret","client_secret":"sample"}`, `{` + base + `}`} {
		secret := vault.SecretString(cred)
		if scoped.UsesPlatformIdentity(secret) {
			t.Errorf("%s: treated as the server's identity", cred)
		}
		if err := scoped.CheckFields(secret); err != nil {
			t.Errorf("%s: %v", cred, err)
		}
	}
	var offered []string
	for _, f := range scoped.Fields {
		if f.Choices == nil {
			continue
		}
		choices, err := f.Choices(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		for _, c := range choices {
			offered = append(offered, c.Value)
		}
	}
	if slices.Contains(offered, "managed-identity") || !slices.Contains(offered, "certificate") {
		t.Fatalf("tenant offered %v", offered)
	}
	// The installation's own definition is unchanged.
	if f := def.Fields[5]; f.Name != "authentication" {
		t.Fatalf("field order changed: %s", f.Name)
	} else if choices, _ := f.Choices(context.Background()); len(choices) != 3 {
		t.Fatalf("default tenant choices: %v", choices)
	}
}
