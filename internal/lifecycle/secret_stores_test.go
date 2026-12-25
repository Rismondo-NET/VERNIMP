package lifecycle

import (
	"net/netip"
	"slices"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters"
	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/netguard"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

func init() {
	registerActionRoles(map[string]authz.Action{"SecretStores": authz.Manage, "StoredIn": authz.Manage, "CreateSecretStore": authz.Manage,
		"ChangeSecretStore": authz.Manage, "DeleteSecretStore": authz.Manage, "TestSecretStore": authz.Manage})
}

func TestCredentialPartsFollowTheFormat(t *testing.T) {
	for format, want := range map[string]struct {
		names  []string
		object bool
	}{
		"API token":                           {[]string{"credential"}, false},
		"key:secret":                          {[]string{"key", "secret"}, false},
		`{"user":"name","password":"secret"}`: {[]string{"user", "password"}, true},
	} {
		names, object := CredentialParts(adapters.Manifest{SignIn: &adapters.SignIn{Format: format}})
		if !slices.Equal(names, want.names) || object != want.object {
			t.Errorf("%s: %v %v", format, names, object)
		}
	}
	if names, _ := CredentialParts(adapters.Manifest{}); names != nil {
		t.Errorf("a system without a sign-in has %v", names)
	}
}

// A store may be in the device networks of any environment.
func TestSecretStoreCountsAsUseOfAnyDeviceNetwork(t *testing.T) {
	lab, err := netguard.RestrictedNetworks([]netguard.TenantRange{{Prefix: netip.MustParsePrefix("10.1.0.0/16"), Purpose: netguard.PurposeDevice, Environment: store.EnvLab}})
	if err != nil {
		t.Fatal(err)
	}
	at := netip.MustParseAddr("10.1.0.10")
	u := NetworkUse{Kind: UseSecretStore, Purpose: netguard.PurposeDevice, Addresses: []netip.Addr{at}}
	if u.outside(lab) {
		t.Error("a store in the lab network counts as outside")
	}
	if u.Kind, u.Environment = UseConnection, store.EnvProduction; !u.outside(lab) {
		t.Error("a production connection may use the lab network")
	}
}
