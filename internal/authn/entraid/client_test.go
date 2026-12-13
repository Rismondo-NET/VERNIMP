package entraid

import (
	"net/url"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/authz"
)

const tenant = "11111111-2222-4333-8444-555555555555"

func TestTheProviderIsThePublicCloudAndNothingConfiguredCanMoveIt(t *testing.T) {
	c := &Client{}
	address, err := c.AuthorizeURL(Authorize{Tenant: tenant, ClientID: tenant, RedirectURI: "https://console.example.test/cb", State: "s", Nonce: "n", Challenge: "c"})
	if err != nil {
		t.Fatal(err)
	}
	u, err := url.Parse(address)
	if err != nil || u.Scheme != "https" || u.Host != "login.microsoftonline.com" || u.Path != "/"+tenant+"/oauth2/v2.0/authorize" {
		t.Errorf("authorization endpoint: %s %v", address, err)
	}
	if got := Issuer(tenant); got != "https://login.microsoftonline.com/"+tenant+"/v2.0" {
		t.Errorf("issuer: %s", got)
	}
}

// The stand-in of tests cannot point the server anywhere but at this machine.
func TestTheTestNetworkStaysOnThisMachine(t *testing.T) {
	for _, n := range []TestNetwork{
		{Origin: "https://203.0.113.7:443"},
		{Origin: "https://example.test:443"},
		{Origin: "https://localhost:1"}, // the back channel takes an address, not a name
		{Origin: "http://127.0.0.1:1"},
		{Origin: "https://user@127.0.0.1:1"},
		{Origin: "https://127.0.0.1:1/path"},
	} {
		c := &Client{Test: &n}
		if got, err := c.origin(false); err == nil {
			t.Errorf("%s: accepted as %s", n.Origin, got)
		}
	}
	c := &Client{Test: &TestNetwork{Origin: "https://127.0.0.1:1", BrowserOrigin: "https://console.example.test"}}
	if _, err := c.origin(true); err == nil {
		t.Error("a browser origin elsewhere was accepted")
	}
}

func TestTheHighestAssignedRoleWins(t *testing.T) {
	for _, tc := range []struct {
		roles []string
		want  authz.Role
		ok    bool
	}{
		{nil, "", false},
		{[]string{"Admin", "vernimp.admin", "VERNIMP.Admin "}, "", false},
		{[]string{"VERNIMP.Viewer"}, authz.Viewer, true},
		{[]string{"VERNIMP.Operator", "VERNIMP.Viewer"}, authz.Operator, true},
		{[]string{"VERNIMP.Viewer", "VERNIMP.Admin", "VERNIMP.Operator"}, authz.Admin, true},
	} {
		if got, ok := Role(tc.roles); got != tc.want || ok != tc.ok {
			t.Errorf("%v: %q %v", tc.roles, got, ok)
		}
	}
}

func TestIdentifiersAreLowerCaseUUIDs(t *testing.T) {
	for _, bad := range []string{"", "common", "organizations", "contoso.onmicrosoft.com", "00000000-0000-0000-0000-000000000000",
		"11111111-2222-4333-8444-55555555555", "11111111-2222-4333-8444-5555555555555", "11111111-2222-4333-8444-55555555555A", tenant + "/x"} {
		if ValidID(bad) {
			t.Errorf("%q accepted", bad)
		}
	}
	if !ValidID(tenant) {
		t.Error("a UUID was refused")
	}
}
