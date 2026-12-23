package intune

import (
	"net/url"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

func TestTheDirectoryCannotSendTokensOutsideIntune(t *testing.T) {
	for _, raw := range []string{"http://fef.unit01.manage.microsoft.com/x", "https://manage.microsoft.com.example.test/x", "https://evilmanage.microsoft.com/x",
		"https://user@fef.manage.microsoft.com/x", "https://fef.manage.microsoft.com:8443/x", "https://192.0.2.1/x", "https://fef.manage.microsoft.com/x?a=b", "::", ""} {
		if u, err := serviceAddress(raw); err == nil {
			t.Errorf("%q is accepted as %v", raw, u)
		}
	}
	if u, err := serviceAddress("https://fef.unit01.manage.microsoft.com/StatelessScep/Service"); err != nil || u.JoinPath(validatePath).Path != "/StatelessScep/Service/ScepActions/validateRequest" {
		t.Errorf("%v %v", u, err)
	}
}

func TestTheTestNetworkStaysOnThisMachine(t *testing.T) {
	for _, origin := range []string{"https://login.example.test", "http://127.0.0.1:1", "https://192.0.2.1", "::"} {
		c := &Client{Test: &TestNetwork{Origin: origin}, Clock: clock.Real()}
		if _, _, err := c.do(t.Context(), "GET", &url.URL{Scheme: "https", Host: graphHost, Path: "/"}, vault.Secret{}, "", nil); err == nil {
			t.Errorf("%q is accepted", origin)
		}
	}
}
