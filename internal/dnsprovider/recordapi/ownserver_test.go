package recordapi

import (
	"encoding/pem"
	"net/http/httptest"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/dnsprovider"
	"github.com/Rismondo-NET/VERNIMP/internal/remote"
)

// An operator's own server is trusted by the pasted CA only, over real TLS.
func TestOwnServerTrust(t *testing.T) {
	sim := simPowerDNS()
	w := newWorld(t)
	srv := httptest.NewTLSServer(w.serve(sim.api(w)))
	t.Cleanup(srv.Close)
	env := simEnv("example.test")
	env.Now = clock.Real().Now
	build := func(roots string) dnsprovider.Provider {
		sim.credential["server"], sim.credential["roots_pem"] = srv.URL+"/", roots
		p, err := PowerDNS().New(sim.sealed(), env)
		must(t, err)
		return p
	}
	trusted := build(string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})))
	must(t, trusted.Present(t.Context(), simFQDN, first))
	must(t, trusted.CleanUp(t.Context(), simFQDN, first))
	// The same server without its CA is an outage, and nothing is written.
	checkError(t, build("").Present(t.Context(), simFQDN, first), remote.Retryable, cause.DNSProviderUnavailable)
	if len(w.zone("example.test").txt("_acme-challenge.shop")) != 0 {
		t.Error("wrote over an untrusted connection")
	}
	identity := func(p dnsprovider.Provider) string { return p.(dnsprovider.FixedProfile).ProfileIdentity() }
	if identity(trusted) != identity(build("")) {
		t.Error("renewed trust changed the destination")
	}
}

func TestOwnServerAddress(t *testing.T) {
	sim := simPowerDNS()
	for _, server := range []string{"http://pdns.example.test", "pdns.example.test", "https://", "https://user:pw@pdns.example.test", "https://pdns.example.test/?x=1",
		"https://pdns.example.test/#x", "https://pdns.example.test/a/../b", "https://pdns_example.test", "https://pdns.example.test/%2e%2e", "ftp://pdns.example.test",
		"https://pdns.example.test:0", "https://pdns.example.test:65536", "https://[fe80::1%25eth0]"} {
		sim.credential["server"] = server
		if _, err := PowerDNS().New(sim.sealed(), simEnv("example.test")); err == nil {
			t.Error("accepted", server)
		}
	}
}
