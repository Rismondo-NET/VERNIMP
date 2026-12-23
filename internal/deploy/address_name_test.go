package deploy

import (
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

func TestAddressEndpoint(t *testing.T) {
	at := func(host, sni string) store.Endpoint { return store.Endpoint{Host: host, Port: 443, SNI: sni} }
	for name, tc := range map[string]struct {
		planned, want store.Endpoint
		saved, names  []string
	}{
		"a host name stays":                    {at("nas.example.test", "nas.example.test"), at("nas.example.test", "nas.example.test"), []string{"old.example.test"}, []string{"other.example.test"}},
		"an address in the certificate stays":  {at("192.0.2.4", "192.0.2.4"), at("192.0.2.4", "192.0.2.4"), nil, []string{"nas.example.test", "192.0.2.4"}},
		"the first of several names":           {at("192.0.2.4", "192.0.2.4"), at("192.0.2.4", "nas.example.test"), nil, []string{"192.0.2.9", "nas.example.test", "b.example.test"}},
		"a name before a wildcard":             {at("2001:db8::4", "2001:db8::4"), at("2001:db8::4", "nas.example.test"), nil, []string{"*.example.test", "nas.example.test"}},
		"only a wildcard":                      {at("192.0.2.4", "192.0.2.4"), at("192.0.2.4", "*.example.test"), nil, []string{"*.example.test"}},
		"the saved name, covered or not":       {at("192.0.2.4", "192.0.2.4"), at("192.0.2.4", "nas.example.test"), []string{"nas.example.test"}, []string{"other.example.test", "192.0.2.4"}},
		"the planned name without a saved one": {at("192.0.2.4", "nas.example.test"), at("192.0.2.4", "nas.example.test"), nil, []string{"other.example.test"}},
		"no name at all":                       {at("192.0.2.4", "192.0.2.4"), at("192.0.2.4", "192.0.2.4"), nil, []string{"192.0.2.9"}},
	} {
		var saved []store.Endpoint
		for _, n := range tc.saved {
			saved = append(saved, at("192.0.2.4", n))
		}
		if got := AddressEndpoint(tc.planned, saved, tc.names); got != tc.want {
			t.Errorf("%s: %+v", name, got)
		}
	}
}
