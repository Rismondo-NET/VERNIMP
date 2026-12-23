package dnsplan

import (
	"context"
	"strings"
	"testing"
)

func TestListenersAndDNSProfilesShareACertificate(t *testing.T) {
	zone := Profile{ID: "dns", Name: "zone", Zones: []string{"example.test"}}
	web := Profile{ID: "web", Name: "web", Method: "http-01", Zones: []string{"www.example.test", "shop.example.test"}}
	broad := Profile{ID: "broad", Name: "broad", Method: "http-01", Zones: []string{"example.test"}}
	host := Profile{ID: "host", Name: "host", Zones: []string{"deep.www.example.test"}}
	for _, tc := range []struct {
		name     string
		names    []string
		profiles []Profile
		want     map[string]string // name to profile and method
		refusal  string
	}{
		{"each to the most exact entry", []string{"www.example.test", "a.www.example.test", "x.deep.www.example.test", "db.example.test"}, []Profile{zone, web, host},
			map[string]string{"www.example.test": "web http-01", "a.www.example.test": "web http-01", "x.deep.www.example.test": "host ", "db.example.test": "dns "}, ""},
		{"a name and its wildcard", []string{"*.shop.example.test", "shop.example.test"}, []Profile{web, zone},
			map[string]string{"shop.example.test": "web http-01", "*.shop.example.test": "dns "}, ""},
		{"wildcard alone", []string{"*.shop.example.test"}, []Profile{web, zone}, map[string]string{"*.shop.example.test": "dns "}, ""},
		{"wildcard without DNS", []string{"*.shop.example.test"}, []Profile{web}, nil, "*.shop.example.test is a wildcard: a CA validates it through a DNS record only"},
		{"the same entry twice", []string{"www.example.test"}, []Profile{zone, broad}, nil, "more than one of the profiles of this certificate (broad, zone)"},
		{"not covered", []string{"www.example.org"}, []Profile{web}, nil, "covers www.example.org"},
	} {
		plan, err := Resolve(context.Background(), tc.names, tc.profiles, nil)
		if tc.refusal != "" {
			if err == nil || !strings.Contains(err.Error(), tc.refusal) {
				t.Errorf("%s: %v", tc.name, err)
			}
			continue
		}
		if err != nil {
			t.Errorf("%s: %v", tc.name, err)
			continue
		}
		got := map[string]string{}
		for _, n := range tc.names {
			base, wildcard := strings.CutPrefix(n, "*.")
			if a, ok := For(plan, base, wildcard); ok {
				got[n] = a.Profile.ID + " " + a.Method
				if a.Method != "" && (wildcard || a.Record != base+".") {
					t.Errorf("%s: %s has %+v", tc.name, n, a)
				}
			}
		}
		for n, want := range tc.want {
			if got[n] != want {
				t.Errorf("%s: %s goes to %q, want %q", tc.name, n, got[n], want)
			}
		}
	}
	if _, ok := For(nil, "www.example.test", false); ok {
		t.Error("an empty plan answered")
	}
}
