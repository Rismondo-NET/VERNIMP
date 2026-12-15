package issuingca

import (
	"crypto/x509"
	"errors"
	"net"
	"testing"
	"time"
)

func TestCSRLeafIPConstraints(t *testing.T) {
	t.Parallel()
	_, permitted, err := net.ParseCIDR("10.0.0.0/8")
	if err != nil {
		t.Fatal(err)
	}
	_, excluded, err := net.ParseCIDR("10.3.0.0/16")
	if err != nil {
		t.Fatal(err)
	}
	chain := []*x509.Certificate{{PermittedIPRanges: []*net.IPNet{permitted}, ExcludedIPRanges: []*net.IPNet{excluded}}}
	for _, tc := range []struct {
		ip      string
		policy  Policy
		allowed bool
	}{
		{"10.2.0.1", Policy{}, true},
		{"10.3.0.1", Policy{}, false},
		{"192.168.218.1", Policy{}, false},
		{"10.2.0.1", Policy{AllowedNamePatterns: []string{"node.example.test"}}, false},
	} {
		if err := allowedLeafNames(tc.policy, chain, nil, []net.IP{net.ParseIP(tc.ip)}); (err == nil) != tc.allowed {
			t.Errorf("%s allowed = %v, want %v", tc.ip, err == nil, tc.allowed)
		}
	}
}

func TestCSRLeafValidityWindow(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	end := now.Add(8 * day)
	tooLate := now.Add(9 * day)
	expired := now
	for _, tc := range []struct {
		name    string
		request CSRLeaf
		ok      bool
	}{
		{"clamped", CSRLeaf{ValidityDays: 10}, true},
		{"invalid days", CSRLeaf{ValidityDays: 0}, false},
		{"above policy", CSRLeaf{ValidityDays: 30}, false},
		{"after issuer", CSRLeaf{ValidityDays: 10, NotAfter: &tooLate}, false},
		{"expired window", CSRLeaf{ValidityDays: 10, NotAfter: &expired}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, got, err := tc.request.window(now, end, 20)
			if tc.ok {
				if err != nil || !got.Equal(end) {
					t.Fatalf("window ended %v: %v", got, err)
				}
			} else if !errors.Is(err, ErrCSRPolicy) {
				t.Fatalf("expected CSR policy error, got %v", err)
			}
		})
	}
}
