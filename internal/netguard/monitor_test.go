package netguard

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"testing"
)

// A monitored endpoint may be public. Nothing else opens: blocked ranges,
// private addresses outside the list and names that point into them.
func TestMonitorDialerReachesPublicAndListedAddressesOnly(t *testing.T) {
	private, err := ParseAddressList([]string{"10.30.0.0/16"})
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name    string
		host    string
		answers multiResolver
		want    error
	}{
		{"a public address", publicExample, nil, nil},
		{"a public name", "www.example.test", multiResolver{netip.MustParseAddr(publicExample)}, nil},
		{"a listed private address", tenantScan, nil, nil},
		{"a listed private name", "app.example.test", multiResolver{netip.MustParseAddr(tenantScan)}, nil},
		{"an unlisted private address", providerHost, nil, ErrRefused},
		{"a name with one answer outside the list", "app.example.test", multiResolver{netip.MustParseAddr(publicExample), netip.MustParseAddr(providerHost)}, ErrRefused},
		{"a metadata address", "169.254.169.254", nil, ErrBlockedAddress},
		{"a name for a metadata address", "app.example.test", multiResolver{netip.MustParseAddr("169.254.169.254")}, ErrBlockedAddress},
		{"loopback", "127.0.0.1", nil, ErrRefused},
		{"a name for loopback", "app.example.test", multiResolver{netip.MustParseAddr("127.0.0.1")}, ErrRefused},
		{"a private address inside a translated one", "64:ff9b::a0a:505", nil, ErrRefused},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d := (&Guard{Resolver: tc.answers}).MonitorDialer(tc.host, private, nil)
			var dialled []string
			d.dial = func(_ context.Context, _, addr string) (net.Conn, error) {
				dialled = append(dialled, addr)
				return nil, errors.New("not connecting in this test")
			}
			_, err := d.DialContext(t.Context(), "tcp", net.JoinHostPort(tc.host, "443"))
			if tc.want == nil && len(dialled) == 0 {
				t.Fatalf("not contacted: %v", err)
			}
			if tc.want != nil && (len(dialled) != 0 || !errors.Is(err, tc.want)) {
				t.Fatalf("dialled %v, %v", dialled, err)
			}
		})
	}
	t.Run("only the named host", func(t *testing.T) {
		d := (&Guard{Resolver: multiResolver{netip.MustParseAddr(publicExample)}}).MonitorDialer("www.example.test", private, nil)
		d.dial = func(context.Context, string, string) (net.Conn, error) {
			t.Fatal("another host was contacted")
			return nil, nil
		}
		if _, err := d.DialContext(t.Context(), "tcp", "other.example.test:443"); err == nil {
			t.Fatal("another host was accepted")
		}
	})
}

func TestMonitorDialerKeepsATenantInItsNetworks(t *testing.T) {
	private, _ := ParseAddressList([]string{"10.0.0.0/8"})
	scope := NewTenantScope(restrictedForTest(t))
	check := func(addr string) error {
		return (&Guard{}).CheckMonitor(addr, netip.MustParseAddr(addr), private, scope)
	}
	for _, addr := range []string{publicExample, tenantScan} {
		if err := check(addr); err != nil {
			t.Errorf("%s: %v", addr, err)
		}
	}
	// The platform's network and the tenant's own ranges for other purposes.
	for _, addr := range []string{providerHost, tenantDevice, tenantNotify} {
		if err := check(addr); !errors.Is(err, ErrTenantNetwork) {
			t.Errorf("%s: %v", addr, err)
		}
	}
	if !platformOnly(PurposeDiscovery, netip.MustParseAddr(publicExample)) || platformOnly(PurposeAgent, netip.MustParseAddr(publicExample)) {
		t.Error("only discovery refuses a public address of this server")
	}
}
