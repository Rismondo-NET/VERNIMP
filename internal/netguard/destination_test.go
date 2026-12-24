package netguard

import (
	"errors"
	"net/netip"
	"strings"
	"testing"
)

func TestDestinationPolicyChecksEveryAnswer(t *testing.T) {
	const host = "receiver.example.test"
	allowed, err := ParsePrivateAddresses([]string{"10.2.0.0/16", "fd00::/8"})
	if err != nil {
		t.Fatal(err)
	}
	for _, tt := range []struct {
		address string
		ok      bool
	}{
		{"203.0.113.1", true},
		{"10.2.3.4", true},
		{"::ffff:10.2.3.4", true},
		{"fd00::1", true},
		{"10.3.3.4", false},
		{"64:ff9b::a03:304", false},
		{"2002:a03:304::", false},
		{"::ffff:0:a03:304", false},
		{"::ffff:0:a02:304", true},
		{"198.18.0.1", false},
		{"240.0.0.1", false},
		{"192.0.0.8", false},
		{"100.64.0.1", false},
		{"fec0::1", false},
		{"2001:db8:64::a03:304", false},
		{"64:ff9b:1::a03:304", false},
		{"127.0.0.1", false},
		{"::1", false},
		{"169.254.169.254", false},
		{"fe80::1", false},
		{"fd00:ec2::254", false},
		{"168.63.129.16", false},
		{"64:ff9b::a9fe:a9fe", false},
	} {
		r := multiResolver{netip.MustParseAddr("203.0.113.1"), netip.MustParseAddr(tt.address)}
		err := (&Guard{Resolver: r}).Dialer(DestinationPolicy(host, allowed)).Pin(t.Context(), host)
		if tt.ok && err != nil || !tt.ok && !errors.Is(err, ErrRefused) {
			t.Errorf("%s allowed=%t, got %v", tt.address, tt.ok, err)
		}
	}
	for _, entry := range []string{"receiver.example.test", "0.0.0.0/0", "10.0.0.0/7", "::/0", "127.0.0.1", "fe80::/10", "203.0.113.1", "fd00::1%eth0"} {
		if _, err := ParsePrivateAddresses([]string{entry}); err == nil {
			t.Errorf("accepted non-private entry %q", entry)
		}
	}
}

func TestReceiverPolicyReachesPrivateNetworksOnly(t *testing.T) {
	const host = "receiver.example.test"
	ranges, err := RestrictedNetworks([]TenantRange{{Purpose: PurposeNotification, Prefix: netip.MustParsePrefix("10.40.0.0/27")}})
	if err != nil {
		t.Fatal(err)
	}
	anywhere, tenant := ReceiverPolicy(host, nil, PurposeNotification), ReceiverPolicy(host, NewTenantScope(ranges), PurposeNotification)
	for _, a := range []string{"10.40.0.9", "10.10.5.5", "172.16.9.9", "172.31.255.6", "fd12::6", "::ffff:10.10.5.5"} {
		if err := anywhere.Check(host, netip.MustParseAddr(a)); err != nil {
			t.Errorf("%s: %v", a, err)
		}
		if err := tenant.Check(host, netip.MustParseAddr(a)); (err == nil) != (a == "10.40.0.9") || err != nil && !errors.Is(err, ErrTenantNetwork) {
			t.Errorf("%s for the tenant: %v", a, err)
		}
	}
	for _, a := range []string{"127.0.0.1", "::1", "0.0.0.0", "169.254.169.254", "fe80::1", "fd00:ec2::254", "100.64.0.1", "168.63.129.16", "::ffff:127.0.0.1", "64:ff9b::7f00:1", "224.0.0.1", "240.0.0.1"} {
		for _, p := range []Policy{anywhere, tenant} {
			if p.Check(host, netip.MustParseAddr(a)) == nil {
				t.Errorf("%s was allowed", a)
			}
		}
	}
}

func TestPrivateAddressesRefuseBlockedSingleIP(t *testing.T) {
	for _, entry := range []string{"fd00:ec2::254", "fd00:ec2::254/128"} {
		if _, err := ParsePrivateAddresses([]string{"10.2.3.4", entry}); err == nil ||
			!strings.Contains(err.Error(), "entry 2 (fd00:ec2::254) is blocked") {
			t.Errorf("expected a refusal for the blocked address %s", entry)
		}
	}
}
