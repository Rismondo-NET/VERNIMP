package netguard

import (
	"errors"
	"net/netip"
	"slices"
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

func TestDestinationSnapshotStoresExactUsablePrivateAnswers(t *testing.T) {
	r := multiResolver{
		netip.MustParseAddr("203.0.113.1"),
		netip.MustParseAddr("::ffff:10.2.3.4"),
		netip.MustParseAddr("fd00::1"),
		netip.MustParseAddr("10.2.3.4"),
	}
	g := &Guard{Resolver: r}
	got, err := g.SnapshotPrivateAddresses(t.Context(), "receiver.example.test")
	if err != nil || !slices.Equal(got, []string{"10.2.3.4", "fd00::1"}) {
		t.Fatalf("snapshot: %v, %v", got, err)
	}
	g.Resolver = append(r, netip.MustParseAddr("fd00:ec2::254"))
	got, err = g.SnapshotPrivateAddresses(t.Context(), "receiver.example.test")
	if !errors.Is(err, ErrRefused) || len(got) != 0 {
		t.Fatalf("snapshot with prohibited answer: %v, %v", got, err)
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
