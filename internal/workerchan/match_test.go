package workerchan

import (
	"net/netip"
	"strings"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/netguard"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

func TestMatchCodeIsTheGroupedPrefixOfTheFullFingerprint(t *testing.T) {
	t.Parallel()
	fp := "3f9a21c477de0b12" + strings.Repeat("e", 48)
	if got := MatchCode(fp); got != "3F9A 21C4 77DE 0B12" {
		t.Fatalf("MatchCode = %q", got)
	}
	for _, bad := range []string{"", "3f9a", fp + "0"} {
		if MatchCode(bad) != "" {
			t.Fatalf("MatchCode(%q) is not empty", bad)
		}
	}
}

func TestUnassignedSourceNamesOneMachine(t *testing.T) {
	t.Parallel()
	c := Channel{CheckSource: func(env, address, reviewed string) error {
		lab := env == store.EnvLab
		p := netguard.Policy{Within: &netguard.AddressList{}, AllowLoopback: lab, PrivateOnly: lab}
		return p.CheckReviewed(address, netip.MustParseAddr(address), netip.MustParseAddr(reviewed))
	}}
	for _, ok := range []string{"192.0.2.10", "10.1.2.3", "2001:db8::10"} {
		if !c.unassignedSource(ok) {
			t.Errorf("%s refused", ok)
		}
	}
	for _, bad := range []string{"", "0.0.0.0", "::", "255.255.255.255", "224.0.0.1", "ff02::1", "169.254.10.10", "fe80::1", "fe80::1%eth0", "::ffff:192.0.2.10", "192.0.2.010", "not-an-ip",
		"127.0.0.4", "::1", "100.64.0.1", "100.127.255.254"} {
		if c.unassignedSource(bad) {
			t.Errorf("%s accepted", bad)
		}
	}
	c.CheckSource = nil
	if c.unassignedSource("192.0.2.10") {
		t.Fatal("accepted a request without a policy for reviewing its address")
	}
}
