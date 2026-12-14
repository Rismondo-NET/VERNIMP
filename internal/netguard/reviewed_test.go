package netguard

import (
	"errors"
	"net/netip"
	"testing"
)

func list(t *testing.T, entries ...string) *AddressList {
	t.Helper()
	l, err := ParseAddressList(entries)
	if err != nil {
		t.Fatal(err)
	}
	return &l
}

// A reviewed address stands in for the missing membership of the
// environment's list, and for nothing else: every class rule still applies.
func TestCheckReviewedSubstitutesOnlyTheNetworkMembership(t *testing.T) {
	lab := list(t, "10.10.0.0/16")
	staging := list(t, "10.20.0.0/16")
	production := list(t, "10.30.0.0/16")
	labPolicy := Policy{Within: lab, AllowLoopback: true, PrivateOnly: true}
	prodPolicy := Policy{Within: production}
	testLoopback := Policy{Within: production, AllowLoopback: true}
	addr := netip.MustParseAddr
	cases := []struct {
		name             string
		p                Policy
		source, reviewed string
		refuse           bool
		claimed          bool
	}{
		{"listed, no review needed", labPolicy, "10.10.0.5", "", false, false},
		{"unlisted, not reviewed", labPolicy, "10.99.0.5", "", true, false},
		{"unlisted, reviewed exactly", labPolicy, "10.99.0.5", "10.99.0.5", false, false},
		{"another address of the reviewed network", labPolicy, "10.99.0.6", "10.99.0.5", true, false},
		{"IPv4-mapped form of the reviewed address", labPolicy, "::ffff:10.99.0.5", "10.99.0.5", false, false},
		{"NAT64 form of the reviewed address", prodPolicy, "64:ff9b::a63:5", "10.99.0.5", true, false},
		{"reviewed, now in another environment", labPolicy, "10.20.0.5", "10.20.0.5", true, true},
		{"reviewed, in its own list but refused for its class", Policy{Within: list(t, "203.0.113.0/24"), PrivateOnly: true}, "203.0.113.5", "203.0.113.5", true, true},
		{"reviewed public address for lab", labPolicy, "203.0.113.5", "203.0.113.5", true, false},
		{"reviewed shared address space", prodPolicy, "100.64.1.1", "100.64.1.1", true, false},
		{"reviewed link-local", prodPolicy, "169.254.1.1", "169.254.1.1", true, false},
		{"reviewed metadata", prodPolicy, "168.63.129.16", "168.63.129.16", true, false},
		{"reviewed broadcast", prodPolicy, "255.255.255.255", "255.255.255.255", true, false},
		{"reviewed unspecified", prodPolicy, "0.0.0.0", "0.0.0.0", true, false},
		{"reviewed loopback where loopback is not allowed", prodPolicy, "127.0.0.9", "127.0.0.9", true, false},
		{"reviewed loopback under the injected test allowance", testLoopback, "127.0.0.9", "127.0.0.9", false, false},
		{"reviewed loopback, another loopback source", testLoopback, "127.0.0.8", "127.0.0.9", true, false},
		{"no environment list to stand in for", Policy{CIDRs: []netip.Prefix{netip.MustParsePrefix("10.10.0.0/16")}}, "10.99.0.5", "10.99.0.5", true, false},
		{"reviewed public address for production", prodPolicy, "203.0.113.5", "203.0.113.5", false, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			var reviewed netip.Addr
			if c.reviewed != "" {
				reviewed = addr(c.reviewed)
			}
			var before AddressList
			if c.p.Within != nil {
				before = *c.p.Within
			}
			err := c.p.CheckReviewed("source", addr(c.source), reviewed, lab, staging, production)
			if (err != nil) != c.refuse {
				t.Fatalf("got %v, want refused=%v", err, c.refuse)
			}
			if err != nil && !errors.Is(err, ErrRefused) {
				t.Fatalf("refusal is not ErrRefused: %v", err)
			}
			if errors.Is(err, ErrReviewedAddressClaimed) != c.claimed {
				t.Fatalf("claimed: %v, want %v", err, c.claimed)
			}
			if c.p.Within != nil && len(c.p.Within.Prefixes) != len(before.Prefixes) {
				t.Fatal("the environment's list was changed")
			}
		})
	}
}

// The policy a probe or connection uses is not widened by a review: the same
// policy still refuses the reviewed address through Check and any dialer.
func TestCheckReviewedDoesNotWidenThePolicy(t *testing.T) {
	lab := list(t, "10.10.0.0/16")
	p := Policy{Within: lab, AllowLoopback: true, PrivateOnly: true}
	reviewed := netip.MustParseAddr("10.99.0.5")
	if err := p.CheckReviewed("source", reviewed, reviewed, lab); err != nil {
		t.Fatal(err)
	}
	if err := p.Check("10.99.0.5", reviewed); !errors.Is(err, ErrRefused) {
		t.Fatalf("a probe of the reviewed address is allowed: %v", err)
	}
	if lab.Allows("", reviewed) || p.ExactIP.IsValid() {
		t.Fatal("the review changed the policy")
	}
}
