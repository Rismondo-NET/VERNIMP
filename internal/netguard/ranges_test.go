package netguard

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"slices"
	"testing"
)

func written(networks []netip.Prefix) []string {
	var out []string
	for _, p := range networks {
		out = append(out, FormatEntry(p))
	}
	return out
}

func TestReadPrivateEntry(t *testing.T) {
	for line, want := range map[string][]string{
		"10.20.0.4":                 {"10.20.0.4"},
		" 10.20.0.0/16 ":            {"10.20.0.0/16"},
		"10.20.0.4/32":              {"10.20.0.4"},
		"10.0.0.0/8":                {"10.0.0.0/8"},
		"172.16.0.0/12":             {"172.16.0.0/12"},
		"FD12:3456:0::/48":          {"fd12:3456::/48"},
		"fd12:3456::1":              {"fd12:3456::1"},
		"10.20.0.10-10":             {"10.20.0.10"},
		"10.20.0.0-255":             {"10.20.0.0/24"},
		"10.20.0.10 - 10.20.0.17":   {"10.20.0.10/31", "10.20.0.12/30", "10.20.0.16/31"},
		"10.20.255.254-10.21.0.1":   {"10.20.255.254/31", "10.21.0.0/31"},
		"10.0.0.0-10.255.255.255":   {"10.0.0.0/8"},
		"fd12:3456::-fd12:3456::ff": {"fd12:3456::/120"},
		// A protected address inside a network does not refuse the network.
		"fd00:ec2::/32": {"fd00:ec2::/32"},
	} {
		entry, err := ReadPrivateEntry(line, 32)
		if err != nil || !slices.Equal(written(entry.Networks), want) {
			t.Errorf("%q: got %v, %v; want %v", line, written(entry.Networks), err, want)
		}
	}
	for line, want := range map[string]error{
		"":                                ErrEntrySyntax,
		"10.20.0.0/33":                    ErrEntrySyntax,
		"10.20.0.0/":                      ErrEntrySyntax,
		"010.20.0.1":                      ErrEntryHostName,
		"10.20.0.0 255.255.0.0":           ErrEntrySyntax,
		"10.20.0.10-300":                  ErrEntrySyntax,
		"10.20.0.10-fd00::1":              ErrEntrySyntax,
		"10.20.0.40-10":                   ErrEntryOrder,
		"10.20.0.1-10.20.255.254":         nil, // needs 30 networks
		"fd12::1-fd12:ffff::1":            ErrTooManyNetworks,
		"fw.example.test":                 ErrEntryHostName,
		"https://fw.example.test/a?b=c":   ErrEntrySyntax,
		"fd00::1%eth0":                    ErrEntryZone,
		"fd00::%eth0/64":                  ErrEntryZone,
		"::ffff:10.20.0.4":                ErrEntryMapped,
		"::ffff:10.20.0.0/112":            ErrEntryMapped,
		"::ffff:10.0.0.1-::ffff:10.0.0.9": ErrEntryMapped,
		"0.0.0.0/0":                       ErrEntryPublic,
		"::/0":                            ErrEntryPublic,
		"10.0.0.0/7":                      ErrEntryPublic,
		"172.16.0.0/11":                   ErrEntryPublic,
		"192.168.0.0/15":                  ErrEntryPublic,
		"192.0.2.0/24":                    ErrEntryPublic,
		"127.0.0.0/8":                     ErrEntryPublic,
		"169.254.0.0/16":                  ErrEntryPublic,
		"169.254.169.254":                 ErrEntryPublic,
		"100.64.0.0/10":                   ErrEntryPublic,
		"224.0.0.0/4":                     ErrEntryPublic,
		"fe80::/10":                       ErrEntryPublic,
		"64:ff9b::a14:4":                  ErrEntryPublic,
		"9.255.255.255-10.0.0.1":          ErrEntryPublic,
		"10.255.255.255-11.0.0.0":         ErrEntryPublic,
		"fd00:ec2::254":                   ErrEntryBlocked,
		"fd00:ec2::254/128":               ErrEntryBlocked,
	} {
		if _, err := ReadPrivateEntry(line, 32); !errors.Is(err, want) {
			t.Errorf("%q: got %v, want %v", line, err, want)
		}
	}
}

func TestReadPrivateEntryAsksAboutHostBits(t *testing.T) {
	entry, err := ReadPrivateEntry("10.20.7.4/16", 32)
	if err != nil || len(entry.Networks) != 0 || FormatEntry(entry.Network) != "10.20.0.0/16" || FormatEntry(entry.Address) != "10.20.7.4" {
		t.Fatalf("guessed the meaning: %+v, %v", entry, err)
	}
	// The protected address is not offered as an entry of its own.
	entry, err = ReadPrivateEntry("fd00:ec2::254/64", 32)
	if err != nil || len(entry.Networks) != 0 || entry.Address.IsValid() {
		t.Fatalf("offered a protected address: %+v, %v", entry, err)
	}
}

func TestParsePrivateNetworkTakesOneForm(t *testing.T) {
	for _, s := range []string{"10.20.0.4", "10.20.0.0/16", "fd12:3456::/48", "fd12::1"} {
		if p, err := ParsePrivateNetwork(s); err != nil || FormatEntry(p) != s {
			t.Errorf("%q: %v, %v", s, p, err)
		}
	}
	for _, s := range []string{"", " 10.20.0.4", "10.20.0.4/32", "10.20.0.4/16", "10.20.0.0-255", "10.20.0.0-1", "FD12::1", "fd12:0::1", "10.0.0.0/7", "a.example.test"} {
		if p, err := ParsePrivateNetwork(s); err == nil {
			t.Errorf("%q: accepted as %v", s, p)
		}
	}
}

func TestWithoutNetworks(t *testing.T) {
	for _, c := range []struct {
		from   string
		remove []string
		want   []string
	}{
		{"10.20.0.0/30", []string{"10.20.0.1/32"}, []string{"10.20.0.0", "10.20.0.2/31"}},
		{"10.20.0.0/24", []string{"10.20.0.0/25"}, []string{"10.20.0.128/25"}},
		{"10.20.0.0/24", []string{"10.21.0.0/24"}, []string{"10.20.0.0/24"}},
		{"10.20.0.0/24", []string{"10.0.0.0/8"}, nil},
		{"10.20.0.0/24", []string{"10.20.0.0/26", "10.20.0.192/26"}, []string{"10.20.0.64/26", "10.20.0.128/26"}},
		{"fd12::/126", []string{"fd12::3/128"}, []string{"fd12::/127", "fd12::2"}},
	} {
		got, err := WithoutNetworks(netip.MustParsePrefix(c.from), prefixes(c.remove...), 32)
		if err != nil || !slices.Equal(written(got), c.want) {
			t.Errorf("%s without %v: got %v, %v; want %v", c.from, c.remove, written(got), err, c.want)
		}
	}
	if _, err := WithoutNetworks(netip.MustParsePrefix("fd12::/48"), prefixes("fd12::1/128"), 32); !errors.Is(err, ErrTooManyNetworks) {
		t.Errorf("an unbounded remainder: %v", err)
	}
}

func TestWideNetwork(t *testing.T) {
	for s, want := range map[string]bool{"10.0.0.0/8": true, "10.20.0.0/15": true, "10.20.0.0/16": false, "10.20.0.4/32": false, "fd00::/8": true, "fd12::/47": true, "fd12::/48": false} {
		if WideNetwork(netip.MustParsePrefix(s)) != want {
			t.Errorf("%s: want %v", s, want)
		}
	}
}

// A network from the console opens its own addresses and nothing that merely
// leads there, and the addresses no policy may contact stay closed inside it.
func TestDirectNetworkKeepsProtections(t *testing.T) {
	within := &AddressList{Direct: prefixes("10.0.0.0/8", "fc00::/7")}
	p := Policy{PrivateOnly: true, Within: within, CIDRs: prefixes("0.0.0.0/0", "::/0")}
	for addr, allowed := range map[string]bool{
		"10.0.0.1": true, "10.255.255.254": true, "::ffff:10.1.2.3": true, "fd12::1": true,
		"11.0.0.1": false, "192.168.1.1": false, "64:ff9b::a01:203": false, "2002:a01:203::1": false,
		"fd00:ec2::254": false, "127.0.0.1": false, "::1": false, "169.254.169.254": false, "fe80::1": false, "100.64.0.1": false,
		"fd12::1%eth0": false,
	} {
		if err := p.Check("device.example.test", netip.MustParseAddr(addr)); (err == nil) != allowed {
			t.Errorf("%s: %v, want allowed %v", addr, err, allowed)
		}
	}
}

func TestDirectNetworkAndDNSRebinding(t *testing.T) {
	policy := Policy{PrivateOnly: true, Within: &AddressList{Direct: prefixes("10.20.0.0/16")}, CIDRs: prefixes("0.0.0.0/0", "::/0")}
	dial := func(r Resolver, times int) ([]string, error) {
		d := (&Guard{Resolver: r}).Dialer(policy)
		var dialled []string
		d.dial = func(_ context.Context, _, addr string) (net.Conn, error) {
			dialled = append(dialled, addr)
			return nil, errors.New("not connecting in this test")
		}
		var err error
		for range times {
			_, err = d.DialContext(t.Context(), "tcp", "device.example.test:443")
		}
		return dialled, err
	}
	// Both answers are inside the network: the first one stays pinned anyway.
	for _, second := range []string{"10.20.9.9", "10.21.0.1", "169.254.169.254"} {
		if got, _ := dial(&changingResolver{answers: []string{"10.20.0.4", second}}, 3); !slices.Equal(got, []string{"10.20.0.4:443", "10.20.0.4:443", "10.20.0.4:443"}) {
			t.Errorf("a later answer moved the connection: %v", got)
		}
	}
	for _, other := range []string{"10.21.0.1", "127.0.0.1", "192.0.2.1"} {
		got, err := dial(multiResolver{netip.MustParseAddr("10.20.0.4"), netip.MustParseAddr(other)}, 1)
		if !errors.Is(err, ErrRefused) || len(got) != 0 {
			t.Errorf("one answer outside the network (%s): %v, %v", other, got, err)
		}
	}
}

func TestTenantCovers(t *testing.T) {
	n := mustRestricted(t, []TenantRange{{Purpose: PurposeDevice, Environment: "lab", Prefix: netip.MustParsePrefix("10.20.0.0/16")}})
	for s, want := range map[string]bool{"10.20.0.0/16": true, "10.20.4.0/24": true, "10.20.0.1/32": true, "10.0.0.0/8": false, "10.21.0.1/32": false} {
		p := netip.MustParsePrefix(s)
		if n.Covers(PurposeDevice, "lab", p) != want || n.Covers(PurposeDevice, "production", p) || n.Covers(PurposeDiscovery, "", p) {
			t.Errorf("%s: want %v in lab only", s, want)
		}
		if !UnrestrictedNetworks().Covers(PurposeDevice, "production", p) || (TenantNetworks{}).Covers(PurposeDevice, "lab", p) {
			t.Errorf("%s: wrong for an unrestricted or empty tenant", s)
		}
	}
}
