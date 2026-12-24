package netguard

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"testing"
)

// Invented ranges: one for the provider's own network and one per purpose of
// a second tenant. None is taken from a live system.
const (
	providerHost   = "10.10.5.5"     // the provider's network, outside every tenant range
	tenantDevice   = "10.20.1.7"     // inside the tenant's production device range
	tenantLab      = "10.21.0.9"     // inside the tenant's lab device range
	tenantScan     = "10.30.4.4"     // inside the tenant's discovery range
	tenantNotify   = "10.40.0.25"    // inside the tenant's notification range
	tenantBeat     = "fd12:3456::10" // inside the tenant's heartbeat range
	publicExample  = "203.0.113.10"  // documentation space, treated as public
	tenantDevRange = "10.20.0.0/16"
)

func restrictedForTest(t *testing.T) TenantNetworks {
	t.Helper()
	n, err := RestrictedNetworks([]TenantRange{
		{Purpose: PurposeDevice, Environment: "production", Prefix: netip.MustParsePrefix(tenantDevRange)},
		{Purpose: PurposeDevice, Environment: "lab", Prefix: netip.MustParsePrefix("10.21.0.0/24")},
		{Purpose: PurposeDiscovery, Prefix: netip.MustParsePrefix("10.30.0.0/16")},
		{Purpose: PurposeNotification, Prefix: netip.MustParsePrefix("10.40.0.0/27")},
		{Purpose: PurposeHeartbeat, Prefix: netip.MustParsePrefix("fd12:3456::/64")},
	})
	if err != nil {
		t.Fatal(err)
	}
	return n
}

func TestTenantRangesDecideByPurposeAndEnvironment(t *testing.T) {
	n := restrictedForTest(t)
	allowed := []struct {
		purpose Purpose
		env     string
		addr    string
	}{
		{PurposeDevice, "production", tenantDevice},
		{PurposeDevice, "lab", tenantLab},
		{PurposeDiscovery, "", tenantScan},
		{PurposeNotification, "", tenantNotify},
		{PurposeHeartbeat, "", tenantBeat},
		// Public addresses are left to the rest of the policy.
		{PurposeNotification, "", publicExample},
		{PurposeDevice, "production", publicExample},
		// An IPv4-mapped form of an address in range is the same address.
		{PurposeDevice, "production", "::ffff:" + tenantDevice},
	}
	for _, c := range allowed {
		if err := n.Allows(c.purpose, c.env, netip.MustParseAddr(c.addr)); err != nil {
			t.Errorf("%s/%s %s refused: %v", c.purpose, c.env, c.addr, err)
		}
	}
	refused := []struct {
		purpose Purpose
		env     string
		addr    string
	}{
		{PurposeDevice, "production", providerHost},       // a provider range
		{PurposeDevice, "staging", tenantDevice},          // range of another environment
		{PurposeDevice, "lab", tenantDevice},              // range of another environment
		{PurposeDevice, "", tenantDevice},                 // device without environment
		{PurposeDiscovery, "", tenantDevice},              // range of another purpose
		{PurposeNotification, "", tenantScan},             // range of another purpose
		{PurposeHeartbeat, "", tenantNotify},              // range of another purpose
		{PurposeNotification, "production", tenantNotify}, // environment on a non-device purpose
		{"", "", tenantNotify},                            // no purpose declared
		{"acme", "", tenantNotify},                        // unknown purpose
		{PurposeNotification, "", "10.40.0.32"},           // just outside the /27
		{PurposeDevice, "production", "127.0.0.1"},        // the server itself
		{PurposeDevice, "production", "::1"},
		{PurposeDevice, "production", "64:ff9b::" + providerHost}, // NAT64 to a provider address
		{PurposeDevice, "production", "::ffff:" + providerHost},   // mapped provider address
		{PurposeDevice, "production", "2002:" + "0a0a:0505::1"},   // 6to4 of the provider address
		{PurposeNotification, "", "198.18.0.1"},                   // benchmark range is not public
		{PurposeNotification, "", "fe80::1"},                      // link-local is not public
		{PurposeHeartbeat, "", tenantBeat + "%eth0"},              // zone
	}
	for _, c := range refused {
		addr, err := netip.ParseAddr(c.addr)
		if err != nil {
			t.Fatal(err)
		}
		if err := n.Allows(c.purpose, c.env, addr); !errors.Is(err, ErrTenantNetwork) || !errors.Is(err, ErrRefused) {
			t.Errorf("%s/%s %s: got %v", c.purpose, c.env, c.addr, err)
		}
	}
}

func TestTenantWithoutRangesHasNoPrivateDestination(t *testing.T) {
	for name, n := range map[string]TenantNetworks{"zero": {}, "empty": mustRestricted(t, nil)} {
		for _, a := range []string{"10.0.0.1", "192.168.44.1", "172.16.0.1", "fd00::1", "127.0.0.1"} {
			if err := n.Allows(PurposeNotification, "", netip.MustParseAddr(a)); !errors.Is(err, ErrTenantNetwork) {
				t.Errorf("%s: %s allowed", name, a)
			}
		}
		if err := n.Allows(PurposeNotification, "", netip.MustParseAddr(publicExample)); err != nil {
			t.Errorf("%s: public refused: %v", name, err)
		}
	}
	// A scope that was never set fails closed in the same way.
	var s TenantScope
	if err := s.Networks().Allows(PurposeHeartbeat, "", netip.MustParseAddr("10.0.0.1")); !errors.Is(err, ErrTenantNetwork) {
		t.Fatalf("unset scope: %v", err)
	}
}

func mustRestricted(t *testing.T, r []TenantRange) TenantNetworks {
	t.Helper()
	n, err := RestrictedNetworks(r)
	if err != nil {
		t.Fatal(err)
	}
	return n
}

func TestRestrictedNetworksRefusesDamagedRows(t *testing.T) {
	p := netip.MustParsePrefix("10.20.0.0/16")
	for _, r := range []TenantRange{
		{Purpose: PurposeDevice, Prefix: p},
		{Purpose: PurposeDevice, Environment: "prod", Prefix: p},
		{Purpose: PurposeDiscovery, Environment: "lab", Prefix: p},
		{Purpose: "acme", Prefix: p},
		{Purpose: PurposeDiscovery},
	} {
		if _, err := RestrictedNetworks([]TenantRange{r}); err == nil {
			t.Errorf("accepted %+v", r)
		}
	}
}

// The default tenant and the combined cell (nil scope) decide exactly as the
// policy did before tenant ranges existed.
func TestDefaultTenantDecidesAsToday(t *testing.T) {
	addrs := []string{providerHost, tenantDevice, publicExample, "127.0.0.1", "::1", "192.168.7.7", "fd00::7", "169.254.169.254", "100.64.0.1", "198.18.0.1", "::ffff:10.10.5.5"}
	devices, _ := ParseAddressList([]string{"10.0.0.0/8", "192.168.0.0/16"})
	private, _ := ParsePrivateAddresses([]string{"10.10.5.5"})
	policies := map[string]Policy{
		"device":      {Within: &devices, PrivateOnly: true},
		"device-loop": {Within: &devices, AllowLoopback: true},
		"destination": DestinationPolicy("hooks.example.test", private),
		"scan":        {Within: &devices},
		"cidrs":       {CIDRs: []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}},
	}
	unrestricted := NewTenantScope(UnrestrictedNetworks())
	for name, before := range policies {
		for _, purpose := range []Purpose{PurposeDevice, PurposeDiscovery, PurposeNotification, PurposeHeartbeat, ""} {
			after := before
			after.Tenant, after.Purpose = unrestricted, purpose
			if purpose == PurposeDevice {
				after.Environment = "production"
			}
			nilScope := after
			nilScope.Tenant = nil
			for _, a := range addrs {
				addr := netip.MustParseAddr(a)
				want := before.Check("hooks.example.test", addr)
				for label, p := range map[string]Policy{"unrestricted": after, "nil": nilScope} {
					got := p.Check("hooks.example.test", addr)
					if (want == nil) != (got == nil) || (want != nil && Refusal(want) != Refusal(got)) {
						t.Errorf("%s %s %s %s: before %v, after %v", name, label, purpose, a, want, got)
					}
				}
			}
		}
	}
}

func TestTenantCheckRefusesLoopbackEvenForTestGuards(t *testing.T) {
	scope := NewTenantScope(restrictedForTest(t))
	d := (&Guard{LoopbackForTests: true}).Dialer(Policy{AllowLoopback: true, Tenant: scope, Purpose: PurposeNotification, Hosts: []string{"localhost"}})
	d.dial = func(context.Context, string, string) (net.Conn, error) {
		t.Fatal("dialled the server itself")
		return nil, nil
	}
	if _, err := d.DialContext(t.Context(), "tcp", "127.0.0.1:443"); !errors.Is(err, ErrTenantNetwork) {
		t.Fatalf("got %v", err)
	}
	if Refusal(ErrTenantNetwork) != ErrTenantNetwork {
		t.Fatal("refusal marker missing")
	}
}

// DNS rebinding: the decision is taken on the resolved and pinned address,
// never on the name, and a later answer cannot move a dialer that is in use.
func TestTenantCheckAndDNSRebinding(t *testing.T) {
	scope := NewTenantScope(restrictedForTest(t))
	private, err := ParsePrivateAddresses([]string{"10.0.0.0/8"})
	if err != nil {
		t.Fatal(err)
	}
	// The channel's own list allows the whole 10/8 and the host name is on the
	// allowlist: only the tenant ranges stand between it and the provider.
	policy := DestinationPolicy("hooks.example.test", private)
	policy.Tenant, policy.Purpose = scope, PurposeNotification
	record := func(d *Dialer) *[]string {
		var dialled []string
		d.dial = func(_ context.Context, _, addr string) (net.Conn, error) {
			dialled = append(dialled, addr)
			return nil, errors.New("not connecting in this test")
		}
		return &dialled
	}

	t.Run("pinned answer survives a rebinding", func(t *testing.T) {
		res := &changingResolver{answers: []string{tenantNotify, providerHost}}
		d := (&Guard{Resolver: res}).Dialer(policy)
		dialled := record(d)
		for range 3 {
			_, _ = d.DialContext(t.Context(), "tcp", "hooks.example.test:443")
		}
		if len(*dialled) != 3 {
			t.Fatalf("dials: %v", *dialled)
		}
		for _, a := range *dialled {
			if a != tenantNotify+":443" {
				t.Fatalf("rebinding reached %v", *dialled)
			}
		}
	})
	t.Run("a fresh lookup into a provider range is refused", func(t *testing.T) {
		res := &changingResolver{answers: []string{providerHost}}
		d := (&Guard{Resolver: res}).Dialer(policy)
		dialled := record(d)
		if _, err := d.DialContext(t.Context(), "tcp", "hooks.example.test:443"); !errors.Is(err, ErrTenantNetwork) {
			t.Fatalf("got %v", err)
		}
		if len(*dialled) != 0 {
			t.Fatalf("dialled %v", *dialled)
		}
	})
	t.Run("one answer in a provider range refuses the name", func(t *testing.T) {
		d := (&Guard{Resolver: multiResolver{netip.MustParseAddr(tenantNotify), netip.MustParseAddr(providerHost)}}).Dialer(policy)
		dialled := record(d)
		if _, err := d.DialContext(t.Context(), "tcp", "hooks.example.test:443"); !errors.Is(err, ErrTenantNetwork) {
			t.Fatalf("got %v", err)
		}
		if len(*dialled) != 0 {
			t.Fatalf("dialled %v", *dialled)
		}
	})
	t.Run("translated answers are judged by the IPv4 address they reach", func(t *testing.T) {
		for _, a := range []string{"64:ff9b::a0a:505", "::ffff:10.10.5.5"} {
			d := (&Guard{Resolver: multiResolver{netip.MustParseAddr(a)}}).Dialer(policy)
			record(d)
			if _, err := d.DialContext(t.Context(), "tcp", "hooks.example.test:443"); !errors.Is(err, ErrRefused) {
				t.Fatalf("%s: got %v", a, err)
			}
		}
	})
	t.Run("a withdrawn range stops a pinned dialer", func(t *testing.T) {
		local := NewTenantScope(restrictedForTest(t))
		p := policy
		p.Tenant = local
		d := (&Guard{Resolver: &changingResolver{answers: []string{tenantNotify}}}).Dialer(p)
		dialled := record(d)
		_, _ = d.DialContext(t.Context(), "tcp", "hooks.example.test:443")
		local.Set(TenantNetworks{})
		if _, err := d.DialContext(t.Context(), "tcp", "hooks.example.test:443"); !errors.Is(err, ErrTenantNetwork) {
			t.Fatalf("got %v", err)
		}
		if len(*dialled) != 1 {
			t.Fatalf("dials after withdrawal: %v", *dialled)
		}
	})
	t.Run("an address literal gets the same decision", func(t *testing.T) {
		d := (&Guard{}).Dialer(policy)
		record(d)
		if _, err := d.DialContext(t.Context(), "tcp", net.JoinHostPort(providerHost, "443")); !errors.Is(err, ErrTenantNetwork) {
			t.Fatalf("got %v", err)
		}
	})
}

func TestScanDialerKeepsToTenantDiscoveryRanges(t *testing.T) {
	allowed, _ := ParseAddressList([]string{"10.0.0.0/8"})
	scope := NewTenantScope(restrictedForTest(t))
	for addr, ok := range map[string]bool{tenantScan: true, providerHost: false, tenantDevice: false} {
		d := (&Guard{}).ScanDialer(allowed, scope)
		var dialled int
		d.dial = func(context.Context, string, string) (net.Conn, error) {
			dialled++
			return nil, errors.New("not connecting in this test")
		}
		_, err := d.DialContext(t.Context(), "tcp", net.JoinHostPort(addr, "443"))
		if ok != (dialled == 1) || !ok && !errors.Is(err, ErrTenantNetwork) {
			t.Errorf("%s: dialled %d, %v", addr, dialled, err)
		}
	}
	// The combined cell (nil scope) scans the installation list as before.
	d := (&Guard{}).ScanDialer(allowed, nil)
	if err := d.policy.Check(providerHost, netip.MustParseAddr(providerHost)); err != nil {
		t.Fatalf("combined scan refused: %v", err)
	}
}

func TestReachesAnOwnAddressThatCarriesAnother(t *testing.T) {
	teredo, sixToFour := netip.MustParseAddr("2001:0:4136:e378:8000:63bf:f7f7:f7f7"), netip.MustParseAddr("2002:a03:304::1")
	for _, own := range []netip.Addr{teredo, sixToFour, netip.MustParseAddr("10.3.3.4")} {
		if !reaches(own, own) {
			t.Errorf("%s is not recognised", own)
		}
	}
	if !reaches(sixToFour, netip.MustParseAddr("10.3.3.4")) || reaches(teredo, sixToFour) {
		t.Error("only the address itself and the one it carries belong together")
	}
}

// An address of this server belongs to the platform, whatever a tenant was
// assigned.
func TestTenantNeverReachesTheServer(t *testing.T) {
	local, err := net.InterfaceAddrs()
	if err != nil {
		t.Fatal(err)
	}
	for _, item := range local {
		n, ok := item.(*net.IPNet)
		if !ok {
			continue
		}
		addr, _ := netip.AddrFromSlice(n.IP)
		addr = addr.Unmap()
		if !ServerAddress(addr) {
			t.Errorf("%s is not recognised", addr)
		}
		if !addr.IsPrivate() {
			continue
		}
		own := mustRestricted(t, []TenantRange{{Purpose: PurposeDevice, Environment: "production", Prefix: netip.PrefixFrom(addr, addr.BitLen())}})
		within := AddressList{Prefixes: []netip.Prefix{netip.PrefixFrom(addr, addr.BitLen())}}
		for _, purpose := range []Purpose{PurposeDevice, PurposeAgent} {
			p := Policy{Within: &within, Tenant: NewTenantScope(own), Purpose: purpose, Environment: "production"}
			if err := p.Check(addr.String(), addr); !errors.Is(err, ErrTenantNetwork) {
				t.Errorf("%s for %s: %v", addr, purpose, err)
			}
		}
	}
	if ServerAddress(netip.MustParseAddr(publicExample)) {
		t.Error("a foreign address counts as this server")
	}
}

func TestPublicPartDropsPrivateAddresses(t *testing.T) {
	list, err := ParseAddressList([]string{"10.0.0.0/8", "203.0.113.0/24", "192.168.4.4", "0.0.0.0/0", "fd12::/16"})
	if err != nil {
		t.Fatal(err)
	}
	public := list.PublicPart()
	for _, a := range []string{"10.1.1.1", "192.168.4.4", "172.16.3.3", "fd12::1"} {
		if public.Allows("", netip.MustParseAddr(a)) {
			t.Errorf("%s is still listed", a)
		}
	}
	for _, a := range []string{publicExample, "198.51.100.7"} {
		if !public.Allows("", netip.MustParseAddr(a)) {
			t.Errorf("%s was dropped", a)
		}
	}
}
