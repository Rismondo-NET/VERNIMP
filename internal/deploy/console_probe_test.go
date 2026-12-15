package deploy

import (
	"net/netip"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters"
	"github.com/Rismondo-NET/VERNIMP/internal/adapters/hostagent"
	"github.com/Rismondo-NET/VERNIMP/internal/adapters/tlsprobe"
	"github.com/Rismondo-NET/VERNIMP/internal/adapters/vernimpconsole"
	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/netguard"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

type testConsoleListener struct {
	listen string
	active bool
}

func (l *testConsoleListener) ConsoleListener() (netip.AddrPort, bool) {
	ap, err := netip.ParseAddrPort(l.listen)
	return ap, l.active && err == nil
}

func (*testConsoleListener) Serves(name string) bool { return name == "console.example.test" }

func TestConsoleTLSEndpointUsesOnlyDirectDeviceAddresses(t *testing.T) {
	t.Parallel()
	list := func(entries ...string) netguard.AddressList {
		t.Helper()
		l, err := netguard.ParseAddressList(entries)
		if err != nil {
			t.Fatal(err)
		}
		return l
	}
	l := &testConsoleListener{active: true}
	d := Deployer{
		Local: l,
		Environments: authz.Environments{
			LabDevices:        list("::1", "10.1.0.0/16"),
			StagingDevices:    list("fd00::/64"),
			ProductionDevices: list("10.2.0.0/16", "127.0.0.1", "192.0.2.1", "169.254.169.254"),
		},
	}
	for listen, want := range map[string]ConsoleTLSEndpoint{
		"[::1]:443":         {Host: "::1", Port: 443, Environment: "lab", AllowLoopback: true},
		"10.1.0.5:8443":     {Host: "10.1.0.5", Port: 8443, Environment: "lab"},
		"[fd00:0::5]:10443": {Host: "fd00::5", Port: 10443, Environment: "staging"},
		"10.2.0.7:443":      {Host: "10.2.0.7", Port: 443, Environment: "production"},
		"10.3.0.5:8443":     {Host: "10.3.0.5", Port: 8443, Environment: "production"},
	} {
		l.listen = listen
		if got := d.ConsoleTLSEndpoint(); got == nil || *got != want {
			t.Errorf("%s returned %+v, want %+v", listen, got, want)
		}
	}
	for _, listen := range []string{
		"", ":8443", "[::]:8443", "0.0.0.0:8443", "localhost:8443", "console.example.test:8443",
		"10.1.0.5:0", "10.1.0.5:65536", "10.1.0.5:https", "10.2.0.7", "[fd00:ec2::254]:443", "127.0.0.2:443",
		"[::ffff:10.1.0.5]:8443", "[fd00::5%eth0]:443", "169.254.169.254:443", "192.0.2.1:443", "127.0.0.1:443",
	} {
		l.listen = listen
		if got := d.ConsoleTLSEndpoint(); got != nil {
			t.Errorf("offered %s as %+v", listen, got)
		}
	}
}

func TestDirectConsoleProbeDoesNotGrantDeviceAccess(t *testing.T) {
	t.Parallel()
	l := &testConsoleListener{listen: "10.3.0.5:8443", active: true}
	d := Deployer{Local: l}
	a := vernimpconsole.New()
	c := store.ConnectionProfile{Adapter: a.Manifest().Type, Environment: "production"}
	ep := store.Endpoint{Host: "10.3.0.5", Port: 8443, SNI: "console.example.test"}
	place := adapters.Binding{Kind: vernimpconsole.KindName, Params: map[string]string{vernimpconsole.ParamName: ep.SNI}}
	ip := netip.MustParseAddr(ep.Host)
	p, err := d.BindingProbePolicy(c, a, place, ep)
	if err != nil || p.Check(ep.Host, ip) != nil || p.ExactIP != ip || !p.PrivateOnly ||
		p.Check(ep.Host, netip.MustParseAddr("10.3.0.6")) == nil || d.policy(c).Check(ep.Host, ip) == nil {
		t.Fatal("self-check must be pinned and leave ordinary device policy unchanged")
	}
	refused := func(c store.ConnectionProfile, a adapters.Adapter, b adapters.Binding, e store.Endpoint) {
		t.Helper()
		if p, err := d.BindingProbePolicy(c, a, b, e); err == nil && p.Check(ep.Host, ip) == nil {
			t.Errorf("self-check granted for %+v, %+v, %+v", c, b, e)
		}
	}
	refused(c, nil, place, ep)
	worker := hostagent.New()
	refused(store.ConnectionProfile{Environment: "production", Adapter: worker.Manifest().Type}, worker, place, ep)
	refused(store.ConnectionProfile{Environment: "production", Adapter: "other"}, a, place, ep)
	refused(store.ConnectionProfile{Environment: "staging", Adapter: c.Adapter}, a, place, ep)
	refused(c, a, adapters.Binding{}, ep)
	refused(c, a, adapters.Binding{Kind: place.Kind, Params: map[string]string{"name": "other.example.test"}}, ep)
	other := ep
	other.SNI = "other.example.test"
	refused(c, a, adapters.Binding{Kind: place.Kind, Params: map[string]string{"name": other.SNI}}, other)
	for _, changed := range []store.Endpoint{
		{Host: ep.Host, Port: 9443, SNI: ep.SNI},
		{Host: "10.3.0.6", Port: ep.Port, SNI: ep.SNI},
		{Host: ep.SNI, Port: ep.Port, SNI: ep.SNI},
		{Host: ep.Host, Port: ep.Port, SNI: "other.example.test"},
	} {
		refused(c, a, place, changed)
	}
	l.active = false
	refused(c, a, place, ep)
	l.active = true
	l.listen = "10.3.0.5:9443"
	refused(c, a, place, ep)
	// A persisted plan still points to the old port after a restart. The
	// runtime path must refuse it before reaching the network.
	k, _ := a.Manifest().BindingKind(place.Kind)
	if got := d.probe(t.Context(), subject{conn: c, adapter: a}, ep, "", k, place.Params); got.Error == "" || got.ChainResult != tlsprobe.ChainUnreachable {
		t.Fatalf("probe accepted a stale console plan: %+v", got)
	}
	l.listen = "10.3.0.5:8443"
	d.Environments.StagingDevices, _ = netguard.ParseAddressList([]string{ep.Host})
	refused(c, a, place, ep)
}
