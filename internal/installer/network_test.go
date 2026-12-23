package installer

import (
	"net/netip"
	"slices"
	"strings"
	"testing"
)

func TestHostFactsAreRead(t *testing.T) {
	t.Parallel()
	routes := "Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\tMTU\tWindow\tIRTT\n" +
		"ens18\t00000000\t0100140A\t0003\t0\t0\t0\t00000000\t0\t0\t0\n" +
		"ens19\t0000630A\t00000000\t0001\t0\t0\t0\t0000FFFF\t0\t0\t0\n" +
		"tun0\t00000000\t00000000\t0001\t0\t0\t0\t00000080\t0\t0\t0\n"
	if got := defaultRouteLinks(routes); !slices.Equal(got, []string{"ens18"}) {
		t.Error("default route", got)
	}
	hosts := "127.0.0.1 localhost\n127.0.1.1 Console.Example.Test console # added by the setup\n::1 ip6-localhost\nbroken line\n"
	if got := hostsEntries(hosts)["console.example.test"]; !slices.Equal(got, []netip.Addr{netip.MustParseAddr("127.0.1.1")}) {
		t.Error("hosts file", got)
	}
	for _, tc := range []struct{ kernel, hosts, want string }{
		{"console.example.test\n", "", "console.example.test"},
		{"console", hosts, "console.example.test"},
		{"other", hosts, ""},
		{"console", "127.0.1.1 console.localdomain console\n", ""},
		{"localhost.localdomain", "", ""},
	} {
		if got := fullHostName(tc.kernel, tc.hosts); got != tc.want {
			t.Errorf("name of %q: %q, want %q", tc.kernel, got, tc.want)
		}
	}
}

func TestUFWRulesAreRead(t *testing.T) {
	t.Parallel()
	listen := netip.MustParseAddrPort("10.20.0.5:8443")
	head := "Status: active\n\nTo                         Action      From\n--                         ------      ----\n"
	for name, tc := range map[string]struct {
		text         string
		active, open bool
	}{
		"inactive":       {"Status: inactive\n", false, false},
		"no rule":        {head + "22/tcp                     ALLOW       Anywhere\n", true, false},
		"any address":    {head + "8443/tcp                   ALLOW       Anywhere\n", true, true},
		"this address":   {head + "10.20.0.5 8443/tcp         ALLOW       Anywhere\n", true, true},
		"one network":    {head + "8443/tcp                   ALLOW       10.20.0.0/16\n", true, false},
		"one sender":     {head + "Anywhere                   ALLOW       192.0.2.9\n", true, false},
		"verbose":        {head + "8443/tcp                   ALLOW IN    Anywhere                   # console\n", true, true},
		"other address":  {head + "10.20.0.6 8443/tcp         ALLOW       Anywhere\n", true, false},
		"denied":         {head + "8443/tcp                   DENY        Anywhere\n", true, false},
		"outgoing":       {head + "8443/tcp                   ALLOW OUT   Anywhere\n", true, false},
		"everything":     {head + "Anywhere                   ALLOW       Anywhere\n", true, true},
		"rule, inactive": {"Status: inactive\n8443/tcp ALLOW Anywhere\n", false, false},
	} {
		if active, open := ufwState(tc.text, listen); active != tc.active || open != tc.open {
			t.Errorf("%s: active %t open %t", name, active, open)
		}
	}
}

func TestOnlyOwnFirewallAndJournalCommandsRun(t *testing.T) {
	t.Parallel()
	for _, r := range []firewallRule{{Tool: ufw, Address: "10.20.0.5", Port: 8443}, {Tool: ufw, Address: "fd00::5", Port: 9443}, {Tool: firewalld, Zone: "public", Address: "10.20.0.5", Port: 8443}} {
		if !r.valid() {
			t.Fatal(r)
		}
		for _, open := range []bool{true, false} {
			for _, c := range r.commands(open) {
				if _, err := hostCommandEnvironment(c[0], c[1:]); err != nil {
					t.Error(c, err)
				}
			}
		}
	}
	for _, line := range []string{
		"/usr/sbin/ufw disable", "/usr/sbin/ufw reset", "/usr/sbin/ufw allow 22", "/usr/sbin/ufw allow proto tcp to any port 8443", "/usr/sbin/ufw allow proto tcp to 10.20.0.5 port 22",
		"/usr/sbin/ufw reject proto tcp to 10.20.0.5 port 8443",
		"/usr/bin/firewall-cmd --panic-on", "/usr/bin/firewall-cmd --zone=public --add-service=ssh", "/usr/bin/firewall-cmd --zone=public --add-port=22/tcp", "/usr/bin/firewall-cmd --zone=a;b --add-port=8443/tcp",
		"/usr/bin/firewall-cmd --get-zone-of-interface=-x", "/usr/bin/journalctl --rotate", "/usr/bin/sh -c true",
	} {
		f := strings.Fields(line)
		if _, err := hostCommandEnvironment(f[0], f[1:]); err == nil {
			t.Error("accepted", line)
		}
	}
}
