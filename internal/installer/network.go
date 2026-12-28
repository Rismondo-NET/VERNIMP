package installer

// What the guided installation knows about the network of this server: its
// addresses, its name, and what DNS says about a console name. The decisions
// are here and portable; native_setup_linux.go only reads the facts.

import (
	"net/netip"
	"slices"
	"strconv"
	"strings"
)

// A localAddress is one address of this server.
type localAddress struct {
	ip   netip.Addr
	link string // interface name
	main bool   // the interface carries the default route
}

// virtual reports a bridge of containers or virtual machines, or a tunnel, by
// the prefix of its name: such addresses are private too, but nobody opens a
// console on them.
func (a localAddress) virtual() bool {
	virtualLinks := []string{"docker", "br-", "veth", "virbr", "cni", "flannel", "cali", "podman", "lxcbr", "lxdbr", "incusbr", "kube-", "tun", "tap", "wg", "tailscale", "zt"}
	return slices.ContainsFunc(virtualLinks, func(p string) bool { return strings.HasPrefix(a.link, p) })
}

// consoleAddresses are the addresses a console may listen on, the likeliest
// first: the private address of the interface that reaches the network, then
// other private ones, then those of container and VM bridges.
func consoleAddresses(all []localAddress) []localAddress {
	var list []localAddress
	for _, a := range all {
		a.ip = a.ip.WithZone("").Unmap()
		if a.ip.IsPrivate() && !slices.ContainsFunc(list, func(b localAddress) bool { return b.ip == a.ip }) {
			list = append(list, a)
		}
	}
	rank := func(a localAddress) int {
		n := 0
		if a.virtual() {
			n += 4
		}
		if !a.main {
			n += 2
		}
		if !a.ip.Is4() {
			n++
		}
		return n
	}
	slices.SortStableFunc(list, func(a, b localAddress) int { return rank(a) - rank(b) })
	return list
}

// defaultRouteLinks reads the interfaces with a default route from the text of
// /proc/net/route.
func defaultRouteLinks(routes string) []string {
	var links []string
	for i, line := range strings.Split(routes, "\n") {
		f := strings.Fields(line)
		// Iface Destination Gateway Flags RefCnt Use Metric Mask ...
		if i > 0 && len(f) >= 8 && f[1] == "00000000" && f[7] == "00000000" && !slices.Contains(links, f[0]) {
			links = append(links, f[0])
		}
	}
	return links
}

// hostsEntries reads the names of a hosts file with their addresses.
func hostsEntries(text string) map[string][]netip.Addr {
	names := map[string][]netip.Addr{}
	for line := range strings.Lines(text) {
		line, _, _ = strings.Cut(line, "#")
		f := strings.Fields(line)
		if len(f) < 2 {
			continue
		}
		ip, err := netip.ParseAddr(f[0])
		if err != nil {
			continue
		}
		for _, n := range f[1:] {
			n = strings.ToLower(strings.TrimSuffix(n, "."))
			names[n] = append(names[n], ip.WithZone("").Unmap())
		}
	}
	return names
}

// fullHostName is the name to propose for this server: the kernel's own when it
// is complete, else the complete name the hosts file has for it. A short name
// is completed with the search domains only by the caller, which can ask DNS.
func fullHostName(kernel, hosts string) string {
	kernel = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(kernel), "."))
	if strings.Contains(kernel, ".") {
		return usableHostName(kernel)
	}
	for line := range strings.Lines(hosts) {
		line, _, _ = strings.Cut(line, "#")
		f := strings.Fields(strings.ToLower(line))
		if len(f) < 2 || !slices.Contains(f[1:], kernel) {
			continue
		}
		for _, n := range f[1:] {
			if n = strings.TrimSuffix(n, "."); strings.HasPrefix(n, kernel+".") {
				if n = usableHostName(n); n != "" {
					return n
				}
			}
		}
	}
	return ""
}

// usableHostName is the name, or "" when it says nothing about the network.
func usableHostName(n string) string {
	if strings.HasSuffix(n, ".localdomain") || strings.HasSuffix(n, ".localhost") || strings.HasSuffix(n, ".invalid") || strings.HasPrefix(n, "localhost.") {
		return ""
	}
	return n
}

// A nameAnswer is what is known about a console name. dns holds the answer of
// the DNS servers, never of the hosts file: other computers do not see that.
type nameAnswer struct {
	dns   []netip.Addr
	asked bool // a DNS server answered, also when it knows no such name
	hosts []netip.Addr
}

func (n nameAnswer) reaches(ip netip.Addr) bool {
	return slices.Contains(n.dns, ip) && !slices.ContainsFunc(n.dns, func(a netip.Addr) bool { return a.IsLoopback() })
}

// about says in one sentence what a person has to know about a console name.
func (n nameAnswer) about(name string, ip netip.Addr) (note string, ok bool) {
	switch {
	case slices.ContainsFunc(n.hosts, func(a netip.Addr) bool { return a.IsLoopback() }) && !n.reaches(ip):
		return name + " maps to " + addressList(n.hosts) + " in /etc/hosts.\n   Loopback is local to this server. Use " + ip.String() + ".\n   For a name, ask your DNS admin to point it there.", false
	case slices.ContainsFunc(n.dns, func(a netip.Addr) bool { return a.IsLoopback() }):
		return name + " resolves here to " + addressList(n.dns) + ".\n   Use " + ip.String() + " until clients resolve the name there.", false
	case n.reaches(ip):
		return name + " points to this server.", true
	case len(n.dns) > 0:
		return name + " points to " + addressList(n.dns) + " in DNS, not to " + ip.String() + ". Until DNS is changed, open the console with the address.", false
	case !n.asked:
		return "No DNS server answered for " + name + ".\n   Use the IP address " + ip.String() + ".", false
	case len(n.hosts) > 0:
		return name + " is known only on this server itself, not in DNS. Add a DNS record for it that points to " + ip.String() + ". Until then, open the console with the address.", false
	}
	return name + " is not in DNS yet. Add a record that points to " + ip.String() + ". Until then, open the console with the address.", false
}

func addressList(list []netip.Addr) string {
	texts := make([]string, 0, len(list))
	for _, a := range list {
		if t := a.String(); !slices.Contains(texts, t) {
			texts = append(texts, t)
		}
	}
	return strings.Join(texts, ", ")
}

// consolePorts are tried in this order for the proposal.
func consolePorts() []uint16 { return []uint16{8443, 9443, 10443} }

// parseListen reads what was typed at the address question: the number of a
// listed address, a port for the proposed address, an address, or both.
func parseListen(typed string, proposal netip.AddrPort, choices []netip.Addr) (netip.AddrPort, string) {
	typed = strings.TrimSpace(typed)
	if n, err := strconv.Atoi(typed); err == nil {
		if n >= 1 && n <= len(choices) {
			return netip.AddrPortFrom(choices[n-1], proposal.Port()), ""
		}
		if n >= 1024 && n <= 65535 {
			return netip.AddrPortFrom(proposal.Addr(), uint16(n)), ""
		}
		if len(choices) > 0 && n < 100 {
			return netip.AddrPort{}, "There is no number " + typed + " in the list. Type a number from it, or an address."
		}
		if n > 0 && n < 1024 {
			return netip.AddrPort{}, "The service runs without administrator rights and cannot use port " + typed + ". Choose a port from 1024 to 65535, for example 8443."
		}
		return netip.AddrPort{}, "Type a number from the list, a port from 1024 to 65535, or an address."
	}
	if ip, err := netip.ParseAddr(strings.Trim(typed, "[]")); err == nil {
		return netip.AddrPortFrom(ip.Unmap(), proposal.Port()), ""
	}
	if ap, err := netip.ParseAddrPort(typed); err == nil {
		return netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port()), ""
	}
	return netip.AddrPort{}, "That is not an address. Type it like " + proposal.String() + ". The name of the server is the next question."
}
