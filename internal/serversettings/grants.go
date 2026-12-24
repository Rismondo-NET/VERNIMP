package serversettings

import (
	"bytes"
	"encoding/json"
	"maps"
	"net"
	"net/netip"
	"slices"
	"strings"

	"github.com/Rismondo-NET/VERNIMP/internal/cacatalogue"
	"github.com/Rismondo-NET/VERNIMP/internal/netguard"
)

// The two directories of public CAs that every installation may use for tests.
const (
	LetsEncryptStaging = "https://acme-staging-v02.api.letsencrypt.org/directory"
	GoogleStaging      = "https://dv.acme-v02.test-api.pki.goog/directory"
)

// BuiltInDirectories is what staging_directories means when it is not set.
func BuiltInDirectories() []string { return []string{LetsEncryptStaging, GoogleStaging} }

// Grants reports whether the value to of a setting allows something that from
// does not: a further address, CA, zone, name server or rule, a listener that
// more can reach, or a host that joins without a code. It compares what the
// values mean, not how they are written. A person confirms such a
// change, where Definition.Asks says so always again, and after a restore such
// a value waits for an administrator.
func Grants(key string, from, to json.RawMessage) bool {
	d, _ := Find(key)
	return d.grants != nil && !bytes.Equal(from, to) && d.grants(from, to)
}

func read[T any](value json.RawMessage) (out T) {
	_ = json.Unmarshal(value, &out)
	return out
}

func anyNew(from, to []string) bool {
	return slices.ContainsFunc(to, func(entry string) bool { return !slices.Contains(from, entry) })
}

// moreNetworks: an address that no network of from contains.
func moreNetworks(from, to json.RawMessage) bool {
	var allowed []netip.Prefix
	for _, entry := range read[[]string](from) {
		if list, err := netguard.ParseAddressList([]string{entry}); err == nil {
			allowed = append(allowed, list.Networks()...)
		}
	}
	return slices.ContainsFunc(read[[]string](to), func(entry string) bool {
		list, err := netguard.ParseAddressList([]string{entry})
		if err != nil {
			return true
		}
		network := list.Networks()[0]
		if network.Addr().Is4In6() {
			return false // a network written like this matches no address
		}
		_, err = netguard.WithoutNetworks(network, allowed, 0)
		return err != nil // something of it is left
	})
}

// moreZones: a zone that is neither in from nor below a zone of it. What is
// listed leaves production.
func moreZones(from, to json.RawMessage) bool {
	name := func(zone string) string { return strings.ToLower(strings.TrimSuffix(zone, ".")) }
	return slices.ContainsFunc(read[[]string](to), func(zone string) bool {
		return !slices.ContainsFunc(read[[]string](from), func(listed string) bool {
			return strings.HasSuffix("."+name(zone), "."+name(listed))
		})
	})
}

// moreDirectories compares the addresses as authz does when it asks whether a
// directory is for tests.
func moreDirectories(from, to json.RawMessage) bool {
	directories := func(value json.RawMessage) []string {
		if list := read[[]string](value); list != nil {
			return list
		}
		return BuiltInDirectories()
	}
	return slices.ContainsFunc(directories(to), func(entry string) bool {
		return !slices.ContainsFunc(directories(from), func(listed string) bool { return cacatalogue.SameDirectory(listed, entry) })
	})
}

// morePairs: a directory that from does not list, or lists with another
// address. The name counts as it is written, because it is looked up like that.
func morePairs(from, to json.RawMessage) bool {
	before := read[map[string]string](from)
	for name, value := range read[map[string]string](to) {
		old, listed := before[name]
		if !listed || !slices.Equal(servers([]string{old}), servers([]string{value})) {
			return true
		}
	}
	return false
}

// servers brings IP addresses, with or without a port, into one spelling.
func servers(list []string) []string {
	out := make([]string, len(list))
	for i, entry := range list {
		out[i] = strings.ToLower(entry)
		if a, err := netip.ParseAddr(entry); err == nil {
			out[i] = a.Unmap().String()
		} else if a, err := netip.ParseAddrPort(entry); err == nil {
			out[i] = netip.AddrPortFrom(a.Addr().Unmap(), a.Port()).String()
		}
	}
	return out
}

func moreServers(from, to json.RawMessage) bool {
	return anyNew(servers(read[[]string](from)), servers(read[[]string](to)))
}

// moreListed is for the lists of several zones or environments.
func moreListed(from, to json.RawMessage) bool {
	before := read[map[string][]string](from)
	for name, entries := range read[map[string][]string](to) {
		if anyNew(servers(before[name]), servers(entries)) {
			return true
		}
	}
	return false
}

// moreReach is for the address of a listener. Nothing reaches one that is off,
// only this server reaches loopback, one address is reached through its own
// network, and a public one from more places than a private one. The port says
// nothing about who gets there.
func moreReach(from, to json.RawMessage) bool {
	before, after := read[string](from), read[string](to)
	if after == "" || before == "" {
		return after != ""
	}
	a, errA := listenHost(before)
	b, errB := listenHost(after)
	if errA != nil || errB != nil {
		return before != after
	}
	private := func(ip netip.Addr) bool { return ip.IsPrivate() || ip.IsLinkLocalUnicast() }
	switch {
	case a == b || a.IsUnspecified() || b.IsLoopback():
		return false
	case b.IsUnspecified() || a.IsLoopback():
		return true
	}
	return private(a) || !private(b)
}

// listenHost reads the address of a listener as the server opens it: without a
// host, and for 0.0.0.0 as for ::, it listens on every address.
func listenHost(address string) (netip.Addr, error) {
	host, _, err := net.SplitHostPort(address)
	switch {
	case err != nil:
		return netip.Addr{}, err
	case host == "":
		return netip.IPv6Unspecified(), nil
	case host == "localhost":
		return netip.IPv6Loopback(), nil
	}
	ip, err := netip.ParseAddr(host)
	return ip.Unmap(), err
}

func turnedOn(from, to json.RawMessage) bool  { return read[bool](to) && !read[bool](from) }
func turnedOff(from, to json.RawMessage) bool { return turnedOn(to, from) }

// otherSource: another place that updates come from.
func otherSource(from, to json.RawMessage) bool {
	return read[string](to) != "" && !strings.EqualFold(read[string](to), read[string](from))
}

func moreRequests(from, to json.RawMessage) bool {
	type policy struct {
		Disabled bool                `json:"disabled"`
		Rules    []map[string]string `json:"preauthorized"`
	}
	before, after := read[policy](from), read[policy](to)
	if before.Disabled || after.Disabled {
		return !after.Disabled
	}
	return slices.ContainsFunc(after.Rules, func(rule map[string]string) bool {
		return !slices.ContainsFunc(before.Rules, func(old map[string]string) bool { return maps.Equal(old, rule) })
	})
}
