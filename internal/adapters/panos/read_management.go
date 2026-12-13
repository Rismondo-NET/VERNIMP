package panos

import (
	"context"
	"encoding/xml"
	"net/netip"
	"net/url"
	"regexp"
	"slices"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters"
	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/remote"
)

var interfaceNamePattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9./:_-]{0,62}$`)

func managementProfiles(ctx context.Context, t adapters.Target, running bool) ([]string, error) {
	system, err := managementProfile(ctx, t, running)
	if err != nil {
		return nil, err
	}
	var result []string
	if system != "" {
		result = append(result, system)
	}
	interfaces, err := httpsManagementInterfaces(ctx, t, running)
	if err != nil || len(interfaces) == 0 {
		return result, err
	}
	systems, err := listNames(ctx, t, virtualSystemsPath+"/entry")
	if err != nil {
		return nil, err
	}
	for _, vsys := range systems {
		if !vsysPattern.MatchString(vsys) {
			continue
		}
		base := entry(virtualSystemsPath+"/entry", vsys) + "/global-protect/"
		for _, kind := range []string{"global-protect-portal", "global-protect-gateway"} {
			profiles, err := interfaceServiceProfiles(ctx, t, base+kind, running, interfaces)
			if err != nil {
				return nil, err
			}
			result = append(result, profiles...)
		}
	}
	slices.Sort(result)
	return slices.Compact(result), nil
}

func httpsManagementInterfaces(ctx context.Context, t adapters.Target, running bool) ([]string, error) {
	out, err := config(ctx, t, interfacesPath, running)
	if missing(out) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	endpoint, err := url.Parse(t.BaseURL)
	if err != nil {
		return nil, remote.Errorf(remote.Terminal, "invalid PAN-OS management endpoint")
	}
	addr, err := netip.ParseAddr(endpoint.Hostname())
	if err != nil {
		addr = out.Peer
	}
	if !addr.IsValid() {
		return nil, remote.Errorf(remote.Conflict, "PAN-OS management connection address could not be established")
	}
	// Decode address/profile pairs at the same interface node, including
	// Ethernet or aggregate layer3 subinterfaces and logical interfaces.
	var configTree struct {
		Interface *interfaceNode `xml:"interface"`
	}
	if err := result(out, &configTree); err != nil {
		return nil, err
	}
	if configTree.Interface == nil {
		return nil, remote.Errorf(remote.Conflict, "PAN-OS interface inventory did not contain the interface configuration")
	}
	var candidates []interfaceNode
	configTree.Interface.profiled("", &candidates)
	names := make([]string, 0, len(candidates))
	var unmatched string
	for _, item := range candidates {
		if !namePattern.MatchString(item.Profile) {
			return nil, remote.Errorf(remote.Conflict, "PAN-OS HTTPS management profile has an unsupported name")
		}
		path := entry(interfaceProfilesPath+"/entry", item.Profile) + "/https"
		res, err := config(ctx, t, path, running)
		if missing(res) {
			continue
		}
		if err != nil {
			return nil, err
		}
		var data struct {
			HTTPS []string `xml:"https"`
		}
		if err := result(res, &data); err != nil {
			return nil, err
		}
		if len(data.HTTPS) != 1 || data.HTTPS[0] != "yes" && data.HTTPS[0] != "no" {
			return nil, remote.Errorf(remote.Conflict, "PAN-OS did not report whether HTTPS management is enabled")
		}
		if data.HTTPS[0] == "no" {
			continue
		}
		if !interfaceNamePattern.MatchString(item.Name) {
			return nil, remote.Errorf(remote.Conflict, "PAN-OS HTTPS management interface has an unsupported name")
		}
		match, resolved := item.matchesAddress(addr)
		if !resolved {
			return nil, unresolvedManagementAddress(item.Name)
		}
		if match {
			names = append(names, item.Name)
		} else if unmatched == "" {
			unmatched = item.Name
		}
	}
	if len(names) == 0 && unmatched != "" {
		direct, err := dedicatedManagementAddress(ctx, t, running, addr)
		if err != nil {
			return nil, err
		}
		if !direct {
			return nil, unresolvedManagementAddress(unmatched)
		}
	}
	return names, nil
}

func unresolvedManagementAddress(name string) error {
	err := remote.Errorf(remote.Conflict, "PAN-OS could not establish the HTTPS management address for interface %s", name)
	return cause.With(err, cause.PANOSManagementAddressUnresolved, map[string]any{"interface": name})
}

func dedicatedManagementAddress(ctx context.Context, t adapters.Target, running bool, addr netip.Addr) (bool, error) {
	field := "ip-address"
	if addr.Unmap().Is6() {
		field = "ipv6-address"
	}
	out, err := config(ctx, t, devicePath+"/deviceconfig/system/"+field, running)
	if missing(out) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	var data struct {
		IPv4 []string `xml:"ip-address"`
		IPv6 []string `xml:"ipv6-address"`
	}
	if err := result(out, &data); err != nil {
		return false, err
	}
	addresses := append(data.IPv4, data.IPv6...)
	return len(addresses) == 1 && literalAddress(addresses[0]) == addr.Unmap(), nil
}

type interfaceAddress struct {
	Name string `xml:"name,attr"`
}

type interfaceNode struct {
	Name     string             `xml:"name,attr"`
	Profile  string             `xml:"interface-management-profile"`
	IPv4     []interfaceAddress `xml:"ip>entry"`
	IPv6     []interfaceAddress `xml:"ipv6>address>entry"`
	DHCPv4   string             `xml:"dhcp-client>enable"`
	DHCPv6   string             `xml:"ipv6>dhcp-client>enable"`
	Children []interfaceNode    `xml:",any"`
}

func (i interfaceNode) profiled(parent string, found *[]interfaceNode) {
	if i.Name == "" {
		i.Name = parent
	}
	if i.Profile != "" {
		*found = append(*found, i)
	}
	for _, child := range i.Children {
		child.profiled(i.Name, found)
	}
}

func literalAddress(value string) netip.Addr {
	if prefix, err := netip.ParsePrefix(value); err == nil {
		return prefix.Addr().Unmap()
	}
	addr, _ := netip.ParseAddr(value)
	return addr.Unmap()
}

func (i interfaceNode) matchesAddress(addr netip.Addr) (match, resolved bool) {
	if len(i.IPv4)+len(i.IPv6) == 0 || i.DHCPv4 == "yes" || i.DHCPv6 == "yes" {
		return false, false
	}
	for _, family := range [][]interfaceAddress{i.IPv4, i.IPv6} {
		for _, address := range family {
			literal := literalAddress(address.Name)
			if !literal.IsValid() {
				return false, false
			}
			match = match || literal == addr.Unmap()
		}
	}
	return match, true
}

func interfaceServiceProfiles(ctx context.Context, t adapters.Target, path string, running bool, interfaces []string) ([]string, error) {
	out, err := config(ctx, t, path, running)
	if missing(out) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	type listener struct {
		Interface string `xml:"local-address>interface"`
		Profile   string `xml:"ssl-tls-service-profile"`
	}
	// Both vendor collection types contain entry elements.
	var collection struct {
		Entries []struct {
			listener
			Portal listener `xml:"portal-config"`
		} `xml:"entry"`
	}
	if err := xml.Unmarshal([]byte(out.Result.XML), &collection); err != nil {
		return nil, remote.Errorf(remote.Conflict, "PAN-OS GlobalProtect listeners could not be decoded")
	}
	var profiles []string
	for _, service := range collection.Entries {
		for _, use := range []listener{service.listener, service.Portal} {
			if slices.Contains(interfaces, use.Interface) && namePattern.MatchString(use.Profile) {
				profiles = append(profiles, use.Profile)
			}
		}
	}
	return profiles, nil
}
