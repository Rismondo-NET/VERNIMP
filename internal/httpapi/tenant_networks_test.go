package httpapi

import "testing"

func TestTenantNetworkSingleAddressPrefixes(t *testing.T) {
	input := func(values ...string) tenantNetworks {
		var in tenantNetworks
		for _, value := range values {
			in.Networks = append(in.Networks, tenantNetwork{Network: value, Environment: "lab", Connections: true})
		}
		return in
	}
	for address, suffix := range map[string]string{"10.20.0.27": "/32", "fd12::27": "/128"} {
		got, err := input(address + suffix).assignment()
		if err != nil {
			t.Errorf("%s: %v", address, err)
		} else if !got.Networks[0].Prefix.IsSingleIP() || networksView(got).Networks[0].Network != address {
			t.Errorf("did not preserve the single address %s", address)
		}
		if _, err := input(address, address+suffix).assignment(); err == nil {
			t.Errorf("allowed duplicate %s", address)
		}
	}
	for _, invalid := range []string{"192.0.2.27/32", "127.0.0.1/32", "fd00:ec2::254/128", "::ffff:10.20.0.27/128",
		"FD12::27/128", "fd12::27%eth0/128", "fd12::27/32", "10.20.0.27/24", "10.20.0.27/128", "10.20.0.27-28"} {
		if _, err := input(invalid).assignment(); err == nil {
			t.Errorf("accepted %s", invalid)
		}
	}
}
