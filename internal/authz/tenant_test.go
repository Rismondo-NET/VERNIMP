package authz

import (
	"errors"
	"net/netip"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/netguard"
)

func TestForTenantKeepsDefaultAndNarrowsOthers(t *testing.T) {
	devices, err := netguard.ParseAddressList([]string{"10.40.0.0/16"})
	if err != nil {
		t.Fatal(err)
	}
	base := Environments{
		StagingDirectories:     []string{"https://acme-staging-v02.api.letsencrypt.org/directory", "https://ca.lab.example.test/acme/directory"},
		PrivateACMEDirectories: map[string]string{"https://acme.corp.example.test/directory": "10.99.0.5"},
		StagingZones:           []string{"staging.example.test"},
		ProductionDevices:      devices,
	}
	def := base.ForTenant(true, nil)
	if len(def.StagingDirectories) != 2 || len(def.PrivateACMEDirectories) != 1 || len(def.StagingZones) != 1 || def.TenantNetworks != nil {
		t.Fatalf("default tenant changed: %+v", def)
	}
	if env, _ := def.ClassifyDNS(false, []string{"a.staging.example.test"}); env != "staging" {
		t.Fatalf("default tenant zone: %s", env)
	}
	scope := netguard.NewTenantScope(netguard.TenantNetworks{})
	other := base.ForTenant(false, scope)
	if len(other.StagingDirectories) != 1 || other.PrivateACMEDirectories != nil || other.StagingZones != nil {
		t.Fatalf("tenant kept provider settings: %+v", other)
	}
	if _, ok := other.PrivateACMEPolicy("https://acme.corp.example.test/directory"); ok {
		t.Fatal("tenant reached a private ACME directory")
	}
	if env, _ := other.ClassifyDNS(false, []string{"a.staging.example.test"}); env != "production" {
		t.Fatalf("tenant zone classified %s", env)
	}
	if len(base.StagingZones) != 1 || len(base.PrivateACMEDirectories) != 1 {
		t.Fatal("ForTenant changed the installation's copy")
	}
	// A tenant administrator cannot reach a provider range: the address is in
	// the installation's production list but outside the tenant's ranges.
	addr := netip.MustParseAddr("10.40.1.1")
	if err := other.DevicePolicy("production", false).Check("fw.example.test", addr); !errors.Is(err, netguard.ErrTenantNetwork) {
		t.Fatalf("provider range reached: %v", err)
	}
	if err := other.checkDeviceAddresses("production", "fw.example.test", []netip.Addr{addr}, false); err == nil {
		t.Fatal("creation check allowed a provider range")
	}
	ranges, _ := netguard.RestrictedNetworks([]netguard.TenantRange{{Purpose: netguard.PurposeDevice, Environment: "production", Prefix: netip.MustParsePrefix("10.40.1.0/24")}})
	scope.Set(ranges)
	if err := other.DevicePolicy("production", false).Check("fw.example.test", addr); err != nil {
		t.Fatalf("tenant range refused: %v", err)
	}
	if err := other.DevicePolicy("staging", false).Check("fw.example.test", addr); err == nil {
		t.Fatal("production range used for staging")
	}
	if err := def.DevicePolicy("production", false).Check("fw.example.test", addr); err != nil {
		t.Fatalf("default tenant refused: %v", err)
	}
}

func TestForTenantWithoutScopeReachesNoPrivateAddress(t *testing.T) {
	devices, err := netguard.ParseAddressList([]string{"10.40.0.0/16"})
	if err != nil {
		t.Fatal(err)
	}
	other := Environments{ProductionDevices: devices}.ForTenant(false, nil)
	if other.TenantNetworks == nil {
		t.Fatal("a tenant without a scope kept the combined cell's rules")
	}
	err = other.DevicePolicy("production", false).Check("fw.example.test", netip.MustParseAddr("10.40.1.1"))
	if !errors.Is(err, netguard.ErrTenantNetwork) {
		t.Fatalf("a tenant without a scope reached a private address: %v", err)
	}
}
