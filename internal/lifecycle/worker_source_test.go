package lifecycle

import (
	"errors"
	"net/netip"
	"strings"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/netguard"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/workerchan"
)

func sourceService(t *testing.T, loopbackForTests bool) *Service {
	t.Helper()
	parse := func(entries ...string) netguard.AddressList {
		l, err := netguard.ParseAddressList(entries)
		if err != nil {
			t.Fatal(err)
		}
		return l
	}
	envs, err := authz.Environments{LabDevices: parse("10.10.0.0/16"), StagingDevices: parse("10.20.0.0/16"),
		ProductionDevices: parse("10.30.0.0/16"), LoopbackForTests: loopbackForTests}.Validated()
	if err != nil {
		t.Fatal(err)
	}
	return &Service{Environments: envs}
}

// A reviewed address is one host's association with one address. It is not
// a network: another host from the same address, or the same host from
// another address, is refused.
func TestAReviewedAddressHoldsOnlyForItsHostAndAddress(t *testing.T) {
	t.Parallel()
	s := sourceService(t, false)
	reviewed := workerchan.Host{ID: "wh_a", Environment: store.EnvLab, Address: "10.99.0.5", ReviewedAddress: "10.99.0.5"}
	if err := s.workerAddressAllowed(reviewed); err != nil {
		t.Fatalf("the reviewed host: %v", err)
	}
	for name, h := range map[string]workerchan.Host{
		"another host from the address":       {ID: "wh_b", Environment: store.EnvLab, Address: "10.99.0.5"},
		"another host reviewed elsewhere":     {ID: "wh_c", Environment: store.EnvLab, Address: "10.99.0.5", ReviewedAddress: "10.99.0.6"},
		"the host from another address":       {ID: "wh_a", Environment: store.EnvLab, Address: "10.99.0.6", ReviewedAddress: "10.99.0.5"},
		"a reviewed value that is no address": {ID: "wh_d", Environment: store.EnvLab, Address: "10.99.0.5", ReviewedAddress: "10.99.0.0/24"},
		"a public address for lab":            {ID: "wh_e", Environment: store.EnvLab, Address: "203.0.113.5", ReviewedAddress: "203.0.113.5"},
		"the shared address space":            {ID: "wh_f", Environment: store.EnvProduction, Address: "100.64.0.5", ReviewedAddress: "100.64.0.5"},
		"loopback in production":              {ID: "wh_g", Environment: store.EnvProduction, Address: "127.0.0.2", ReviewedAddress: "127.0.0.2"},
	} {
		if err := s.workerAddressAllowed(h); !errors.Is(err, authz.ErrEnvironment) {
			t.Errorf("%s: %v, want a refusal for the environment", name, err)
		}
	}
	// A probe or a connection of the environment still cannot reach the
	// reviewed address: the device policy and the device check are unchanged.
	addr := netip.MustParseAddr("10.99.0.5")
	if err := s.Environments.DevicePolicy(store.EnvLab, true).Check("10.99.0.5", addr); !errors.Is(err, netguard.ErrRefused) {
		t.Fatalf("the lab device policy reaches the reviewed address: %v", err)
	}
	if err := s.Environments.CheckDevice(t.Context(), &netguard.Guard{}, store.EnvLab, "10.99.0.5", true); err == nil {
		t.Fatal("a lab device may be configured at the reviewed address")
	}
}

// Once a configured network holds the address, that network decides.
func TestAReviewedAddressYieldsToAConfiguredNetwork(t *testing.T) {
	t.Parallel()
	s := sourceService(t, false)
	err := s.WorkerSourceAllowed(store.EnvLab, "10.30.0.5", "10.30.0.5")
	if !errors.Is(err, authz.ErrEnvironment) || !strings.Contains(err.Error(), "now belongs to the configured production device addresses, not to lab") {
		t.Fatalf("got %v", err)
	}
	if err := s.WorkerSourceAllowed(store.EnvProduction, "10.30.0.5", "10.30.0.5"); err != nil {
		t.Fatalf("the network's own environment: %v", err)
	}
}

// Loopback is reached through the injected test allowance, the same one every
// other device check uses, never through the review.
func TestAReviewedLoopbackAddressNeedsTheInjectedTestAllowance(t *testing.T) {
	t.Parallel()
	if err := sourceService(t, false).WorkerSourceAllowed(store.EnvStaging, "127.0.0.2", "127.0.0.2"); !errors.Is(err, authz.ErrEnvironment) {
		t.Fatalf("without the allowance: %v", err)
	}
	s := sourceService(t, true)
	if err := s.WorkerSourceAllowed(store.EnvStaging, "127.0.0.2", "127.0.0.2"); err != nil {
		t.Fatalf("with the allowance: %v", err)
	}
	if err := s.WorkerSourceAllowed(store.EnvStaging, "127.0.0.3", "127.0.0.2"); !errors.Is(err, authz.ErrEnvironment) {
		t.Fatalf("another loopback address: %v", err)
	}
}
