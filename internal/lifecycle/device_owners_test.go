package lifecycle

import (
	"net/netip"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/netguard"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// Loading the saved rows must accept a row that something uses, whether or not
// the uses were read before the check. Only a proposed move refuses it.
func TestDeviceOwnersIgnoreSavedUses(t *testing.T) {
	network := netip.MustParsePrefix("10.130.0.0/16")
	key := netguard.FormatEntry(network)
	state := deviceState{
		view: DeviceAddressView{Environments: map[string]*DeviceAddressGroup{
			store.EnvProduction: {}, store.EnvStaging: {},
			store.EnvLab: {Uses: []DeviceAddressUse{{Kind: "agent", Name: "edge.example.test", Host: "10.130.0.9", Environment: store.EnvLab}}},
		}},
		entries: map[string]deviceEntry{key: {env: store.EnvLab, state: "allowed", network: network}},
		order:   []string{key},
	}
	s := &Service{}
	if reason := s.deviceOwners(state, store.EnvLab, store.EnvLab, network).reason; reason != "" {
		t.Errorf("a saved row conflicts with its own use: %s", reason)
	}
	if s.deviceConflict(state, store.EnvStaging, store.EnvLab, network).reason == "" {
		t.Error("a row in use can move")
	}
	if s.deviceOwners(state, store.EnvStaging, "", network).reason == "" {
		t.Error("two environments can hold one network")
	}
}
