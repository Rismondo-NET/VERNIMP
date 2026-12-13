package e2e_test

import (
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters/fortios"
)

// The environment of a device is bound to configured address lists: the label
// "lab" or "staging" on a profile that points at another machine is refused.
func TestDeviceProfileMustBeInsideItsEnvironmentList(t *testing.T) {
	w := newWorld(t)
	c := w.admin()
	profile := func(env, host string, loopback bool) map[string]any {
		return map[string]any{"name": "fw " + env + " " + host, "adapter": fortios.Type, "host": host, "port": 443,
			"environment": env, "pins": []string{w.dev.FactoryPin()}, "token": w.dev.Token, "allowLoopback": loopback}
	}
	// The scenario of the review: the production firewall, which is on a private
	// address, labelled lab or staging.
	c.must(403, "POST", "/api/v1/connection-profiles", profile("lab", "10.9.9.9", false))
	c.must(403, "POST", "/api/v1/connection-profiles", profile("staging", "10.9.9.9", false))
	// Staging has no list in this configuration: nothing is allowed.
	c.must(403, "POST", "/api/v1/connection-profiles", profile("staging", w.dev.Host, false))
	// Loopback is listed for the lab, and the profile allows it.
	c.must(201, "POST", "/api/v1/connection-profiles", profile("lab", w.dev.Host, true))
	// Listed but not allowed by the profile.
	c.must(403, "POST", "/api/v1/connection-profiles", profile("lab", "127.0.0.2", false))
	// A production profile needs the production list.
	c.must(403, "POST", "/api/v1/connection-profiles", profile("production", w.dev.Host, false))
}

// The list is checked again every time a connection is made: a profile that
// was inside the list when it was created does not keep its access when the
// configuration no longer lists it.
func TestDeviceListIsCheckedAgainAtConnectionTime(t *testing.T) {
	w := newWorld(t)
	w.configure(options{noBinding: true})
	// Issue before removing loopback access, since the CA also uses loopback.
	w.issue()
	w.drive()
	w.bind(nil)
	w.cfg.LabNetworks = []string{"10.0.0.0/8"}
	w.restart()
	w.drive()

	dep := w.deployment()
	w.expect(dep, "stage", "issued")
	if n := w.dev.Calls(""); n != 0 {
		t.Errorf("the device was contacted %d times although it is outside the configured list: %v", n, w.dev.CallsList())
	}
	if dep["state"] == "succeeded" {
		t.Errorf("state: %v", dep["state"])
	}
	if got := w.probe(w.dev.Port); got.ServedLeafFingerprint != w.dev.FactoryFingerprint() {
		t.Errorf("the device serves %s", got.ServedLeafFingerprint)
	}
}
