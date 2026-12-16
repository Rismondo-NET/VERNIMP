package deploy

import (
	"errors"
	"fmt"
	"net/netip"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters"
	"github.com/Rismondo-NET/VERNIMP/internal/netguard"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// ConsoleTLSEndpoint describes the listener and the one environment under
// which it can be probed. SNI comes from the choice of allowed console name.
type ConsoleTLSEndpoint struct {
	Host          string `json:"host"`
	Port          int    `json:"port"`
	Environment   string `json:"environment"`
	AllowLoopback bool   `json:"allowLoopback"`
}

type consoleListener interface {
	ConsoleListener() (configured netip.AddrPort, active bool)
	Serves(name string) bool
}

// ConsoleTLSEndpoint never infers an address from a request, DNS or the
// worker port. A classified device keeps its policy. For a private listener
// outside all device lists only the active socket qualifies, as production.
func (d *Deployer) ConsoleTLSEndpoint() *ConsoleTLSEndpoint {
	if d == nil {
		return nil
	}
	local, ok := d.Local.(consoleListener)
	if !ok {
		return nil
	}
	ap, active := local.ConsoleListener()
	target, pin := d.consoleTarget(ap)
	if pin.ExactIP.IsValid() && !active {
		return nil
	}
	return target
}

// The second result is set only for a direct self-check outside every
// device list. Its pin requires an active listener. The environment also
// applies while starting or draining, when no such probe is permitted.
func (d *Deployer) consoleTarget(ap netip.AddrPort) (*ConsoleTLSEndpoint, netguard.Policy) {
	ip := ap.Addr()
	if ap.Port() == 0 || ip.Zone() != "" || ip.Is4In6() || (!ip.IsPrivate() && !ip.IsLoopback()) {
		return nil, netguard.Policy{}
	}
	endpoint := &ConsoleTLSEndpoint{Host: ip.String(), Port: int(ap.Port()), AllowLoopback: ip.IsLoopback()}
	for _, env := range []string{store.EnvLab, store.EnvStaging, store.EnvProduction} {
		// Console grants for devices never downgrade the console itself.
		if !d.Environments.InstalledDevices(env).Allows(endpoint.Host, ip) {
			continue
		}
		if ip.IsLoopback() && env != store.EnvLab || d.Environments.DevicePolicy(env, ip.IsLoopback()).Check(endpoint.Host, ip) != nil {
			return nil, netguard.Policy{}
		}
		endpoint.Environment = env
		return endpoint, netguard.Policy{}
	}
	pin := netguard.Policy{Hosts: []string{endpoint.Host}, ExactIP: ip, PrivateOnly: true}
	if !ip.IsPrivate() || pin.Check(endpoint.Host, ip) != nil {
		return nil, netguard.Policy{}
	}
	endpoint.Environment = store.EnvProduction
	return endpoint, pin
}

// Changing the listener or its network classification does not rewrite
// saved connections. A probe of some other allowed address must not let an
// old connection change which certificate this server presents.
func (target *ConsoleTLSEndpoint) checkEnvironment(environments ...string) error {
	if target == nil {
		return errors.New("the console listener has no direct address with a known environment. Check the server's listen address before retrying")
	}
	for _, env := range environments {
		if target.Environment != env {
			return fmt.Errorf("the console listener is in %s. Choose a matching connection or restore the previous listener configuration before retrying", target.Environment)
		}
	}
	return nil
}

// BindingProbePolicy validates the binding's protocol and address policy at
// admission. Recompute both at every probe, including retries and rollback.
func (d *Deployer) BindingProbePolicy(c store.ConnectionProfile, a adapters.Adapter, b adapters.Binding, ep store.Endpoint) (netguard.Policy, error) {
	policy, _, err := d.bindingProbe(c, a, b, ep)
	return policy, err
}

func (d *Deployer) bindingProbe(c store.ConnectionProfile, a adapters.Adapter, b adapters.Binding, ep store.Endpoint) (netguard.Policy, string, error) {
	var protocol string
	if selector, ok := a.(adapters.BindingProbe); ok {
		var err error
		protocol, err = selector.ProbeProtocol(b, ep.Port)
		if err != nil {
			return netguard.Policy{}, "", err
		}
	}
	policy, err := d.probeAddressPolicy(c, a, b, ep)
	return policy, protocol, err
}

// Scope a direct self-check to one literal destination and binding name.
func (d *Deployer) probeAddressPolicy(c store.ConnectionProfile, a adapters.Adapter, b adapters.Binding, ep store.Endpoint) (netguard.Policy, error) {
	ordinary := d.policy(c)
	names, ok := a.(adapters.ConsoleBinding)
	if !ok || !a.Manifest().Capabilities.InProcess {
		return ordinary, nil
	}
	local, ok := d.Local.(consoleListener)
	if ok {
		ap, active := local.ConsoleListener()
		target, pin := d.consoleTarget(ap)
		if err := target.checkEnvironment(c.Environment); err != nil {
			return netguard.Policy{}, err
		}
		if active && pin.ExactIP.IsValid() && a.Manifest().Type == c.Adapter && !c.AllowLoopback &&
			target.Host == ep.Host && target.Port == ep.Port {
			name, err := names.ConsoleName(b)
			if err == nil && name == ep.SNI && local.Serves(name) {
				return pin, nil
			}
		}
	}
	// With no device list, don't even resolve an alternative hostname.
	if len(ordinary.Within.Prefixes) == 0 && len(ordinary.Within.Exact) == 0 {
		return netguard.Policy{}, errors.New("the probe must match the running console address, port and binding name")
	}
	return ordinary, nil
}
