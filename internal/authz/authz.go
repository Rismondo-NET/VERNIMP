// Package authz is the one place that decides what a role may do and which
// environments may be acted on.
package authz

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"slices"
	"strings"

	"github.com/Rismondo-NET/VERNIMP/internal/cacatalogue"
	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/netguard"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// Role of a user.
type Role string

// Roles.
const (
	Viewer   Role = "viewer"
	Operator Role = "operator"
	Admin    Role = "admin"
	// Scoped accounts have no installation-wide actions.
	Scoped    Role = store.TeamOnlyRole
	Requester Role = store.RequestOnlyRole
)

// ValidRole reports whether r is known.
func ValidRole(r Role) bool { return r == Viewer || r == Operator || r == Admin }

func ValidAccountRole(r Role) bool { return ValidRole(r) || r == Scoped || r == Requester }

// Action is a class of operation.
type Action string

// Actions.
const (
	Read             Action = "read"              // see objects, state, alerts and audit
	Deploy           Action = "deploy"            // preview, redeploy, retry along existing pairings
	Manage           Action = "manage"            // objects, pairings, credentials, users
	Issue            Action = "issue"             // first issuance of a certificate
	ManageEnrollment Action = "manage_enrollment" // ACME profiles, EAB credentials and accounts
	SignCSR          Action = "sign_csr"          // approve and sign an externally generated CSR
	ForceRenew       Action = "force_renew"       // a new order although a valid version exists
	Rollback         Action = "rollback"          // restore what a delivery replaced
	Requests         Action = "requests"          // use the request portal
)

var grants = map[Role][]Action{
	Viewer:    {Read, Requests},
	Operator:  {Read, Deploy, Requests},
	Admin:     {Read, Deploy, Manage, Issue, ManageEnrollment, SignCSR, ForceRenew, Rollback, Requests},
	Scoped:    {Requests},
	Requester: {Requests},
}

// InitializeBindingAction is the job action of the first setup of a service
// binding (approval.ActionInitializeBinding; this package cannot import that
// one). Starting or retrying it needs Manage; no role gains anything from it.
const InitializeBindingAction = "initialize_binding"

// Allow reports whether role may perform action.
func Allow(role Role, action Action) bool { return slices.Contains(grants[role], action) }

// RetryAction is what retrying a job of the given kind and action requires: the
// retry of a job is the same action as starting it was, so it cannot be used to
// do more. A forced renewal is retried as a forced renewal, a rollback as a
// rollback, and the import of a version that selects nothing, which pairs no
// place but sends the private key to a device, as the administrator action it
// started as. The first setup of a service binding is an administrator action
// whatever kind of job carries it.
func RetryAction(kind, action string) Action {
	switch {
	case action == InitializeBindingAction:
		return Manage
	case kind == "issue" && action == "force_renew":
		return ForceRenew
	case kind == "issue":
		return Issue
	case kind == "rollback":
		return Rollback
	case action == "import_only" || kind == "retire_import" || action == "retire_import":
		return Manage
	}
	return Deploy
}

// ErrRole refuses an action the caller's role does not include.
var ErrRole = errors.New("your role does not allow this")

// ErrEnvironment refuses an object that does not belong to the environment it
// claims: a device outside the environment's address list, a CA directory that
// is another kind of CA than the label says.
var ErrEnvironment = errors.New("environment refused")

// Environments restricts what the environment labels may be attached to, so a
// label alone cannot turn a production endpoint into a test one.
type Environments struct {
	IssuingCAAnchors IssuingCAAnchors
	// StagingDirectories are the only CA directory URLs a staging CA profile
	// may use. Lab profiles are restricted to private and loopback addresses by
	// the outbound guard instead.
	StagingDirectories []string
	// PrivateACMEDirectories binds an exact production ACME directory to one
	// private address. This is installation configuration, never profile input.
	PrivateACMEDirectories map[string]string
	// LabDevices, StagingDevices and ProductionDevices are the address lists
	// a connection profile's host must resolve into, by environment. They are
	// configuration, never derived from the label and never wholesale private
	// ranges; an empty list allows nothing.
	LabDevices, StagingDevices, ProductionDevices netguard.AddressList
	// LiveDevices is shared by every copy of the validated configuration.
	// The CA and DNS boundaries above remain installation settings.
	LiveDevices *DeviceNetworks
	// StagingZones are the only DNS zones a staging DNS profile may write: a
	// profile is staging only if every one of its zones is one of these or inside
	// one. Nothing else is: a zone nobody listed is production.
	StagingZones []string
	// LoopbackForTests lets every outbound policy, and the device-address check,
	// accept loopback addresses, so that tests can reach their doubles with
	// objects that are production by derivation. It is not a configuration key:
	// only the application's options carry it, and the repository rules forbid
	// naming it outside tests and the code that wires it.
	LoopbackForTests bool
	// TenantNetworks limits device addresses to the ranges of the cell's
	// tenant. For every tenant but the default one, these ranges replace the
	// private part of the lists above. nil is the combined cell.
	TenantNetworks *netguard.TenantScope
}

// Validated refuses lists that overlap: an address that is in two environments'
// lists would let a label choose the environment. The lists hold networks and
// addresses only, so overlap is a question of networks, and a host name is
// checked against them by what it resolves to.
func (p Environments) Validated() (Environments, error) {
	if err := p.validatePrivateACME(); err != nil {
		return p, err
	}
	if _, err := p.IssuingCAAnchors.fingerprints(); err != nil {
		return p, err
	}
	lists := []struct {
		name string
		l    *netguard.AddressList
	}{{"lab", &p.LabDevices}, {"staging", &p.StagingDevices}, {"production", &p.ProductionDevices}}
	for i := range lists {
		for j := i + 1; j < len(lists); j++ {
			if lists[i].l.Overlaps(*lists[j].l) {
				return p, fmt.Errorf("the %s and %s device lists overlap: an address may belong to one environment only", lists[i].name, lists[j].name)
			}
		}
	}
	return p, nil
}

// Devices returns the address list of an environment.
func (p Environments) Devices(environment string) *netguard.AddressList {
	if p.LiveDevices != nil {
		if addresses := p.LiveDevices.Snapshot().Addresses[environment]; addresses != nil {
			return addresses
		}
		return &netguard.AddressList{}
	}
	return p.InstalledDevices(environment)
}

// InstalledDevices is what nobody can change in the tenant's own console: the
// lists of the installation or, for a tenant with assigned networks, those
// networks. Such a tenant never sees the private networks of the provider.
func (p Environments) InstalledDevices(environment string) *netguard.AddressList {
	list := p.configuredDevices(environment)
	if p.TenantNetworks == nil {
		return list
	}
	networks := p.TenantNetworks.Networks()
	if networks.Unrestricted() {
		return list
	}
	own := list.PublicPart()
	own.Prefixes = append(own.Prefixes, networks.Ranges(netguard.PurposeAgent, environment)...)
	return &own
}

func (p Environments) configuredDevices(environment string) *netguard.AddressList {
	switch environment {
	case store.EnvLab:
		return &p.LabDevices
	case store.EnvStaging:
		return &p.StagingDevices
	}
	return &p.ProductionDevices
}

// DevicePolicy is what a device of the environment may reach. The creation
// check and every connection at run time use this same policy.
func (p Environments) DevicePolicy(environment string, allowLoopback bool) netguard.Policy {
	policy := netguard.Policy{Within: p.Devices(environment), AllowLoopback: allowLoopback || p.LoopbackForTests, PrivateOnly: environment == store.EnvLab,
		Tenant: p.TenantNetworks, Purpose: netguard.PurposeDevice, Environment: environment}
	if p.LiveDevices != nil {
		policy.CurrentWithin = func() *netguard.AddressList { return p.Devices(environment) }
	}
	return policy
}

// AgentPolicy is where a host with an agent may report from. A tenant can have
// networks for its agents only, which DevicePolicy refuses.
func (p Environments) AgentPolicy(environment string) netguard.Policy {
	policy := p.DevicePolicy(environment, environment == store.EnvLab)
	policy.Purpose = netguard.PurposeAgent
	return policy
}

// Restricted reports whether these are the environments of a tenant that has
// only what a platform administrator assigned to it.
func (p Environments) Restricted() bool {
	return p.TenantNetworks != nil && !p.TenantNetworks.Networks().Unrestricted()
}

// AgentsOnly reports whether the tenant has addr for hosts with an agent, but
// not for connections from this server.
func (p Environments) AgentsOnly(environment string, addr netip.Addr) bool {
	if !p.Restricted() {
		return false
	}
	networks := p.TenantNetworks.Networks()
	return networks.Allows(netguard.PurposeAgent, environment, addr) == nil && networks.Allows(netguard.PurposeDevice, environment, addr) != nil
}

// ClassifyDNS says which environment a DNS profile belongs to, and why. A
// provider the registry marks lab-only is lab. Otherwise the profile is staging
// only if every one of its zones is inside a zone from staging_zones, and
// production in every other case: an operator cannot label a production zone as
// staging, any more than a CA directory.
func (p Environments) ClassifyDNS(labOnly bool, zones []string) (environment, reason string) {
	if labOnly {
		return store.EnvLab, "its provider is a lab provider"
	}
	if len(zones) == 0 {
		return store.EnvProduction, "it has no zone"
	}
	for _, z := range zones {
		z = strings.ToLower(strings.TrimSuffix(z, "."))
		if !slices.ContainsFunc(p.StagingZones, func(s string) bool { return z == s || strings.HasSuffix(z, "."+s) }) {
			return store.EnvProduction, fmt.Sprintf("the zone %s is not inside a staging zone of this server", z)
		}
	}
	return store.EnvStaging, "every one of its zones is inside a staging zone of this server"
}

// CheckDNS refuses a DNS profile whose environment is not the one it derives to.
// It runs when the profile is saved and every time it is used, so that a zone
// removed from staging_zones makes the profile production, and an approval
// requirement follows.
func (p Environments) CheckDNS(environment string, labOnly bool, zones []string) error {
	got, why := p.ClassifyDNS(labOnly, zones)
	if got != environment {
		return fmt.Errorf("%w: this DNS profile is a %s one (%s), not a %s one", ErrEnvironment, got, why, environment)
	}
	return nil
}

// CheckDevice refuses a host whose addresses are not all inside the
// environment's list.
func (p Environments) CheckDevice(ctx context.Context, g *netguard.Guard, environment, host string, allowLoopback bool) error {
	_, err := p.ResolveDevice(ctx, g, environment, host, allowLoopback)
	return err
}

// ResolveDevice resolves host once and returns its addresses when every one of
// them is allowed for a device of the environment. A refusal wraps
// ErrEnvironment and carries a cause code from cause.DeviceAddressCodes. Its
// text names the rule that refused, never the addresses the name resolved to,
// the configured lists or what the resolver said: those stay on the server.
func (p Environments) ResolveDevice(ctx context.Context, g *netguard.Guard, environment, host string, allowLoopback bool) ([]netip.Addr, error) {
	addrs, err := g.Resolve(ctx, host)
	if err != nil {
		if p.Restricted() {
			return nil, tenantNameRefusal()
		}
		return nil, deviceRefusal(cause.DeviceNameUnresolved, environment, "the management host did not resolve to an address on this server")
	}
	if err := p.checkDeviceAddresses(environment, host, addrs, allowLoopback); err != nil {
		return nil, err
	}
	return addrs, nil
}

// checkDeviceAddresses applies the device policy to every address and, when
// one is refused, names the rule. The order is the order in which a correction
// helps: an address that no list can allow first, then the list itself.
func (p Environments) checkDeviceAddresses(environment, host string, addrs []netip.Addr, allowLoopback bool) error {
	policy := p.DevicePolicy(environment, allowLoopback)
	list := policy.Within
	var loopback, blocked, outside, public, other, tenant bool
	inside := false
	for _, a := range addrs {
		listed := list.Allows(host, a)
		inside = inside || listed
		err := policy.Check(host, a)
		switch {
		case err == nil:
		case errors.Is(err, netguard.ErrTenantNetwork):
			tenant = true
		case a.Unmap().IsLoopback() && !policy.AllowLoopback:
			loopback = true
		case errors.Is(err, netguard.ErrBlockedAddress):
			blocked = true
		case !listed:
			outside = true
		case policy.PrivateOnly && !a.Unmap().IsPrivate():
			public = true
		default:
			other = true
		}
	}
	switch {
	case tenant:
		// A tenant learns neither the provider's ranges nor which address
		// was refused, nor whether a name exists in the provider's DNS.
		if !p.Restricted() {
			return fmt.Errorf("%w: the network of the management host is not available to this tenant. Ask the platform administrator", ErrEnvironment)
		}
		literal, err := netip.ParseAddr(host)
		if err != nil {
			return tenantNameRefusal()
		}
		if err == nil && p.AgentsOnly(environment, literal) {
			return fmt.Errorf("%w: the network of the management host is assigned to this tenant for computers with an agent only. Ask the platform administrator to assign it for connections as well", ErrEnvironment)
		}
		return fmt.Errorf("%w: the management host is outside the networks of this tenant", ErrEnvironment)
	case loopback:
		return deviceRefusal(cause.DeviceAddressLoopback, environment, "the management host resolves to this server itself")
	case blocked:
		return deviceRefusal(cause.DeviceAddressBlocked, environment, "the management host resolves to an address that is never contacted")
	case outside && list.Empty():
		return deviceRefusal(cause.DeviceAddressesNotConfigured, environment, "no device addresses are configured for the "+environment+" environment")
	case outside && inside:
		return deviceRefusal(cause.DeviceAddressPartlyOutside, environment, "an address of the management host is outside the configured "+environment+" device addresses")
	case outside:
		return deviceRefusal(cause.DeviceAddressOutsideEnvironment, environment, "the management host is outside the configured "+environment+" device addresses")
	case public:
		return deviceRefusal(cause.DeviceAddressNotPrivate, environment, "the management host resolves to a public address and lab devices must be private")
	case other:
		// No rule above explains it, so no cause is claimed.
		return fmt.Errorf("%w: the management host is not allowed for the %s environment", ErrEnvironment, environment)
	}
	return nil
}

func tenantNameRefusal() error {
	return fmt.Errorf("%w: the management host did not resolve to an address in the networks of this tenant. Check the name, or enter the IP address", ErrEnvironment)
}

func tenantDirectoryRefusal() error {
	return fmt.Errorf("%w: the CA directory did not resolve to a public address or to a lab network of this tenant", ErrEnvironment)
}

func deviceRefusal(code, environment, why string) error {
	return cause.With(fmt.Errorf("%w: %s", ErrEnvironment, why), code, map[string]any{"environment": environment})
}

// stagingDirectory says whether directoryURL is a configured staging directory,
// compared as the CA catalogue compares addresses: the case of the host, the
// default port and a trailing slash do not matter.
func (p Environments) stagingDirectory(directoryURL string) bool {
	return slices.ContainsFunc(p.StagingDirectories, func(listed string) bool { return cacatalogue.SameDirectory(listed, directoryURL) })
}

// ClassifyCA says which environment a CA directory belongs to. A directory in
// the configured staging list is staging. One whose host resolves only into the
// lab networks is lab. Every other one is production: nothing here knows any CA
// by name, and a directory is never production because someone said so, only
// because it is neither of the other two.
func (p Environments) ClassifyCA(ctx context.Context, g *netguard.Guard, directoryURL string) (string, error) {
	return p.classifyCA(ctx, g, directoryURL, false)
}

// Classification alone must still identify out-of-lab addresses as
// production. Profile admission also requires an approved private route.
func (p Environments) classifyCA(ctx context.Context, g *netguard.Guard, directoryURL string, admission bool) (string, error) {
	if policy, ok := p.PrivateACMEPolicy(directoryURL); ok {
		u, err := url.Parse(directoryURL)
		if err != nil || u.Hostname() == "" {
			return "", fmt.Errorf("%w: invalid private ACME directory", ErrEnvironment)
		}
		if err := g.Dialer(policy).Pin(ctx, u.Hostname()); err != nil {
			return "", fmt.Errorf("%w: the private ACME directory must resolve only to its configured address", ErrEnvironment)
		}
		return store.EnvProduction, nil
	}
	if p.stagingDirectory(directoryURL) {
		return store.EnvStaging, nil
	}
	u, err := url.Parse(directoryURL)
	if err != nil || u.Hostname() == "" {
		return "", fmt.Errorf("%w: %q is not a directory URL", ErrEnvironment, directoryURL)
	}
	addrs, err := g.Resolve(ctx, u.Hostname())
	if err != nil {
		if p.Restricted() {
			return "", tenantDirectoryRefusal()
		}
		return "", fmt.Errorf("%w: %v", ErrEnvironment, err)
	}
	lab, devices := true, p.InstalledDevices(store.EnvLab)
	for _, a := range addrs {
		if !devices.Allows(u.Hostname(), a) {
			lab = false
		}
	}
	if lab {
		return store.EnvLab, nil
	}
	for _, a := range addrs {
		if admission && a.Unmap().IsPrivate() {
			if p.Restricted() {
				return "", tenantDirectoryRefusal()
			}
			return "", fmt.Errorf("%w: a private CA needs an entry with its directory and IP address under Settings > Server settings > Certificate authorities", ErrEnvironment)
		}
	}
	return store.EnvProduction, nil
}

// CheckCA refuses a CA profile whose label is not what its directory is.
func (p Environments) CheckCA(ctx context.Context, g *netguard.Guard, environment, directoryURL string) error {
	got, err := p.classifyCA(ctx, g, directoryURL, true)
	if err != nil {
		return err
	}
	if got != environment {
		return fmt.Errorf("%w: %s is a %s CA directory, not a %s one", ErrEnvironment, directoryURL, got, environment)
	}
	return nil
}

// CheckStaging is the check made on every use of a CA profile: a staging profile
// only ever talks to a directory that is still configured as a staging one.
func (p Environments) CheckStaging(environment, directoryURL string) error {
	if environment == store.EnvStaging && !p.stagingDirectory(directoryURL) {
		return fmt.Errorf("%w: %s is not a configured staging CA directory", ErrEnvironment, directoryURL)
	}
	return nil
}
