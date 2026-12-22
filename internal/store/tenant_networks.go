package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/netguard"
)

type TenantNetwork struct {
	TenantID, Environment, Purpose string
	Prefix                         netip.Prefix
	Created                        time.Time
}

// netguard evaluates embedded IPv4 destinations as IPv4. Do not allocate
// translation aliases (or a supernet containing them) as native IPv6 space.
func nativeNetwork(p netip.Prefix) bool {
	if !p.IsValid() {
		return false
	}
	if p.Addr().Is4() {
		return true
	}
	for _, reserved := range []string{"::ffff:0:0/96", "::/96", "64:ff9b::/96", "64:ff9b:1::/48", "::ffff:0:0:0/96", "2002::/16", "2001::/32"} {
		if p.Overlaps(netip.MustParsePrefix(reserved)) {
			return false
		}
	}
	return true
}

// CreateTenantNetwork requires DB.Tx: the immediate write lock covers both
// the comparison and insert. This server cannot reach two devices at one
// address, so ranges for its connections never overlap between tenants,
// whatever their environment or purpose. An agent range is only a source
// address of hosts that prove their identity, so it may repeat.
func CreateTenantNetwork(ctx context.Context, tx *sql.Tx, n TenantNetwork) error {
	if !nativeNetwork(n.Prefix) {
		return errors.New("store: expected a native IP prefix")
	}
	n.Prefix = n.Prefix.Masked()
	if n.Purpose != purposeAgent {
		others, err := takenRanges(ctx, tx, n.TenantID)
		if err != nil {
			return err
		}
		if slices.ContainsFunc(others, n.Prefix.Overlaps) {
			return &TenantNetworkTakenError{Prefix: n.Prefix}
		}
	}
	return platformChange(tx.ExecContext(ctx, `INSERT INTO tenant_networks(tenant_id,environment,purpose,prefix,created_ms)
		SELECT id,?,?,?,? FROM tenants WHERE id=? AND state<>'deleted'`, n.Environment, n.Purpose, n.Prefix.String(), Ms(n.Created), n.TenantID))
}

// ErrDamagedNetworks reports a stored row that this product did not write. It
// allows nothing until the networks of the tenant are assigned again.
var ErrDamagedNetworks = errors.New("store: invalid stored tenant network")

func scanTenantNetwork(r platformRow) (TenantNetwork, error) {
	var n TenantNetwork
	var prefix string
	var created int64
	if err := r.Scan(&n.TenantID, &n.Environment, &n.Purpose, &prefix, &created); err != nil {
		return n, err
	}
	p, err := netip.ParsePrefix(prefix)
	if err != nil || !nativeNetwork(p) || p.Masked().String() != prefix {
		return n, ErrDamagedNetworks
	}
	n.Prefix, n.Created = p, T(created)
	return n, nil
}

func ListTenantNetworks(ctx context.Context, q Querier, id string) ([]TenantNetwork, error) {
	return platformList(ctx, q, scanTenantNetwork, `SELECT tenant_id,environment,purpose,prefix,created_ms FROM tenant_networks WHERE tenant_id=? ORDER BY environment,purpose,prefix`, id)
}

func DeleteTenantNetwork(ctx context.Context, q Querier, n TenantNetwork) error {
	return platformChange(q.ExecContext(ctx, `DELETE FROM tenant_networks WHERE tenant_id=? AND environment=? AND purpose=? AND prefix=?`, n.TenantID, n.Environment, n.Purpose, n.Prefix.Masked().String()))
}

// LoadTenantNetworks returns what the cell of tenant id may reach at private
// addresses. Read it from the platform database. The default tenant is
// unrestricted, except for the ranges in which this server connects for another
// tenant. So is a combined installation, which has no registry row for the
// cell it serves: both keep the rules of the installation. Every other tenant gets its
// rows of tenant_networks and nothing else; a tenant without rows reaches no
// private destination. A missing or deleted tenant is an error, never an
// unrestricted answer.
func LoadTenantNetworks(ctx context.Context, q Querier, id string) (netguard.TenantNetworks, error) {
	t, err := GetTenant(ctx, q, id)
	if errors.Is(err, ErrNotFound) {
		role, roleErr := GetDatabaseRole(ctx, q)
		if roleErr == nil && role.Role == "combined" {
			return netguard.UnrestrictedNetworks(), nil
		}
		return netguard.TenantNetworks{}, ErrNotFound
	}
	if err != nil {
		return netguard.TenantNetworks{}, err
	}
	if t.State == "deleted" {
		return netguard.TenantNetworks{}, ErrNotFound
	}
	if t.Default {
		others, err := connectionRanges(ctx, q, id)
		if err != nil {
			return netguard.TenantNetworks{}, err
		}
		return netguard.UnrestrictedExcept(others), nil
	}
	rows, err := ListTenantNetworks(ctx, q, id)
	if err != nil {
		return netguard.TenantNetworks{}, err
	}
	return tenantLimits(rows)
}

// connectionRanges are the ranges of every other tenant in which this server
// opens connections. A damaged row closes its own tenant, never this one.
func connectionRanges(ctx context.Context, q Querier, except string) ([]netip.Prefix, error) {
	values, err := platformList(ctx, q, func(r platformRow) (string, error) {
		var value string
		err := r.Scan(&value)
		return value, err
	}, `SELECT DISTINCT prefix FROM tenant_networks WHERE tenant_id<>? AND purpose<>'agent' ORDER BY prefix`, except)
	if err != nil {
		return nil, err
	}
	var out []netip.Prefix
	for _, value := range values {
		if p, err := netip.ParsePrefix(value); err == nil {
			out = append(out, p)
		}
	}
	return out, nil
}

// takenRanges is connectionRanges for an assignment. A damaged row may hide
// an overlap, so nothing is assigned until it is repaired.
func takenRanges(ctx context.Context, q Querier, except string) ([]netip.Prefix, error) {
	rows, err := platformList(ctx, q, scanTenantNetwork, `SELECT tenant_id,environment,purpose,prefix,created_ms FROM tenant_networks WHERE tenant_id<>? AND purpose<>'agent'`, except)
	if err != nil {
		return nil, err
	}
	out := make([]netip.Prefix, len(rows))
	for i, r := range rows {
		out[i] = r.Prefix
	}
	return out, nil
}

const purposeAgent = string(netguard.PurposeAgent)

// TenantNetworkTakenError refuses a range for connections that another tenant
// has. It names neither the tenant nor its range.
type TenantNetworkTakenError struct{ Prefix netip.Prefix }

func (e *TenantNetworkTakenError) Error() string {
	return "store: another tenant connects in this network"
}
func (e *TenantNetworkTakenError) Is(target error) bool { return target == ErrConflict }

// Limits of one tenant.
const (
	MaxTenantNetworks  = 64
	MaxTenantResolvers = 4
)

// AssignedNetwork is one private network of a tenant. Hosts with an agent may
// report from it. With Connections this server also connects there: to
// devices, endpoints, scans and monitors, and to private destinations of
// notifications.
type AssignedNetwork struct {
	Environment string
	Prefix      netip.Prefix
	Connections bool
}

// TenantAssignment is what a platform administrator assigns to one tenant.
// Resolvers are the DNS servers of its ACME validation.
type TenantAssignment struct {
	Networks  []AssignedNetwork
	Resolvers []netip.Addr
}

// rows gives a network with connections one row for each purpose. Only the
// device row carries the environment.
func (a TenantAssignment) rows() []TenantNetwork {
	var out []TenantNetwork
	for _, n := range a.Networks {
		if !n.Connections {
			out = append(out, TenantNetwork{Environment: n.Environment, Purpose: purposeAgent, Prefix: n.Prefix})
			continue
		}
		out = append(out, TenantNetwork{Environment: n.Environment, Purpose: string(netguard.PurposeDevice), Prefix: n.Prefix})
		for _, purpose := range []netguard.Purpose{netguard.PurposeDiscovery, netguard.PurposeNotification, netguard.PurposeHeartbeat} {
			out = append(out, TenantNetwork{Purpose: string(purpose), Prefix: n.Prefix})
		}
	}
	for _, r := range a.Resolvers {
		out = append(out, TenantNetwork{Purpose: string(netguard.PurposeResolver), Prefix: netip.PrefixFrom(r, r.BitLen())})
	}
	return out
}

// Limits is the assignment as the network guard reads it.
func (a TenantAssignment) Limits() (netguard.TenantNetworks, error) { return tenantLimits(a.rows()) }

func tenantLimits(rows []TenantNetwork) (netguard.TenantNetworks, error) {
	ranges := make([]netguard.TenantRange, len(rows))
	for i, r := range rows {
		ranges[i] = netguard.TenantRange{Purpose: netguard.Purpose(r.Purpose), Environment: r.Environment, Prefix: r.Prefix}
	}
	return netguard.RestrictedNetworks(ranges)
}

// Validate checks an assignment by itself. The text is for the administrator
// who entered it.
func (a TenantAssignment) Validate() error {
	if len(a.Networks) > MaxTenantNetworks {
		return fmt.Errorf("assign at most %d networks to one tenant", MaxTenantNetworks)
	}
	if len(a.Resolvers) > MaxTenantResolvers {
		return fmt.Errorf("assign at most %d DNS servers to one tenant", MaxTenantResolvers)
	}
	for i, n := range a.Networks {
		text := netguard.FormatEntry(n.Prefix)
		if n.Environment != EnvLab && n.Environment != EnvStaging && n.Environment != EnvProduction {
			return fmt.Errorf("choose an environment for %s", text)
		}
		if p, err := netguard.ParsePrivateNetwork(text); err != nil || p != n.Prefix {
			return errors.New("enter only private addresses and networks")
		}
		for _, earlier := range a.Networks[:i] {
			if earlier.Prefix.Overlaps(n.Prefix) {
				return fmt.Errorf("%s and %s overlap. An address belongs to one network and one environment of a tenant", netguard.FormatEntry(earlier.Prefix), text)
			}
		}
	}
	for i, r := range a.Resolvers {
		if !slices.ContainsFunc(a.Networks, func(n AssignedNetwork) bool { return n.Connections && n.Prefix.Contains(r) }) {
			return fmt.Errorf("the DNS server %s must be inside a network that this server connects to for the tenant", r)
		}
		if slices.Contains(a.Resolvers[:i], r) {
			return fmt.Errorf("the DNS server %s is listed twice", r)
		}
	}
	return nil
}

// ConnectionPrefixes are the networks in which this server connects.
func (a TenantAssignment) ConnectionPrefixes() []netip.Prefix {
	var out []netip.Prefix
	for _, n := range a.Networks {
		if n.Connections {
			out = append(out, n.Prefix)
		}
	}
	return out
}

// CheckTenantAssignmentFree refuses an assignment that overlaps a range for
// connections of a tenant other than id, as SetTenantAssignment does.
func CheckTenantAssignmentFree(ctx context.Context, q Querier, id string, a TenantAssignment) error {
	if len(a.ConnectionPrefixes()) == 0 {
		return nil
	}
	others, err := takenRanges(ctx, q, id)
	if err != nil {
		return err
	}
	for _, p := range a.ConnectionPrefixes() {
		if slices.ContainsFunc(others, p.Overlaps) {
			return &TenantNetworkTakenError{Prefix: p}
		}
	}
	return nil
}

// AgentNetworkTenants lists the tenants that have addr in a network for hosts
// with an agent. A suspended tenant counts: a host must not be offered to
// another one meanwhile. More than two are never needed.
func AgentNetworkTenants(ctx context.Context, q Querier, addr netip.Addr) ([]string, error) {
	rows, err := platformList(ctx, q, scanTenantNetwork, `SELECT tenant_id,environment,purpose,prefix,created_ms FROM tenant_networks WHERE purpose IN ('agent','device') ORDER BY tenant_id`)
	if err != nil {
		return nil, err
	}
	var out []string
	for _, r := range rows {
		if r.Prefix.Contains(addr.Unmap()) && !slices.Contains(out, r.TenantID) {
			out = append(out, r.TenantID)
		}
	}
	return out, nil
}

// GetTenantAssignment reads the assignment of a tenant from its rows.
func GetTenantAssignment(ctx context.Context, q Querier, id string) (TenantAssignment, error) {
	rows, err := ListTenantNetworks(ctx, q, id)
	if err != nil {
		return TenantAssignment{}, err
	}
	var out TenantAssignment
	for _, r := range rows {
		switch netguard.Purpose(r.Purpose) {
		case netguard.PurposeDevice:
			out.Networks = append(out.Networks, AssignedNetwork{Environment: r.Environment, Prefix: r.Prefix, Connections: true})
		case netguard.PurposeAgent:
			out.Networks = append(out.Networks, AssignedNetwork{Environment: r.Environment, Prefix: r.Prefix})
		case netguard.PurposeResolver:
			out.Resolvers = append(out.Resolvers, r.Prefix.Addr())
		}
	}
	return out, nil
}

// SetTenantAssignment replaces the assignment of a tenant other than the
// default one inside the caller's platform transaction.
func SetTenantAssignment(ctx context.Context, tx *sql.Tx, id string, a TenantAssignment, at time.Time) error {
	if err := a.Validate(); err != nil {
		return err
	}
	row, err := GetTenant(ctx, tx, id)
	if err != nil {
		return err
	}
	if row.Default || (row.State != "active" && row.State != "suspended") {
		return ErrConflict
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM tenant_networks WHERE tenant_id=?`, id); err != nil {
		return err
	}
	for _, n := range a.rows() {
		n.TenantID, n.Created = id, at
		if err := CreateTenantNetwork(ctx, tx, n); err != nil {
			return err
		}
	}
	return nil
}
