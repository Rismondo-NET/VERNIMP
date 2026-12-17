package store

import (
	"context"
	"database/sql"
	"errors"
	"net/netip"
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
// the comparison and insert. Environment and purpose never weaken isolation.
func CreateTenantNetwork(ctx context.Context, tx *sql.Tx, n TenantNetwork) error {
	if !nativeNetwork(n.Prefix) {
		return errors.New("store: expected a native IP prefix")
	}
	n.Prefix = n.Prefix.Masked()
	others, err := platformList(ctx, tx, scanTenantNetwork, `SELECT tenant_id,environment,purpose,prefix,created_ms FROM tenant_networks WHERE tenant_id<>?`, n.TenantID)
	if err != nil {
		return err
	}
	for _, other := range others {
		if other.Prefix.Overlaps(n.Prefix) {
			return ErrConflict
		}
	}
	return platformChange(tx.ExecContext(ctx, `INSERT INTO tenant_networks(tenant_id,environment,purpose,prefix,created_ms)
		SELECT id,?,?,?,? FROM tenants WHERE id=? AND state<>'deleted'`, n.Environment, n.Purpose, n.Prefix.String(), Ms(n.Created), n.TenantID))
}

func scanTenantNetwork(r platformRow) (TenantNetwork, error) {
	var n TenantNetwork
	var prefix string
	var created int64
	if err := r.Scan(&n.TenantID, &n.Environment, &n.Purpose, &prefix, &created); err != nil {
		return n, err
	}
	p, err := netip.ParsePrefix(prefix)
	if err != nil || !nativeNetwork(p) || p.Masked().String() != prefix {
		return n, errors.New("store: invalid stored tenant network")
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
// unrestricted, and so is a combined installation, which has no registry row
// for the cell it serves: both keep today's rules. Every other tenant gets its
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
		return netguard.UnrestrictedNetworks(), nil
	}
	rows, err := ListTenantNetworks(ctx, q, id)
	if err != nil {
		return netguard.TenantNetworks{}, err
	}
	ranges := make([]netguard.TenantRange, len(rows))
	for i, r := range rows {
		ranges[i] = netguard.TenantRange{Purpose: netguard.Purpose(r.Purpose), Environment: r.Environment, Prefix: r.Prefix}
	}
	return netguard.RestrictedNetworks(ranges)
}
