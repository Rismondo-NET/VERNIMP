package store

import (
	"context"
	"time"
)

// TenantRoute uses a SHA-256 digest of the public ID or the existing cell
// credential digest, never the credential. For short device codes the caller
// must use a purpose-specific MAC. The index is not an authenticator.
type TenantRoute struct {
	Kind, TenantID string
	Digest         [32]byte `json:"-"`
	Created        time.Time
}

func CreateTenantRoute(ctx context.Context, q Querier, r TenantRoute) error {
	if r.Digest == [32]byte{} {
		return ErrConflict
	}
	return platformChange(q.ExecContext(ctx, `INSERT INTO tenant_routes(kind,digest,tenant_id,created_ms)
		SELECT ?,?,id,? FROM tenants WHERE id=? AND state<>'deleted'`, r.Kind, r.Digest[:], Ms(r.Created), r.TenantID))
}

func LookupTenantRoute(ctx context.Context, q Querier, kind string, digest [32]byte) (string, error) {
	var id string
	err := q.QueryRowContext(ctx, `SELECT r.tenant_id FROM tenant_routes r JOIN tenants t ON t.id=r.tenant_id
		WHERE r.kind=? AND r.digest=? AND t.state='active'`, kind, digest[:]).Scan(&id)
	return id, notFound(err)
}

func ListTenantRoutes(ctx context.Context, q Querier, id string) ([]TenantRoute, error) {
	return platformList(ctx, q, func(r platformRow) (TenantRoute, error) {
		var route TenantRoute
		var digest []byte
		var created int64
		err := r.Scan(&route.Kind, &digest, &route.TenantID, &created)
		copy(route.Digest[:], digest)
		route.Created = T(created)
		return route, err
	}, `SELECT kind,digest,tenant_id,created_ms FROM tenant_routes WHERE tenant_id=? ORDER BY kind,digest`, id)
}

func DeleteTenantRoute(ctx context.Context, q Querier, id, kind string, digest [32]byte) error {
	return platformChange(q.ExecContext(ctx, `DELETE FROM tenant_routes WHERE tenant_id=? AND kind=? AND digest=?`, id, kind, digest[:]))
}

// IdentityMAC is a caller-supplied installation-wide keyed digest, not a
// profile ID, a plain hash or an address. Claims survive suspension.
type DeviceClaim struct {
	TenantID    string
	IdentityMAC [32]byte `json:"-"`
	Created     time.Time
}

func CreateDeviceClaim(ctx context.Context, q Querier, c DeviceClaim) error {
	if c.IdentityMAC == [32]byte{} {
		return ErrConflict
	}
	return platformChange(q.ExecContext(ctx, `INSERT INTO device_claims(identity_mac,tenant_id,created_ms)
		SELECT ?,id,? FROM tenants WHERE id=? AND state<>'deleted'`, c.IdentityMAC[:], Ms(c.Created), c.TenantID))
}

func DeviceClaimOwner(ctx context.Context, q Querier, mac [32]byte) (string, error) {
	var id string
	err := q.QueryRowContext(ctx, `SELECT tenant_id FROM device_claims WHERE identity_mac=?`, mac[:]).Scan(&id)
	return id, notFound(err)
}

func ListDeviceClaims(ctx context.Context, q Querier, id string) ([]DeviceClaim, error) {
	return platformList(ctx, q, func(r platformRow) (DeviceClaim, error) {
		var claim DeviceClaim
		var mac []byte
		var created int64
		err := r.Scan(&mac, &claim.TenantID, &created)
		copy(claim.IdentityMAC[:], mac)
		claim.Created = T(created)
		return claim, err
	}, `SELECT identity_mac,tenant_id,created_ms FROM device_claims WHERE tenant_id=? ORDER BY identity_mac`, id)
}

func ReleaseDeviceClaim(ctx context.Context, q Querier, id string, mac [32]byte) error {
	return platformChange(q.ExecContext(ctx, `DELETE FROM device_claims WHERE tenant_id=? AND identity_mac=?`, id, mac[:]))
}
