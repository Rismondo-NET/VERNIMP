package store

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/vault"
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

// DeviceClaimRefusal is all a tenant learns when another tenant holds the
// device it adds: neither the other tenant nor the device identity.
const DeviceClaimRefusal = "This device can't be added. Contact your provider."

// The claim key is 32 random bytes created once for the installation and
// stored sealed in the platform database's secrets table. A rotation of the
// installation key re-wraps the envelope but keeps the bytes, so digests of
// existing claims keep matching. It is never derived from the current
// key-encryption key.
const (
	DeviceClaimKeyObject  = "platform"
	DeviceClaimKeyPurpose = "device claim key"
)

// ErrDeviceClaimKey refuses a claim when the claim key is missing or cannot
// be opened. A device is never claimed with an unkeyed or substitute digest.
var ErrDeviceClaimKey = errors.New("store: the device claim key is unavailable")

// ConditionDeviceClaimed is the platform alert of a refused claim. It is
// raised on the claiming tenant, so repeated attempts update it in place.
const ConditionDeviceClaimed = "device_claimed_by_other_tenant"

// EnsureDeviceClaimKey creates the claim key in the platform database if
// there is none. It runs at platform activation, before any claim. It refuses
// to create a second key, and to create one while claims exist: a new key
// would make every existing claim unrecognisable.
func EnsureDeviceClaimKey(ctx context.Context, db *DB, v *vault.Vault, now time.Time) error {
	return db.Tx(ctx, func(tx *sql.Tx) error {
		if _, err := FirstSecret(ctx, tx, DeviceClaimKeyPurpose); err == nil {
			return nil
		} else if !errors.Is(err, ErrNotFound) {
			return err
		}
		var claims int
		if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM device_claims`).Scan(&claims); err != nil {
			return err
		}
		if claims != 0 {
			return fmt.Errorf("%w: device claims exist without their key", ErrDeviceClaimKey)
		}
		raw := make([]byte, 32)
		if _, err := rand.Read(raw); err != nil {
			return err
		}
		key := vault.NewSecret(raw)
		clear(raw)
		defer key.Zero()
		sealed, err := v.Seal(DeviceClaimKeyObject, DeviceClaimKeyPurpose, key)
		if err != nil {
			return err
		}
		return PutSecret(ctx, tx, NewID("sec"), DeviceClaimKeyObject, DeviceClaimKeyPurpose, sealed, now)
	})
}

// deviceClaimDigest is HMAC-SHA-256 under the claim key over the namespace the
// adapter's manifest declares and what the device said it is. The key is
// opened for this computation only and zeroed before return.
func deviceClaimDigest(ctx context.Context, q Querier, v *vault.Vault, namespace, identity string) ([32]byte, error) {
	var out [32]byte
	if namespace == "" || identity == "" || strings.ContainsRune(namespace, 0) {
		return out, fmt.Errorf("%w: no device identity to claim", ErrConflict)
	}
	row, err := FirstSecret(ctx, q, DeviceClaimKeyPurpose)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			return out, ErrDeviceClaimKey
		}
		return out, err
	}
	if row.ObjectID != DeviceClaimKeyObject || v == nil {
		return out, ErrDeviceClaimKey
	}
	key, err := v.Open(row.ObjectID, row.Purpose, row.Sealed)
	defer key.Zero()
	if err != nil || len(key.Reveal()) != 32 {
		return out, ErrDeviceClaimKey
	}
	m := hmac.New(sha256.New, key.Reveal())
	m.Write([]byte(namespace))
	m.Write([]byte{0})
	m.Write([]byte(identity))
	copy(out[:], m.Sum(nil))
	return out, nil
}

// DeviceClaimedError refuses a claim held by another tenant. Error is the
// sentence for the tenant; Tenant and Holder are for the platform alert only.
type DeviceClaimedError struct{ Tenant, Holder string }

func (e *DeviceClaimedError) Error() string        { return DeviceClaimRefusal }
func (e *DeviceClaimedError) Is(target error) bool { return target == ErrConflict }

// PlatformAlert is the alert the caller raises with the platform audit writer.
// It names both tenants and nothing about the device.
func (e *DeviceClaimedError) PlatformAlert() (objectType, objectID, condition, message string, evidence map[string]any) {
	return "tenant", e.Tenant, ConditionDeviceClaimed,
		fmt.Sprintf("Tenant %s tried to add a device that tenant %s already holds. Nothing was added; decide which tenant the device belongs to.", e.Tenant, e.Holder),
		map[string]any{"tenant": e.Tenant, "holder": e.Holder}
}

// ClaimDevice records that tenant id holds the device that reports identity in
// the claim namespace of its adapter. It is idempotent for the holder and
// refuses every other tenant with *DeviceClaimedError, inside one immediate
// transaction of the platform database. v is the platform vault, never a
// tenant key. A missing or unreadable claim key refuses the claim. A combined
// installation claims nothing: it has a single tenant, and
// connection_profiles.device_identity is already unique there.
func ClaimDevice(ctx context.Context, db *DB, v *vault.Vault, id, namespace, identity string, now time.Time) error {
	role, err := GetDatabaseRole(ctx, db.SQL())
	if err != nil {
		return err
	}
	if role.Role == "combined" {
		return nil
	}
	if role.Role != "platform" || role.Preparing {
		return fmt.Errorf("%w: device claims are recorded in the platform database", ErrConflict)
	}
	return db.Tx(ctx, func(tx *sql.Tx) error {
		mac, err := deviceClaimDigest(ctx, tx, v, namespace, identity)
		if err != nil {
			return err
		}
		holder, err := DeviceClaimOwner(ctx, tx, mac)
		switch {
		case err == nil && holder == id:
			return nil
		case err == nil:
			return &DeviceClaimedError{Tenant: id, Holder: holder}
		case !errors.Is(err, ErrNotFound):
			return err
		}
		return CreateDeviceClaim(ctx, tx, DeviceClaim{TenantID: id, IdentityMAC: mac, Created: now})
	})
}
