package store

import (
	"context"
	"database/sql"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

// TenantKey is metadata only. The vault envelope is read separately.
type TenantKey struct {
	TenantID              string
	Version               uint32
	State                 string
	Created, LastRecovery time.Time
}

// CreateTenantKey accepts only a sealed envelope. The caller binds it to the
// tenant and version. RotateTenantKey handles subsequent versions.
func CreateTenantKey(ctx context.Context, q Querier, id string, version uint32, sealed vault.Sealed, now time.Time) error {
	return platformChange(q.ExecContext(ctx, `INSERT INTO tenant_keys(tenant_id,version,wrapping_version,wrapped_dek,ciphertext,state,created_ms)
		SELECT id,?,?,?,?,'active',? FROM tenants WHERE id=? AND state<>'deleted'
		AND NOT EXISTS(SELECT 1 FROM tenant_keys WHERE tenant_id=? AND version>=?)`, version, sealed.KeyVersion, sealed.WrappedDEK, sealed.Ciphertext, Ms(now), id, id, version))
}

func GetSealedTenantKey(ctx context.Context, q Querier, id string, version uint32) (vault.Sealed, error) {
	var sealed vault.Sealed
	err := q.QueryRowContext(ctx, `SELECT wrapping_version,wrapped_dek,ciphertext FROM tenant_keys WHERE tenant_id=? AND version=?`, id, version).
		Scan(&sealed.KeyVersion, &sealed.WrappedDEK, &sealed.Ciphertext)
	return sealed, notFound(err)
}

func ListTenantKeys(ctx context.Context, q Querier, id string) ([]TenantKey, error) {
	return platformList(ctx, q, func(r platformRow) (TenantKey, error) {
		var k TenantKey
		var created int64
		var recovery sql.NullInt64
		err := r.Scan(&k.TenantID, &k.Version, &k.State, &created, &recovery)
		k.Created, k.LastRecovery = T(created), FromNullMs(recovery)
		return k, err
	}, `SELECT tenant_id,version,state,created_ms,recovery_ms FROM tenant_keys WHERE tenant_id=? ORDER BY version`, id)
}

// RotateTenantKey preserves the previous envelope for older archives. Return
// the error to DB.Tx so a rejected replacement leaves the active key intact.
func RotateTenantKey(ctx context.Context, tx *sql.Tx, id string, previous, next uint32, sealed vault.Sealed, now time.Time) error {
	if err := platformChange(tx.ExecContext(ctx, `UPDATE tenant_keys SET state='retained' WHERE tenant_id=? AND version=? AND state='active'`, id, previous)); err != nil {
		return err
	}
	return CreateTenantKey(ctx, tx, id, next, sealed, now)
}

func RecordTenantRecovery(ctx context.Context, q Querier, id string, version uint32, now time.Time) error {
	return platformChange(q.ExecContext(ctx, `UPDATE tenant_keys SET recovery_ms=? WHERE tenant_id=? AND version=? AND (recovery_ms IS NULL OR recovery_ms<=?)`, Ms(now), id, version, Ms(now)))
}
