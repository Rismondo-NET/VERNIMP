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
// tenant and version. Check the installation-wide wrapping floor at insertion
// so neither provisioning nor RotateTenantKey can publish with a stale handle.
func CreateTenantKey(ctx context.Context, q Querier, id string, version uint32, sealed vault.Sealed, now time.Time) error {
	return platformChange(q.ExecContext(ctx, `INSERT INTO tenant_keys(tenant_id,version,wrapping_version,wrapped_dek,ciphertext,state,created_ms)
		SELECT id,?,?,?,?,'active',? FROM tenants WHERE id=? AND state<>'deleted'
		AND NOT EXISTS(SELECT 1 FROM tenant_keys WHERE tenant_id=? AND version>=?)
		AND NOT EXISTS(SELECT 1 FROM tenant_keys WHERE wrapping_version>?)`,
		version, sealed.KeyVersion, sealed.WrappedDEK, sealed.Ciphertext, Ms(now), id, id, version, sealed.KeyVersion))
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

// TenantKeyOwners enumerates the actual wrapping inventory, including tenants
// outside the active state and excluding those not yet provisioned.
func TenantKeyOwners(ctx context.Context, tx *sql.Tx) ([]string, error) {
	return platformList(ctx, tx, func(r platformRow) (string, error) {
		var id string
		err := r.Scan(&id)
		return id, err
	}, `SELECT DISTINCT tenant_id FROM tenant_keys ORDER BY tenant_id`)
}

// ReplaceTenantWrapping changes only the installation envelope. The predicate
// guards against a stale write, including concurrent rewrap at the same version.
func ReplaceTenantWrapping(ctx context.Context, tx *sql.Tx, id string, version uint32, old, next vault.Sealed) error {
	if next.KeyVersion <= old.KeyVersion {
		return ErrConflict
	}
	return platformChange(tx.ExecContext(ctx, `UPDATE tenant_keys SET wrapping_version=?,wrapped_dek=?,ciphertext=?
		WHERE tenant_id=? AND version=? AND wrapping_version=? AND wrapped_dek=? AND ciphertext=?`,
		next.KeyVersion, next.WrappedDEK, next.Ciphertext, id, version, old.KeyVersion, old.WrappedDEK, old.Ciphertext))
}

// CheckCellSecrets proves the entire source before publishing a new KEK.
// In particular an older platform restore must not assign a new key to a
// version that the cell already uses but the platform cannot open.
func CheckCellSecrets(ctx context.Context, tx *sql.Tx, v *vault.Vault) error {
	return walkCellSecrets(ctx, tx, v, false)
}

// RewrapCellSecrets walks a stable ID snapshot under the immediate write lock.
// Read one envelope at a time, including the KEK check. On retry authenticate
// already-current rows without changing them. Return any error to DB.Tx.
func RewrapCellSecrets(ctx context.Context, tx *sql.Tx, v *vault.Vault) error {
	return walkCellSecrets(ctx, tx, v, true)
}

func walkCellSecrets(ctx context.Context, tx *sql.Tx, v *vault.Vault, rewrap bool) error {
	role, err := GetDatabaseRole(ctx, tx)
	if err != nil {
		return err
	}
	if role.Role != "tenant" {
		return ErrConflict
	}
	ids, err := platformList(ctx, tx, func(r platformRow) (string, error) {
		var id string
		var version uint32 // reject out-of-range values before GetSecret narrows them
		if err := r.Scan(&id, &version); err != nil {
			return "", err
		}
		if rewrap && version > v.CurrentVersion() {
			return "", ErrConflict
		}
		return id, nil
	}, `SELECT id,key_version FROM secrets ORDER BY id`)
	if err != nil {
		return err
	}
	for _, id := range ids {
		row, err := GetSecret(ctx, tx, id)
		if err != nil {
			return err
		}
		if !rewrap || row.Sealed.KeyVersion == v.CurrentVersion() {
			value, err := v.Open(row.ObjectID, row.Purpose, row.Sealed)
			value.Zero()
			if err != nil {
				return err
			}
			continue
		}
		next, err := v.Rewrap(row.ObjectID, row.Purpose, row.Sealed)
		if err != nil {
			return err
		}
		if err := platformChange(tx.ExecContext(ctx, `UPDATE secrets SET key_version=?,wrapped_dek=?,ciphertext=?
			WHERE id=? AND key_version=?`, next.KeyVersion, next.WrappedDEK, next.Ciphertext, id, row.Sealed.KeyVersion)); err != nil {
			return err
		}
	}
	return nil
}

func RecordTenantRecovery(ctx context.Context, q Querier, id string, version uint32, now time.Time) error {
	return platformChange(q.ExecContext(ctx, `UPDATE tenant_keys SET recovery_ms=? WHERE tenant_id=? AND version=? AND (recovery_ms IS NULL OR recovery_ms<=?)`, Ms(now), id, version, Ms(now)))
}
