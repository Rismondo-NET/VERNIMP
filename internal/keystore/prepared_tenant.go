package keystore

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/json"

	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

// LoadPreparedTenantVault opens only the initial cell envelope committed to by
// the caller's independent preparation evidence. The caller supplies the verified
// read-only platform snapshot and owns the returned ring (call Zero after use).
func (k *Keystore) LoadPreparedTenantVault(ctx context.Context, tx *sql.Tx, tenantID string, expected [32]byte) (*vault.Vault, error) {
	if k == nil || k.Vault == nil || tx == nil || tenantID == "" || expected == ([32]byte{}) {
		return nil, vault.ErrOpen
	}
	var readOnly int
	if tx.QueryRowContext(ctx, `PRAGMA query_only`).Scan(&readOnly) != nil || readOnly != 1 {
		return nil, vault.ErrOpen
	}

	// Scope both the inventory and the result to main. Hash and authenticate
	// this one value, never a second lookup via the normal tenant loader.
	var sealed vault.Sealed
	err := tx.QueryRowContext(ctx, `SELECT wrapping_version, wrapped_dek, ciphertext
		FROM main.tenant_keys
		WHERE tenant_id=? AND version=1 AND state='active' AND recovery_ms IS NULL
		AND (SELECT count(*) FROM main.tenant_keys)=1
		AND (SELECT count(*) FROM main.database_role)=1
		AND EXISTS (SELECT 1 FROM main.database_role WHERE singleton=1 AND role='platform'
			AND preparing=1 AND tenant_id IS NULL AND platform_instance_id IS NULL)`, tenantID).
		Scan(&sealed.KeyVersion, &sealed.WrappedDEK, &sealed.Ciphertext)
	if err != nil || sealed.KeyVersion == 0 || len(sealed.WrappedDEK) == 0 || len(sealed.Ciphertext) == 0 {
		return nil, vault.ErrOpen
	}
	// Match app.splitCellEnvelope's SHA-256 of the complete vault.Sealed JSON.
	body, err := json.Marshal(sealed)
	if err != nil || sha256.Sum256(body) != expected {
		return nil, vault.ErrOpen
	}
	key, err := k.Vault.Open(tenantObject(tenantID, 1), tenantPurpose, sealed)
	defer key.Zero()
	if err != nil || key.Len() != vault.KeySize || ctx.Err() != nil {
		return nil, vault.ErrOpen
	}
	return vault.New(1, key.Reveal())
}
