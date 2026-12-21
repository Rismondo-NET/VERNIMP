package store

import (
	"context"
	"crypto/subtle"
	"database/sql"
	"maps"
	"slices"

	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

// RewrapSplitSecrets reseals the probe and tenant values with fresh data keys
// before the caller removes any combined references. The caller owns the
// immediate writer, verifies the schema, pinned source and staged key inventory,
// and keeps both rings stable. Roll back the whole transaction on any error.
// Success is an intermediate state, not a separately committable migration.
func RewrapSplitSecrets(ctx context.Context, tx *sql.Tx, installationID string, source, target *vault.Vault) error {
	if tx == nil || ctx.Err() != nil || !splitAdminID(installationID, "inst_") ||
		source == nil || target == nil || source == target || target.CurrentVersion() != 1 {
		return ErrConflict
	}
	var readOnly, foreignKeys int
	var before int64
	if tx.QueryRowContext(ctx, `PRAGMA query_only`).Scan(&readOnly) != nil || readOnly != 0 ||
		tx.QueryRowContext(ctx, `PRAGMA foreign_keys`).Scan(&foreignKeys) != nil || foreignKeys != 1 ||
		tx.QueryRowContext(ctx, splitRewrapReady, installationID).Scan(&before) != nil {
		return ErrConflict
	}
	plan, err := splitSecretPlanInTx(ctx, tx)
	if err != nil {
		return ErrConflict
	}

	// The plan has closed all cursors and deduplicated shared references.
	// An equal version number in two independent rings is not a retry marker.
	var changed int64
	for _, id := range slices.Sorted(maps.Keys(plan)) {
		if !transferSplitSecret(ctx, tx, id, plan[id], source, target) {
			return ErrConflict
		}
		if plan[id] != SplitSecretPlatformPair {
			changed++
		}
	}
	var after int64
	if tx.QueryRowContext(ctx, splitRewrapReady, installationID).Scan(&after) != nil || after-before != changed {
		return ErrConflict
	}
	actual, err := splitSecretPlanInTx(ctx, tx)
	if err != nil || !maps.Equal(plan, actual) || ctx.Err() != nil {
		return ErrConflict
	}
	return nil
}

// splitAuthorityInTx also requires the unique unlinked combined role and
// singleton instance. Reject indirect writes, including TEMP triggers on main.
const splitRewrapReady = `SELECT total_changes() FROM main.instance
	WHERE id=1 AND instance_id=? COLLATE BINARY
	AND NOT EXISTS(SELECT 1 FROM temp.sqlite_schema WHERE type='trigger')
	AND NOT EXISTS(SELECT 1 FROM main.sqlite_schema WHERE type='trigger' AND tbl_name='secrets' COLLATE NOCASE)
	AND NOT EXISTS(SELECT 1 FROM main.pragma_foreign_key_check(NULL,'main'))`

type splitTransferRow struct {
	SecretRow
	created int64
}

func (r *splitTransferRow) clear() {
	clear(r.Sealed.WrappedDEK)
	clear(r.Sealed.Ciphertext)
}

func (r *splitTransferRow) read(ctx context.Context, tx *sql.Tx, id string) bool {
	const query = `SELECT s.id,s.object_id,s.purpose,s.created_ms,s.key_version,s.wrapped_dek,s.ciphertext
		FROM main.secrets s WHERE s.id=? COLLATE BINARY AND typeof(s.id)='text'
		AND typeof(s.object_id)='text' AND typeof(s.purpose)='text' AND ` + splitEnvelopeShape
	return tx.QueryRowContext(ctx, query, id).Scan(&r.ID, &r.ObjectID, &r.Purpose, &r.created,
		&r.Sealed.KeyVersion, &r.Sealed.WrappedDEK, &r.Sealed.Ciphertext) == nil && r.ID == id
}

// Bind all seven original fields, including both old boxes even for v1 -> v1.
func (r *splitTransferRow) replace(ctx context.Context, tx *sql.Tx, next vault.Sealed) bool {
	const update = `UPDATE main.secrets SET key_version=?,wrapped_dek=?,ciphertext=?
		WHERE id=? COLLATE BINARY AND object_id=? COLLATE BINARY AND purpose=? COLLATE BINARY
		AND created_ms=? AND key_version=? AND wrapped_dek=? AND ciphertext=?`
	return platformChange(tx.ExecContext(ctx, update, next.KeyVersion, next.WrappedDEK, next.Ciphertext,
		r.ID, r.ObjectID, r.Purpose, r.created, r.Sealed.KeyVersion, r.Sealed.WrappedDEK, r.Sealed.Ciphertext)) == nil
}

// Keep sealed buffers local to one ID. Authenticate the actual readback with
// its sole expected ring; never try the other ring on an opening failure.
func transferSplitSecret(ctx context.Context, tx *sql.Tx, id string, class SplitSecretClass, source, target *vault.Vault) bool {
	var old, got splitTransferRow
	defer old.clear()
	defer got.clear()
	if !old.read(ctx, tx, id) {
		return false
	}
	want, opener := old.Sealed, source
	switch class {
	case SplitSecretPlatformPair:
		// Still installation-owned, including when no console pair is present.
	case SplitSecretTenant, SplitSecretKEKProbe:
		next, err := source.ResealTo(target, old.ObjectID, old.Purpose, old.Sealed)
		defer clear(next.WrappedDEK)
		defer clear(next.Ciphertext)
		if err != nil || next.KeyVersion != target.CurrentVersion() || !old.replace(ctx, tx, next) {
			return false
		}
		want, opener = next, target
	default:
		return false
	}
	if !got.read(ctx, tx, id) || got.ObjectID != old.ObjectID || got.Purpose != old.Purpose || got.created != old.created ||
		got.Sealed.KeyVersion != want.KeyVersion || subtle.ConstantTimeCompare(got.Sealed.WrappedDEK, want.WrappedDEK) != 1 ||
		subtle.ConstantTimeCompare(got.Sealed.Ciphertext, want.Ciphertext) != 1 {
		return false
	}
	value, err := opener.Open(got.ObjectID, got.Purpose, got.Sealed)
	value.Zero()
	return err == nil && ctx.Err() == nil
}
