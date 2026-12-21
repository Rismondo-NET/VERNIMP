package splitrecovery

import (
	"context"
	"database/sql"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

const cellMACPurpose = "offline combined to split flipped cell inventory stream key v1"

// CellInventoryMAC binds the entire logical original file at F, including
// access_policy, the register, audit and sequence counters. Compute the v2
// witness value in the verified tenant writer AFTER appending migration.flipped,
// then compare against an independent observation in the pinned recovery reader.
// The key belongs to the installation, not the cell. The caller verifies the
// approved plan, exact F and time, anchors, schema, projection and usable keys;
// the MAC cannot establish those facts or authorize a commit or retry.
func CellInventoryMAC(ctx context.Context, tx *sql.Tx, installation *vault.Vault, p Prepared) ([32]byte, error) {
	return originalInventoryMAC(ctx, tx, installation, p, cellMACPurpose, nil)
}

// Original history through B remains bound to the old installation. Only the
// linked cell may have the new instance at B+1; even a valid suffix is too late.
const cellBoundary = originalBoundary + cellHistory + `
	AND (SELECT max(seq) FROM main.audit_log)=?10+1
	AND EXISTS(SELECT 1 FROM main.sqlite_sequence WHERE name='audit_log' AND seq=?10+1)
	AND (SELECT ts_ms FROM main.audit_log WHERE seq=?10+1)>=(SELECT changed_ms FROM main.split_attempts WHERE attempt_id=?4)`

const cellHistory = `
	AND (SELECT count(*) FROM main.database_role)=1
	AND EXISTS(SELECT 1 FROM main.database_role WHERE singleton=1 AND role='tenant' AND preparing=0
		AND tenant_id=?13 AND platform_instance_id=?3)
	AND (SELECT count(*) FROM main.instance)=1
	AND EXISTS(SELECT 1 FROM main.instance WHERE id=1 AND instance_id=?12)
	AND EXISTS(SELECT 1 FROM main.audit_log WHERE seq=?10+1 AND prev_hash=?11 AND actor='system:migration'
		AND action='migration.flipped' AND object_type='split_attempt' AND object_id=?4 AND outcome='ok'
		AND ts_ms>=(SELECT ts_ms FROM main.audit_log WHERE seq=?10))
	AND EXISTS(SELECT 1 FROM main.access_policy WHERE singleton=1)
	AND EXISTS(SELECT 1 FROM main.users WHERE id=?6 AND role='admin' AND disabled=0 AND retired=0 AND team_only=0 AND request_only=0)
	AND EXISTS(SELECT 1 FROM main.secrets WHERE object_id='kek-check' AND purpose='kek-check')
	AND (SELECT count(*) FROM main.secrets WHERE object_id='kek-check' OR purpose='kek-check')=1
	AND NOT EXISTS(SELECT 1 FROM main.secrets WHERE key_version<>1 OR length(wrapped_dek)<>60 OR length(ciphertext)<28
		OR object_id IN ('internal-ca','console-certificate') OR purpose IN ('internal-ca-key','console-key'))`

// After the typed stream has bounded the audit fields, check that F refers to
// the same plan as the independently pinned H, and to exactly this B. Prepared
// does not carry the plan itself; the caller still compares D with the handoff.
func checkCellBoundary(ctx context.Context, tx *sql.Tx, p Prepared) error {
	if CheckMigratedCellInventory(ctx, tx) != nil {
		return errProjectionMAC
	}
	var digest string
	const plan = `SELECT json_extract(detail,'$.plan_sha256') FROM main.audit_log WHERE seq=? AND hash=?
		AND json_type(detail,'$.plan_sha256')='text' AND length(CAST(json_extract(detail,'$.plan_sha256') AS BLOB))=64`
	h, b := p.Intent.ChainHead, p.CombinedHead
	if tx.QueryRowContext(ctx, plan, h.Seq, h.Hash).Scan(&digest) != nil || !intentHash.MatchString(digest) || digest == audit.GenesisHash {
		return errProjectionMAC
	}
	detail := store.JSONString(map[string]any{"version": 1, "plan_sha256": digest, "backup_seq": b.Seq, "backup_hash": b.Hash})
	var matches bool
	if tx.QueryRowContext(ctx, `SELECT detail=? COLLATE BINARY FROM main.audit_log WHERE seq=?+1`, detail, b.Seq).Scan(&matches) != nil || !matches {
		return errProjectionMAC
	}
	return nil
}
