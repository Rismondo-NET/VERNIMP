package splitrecovery

import (
	"context"
	"database/sql"
	"hash"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

const (
	activePlatformMACPurpose          = "offline combined to split active platform inventory stream key v1"
	activePlatformDirectoryMACPurpose = "offline combined to split active platform directory inventory stream key v1"
)

// ActivePlatformInventoryMAC observes exactly A in the verified writer after
// platform.activated or in a freshly pinned query_only reader. Supply trusted
// Prepared and F. The caller checks the approved digest D, publication, file,
// schema, anchors and keys independently, and compares with a separately
// authenticated A expectation using hmac.Equal. This is not commit evidence.
func ActivePlatformInventoryMAC(ctx context.Context, tx *sql.Tx, installation *vault.Vault, p Prepared, flipHead audit.Head) ([32]byte, error) {
	return platformInventoryMAC(ctx, tx, installation, p, activePlatform, flipHead)
}

func activePlatformInventory(ctx context.Context, tx *sql.Tx, p Prepared, version uint32, f audit.Head, directory bool, h hash.Hash) bool {
	tables := combinedTables()
	q := p.PlatformHead
	const boundary = `SELECT NOT EXISTS(SELECT 1 FROM temp.sqlite_schema)
		AND (SELECT count(*) FROM main.sqlite_schema WHERE type='table')=?1
		AND EXISTS(SELECT 1 FROM main.database_role WHERE singleton=1 AND role='platform' AND preparing=0
			AND tenant_id IS NULL AND platform_instance_id IS NULL)
		AND EXISTS(SELECT 1 FROM main.instance WHERE id=1 AND instance_id=?2)
		AND (SELECT count(*)=count(DISTINCT name COLLATE BINARY) FROM main.sqlite_sequence)
		AND EXISTS(SELECT 1 FROM main.sqlite_sequence WHERE name='audit_log' AND seq=?3)`
	var ok bool
	if tx.QueryRowContext(ctx, boundary, len(tables), p.Intent.InstallationID, q.Seq+1).Scan(&ok) != nil || !ok {
		return false
	}

	// Use the full common schema including empty table shapes and counters.
	// Activation adds one audit row, not routes, claims or other application data.
	// A directory conversion keeps exactly its settings, mappings and Entra
	// credentials; flows and verified group caches must remain empty.
	required := make(map[string]int64)
	prepared, _ := preparingInventoryTables(directory)
	for _, table := range prepared {
		required[table.name] = table.rows
	}
	required["audit_log"] = q.Seq + 1
	required["sqlite_sequence"] = -1
	projectionNumber(h, int64(len(tables)))
	for _, table := range tables {
		if !fullInventoryTable(ctx, tx, h, table, required) {
			return false
		}
	}
	return checkPlatformBindings(ctx, tx, p, version, directory) && checkActivationEvent(ctx, tx, p, f)
}

// The platform has no H or authenticated D in Prepared. Require a canonical
// digest and exact event bytes; the application must compare D to the order.
func checkActivationEvent(ctx context.Context, tx *sql.Tx, p Prepared, f audit.Head) bool {
	q := p.PlatformHead
	const event = `SELECT json_extract(detail,'$.plan_sha256') FROM main.audit_log
		WHERE seq=? AND prev_hash=? AND actor='system:migration' AND action='platform.activated'
		AND object_type='split_attempt' AND object_id=? AND outcome='ok'
		AND json_type(detail,'$.plan_sha256')='text' AND length(CAST(json_extract(detail,'$.plan_sha256') AS BLOB))=64`
	var digest string
	if tx.QueryRowContext(ctx, event, q.Seq+1, q.Hash, p.Intent.AttemptID).Scan(&digest) != nil ||
		!intentHash.MatchString(digest) || digest == audit.GenesisHash {
		return false
	}
	detail := store.JSONString(map[string]any{"version": 1, "plan_sha256": digest, "flip_seq": f.Seq, "flip_hash": f.Hash})
	var exact bool
	return tx.QueryRowContext(ctx, `SELECT detail=? COLLATE BINARY FROM main.audit_log WHERE seq=?`, detail, q.Seq+1).Scan(&exact) == nil && exact
}
