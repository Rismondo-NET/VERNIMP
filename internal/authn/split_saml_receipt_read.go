package authn

import (
	"context"
	"database/sql"
	"encoding/json"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// SAMLRevocationReceipt pairs one still-open obligation with its optional
// historical observation. Seq and Hash identify the platform receipt row,
// not the intent or the current head. When Observed is false all evidence
// fields are zero. Neither value says whether the cell is currently safe.
type SAMLRevocationReceipt struct {
	Work           SAMLRevocationWork
	Observed       bool
	Seq            int64
	Hash           string
	CellInstanceID string
	CellHead       audit.Head
}

// ReadSAMLRevocationReceiptsTx returns one entry per intent in intent order,
// or no entries on error. Supply a fresh query-only platform transaction after
// commit, pin its file and schema, and authenticate the exact current head
// independently. A matching snapshot alone cannot prove freshness. Keep the
// fence closed; this neither rechecks cells nor grants completion or admission.
func ReadSAMLRevocationReceiptsTx(ctx context.Context, tx *sql.Tx, platformInstanceID string, expected audit.Head) ([]SAMLRevocationReceipt, error) {
	if ctx == nil || ctx.Err() != nil || tx == nil || !samlReceiptReader(ctx, tx) {
		return nil, store.ErrConflict
	}
	work, err := SAMLRevocationWorkTx(ctx, tx, platformInstanceID, expected)
	if err != nil {
		return nil, store.ErrConflict
	}
	out := make([]SAMLRevocationReceipt, len(work))
	bySeq := make(map[int64]int, len(work))
	for n, w := range work {
		out[n].Work = w
		if w.Intent.Reason == SAMLRevokeBlocked {
			bySeq[w.Intent.Seq] = n
		}
	}
	const query = `SELECT seq, hash, prev_hash, object_id, detail FROM main.audit_log
		WHERE action COLLATE BINARY=? ORDER BY seq`
	rows, err := tx.QueryContext(ctx, query, SAMLRevocationReceiptAction)
	if err != nil {
		return nil, store.ErrConflict
	}
	defer rows.Close()
	instances := make(map[SAMLCellGeneration]string)
	for rows.Next() {
		var seq int64
		var hash, prev, user, raw string
		var ref samlReceiptReference
		if rows.Scan(&seq, &hash, &prev, &user, &raw) != nil || json.Unmarshal([]byte(raw), &ref) != nil {
			return nil, store.ErrConflict
		}
		n, ok := bySeq[ref.PlatformSeq]
		if !ok || ref.PlatformSeq >= seq || out[n].Observed {
			return nil, store.ErrConflict
		}
		i := out[n].Work.Intent
		head := audit.Head{Seq: ref.CellSeq, Rows: ref.CellRows, Hash: ref.CellHash}
		// The writer pinned prev as its platform head, not as cell evidence.
		if user != i.UserID || head.Hash == prev || !validSAMLCellEvidence(i, ref.CellInstanceID, head) {
			return nil, store.ErrConflict
		}
		if prior := instances[i.SAMLCellGeneration]; prior != "" && prior != ref.CellInstanceID {
			return nil, store.ErrConflict
		}
		// Reconstruct all eleven fields from the earlier intent and cell
		// reference. Do not reinterpret an observation using today's target.
		detail, err := json.Marshal(samlReceiptEvent(i, ref.CellInstanceID, head).Detail)
		if err != nil || string(detail) != raw {
			return nil, store.ErrConflict
		}
		instances[i.SAMLCellGeneration] = ref.CellInstanceID
		out[n] = SAMLRevocationReceipt{Work: work[n], Observed: true, Seq: seq, Hash: hash, CellInstanceID: ref.CellInstanceID, CellHead: head}
	}
	if rows.Err() != nil || rows.Close() != nil || ctx.Err() != nil {
		return nil, store.ErrConflict
	}
	return out, nil
}

func samlReceiptReader(ctx context.Context, tx *sql.Tx) bool {
	var readOnly, dirty, valid bool
	if tx.QueryRowContext(ctx, `PRAGMA query_only`).Scan(&readOnly) != nil || !readOnly ||
		tx.QueryRowContext(ctx, `PRAGMA read_uncommitted`).Scan(&dirty) != nil || dirty {
		return false
	}
	// Bound details before the complete chain walk. The work reader checks
	// platform role, identity, registry, constraints and action storage.
	const check = `SELECT total_changes()=0 AND NOT EXISTS(SELECT 1 FROM temp.sqlite_schema)
		AND (SELECT count(*) FROM main.sqlite_schema WHERE type='table' AND sql GLOB 'CREATE TABLE *'
			AND name IN ('database_role','instance','tenants','audit_log'))=4
		AND NOT EXISTS(SELECT 1 FROM main.audit_log WHERE action COLLATE BINARY=? AND
			(typeof(ts_ms)<>'integer' OR ts_ms<=0 OR actor IS NOT 'system' OR object_type IS NOT 'user'
			OR outcome IS NOT 'observed' OR typeof(object_id)<>'text' OR typeof(detail)<>'text'
			OR length(CAST(detail AS BLOB))>? OR typeof(prev_hash)<>'text' OR typeof(hash)<>'text'))`
	return tx.QueryRowContext(ctx, check, SAMLRevocationReceiptAction, samlReceiptLimit).Scan(&valid) == nil && valid
}
