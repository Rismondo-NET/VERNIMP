package authn

import (
	"context"
	"database/sql"
	"encoding/json"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// SAMLRevocationIntent identifies one open obligation at its original chain
// position. The generation is historical, not a binding to a current cell.
type SAMLRevocationIntent struct {
	SAMLCellGeneration
	UserID, CorrelationID string
	PreviousRole          authz.Role
	Reason                SAMLRevocationReason
	Seq                   int64
	Hash                  string
}

// ReadSAMLRevocationIntentsTx reads every intent in audit order, or none on
// error. The caller pins the verified platform file and schema, installation
// and independently trusted exact nonempty head (including Rows). This checks
// the snapshot, not freshness. Neither an empty list nor a later event grants
// admission. The caller owns the transaction and must keep the fence closed.
func ReadSAMLRevocationIntentsTx(ctx context.Context, tx *sql.Tx, platformInstanceID string, expected audit.Head) ([]SAMLRevocationIntent, error) {
	if ctx == nil || ctx.Err() != nil || tx == nil || expected.Seq < 1 || int64(expected.Rows) != expected.Seq ||
		!samlTargetPlatform(ctx, tx, platformInstanceID, true) {
		return nil, store.ErrConflict
	}
	// CheckSnapshot permits a prefix anchor. Require the actual end as well.
	// Reject non-text actions globally: a BLOB would evade the text filter.
	var exact bool
	const check = `SELECT EXISTS(SELECT 1 FROM main.sqlite_schema WHERE name='audit_log' AND type='table')
		AND (SELECT max(seq) FROM main.audit_log)=?
		AND NOT EXISTS(SELECT 1 FROM main.audit_log WHERE typeof(action)<>'text'
			OR (action COLLATE BINARY=? AND length(CAST(detail AS BLOB))>?))`
	if tx.QueryRowContext(ctx, check, expected.Seq, SAMLRevocationAction, samlIntentDetailLimit).Scan(&exact) != nil || !exact ||
		audit.CheckSnapshot(ctx, tx, expected.Seq, expected.Hash) != nil {
		return nil, store.ErrConflict
	}
	const query = `SELECT seq, hash, object_id, detail,
		typeof(ts_ms)='integer' AND ts_ms>0 AND actor='system' AND object_type='user' AND outcome='intended'
		AND typeof(object_id)='text' AND typeof(detail)='text' AND typeof(prev_hash)='text' AND typeof(hash)='text'
		FROM main.audit_log WHERE action COLLATE BINARY=? ORDER BY seq`
	rows, err := tx.QueryContext(ctx, query, SAMLRevocationAction)
	if err != nil {
		return nil, store.ErrConflict
	}
	defer rows.Close()
	out := make([]SAMLRevocationIntent, 0)
	seen := make(map[string]bool)
	var batch samlIntentBatch
	for rows.Next() {
		var item SAMLRevocationIntent
		var raw string
		var valid bool
		if rows.Scan(&item.Seq, &item.Hash, &item.UserID, &raw, &valid) != nil || !valid || !samlInternalID(item.UserID, "usr_") {
			return nil, store.ErrConflict
		}
		d, ok := parseSAMLIntentDetail(raw)
		if !ok {
			return nil, store.ErrConflict
		}
		item.SAMLCellGeneration = SAMLCellGeneration{platformInstanceID, d.TenantID, d.Generation}
		item.CorrelationID, item.PreviousRole, item.Reason = d.CorrelationID, d.PreviousRole, d.Reason
		if item.CorrelationID != batch.last.CorrelationID {
			if seen[item.CorrelationID] {
				return nil, store.ErrConflict
			}
			seen[item.CorrelationID] = true
			batch = samlIntentBatch{}
		}
		if !batch.accept(item) {
			return nil, store.ErrConflict
		}
		out = append(out, item)
	}
	if rows.Err() != nil || rows.Close() != nil || ctx.Err() != nil {
		return nil, store.ErrConflict
	}
	return out, nil
}

const samlIntentDetailLimit = 256 // includes space for a 19-digit generation

// Recreate the writer's exact bytes, rejecting duplicate, missing, extra,
// differently cased or null fields and noncanonical numbers.
func parseSAMLIntentDetail(raw string) (samlIntentDetail, bool) {
	var d samlIntentDetail
	if len(raw) > samlIntentDetailLimit || json.Unmarshal([]byte(raw), &d) != nil || !d.valid() {
		return samlIntentDetail{}, false
	}
	encoded, err := json.Marshal(d.fields())
	if err != nil || string(encoded) != raw {
		return samlIntentDetail{}, false
	}
	return d, true
}

// Each correlation covers a single account observation, in strictly ordered
// contiguous rows. Only one generation per tenant could have been current.
type samlIntentBatch struct {
	last     SAMLRevocationIntent
	resolved bool
	mode     SAMLRevocationReason
}

func (b *samlIntentBatch) accept(item SAMLRevocationIntent) bool {
	p := b.last
	if p.Seq != 0 && (item.Seq != p.Seq+1 || item.UserID != p.UserID || item.TenantID < p.TenantID ||
		(item.TenantID == p.TenantID && item.Generation <= p.Generation)) {
		return false
	}
	if item.TenantID != p.TenantID {
		b.resolved = false
	}
	if item.Reason != SAMLRevokeUnresolved {
		mode := item.Reason
		if mode != SAMLRevokeBlocked && mode != SAMLRevokeIncomplete {
			mode = SAMLRevokeReconcile // complete observation; per-tenant results may differ
		}
		if b.resolved || (b.mode != "" && b.mode != mode) {
			return false
		}
		b.mode, b.resolved = mode, true
	}
	b.last = item
	return true
}
