package authn

import (
	"context"
	"database/sql"
	"encoding/json"
	"strings"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
)

const samlReceiptLimit = 640

func validSAMLCellEvidence(i SAMLRevocationIntent, instance string, head audit.Head) bool {
	return samlInternalID(instance, "inst_") && instance != i.PlatformInstanceID &&
		head.Seq > 0 && int64(head.Rows) == head.Seq && len(head.Hash) == 64 &&
		head.Hash != audit.GenesisHash && head.Hash != i.Hash && strings.Trim(head.Hash, "0123456789abcdef") == ""
}

func samlReceiptEvent(i SAMLRevocationIntent, instance string, head audit.Head) audit.Event {
	return audit.Event{Actor: "system", Action: SAMLRevocationReceiptAction, ObjectType: "user", ObjectID: i.UserID, Outcome: "observed",
		Detail: map[string]any{
			"platformInstanceId": i.PlatformInstanceID, "platformSeq": i.Seq, "platformHash": i.Hash,
			"correlationId": i.CorrelationID, "tenantId": i.TenantID, "generation": i.Generation, "reason": string(i.Reason),
			"cellInstanceId": instance, "cellSeq": head.Seq, "cellRows": head.Rows, "cellHash": head.Hash,
		}}
}

// Only the referenced sequence and cell observation come from receipt JSON.
// Rebuild every other field from the earlier, verified platform intent. Exact
// bytes also reject duplicate/aliased keys and noncanonical representations.
type samlReceiptReference struct {
	PlatformSeq    int64  `json:"platformSeq"`
	CellInstanceID string `json:"cellInstanceId"`
	CellSeq        int64  `json:"cellSeq"`
	CellRows       int    `json:"cellRows"`
	CellHash       string `json:"cellHash"`
}

// Inspect the complete verified history, not a page or only the most recent
// receipt. An intent can be claimed once. A single correlation can legitimately
// contain distinct intents for multiple tenants. Never use today's target state
// to reinterpret a previously recorded observation.
func samlReceiptAvailable(ctx context.Context, tx *sql.Tx, work []SAMLRevocationWork, want SAMLRevocationIntent, instance string) bool {
	unreceipted := make(map[int64]SAMLRevocationIntent, len(work))
	for _, w := range work {
		if w.Intent.Reason == SAMLRevokeBlocked {
			unreceipted[w.Intent.Seq] = w.Intent
		}
	}
	const query = `SELECT seq, object_id, detail, typeof(ts_ms)='integer' AND ts_ms>0 AND actor='system'
		AND object_type='user' AND outcome='observed' AND typeof(object_id)='text'
		AND typeof(hash)='text' AND typeof(prev_hash)='text'
		FROM main.audit_log WHERE action COLLATE BINARY=? ORDER BY seq`
	rows, err := tx.QueryContext(ctx, query, SAMLRevocationReceiptAction)
	if err != nil {
		return false
	}
	defer rows.Close()
	instances := map[SAMLCellGeneration]string{want.SAMLCellGeneration: instance}
	for rows.Next() {
		var seq int64
		var user, raw string
		var valid bool
		var ref samlReceiptReference
		if rows.Scan(&seq, &user, &raw, &valid) != nil || !valid || len(raw) > samlReceiptLimit || json.Unmarshal([]byte(raw), &ref) != nil {
			return false
		}
		i, found := unreceipted[ref.PlatformSeq]
		head := audit.Head{Seq: ref.CellSeq, Rows: ref.CellRows, Hash: ref.CellHash}
		if !found || i.Seq >= seq || user != i.UserID || !validSAMLCellEvidence(i, ref.CellInstanceID, head) {
			return false
		}
		if previous := instances[i.SAMLCellGeneration]; previous != "" && previous != ref.CellInstanceID {
			return false
		}
		detail, err := json.Marshal(samlReceiptEvent(i, ref.CellInstanceID, head).Detail)
		if err != nil || string(detail) != raw {
			return false
		}
		instances[i.SAMLCellGeneration] = ref.CellInstanceID
		delete(unreceipted, i.Seq) // local uniqueness check only; the intent remains open
	}
	return rows.Err() == nil && rows.Close() == nil && ctx.Err() == nil && unreceipted[want.Seq] == want
}
