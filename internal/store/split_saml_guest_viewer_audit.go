package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"strings"
)

// The cell guards have excluded TEMP shadows before the unqualified audit
// verifier runs. Also require the original table and both append-only guards.
func guestAuditLayout(ctx context.Context, tx *sql.Tx) bool {
	if plan, ok := SplitTablePlan("audit_log"); !ok || plan != SplitAudit {
		return false
	}
	body, err := migrationFS.ReadFile("migrations/0001_init.sql")
	const prefix = "CREATE TABLE audit_log ("
	_, tail, found := strings.Cut(strings.ReplaceAll(string(body), "\r\n", "\n"), prefix)
	table, tail, tableEnd := strings.Cut(tail, ";\n")
	update, tail, updateEnd := strings.Cut(tail, "END;")
	remove, _, deleteEnd := strings.Cut(tail, "END;")
	const query = `SELECT count(*)=3 AND count(DISTINCT replace(sql,char(13)||char(10),char(10)))
		FILTER (WHERE replace(sql,char(13)||char(10),char(10)) IN (?,?,?))=3
		FROM main.sqlite_schema WHERE tbl_name COLLATE NOCASE='audit_log' AND type IN ('table','trigger')`
	return err == nil && found && tableEnd && updateEnd && deleteEnd &&
		inactiveCheck(ctx, tx, query, prefix+table, update+"END", strings.TrimPrefix(remove, "\n")+"END")
}

// CheckSnapshot verifies the full chain but accepts historical anchors. Require
// this exact tip, its sequence allocation and the clean pre-staging prefix too.
const guestAuditTip = `SELECT count(*)=?1 AND max(seq)=?1 AND NOT EXISTS(
		SELECT 1 FROM main.audit_log WHERE seq<?2 AND (typeof(action)<>'text'
		OR cast(actor AS TEXT)=?3 OR cast(object_id AS TEXT)=?3 OR action IN
		('directory.saml_guest_prepared','directory.saml_guest_staged','directory.saml_guest_staged_receipt','directory.saml_guest_viewer')))
	AND (SELECT count(*)=1 AND count(*) FILTER (WHERE name='audit_log' AND typeof(seq)='integer' AND seq=?1)=1
		FROM main.sqlite_sequence WHERE cast(name AS TEXT) COLLATE NOCASE='audit_log')
	FROM main.audit_log`

func (p SplitSAMLGuestViewerProof) cellAudit(ctx context.Context, tx *sql.Tx, b SplitCellDirectoryBinding, seq int64, hash string) bool {
	if !guestAuditLayout(ctx, tx) || !inactiveCheck(ctx, tx, guestAuditTip, seq, p.StagedSeq, b.UserID) {
		return false
	}
	var prior int64
	created := Ms(p.Created)
	if tx.QueryRowContext(ctx, `SELECT ts_ms FROM main.audit_log WHERE seq=? AND hash=? AND typeof(ts_ms)='integer'`,
		p.StagedSeq-1, p.BeforeHash).Scan(&prior) != nil || prior > created {
		return false
	}
	detail := map[string]any{"platformSeq": p.PlatformSeq, "platformHash": p.PlatformHash,
		"tenantId": b.TenantID, "generation": p.Generation, "createdMs": created}
	// Use the audit writer's canonical JSON representation, not a subset of
	// fields extracted by name. A valid chain alone does not bind the event.
	match := func(at int64, prev, expected, action, outcome string, earliest int64) (int64, bool) {
		data, err := json.Marshal(detail)
		var stamp int64
		const query = `SELECT ts_ms FROM main.audit_log WHERE seq=? AND prev_hash=? AND hash=? AND actor='system'
			AND action=? AND object_type='user' AND object_id=? AND outcome=? AND detail=?
			AND typeof(ts_ms)='integer' AND ts_ms BETWEEN ? AND ?`
		if err != nil || tx.QueryRowContext(ctx, query, at, prev, expected, action, b.UserID, outcome, string(data), earliest, Ms(p.Now)).Scan(&stamp) != nil {
			return 0, false
		}
		return stamp, true
	}
	staged, ok := match(p.StagedSeq, p.BeforeHash, p.StagedHash, "directory.saml_guest_staged", "staged", created)
	if !ok {
		return false
	}
	if seq != p.StagedSeq {
		detail["receiptSeq"], detail["receiptHash"] = p.ReceiptSeq, p.ReceiptHash
		if _, ok := match(seq, p.StagedHash, hash, "directory.saml_guest_viewer", "activated", staged); !ok {
			return false
		}
	}
	return p.CheckSnapshot(ctx, tx, seq, hash) == nil && ctx.Err() == nil
}
