package splitrecovery

import (
	"context"
	"crypto/sha256"
	"database/sql"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

const completedCellMACPurpose = "offline combined to split completed cell inventory stream key v1"

// CompletedCellInventoryMAC observes the first completed/4 state in the cell
// writer after migration.completed or in a freshly pinned query_only reader.
// Supply an authenticated F witness and independently verified A. The caller
// checks file ownership, anchors, schema, order and phase tags, actual A time
// and commit outcomes separately. Compare using hmac.Equal against a trusted
// writer observation; never adopt a reader's MAC as the expected value.
func CompletedCellInventoryMAC(ctx context.Context, tx *sql.Tx, installation *vault.Vault, w FlipWitness, active audit.Head) ([32]byte, error) {
	return originalInventoryMAC(ctx, tx, installation, w.Ref.Prepared, completedCellMACPurpose, &completedCellBinding{w, active})
}

type completedCellBinding struct {
	Witness FlipWitness
	Active  audit.Head
}

func (c *completedCellBinding) valid(ctx context.Context, tx *sql.Tx, p Prepared) bool {
	if c.Witness.Ref.Prepared != p || !c.Witness.valid() || !validActivationHead(c.Witness, c.Active) {
		return false
	}
	var reader, fk, ignore bool
	return tx.QueryRowContext(ctx, `PRAGMA query_only`).Scan(&reader) == nil &&
		(reader || tx.QueryRowContext(ctx, `PRAGMA foreign_keys`).Scan(&fk) == nil && fk) &&
		tx.QueryRowContext(ctx, `PRAGMA ignore_check_constraints`).Scan(&ignore) == nil && !ignore
}

// ?1..?13 are the common original and cell inputs; ?14..?16 come from the
// historical witness. At C, changed_ms is the completion time, NOT F's time.
// Other terminal attempts remain part of the inventory; no open slot may exist.
const completedCellBoundary = originalHistory + cellHistory + `
	AND NOT EXISTS(SELECT 1 FROM main.split_attempts WHERE phase IS NULL OR phase COLLATE BINARY NOT IN ('aborted','completed'))
	AND NOT EXISTS(SELECT 1 FROM main.sqlite_schema WHERE type='trigger' AND tbl_name='split_attempts' COLLATE NOCASE)
	AND (SELECT count(*) FROM main.approvals WHERE used_by=?4)=1
	AND EXISTS(SELECT 1 FROM main.approvals WHERE id=?5 AND used_ms>0 AND used_ms<=?14)
	AND EXISTS(SELECT 1 FROM main.split_attempts WHERE attempt_id=?4 AND installation_id=?3 AND approval_id=?5
		AND phase='completed' COLLATE BINARY AND revision=4 AND admitted_ms=?14 AND changed_ms>=?15
		AND admitted_ms>=(SELECT ts_ms FROM main.audit_log WHERE seq=?8)
		AND length(order_body) BETWEEN 1 AND 16384 AND length(order_tag)=32 AND length(phase_tag)=32)
	AND EXISTS(SELECT 1 FROM main.audit_log WHERE seq=?10+1 AND ts_ms=?15 AND hash=?16)
	AND (SELECT count(*) FROM main.audit_log)=?10+2 AND (SELECT max(seq) FROM main.audit_log)=?10+2
	AND EXISTS(SELECT 1 FROM main.sqlite_sequence WHERE name='audit_log' AND seq=?10+2)
	AND EXISTS(SELECT 1 FROM main.audit_log WHERE seq=?10+2 AND prev_hash=?16 AND actor='system:migration'
		AND action='migration.completed' AND object_type='split_attempt' AND object_id=?4 AND outcome='ok'
		AND ts_ms=(SELECT changed_ms FROM main.split_attempts WHERE attempt_id=?4))`

// After bounding the complete typed stream, bind H0 and D to the witness.
// checkCellBoundary already requires the exact F detail for the same H and B.
// The order digest covers only the body; the stream also covers both tags.
func (c *completedCellBinding) check(ctx context.Context, tx *sql.Tx) error {
	w, a := c.Witness, c.Active
	r, f := w.Ref, w.FlipHead
	detail := store.JSONString(map[string]any{"version": 1, "plan_sha256": r.Digest,
		"platform_seq": a.Seq, "platform_hash": a.Hash, "flip_seq": f.Seq, "flip_hash": f.Hash})
	const exact = `SELECT order_body FROM main.split_attempts WHERE attempt_id=?
		AND EXISTS(SELECT 1 FROM main.audit_log WHERE seq=? AND hash=?)
		AND EXISTS(SELECT 1 FROM main.audit_log WHERE seq=? AND json_extract(detail,'$.plan_sha256')=? COLLATE BINARY)
		AND EXISTS(SELECT 1 FROM main.audit_log WHERE seq=?+1 AND detail=? COLLATE BINARY)`
	i, h0 := r.Prepared.Intent, r.Plan.H0
	var body []byte
	err := tx.QueryRowContext(ctx, exact, i.AttemptID, h0.Seq, h0.Hash, i.ChainHead.Seq, r.Digest, f.Seq, detail).Scan(&body)
	defer clear(body)
	if err != nil || sha256.Sum256(body) != r.OrderSHA256 {
		return errProjectionMAC
	}
	return nil
}
