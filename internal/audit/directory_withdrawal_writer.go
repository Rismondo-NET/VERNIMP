package audit

import (
	"context"
	"database/sql"
	"encoding/json"

	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// DirectoryWithdrawalEffects describes the changes in this same cell writer.
// Disabled means a transition to disabled, not the final account state.
type DirectoryWithdrawalEffects struct {
	Disabled                         bool
	GroupsRemoved, TokensRevoked     int64
	SinglesRevoked, StandingRetained int
}

// AppendDirectoryWithdrawalTx appends one receipt in the caller's immediate
// tenant transaction. The caller authenticates the order, pins the cell, schema,
// generation and prior anchor, and supplies observed effects only for a change.
// Roll back the entire transaction on any error. Reconcile uncertain commits
// with a fresh reader; a successful append is not proof of commit or admission.
func (w *Writer) AppendDirectoryWithdrawalTx(ctx context.Context, tx *sql.Tx, order DirectoryWithdrawalOrder, effects DirectoryWithdrawalEffects) error {
	if ctx == nil || ctx.Err() != nil || tx == nil || w == nil || w.db == nil || w.clk == nil || w.tenants.Load() != nil || !order.valid() {
		return store.ErrConflict
	}
	e := Event{Actor: "system:directory", Action: directoryWithdrawalAction, ObjectType: "user", ObjectID: order.UserID, Outcome: OutcomeOK,
		Detail: map[string]any{"generation": order.Generation, "correlationId": order.CorrelationID,
			"platformSeq": order.PlatformSeq, "platformHash": order.PlatformHash, "disabled": effects.Disabled,
			"groups_removed": effects.GroupsRemoved, "tokens_revoked": effects.TokensRevoked,
			"singles_revoked": effects.SinglesRevoked, "standing_retained": effects.StandingRetained}}
	raw, err := json.Marshal(e.Detail)
	if err != nil {
		return store.ErrConflict
	}
	if got, ok := parseDirectoryWithdrawal(e.ObjectID, string(raw)); !ok || got != order || !withdrawalWriterReady(ctx, tx, order) {
		return store.ErrConflict
	}
	before, err := verifyChain(ctx, tx)
	if err != nil || !before.OK {
		return store.ErrConflict
	}
	var changes int64
	if tx.QueryRowContext(ctx, `SELECT total_changes()`).Scan(&changes) != nil {
		return store.ErrConflict
	}
	ctx = WithoutActingTeam(ctx)
	at := w.clk.Now()
	ms := store.Ms(at)
	if ms <= 0 {
		return store.ErrConflict
	}
	// Split AppendTx at the observer boundary, as for alerts. A silent IGNORE
	// must not project a nonexistent fact. Pin bytes and time before callbacks.
	hash := rowHash(before.Head, ms, e, string(raw))
	if w.appendTx(ctx, tx, e, at) != nil {
		return store.ErrConflict
	}
	const exact = `SELECT changes()=1 AND total_changes()-?=1 AND seq=(SELECT max(seq) FROM main.audit_log)
		AND typeof(ts_ms)='integer' AND ts_ms=? AND actor COLLATE BINARY=? AND action COLLATE BINARY=?
		AND object_type COLLATE BINARY=? AND object_id COLLATE BINARY=? AND outcome COLLATE BINARY=?
		AND detail COLLATE BINARY=? AND prev_hash COLLATE BINARY=? AND hash COLLATE BINARY=?
		FROM main.audit_log WHERE seq=?`
	intact := func() bool {
		var ok bool
		return tx.QueryRowContext(ctx, exact, changes, ms, e.Actor, e.Action, e.ObjectType, e.ObjectID, e.Outcome,
			string(raw), before.Head, hash, before.HeadSeq+1).Scan(&ok) == nil && ok
	}
	if !intact() {
		return store.ErrConflict
	}
	if err := w.observe(ctx, tx, e, at); err != nil {
		return err
	}
	// No observer projects this action into another table. A savepoint
	// rollback can remove the receipt without undoing total_changes().
	if !intact() || ctx.Err() != nil {
		return store.ErrConflict
	}
	return nil
}

func withdrawalWriterReady(ctx context.Context, tx *sql.Tx, order DirectoryWithdrawalOrder) bool {
	var readOnly, dirty, ignored, deferred, fk, valid bool
	if tx.QueryRowContext(ctx, `PRAGMA query_only`).Scan(&readOnly) != nil || readOnly ||
		tx.QueryRowContext(ctx, `PRAGMA read_uncommitted`).Scan(&dirty) != nil || dirty ||
		tx.QueryRowContext(ctx, `PRAGMA ignore_check_constraints`).Scan(&ignored) != nil || ignored ||
		tx.QueryRowContext(ctx, `PRAGMA defer_foreign_keys`).Scan(&deferred) != nil || deferred ||
		tx.QueryRowContext(ctx, `PRAGMA foreign_keys`).Scan(&fk) != nil || !fk {
		return false
	}
	// Both appendTx and verifyChain use the unqualified audit table. Enforce
	// the reader's cell and event envelope before extending this chain.
	const check = `SELECT NOT EXISTS(SELECT 1 FROM temp.sqlite_schema)
		AND (SELECT count(*) FROM main.sqlite_schema WHERE type='table' AND sql GLOB 'CREATE TABLE *'
			AND name IN ('database_role','instance','audit_log'))=3
		AND (SELECT count(*) FROM main.database_role)=1 AND (SELECT count(*) FROM main.instance)=1
		AND EXISTS(SELECT 1 FROM main.database_role r JOIN main.instance i ON i.id=1
			WHERE r.singleton=1 AND r.role='tenant' AND r.preparing=0 AND r.tenant_id<>''
			AND r.platform_instance_id<>'' AND i.instance_id<>'' AND i.instance_id<>r.platform_instance_id)
		AND NOT EXISTS(SELECT 1 FROM main.audit_log WHERE typeof(action)<>'text' OR (action COLLATE BINARY=? AND
			(typeof(ts_ms)<>'integer' OR ts_ms<=0 OR actor IS NOT 'system:directory' OR object_type IS NOT 'user'
			OR outcome IS NOT 'ok' OR typeof(object_id)<>'text' OR typeof(detail)<>'text'
			OR length(CAST(detail AS BLOB))>? OR typeof(prev_hash)<>'text' OR typeof(hash)<>'text')))`
	if tx.QueryRowContext(ctx, check, directoryWithdrawalAction, directoryWithdrawalLimit).Scan(&valid) != nil || !valid {
		return false
	}
	rows, err := tx.QueryContext(ctx, `SELECT object_id,detail FROM main.audit_log WHERE action COLLATE BINARY=?`, directoryWithdrawalAction)
	if err != nil {
		return false
	}
	defer rows.Close()
	for rows.Next() {
		var user, raw string
		if rows.Scan(&user, &raw) != nil {
			return false
		}
		prior, ok := parseDirectoryWithdrawal(user, raw)
		if !ok || prior.CorrelationID == order.CorrelationID || prior.PlatformSeq == order.PlatformSeq || prior.PlatformHash == order.PlatformHash {
			return false
		}
	}
	return rows.Err() == nil && rows.Close() == nil && ctx.Err() == nil
}
