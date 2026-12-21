package app

import (
	"context"
	"database/sql"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/splitrecovery"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/tenancy"
)

func splitFlipEvent(p splitrecovery.Prepared, digest string) audit.Event {
	return audit.Event{Actor: "system:migration", Action: "migration.flipped", ObjectType: "split_attempt", ObjectID: p.Intent.AttemptID,
		Detail: map[string]any{"version": 1, "plan_sha256": digest, "backup_seq": p.CombinedHead.Seq, "backup_hash": p.CombinedHead.Hash}}
}

// At the flip boundary only, before the terminal event. Compare the result
// against the independent witness on reopen. Check historical event time,
// not the current clock: forward recovery may run after the plan expires.
func readSplitFlipHead(ctx context.Context, tx *sql.Tx, p splitrecovery.Prepared, plan splitrecovery.Plan, digest string, changedMS int64) (audit.Head, int64, error) {
	b, i := p.CombinedHead, p.Intent
	if tx == nil || plan.CheckIntent(i, digest, i.ChainHead) != nil || changedMS < plan.PreviewMS ||
		b.Seq-i.ChainHead.Seq != 2 || int64(b.Rows) != b.Seq {
		return audit.Head{}, 0, tenancy.ErrUnavailable
	}
	f, err := splitSnapshotHead(ctx, tx)
	if err != nil || f.Seq-b.Seq != 1 || audit.CheckSnapshot(ctx, tx, b.Seq, b.Hash) != nil {
		return audit.Head{}, 0, tenancy.ErrUnavailable
	}
	e := splitFlipEvent(p, digest)
	var ms int64
	const query = `SELECT ts_ms FROM main.audit_log WHERE seq=? AND actor=? AND action=? AND object_type=? AND object_id=?
		AND outcome='ok' AND detail=? AND typeof(ts_ms)='integer' AND ts_ms>=(SELECT ts_ms FROM main.audit_log WHERE seq=?)
		AND NOT EXISTS(SELECT 1 FROM temp.sqlite_schema WHERE name='audit_log' COLLATE NOCASE)`
	if tx.QueryRowContext(ctx, query, f.Seq, e.Actor, e.Action, e.ObjectType, e.ObjectID, store.JSONString(e.Detail), b.Seq).Scan(&ms) != nil ||
		ms < changedMS || ms >= plan.DeadlineMS || ctx.Err() != nil {
		return audit.Head{}, 0, tenancy.ErrUnavailable
	}
	return f, ms, nil
}
