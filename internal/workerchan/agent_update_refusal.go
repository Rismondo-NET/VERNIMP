package workerchan

import (
	"context"
	"database/sql"
	"errors"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// A local rollback record can stop the agent before it requests any bytes.
// An authenticated, delayed report can correct a lease the sweep expired.
func (c *Channel) recordAgentRollbackRefusal(ctx context.Context, tx *sql.Tx, host, version, id string) error {
	var target AgentUpdateTarget
	err := tx.QueryRowContext(ctx, `UPDATE worker_agent_updates SET state='cancelled',cause_code=?,updated_ms=?
		WHERE id=? AND host_id=? AND previous_version=? AND lease<>'' AND download_requested=0
		AND (state='leased' OR (state='cancelled' AND cause_code=?)) RETURNING version,sha256`,
		cause.AgentUpdateRollbackRefused, store.Ms(c.Clock.Now()), id, host, version, updateLeaseExpired).
		Scan(&target.Version, &target.SHA256)
	if errors.Is(err, sql.ErrNoRows) {
		return nil // duplicate, no longer applicable, or absent from the restored database
	}
	if err != nil {
		return err
	}
	code := cause.AgentUpdateRollbackRefused
	if err := c.Audit.AppendTx(ctx, tx, audit.Event{Actor: host, Action: "worker.agent_update_refused", ObjectType: "worker_host", ObjectID: host,
		Detail: map[string]any{"update": id, "version": target.Version, "cause_code": code, "cause": updateCauseSentences[code]}}); err != nil {
		return err
	}
	failures, err := readAgentOfferFailures(ctx, tx, host, target)
	if err != nil || failures >= maxAgentOfferAttempts {
		return err
	}
	// If expiry already opened the alert, the authenticated outcome can
	// show that this was a refusal, rather than a failed download attempt.
	return c.Audit.CloseAlert(ctx, tx, "worker_host", host, cause.AgentUpdateRetriesExhausted)
}
