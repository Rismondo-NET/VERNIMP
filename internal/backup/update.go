package backup

import (
	"context"
	"database/sql"
	"errors"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

func markUpdateRollback(ctx context.Context, clk clock.Clock, path string, m Manifest, platform *updateRehearsal) error {
	db, err := store.OpenExisting(ctx, path)
	if err != nil {
		return err
	}
	aud := audit.New(db, clk)
	err = db.Tx(ctx, func(tx *sql.Tx) error {
		if held, err := Quarantined(ctx, tx); err != nil {
			return err
		} else if held {
			return QuarantineError()
		}
		if platform != nil {
			if err := platform.reconcile(ctx, tx, aud); err != nil {
				return err
			}
		}
		mcpRevoked, err := store.ResetRestoredMCP(ctx, tx, clk.Now())
		if err != nil {
			return err
		}
		if err := store.LoseDeviceProofs(ctx, tx); err != nil {
			return err
		}
		if err := resetRestoredMonitoring(ctx, tx, aud, "system:update", clk.Now(), false); err != nil {
			return err
		}
		return aud.AppendTx(ctx, tx, audit.Event{Actor: "system:update", Action: "update.rollback_restored", ObjectType: "instance", ObjectID: m.InstanceID,
			Detail: map[string]any{"fork_head_seq": m.ChainHead.Seq, "fork_head_hash": m.ChainHead.Hash, "version": m.ServerVersion, "authenticated": true,
				"mcp_disabled": true, "mcp_tokens_revoked": mcpRevoked, "mcp_approval_modes_reset": true}})
	})
	return errors.Join(err, db.Close())
}
