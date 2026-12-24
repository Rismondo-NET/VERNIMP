package workerchan

import (
	"context"
	"database/sql"
	"fmt"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/agentrelease"
	"github.com/Rismondo-NET/VERNIMP/internal/approval"
	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

const productionAgentSlotHeld = `(u.state IN ('leased','downloaded') OR (u.state='unknown' AND u.slot_released=0))`

type ProductionAgentUpdatePolicy struct {
	Default       string `json:"default"`
	ParallelLimit int    `json:"parallel_limit"`
}

type AgentReleaseHalt struct {
	AgentUpdateTarget
	HostID     string    `json:"host_id"`
	UpdateID   string    `json:"update_id"`
	HaltedAt   time.Time `json:"halted_at"`
	Backfilled bool      `json:"backfilled"`
}

type ProductionAgentUpdateSettings struct {
	ProductionAgentUpdatePolicy
	Halted     []AgentReleaseHalt      `json:"halted"`
	Slots      []ProductionAgentSlot   `json:"slots"`
	LastChange *ProductionPolicyChange `json:"last_change,omitempty"`
}

func readProductionAgentUpdatePolicy(ctx context.Context, q store.Querier) (ProductionAgentUpdatePolicy, error) {
	var p ProductionAgentUpdatePolicy
	err := q.QueryRowContext(ctx, `SELECT production_default,production_parallel_limit FROM worker_agent_update_policy WHERE id=1`).Scan(&p.Default, &p.ParallelLimit)
	return p, err
}

func (c *Channel) ProductionAgentUpdateSettings(ctx context.Context) (ProductionAgentUpdateSettings, error) {
	q := c.DB.SQL()
	policy, err := readProductionAgentUpdatePolicy(ctx, q)
	out := ProductionAgentUpdateSettings{ProductionAgentUpdatePolicy: policy, Halted: []AgentReleaseHalt{}, Slots: []ProductionAgentSlot{}}
	if err != nil {
		return out, err
	}
	rows, err := q.QueryContext(ctx, `SELECT version,sha256,host_id,update_id,halted_ms,backfilled FROM production_agent_release_halts ORDER BY halted_ms DESC,version,sha256`)
	if err != nil {
		return out, err
	}
	defer rows.Close()
	for rows.Next() {
		var h AgentReleaseHalt
		var at int64
		if err := rows.Scan(&h.Version, &h.SHA256, &h.HostID, &h.UpdateID, &at, &h.Backfilled); err != nil {
			return out, err
		}
		h.HaltedAt = store.T(at)
		out.Halted = append(out.Halted, h)
	}
	if err := rows.Err(); err != nil {
		return out, err
	}
	out.Slots, err = readProductionAgentSlots(ctx, q)
	if err != nil {
		return out, err
	}
	out.LastChange, err = readProductionPolicyChange(ctx, q)
	return out, err
}

func productionHostHasUnknownTrial(ctx context.Context, q store.Querier, host string) (bool, error) {
	var unknown bool
	err := q.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM worker_agent_updates
		WHERE host_id=? AND state='unknown' AND slot_released=0)`, host).Scan(&unknown)
	return unknown, err
}

func (c *Channel) SetProductionAgentUpdatePolicy(ctx context.Context, actor string, policy ProductionAgentUpdatePolicy) error {
	if (policy.Default != "automatic" && policy.Default != "manual" && policy.Default != "off") || policy.ParallelLimit < 1 {
		return ErrInvalid
	}
	return c.DB.Tx(ctx, func(tx *sql.Tx) error {
		before, err := readProductionAgentUpdatePolicy(ctx, tx)
		if err != nil || before == policy {
			return err
		}
		if _, err := tx.ExecContext(ctx, `UPDATE worker_agent_update_policy SET production_default=?,production_parallel_limit=? WHERE id=1`, policy.Default, policy.ParallelLimit); err != nil {
			return err
		}
		if policy.Default != "automatic" && before.Default != policy.Default {
			if err := c.cancelAgentUpdates(ctx, tx, actor, updatePolicyChanged, `(automatic=1 OR ?='off') AND host_id IN (
				SELECT id FROM worker_hosts WHERE environment='production' AND production_agent_update_override='')`, policy.Default); err != nil {
				return err
			}
			if err := c.closeRetryAlertsForProductionDefault(ctx, tx, policy.Default); err != nil {
				return err
			}
		}
		return c.Audit.AppendTx(ctx, tx, audit.Event{Actor: actor, Action: "worker.production_agent_update_policy_set", ObjectType: "system", ObjectID: "settings",
			Detail: map[string]any{"before": before, "after": policy}})
	})
}

func productionAgentUpdatesInFlight(ctx context.Context, q store.Querier) (int, error) {
	var active int
	err := q.QueryRowContext(ctx, `SELECT COUNT(DISTINCT h.id) FROM worker_agent_updates u JOIN worker_hosts h ON h.id=u.host_id
		WHERE h.environment='production' AND `+productionAgentSlotHeld).Scan(&active)
	return active, err
}

func productionAgentSlotAvailable(ctx context.Context, q store.Querier) (bool, error) {
	policy, err := readProductionAgentUpdatePolicy(ctx, q)
	if err != nil {
		return false, err
	}
	active, err := productionAgentUpdatesInFlight(ctx, q)
	return active < policy.ParallelLimit, err
}

// A cell can clear only its own halt. A platform stop is a veto; never
// expose the installation row's host or update identifiers to the cell.
func (c *Channel) releaseHalted(ctx context.Context, q store.Querier, target AgentUpdateTarget) (bool, error) {
	halted, err := productionAgentReleaseHalted(ctx, q, target)
	if halted || err != nil || c.routes == nil {
		return halted, err
	}
	return productionAgentReleaseHalted(ctx, c.routes.index.ca.DB.SQL(), target)
}

func productionAgentReleaseHalted(ctx context.Context, q store.Querier, target AgentUpdateTarget) (bool, error) {
	var halted bool
	err := q.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM production_agent_release_halts WHERE version=? AND sha256=?)`, target.Version, target.SHA256).Scan(&halted)
	return halted, err
}

func (c *Channel) haltProductionAgentRelease(ctx context.Context, tx *sql.Tx, host string, r agentUpdateRecord) error {
	res, err := tx.ExecContext(ctx, `INSERT INTO production_agent_release_halts(version,sha256,host_id,update_id,halted_ms)
		VALUES(?,?,?,?,?) ON CONFLICT(version,sha256) DO NOTHING`, r.Version, r.sha256, host, r.ID, store.Ms(c.Clock.Now()))
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil || n == 0 {
		return err
	}
	if err := c.cancelAgentUpdates(ctx, tx, "system", updateReleaseHalted, `version=? AND sha256=? AND host_id IN (
		SELECT id FROM worker_hosts WHERE environment='production')`, r.Version, r.sha256); err != nil {
		return err
	}
	key := approval.AgentRelease{Version: r.Version, SHA256: r.sha256}.Ref()
	detail := map[string]any{"host": host, "update": r.ID, "version": r.Version, "sha256": r.sha256,
		"cause_code": updateReleaseHalted, "cause": updateCauseSentences[updateReleaseHalted]}
	if err := c.Audit.AppendTx(ctx, tx, audit.Event{Actor: host, Action: "worker.agent_release_halted", ObjectType: key.Type, ObjectID: key.ID, Detail: detail}); err != nil {
		return err
	}
	return c.Audit.RaiseAlert(ctx, tx, key.Type, key.ID, cause.AgentUpdateReleaseHalted,
		fmt.Sprintf("Production agent release %s is halted after a computer rolled it back. Review the failed update before clearing the halt under Settings, Agent updates.", r.Version))
}

func (c *Channel) ClearProductionAgentReleaseHalt(ctx context.Context, actor string, target AgentUpdateTarget) error {
	if !agentrelease.ValidVersion(target.Version) || !agentrelease.ValidSHA256(target.SHA256) {
		return ErrInvalid
	}
	return c.DB.Tx(ctx, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx, `DELETE FROM production_agent_release_halts WHERE version=? AND sha256=?`, target.Version, target.SHA256)
		if err != nil {
			return err
		}
		n, err := res.RowsAffected()
		if err != nil {
			return err
		}
		if n == 0 {
			return store.ErrNotFound
		}
		key := approval.AgentRelease{Version: target.Version, SHA256: target.SHA256}.Ref()
		if err := c.Audit.CloseAlert(ctx, tx, key.Type, key.ID, cause.AgentUpdateReleaseHalted); err != nil {
			return err
		}
		return c.Audit.AppendTx(ctx, tx, audit.Event{Actor: actor, Action: "worker.agent_release_halt_cleared", ObjectType: key.Type,
			ObjectID: key.ID, Detail: map[string]any{"version": target.Version, "sha256": target.SHA256}})
	})
}
