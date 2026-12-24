package workerchan

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

type ProductionAgentSlot struct {
	HostID   string    `json:"host_id"`
	Hostname string    `json:"hostname"`
	UpdateID string    `json:"update_id"`
	Version  string    `json:"version"`
	State    string    `json:"state"`
	Since    time.Time `json:"since"`
}

type ProductionPolicyChange struct {
	Source string    `json:"source"`
	At     time.Time `json:"at"`
}

func readProductionAgentSlots(ctx context.Context, q store.Querier) ([]ProductionAgentSlot, error) {
	rows, err := q.QueryContext(ctx, `SELECT h.id,h.hostname,u.id,u.version,u.state,u.slot_acquired_ms
		FROM worker_agent_updates u JOIN worker_hosts h ON h.id=u.host_id
		WHERE h.environment='production' AND `+productionAgentSlotHeld+` ORDER BY u.slot_acquired_ms,u.id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	slots := []ProductionAgentSlot{}
	for rows.Next() {
		var slot ProductionAgentSlot
		var since int64
		if err := rows.Scan(&slot.HostID, &slot.Hostname, &slot.UpdateID, &slot.Version, &slot.State, &since); err != nil {
			return nil, err
		}
		slot.Since = store.T(since)
		slots = append(slots, slot)
	}
	return slots, rows.Err()
}

func readProductionPolicyChange(ctx context.Context, q store.Querier) (*ProductionPolicyChange, error) {
	var actor string
	var at int64
	err := q.QueryRowContext(ctx, `SELECT actor,ts_ms FROM audit_log
		WHERE action='worker.production_agent_update_policy_set'
			OR seq=(SELECT migration_restore_seq FROM worker_agent_update_policy WHERE id=1)
		ORDER BY seq DESC LIMIT 1`).Scan(&actor, &at)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	source := "console"
	if actor == "system:restore" {
		source = "restore"
	}
	return &ProductionPolicyChange{Source: source, At: store.T(at)}, nil
}

func (c *Channel) ReleaseProductionAgentSlot(ctx context.Context, actor, update, reason string) error {
	reason = strings.TrimSpace(reason)
	if !validID(update) || reason == "" || utf8.RuneCountInString(reason) > 512 {
		return ErrInvalid
	}
	return c.DB.Tx(ctx, func(tx *sql.Tx) error {
		var host string
		err := tx.QueryRowContext(ctx, `UPDATE worker_agent_updates SET slot_released=1,cause_code=?
			WHERE id=? AND state='unknown' AND slot_released=0 AND host_id IN
			(SELECT id FROM worker_hosts WHERE environment='production') RETURNING host_id`,
			updateSlotReleased, update).Scan(&host)
		if errors.Is(err, sql.ErrNoRows) {
			return store.ErrNotFound
		}
		if err != nil {
			return err
		}
		if err := c.closeProductionSlotAlert(ctx, tx, host); err != nil {
			return err
		}
		return c.Audit.AppendTx(ctx, tx, audit.Event{Actor: actor, Action: "worker.agent_update_slot_released",
			ObjectType: "worker_host", ObjectID: host, Detail: map[string]any{
				"update": update, "reason": reason, "outcome": "unresolved", "cause_code": updateSlotReleased,
			}})
	})
}

func (c *Channel) closeProductionSlotAlert(ctx context.Context, tx *sql.Tx, host string) error {
	var held bool
	err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM worker_agent_updates WHERE host_id=? AND state='unknown'
		AND slot_released=0 AND (slot_stall_on_upgrade=1 OR slot_acquired_ms<=?))`, host, store.Ms(c.Clock.Now().Add(-time.Hour))).Scan(&held)
	if err != nil || held {
		return err
	}
	return c.Audit.CloseAlert(ctx, tx, "worker_host", host, cause.AgentUpdateSlotStalled)
}

func (c *Channel) alertStalledProductionSlots(ctx context.Context, tx *sql.Tx) error {
	rows, err := tx.QueryContext(ctx, `SELECT u.host_id,MIN(u.id),MAX(u.slot_stall_on_upgrade) FROM worker_agent_updates u JOIN worker_hosts h ON h.id=u.host_id
		WHERE h.environment='production' AND u.state='unknown' AND u.slot_released=0 AND (u.slot_stall_on_upgrade=1 OR u.slot_acquired_ms<=?)
		AND NOT EXISTS(SELECT 1 FROM alerts a WHERE a.object_type='worker_host' AND a.object_id=u.host_id AND a.condition=? AND a.state='open') GROUP BY u.host_id`,
		store.Ms(c.Clock.Now().Add(-time.Hour)), cause.AgentUpdateSlotStalled)
	if err != nil {
		return err
	}
	var stalled []struct {
		host, update string
		legacy       bool
	}
	for rows.Next() {
		var s struct {
			host, update string
			legacy       bool
		}
		if err := rows.Scan(&s.host, &s.update, &s.legacy); err != nil {
			_ = rows.Close()
			return err
		}
		stalled = append(stalled, s)
	}
	if err := errors.Join(rows.Err(), rows.Close()); err != nil {
		return err
	}
	for _, s := range stalled {
		message := "An unknown agent update has held this production slot for an hour. Check the computer before releasing its production update slot."
		if s.legacy {
			message = "The server upgraded with an unknown agent update still holding this production slot. Check the computer before releasing its production update slot."
		}
		if err := c.Audit.RaiseAlertWithEvidence(ctx, tx, "worker_host", s.host, cause.AgentUpdateSlotStalled,
			message, map[string]any{"update": s.update}); err != nil {
			return err
		}
	}
	return nil
}
