package backup

import (
	"context"
	"database/sql"
	"errors"
	"slices"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

func resetRestoredAgentUpdates(ctx context.Context, tx *sql.Tx, aud *audit.Writer, at int64) error {
	var exists bool
	if err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE type='table' AND name='worker_agent_updates')`).Scan(&exists); err != nil || !exists {
		return err
	}
	for _, query := range []string{
		`UPDATE worker_agent_update_policy SET automatic=0`,
		`UPDATE worker_hosts SET agent_update_policy='manual' WHERE agent_update_policy='automatic'`,
	} {
		if _, err := tx.ExecContext(ctx, query); err != nil {
			return err
		}
	}
	var hasProductionDefault bool
	if err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM pragma_table_info('worker_agent_update_policy') WHERE name='production_default')`).Scan(&hasProductionDefault); err != nil {
		return err
	}
	if hasProductionDefault {
		if err := resetProductionAgentUpdatePolicy(ctx, tx, aud); err != nil {
			return err
		}
		if err := closeRestoredRetryAlerts(ctx, tx, aud); err != nil {
			return err
		}
	}
	// A snapshot cannot authorize a delayed handoff. A host that already
	// received bytes can still report which image it restored.
	const code = "agent_update_cancelled_restore"
	const sentence = "Restoring the server ended this queued update."
	var hasCause bool
	if err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM pragma_table_info('worker_agent_updates') WHERE name='cause_code')`).Scan(&hasCause); err != nil {
		return err
	}
	cause := ""
	if hasCause {
		cause = ",cause_code='agent_update_cancelled_restore'"
	}
	rows, err := tx.QueryContext(ctx, `UPDATE worker_agent_updates SET approval_id='',updated_ms=?,state='cancelled'`+cause+
		` WHERE state='queued' RETURNING id,host_id,version`, at)
	if err != nil {
		return err
	}
	var events []audit.Event
	for rows.Next() {
		var id, host, version string
		if err := rows.Scan(&id, &host, &version); err != nil {
			_ = rows.Close()
			return err
		}
		events = append(events, audit.Event{Actor: "system:restore", Action: "worker.agent_update_cancelled", ObjectType: "worker_host", ObjectID: host,
			Detail: map[string]any{"update": id, "version": version, "cause_code": code, "cause": sentence}})
	}
	if err := errors.Join(rows.Err(), rows.Close()); err != nil {
		return err
	}
	for _, ev := range events {
		if err := aud.AppendTx(ctx, tx, ev); err != nil {
			return err
		}
	}
	_, err = tx.ExecContext(ctx, `UPDATE worker_agent_updates SET approval_id='',updated_ms=?,state='unknown' WHERE state IN ('leased','downloaded')`, at)
	return err
}

// Record actual policy changes while the staged restore is still offline.
func resetProductionAgentUpdatePolicy(ctx context.Context, tx *sql.Tx, aud *audit.Writer) error {
	var mode string
	var limit int
	if err := tx.QueryRowContext(ctx, `SELECT production_default,production_parallel_limit FROM worker_agent_update_policy WHERE id=1`).Scan(&mode, &limit); err != nil {
		return err
	}
	rows, err := tx.QueryContext(ctx, `UPDATE worker_hosts SET production_agent_update_override='manual'
		WHERE production_agent_update_override='automatic' RETURNING id`)
	if err != nil {
		return err
	}
	var hosts = []string{}
	for rows.Next() {
		var host string
		if err := rows.Scan(&host); err != nil {
			_ = rows.Close()
			return err
		}
		hosts = append(hosts, host)
	}
	if err := errors.Join(rows.Err(), rows.Close()); err != nil {
		return err
	}
	slices.Sort(hosts)
	after := mode
	if mode == "automatic" {
		after = "manual"
	}
	if after == mode && len(hosts) == 0 {
		return nil
	}
	if after != mode {
		if _, err := tx.ExecContext(ctx, `UPDATE worker_agent_update_policy SET production_default=? WHERE id=1`, after); err != nil {
			return err
		}
	}
	return aud.AppendTx(ctx, tx, audit.Event{Actor: "system:restore", Action: "worker.production_agent_update_policy_set",
		ObjectType: "system", ObjectID: "settings", Detail: map[string]any{
			"before": map[string]any{"default": mode, "parallel_limit": limit, "automatic_override_hosts": hosts},
			"after":  map[string]any{"default": after, "parallel_limit": limit, "automatic_override_hosts": []string{}},
		}})
}

func closeRestoredRetryAlerts(ctx context.Context, tx *sql.Tx, aud *audit.Writer) error {
	rows, err := tx.QueryContext(ctx, `SELECT a.object_id, `+store.WorkerAgentUpdatePolicySQL+` AS policy
		FROM alerts a JOIN worker_hosts h ON h.id=a.object_id WHERE a.object_type='worker_host'
		AND a.condition=? AND a.state='open' AND (`+store.WorkerAgentUpdatePolicySQL+`)<>'automatic'`, cause.AgentUpdateRetriesExhausted)
	if err != nil {
		return err
	}
	var hosts []struct{ id, policy string }
	for rows.Next() {
		var host struct{ id, policy string }
		if err := rows.Scan(&host.id, &host.policy); err != nil {
			_ = rows.Close()
			return err
		}
		hosts = append(hosts, host)
	}
	if err := errors.Join(rows.Err(), rows.Close()); err != nil {
		return err
	}
	for _, host := range hosts {
		if err := aud.CloseAlertWithReason(ctx, tx, "worker_host", host.id, cause.AgentUpdateRetriesExhausted,
			"After restore, the host's effective agent update policy is "+host.policy+"."); err != nil {
			return err
		}
	}
	return nil
}
