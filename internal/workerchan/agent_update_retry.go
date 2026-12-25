package workerchan

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/agentrelease"
	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

var agentOfferBackoff = [...]time.Duration{5 * time.Minute, 15 * time.Minute, 45 * time.Minute}

const maxAgentOfferAttempts = 1 + len(agentOfferBackoff)

func agentOfferRetryDelay(failures int, id string) time.Duration {
	base := agentOfferBackoff[failures-1]
	// The offer ID gives each host a stable delay across server restarts.
	spread := base / 5
	bucket := time.Duration(sha256.Sum256([]byte(id))[0])
	return base - spread + (2*spread)*bucket/255
}

func readAgentOfferFailures(ctx context.Context, q store.Querier, host string, target AgentUpdateTarget) (int, error) {
	var count int
	err := q.QueryRowContext(ctx, `SELECT COUNT(*) FROM worker_agent_updates WHERE host_id=? AND version=? AND sha256=?
		AND automatic=1 AND state='cancelled' AND cause_code IN (?,?)`,
		host, target.Version, target.SHA256, updateLeaseExpired, updateDownloadRefused).Scan(&count)
	return count, err
}

// Only failures before download get an automatic retry. An authenticated
// download may have reached the host even when we never receive a result.
func (c *Channel) automaticAgentCandidate(ctx context.Context, q store.Querier, h identity, version string, a agentrelease.Artifact) (bool, *AgentUpdateCause, error) {
	if !canUpdate(h, version, a.Version) || h.AgentUpdatePolicy != "automatic" {
		return false, nil, nil
	}
	target := AgentUpdateTarget{Version: a.Version, SHA256: a.SHA256}
	if h.Environment == store.EnvProduction {
		halted, err := c.releaseHalted(ctx, q, target)
		if err != nil || halted {
			return false, updateCause(updateReleaseHalted), err
		}
	} else {
		var enabled bool
		err := q.QueryRowContext(ctx, `SELECT automatic FROM worker_agent_update_policy WHERE id=1`).Scan(&enabled)
		if err != nil || !enabled {
			return false, nil, err
		}
	}
	var attempted bool
	err := q.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM worker_agent_updates WHERE host_id=? AND version=?
		AND (?<>'production' OR sha256=?) AND (state<>'cancelled' OR (lease<>'' AND cause_code NOT IN (?,?)
		AND (?<>'production' OR cause_code NOT IN (?,?)))))`,
		h.ID, a.Version, h.Environment, a.SHA256, updateLeaseExpired, updateDownloadRefused,
		h.Environment, updatePolicyChanged, updateReleaseHalted).Scan(&attempted)
	if err != nil || attempted {
		return false, nil, err
	}
	count, err := readAgentOfferFailures(ctx, q, h.ID, target)
	if err != nil {
		return false, nil, err
	}
	if count >= maxAgentOfferAttempts {
		return false, updateCause(cause.AgentUpdateRetriesExhausted), nil
	}
	if count > 0 {
		var id string
		var last int64
		err := q.QueryRowContext(ctx, `SELECT id,updated_ms FROM worker_agent_updates WHERE host_id=? AND version=? AND sha256=?
			AND automatic=1 AND state='cancelled' AND cause_code IN (?,?) ORDER BY rowid DESC LIMIT 1`,
			h.ID, a.Version, a.SHA256, updateLeaseExpired, updateDownloadRefused).Scan(&id, &last)
		if err != nil {
			return false, nil, err
		}
		if c.Clock.Now().Before(store.T(last).Add(agentOfferRetryDelay(count, id))) {
			return false, updateCause(updateRetryWaiting), nil
		}
	}
	return true, nil, nil
}

func (c *Channel) alertExhaustedAgentOffers(ctx context.Context, tx *sql.Tx, host, update, code string) error {
	var target AgentUpdateTarget
	var automatic bool
	if err := tx.QueryRowContext(ctx, `SELECT version,sha256,automatic FROM worker_agent_updates WHERE id=?`, update).
		Scan(&target.Version, &target.SHA256, &automatic); err != nil || !automatic {
		return err
	}
	count, err := readAgentOfferFailures(ctx, tx, host, target)
	if err != nil || count < maxAgentOfferAttempts {
		return err
	}
	h, err := get(ctx, tx, host)
	if err != nil || h.AgentUpdatePolicy != "automatic" {
		return err
	}
	text := updateCauseSentences[cause.AgentUpdateRetriesExhausted] + " " + updateCauseSentences[code]
	return c.Audit.RaiseAlertWithEvidence(ctx, tx, "worker_host", host, cause.AgentUpdateRetriesExhausted, text,
		map[string]any{"update": update, "version": target.Version, "cause_code": code})
}

func (c *Channel) closeRetryAlertsForProductionDefault(ctx context.Context, tx *sql.Tx, policy string) error {
	rows, err := tx.QueryContext(ctx, `SELECT a.object_id FROM alerts a JOIN worker_hosts h ON h.id=a.object_id
		WHERE a.object_type='worker_host' AND a.condition=? AND a.state='open'
		AND h.environment='production' AND h.production_agent_update_override=''`, cause.AgentUpdateRetriesExhausted)
	if err != nil {
		return err
	}
	var hosts []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			_ = rows.Close()
			return err
		}
		hosts = append(hosts, id)
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return err
	}
	if err := rows.Close(); err != nil {
		return err
	}
	for _, host := range hosts {
		if err := c.closeRetryAlertForPolicy(ctx, tx, host, policy); err != nil {
			return err
		}
	}
	return nil
}

func (c *Channel) closeRetryAlertForPolicy(ctx context.Context, tx *sql.Tx, host, policy string) error {
	return c.Audit.CloseAlertWithReason(ctx, tx, "worker_host", host, cause.AgentUpdateRetriesExhausted,
		"The agent update policy that applies to this computer changed to "+policy+".")
}
