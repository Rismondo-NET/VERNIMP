package splitpreflight

import (
	"context"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// Unfinished is one piece of work that must end before the installation can be
// stopped for good. Job is empty when no job owns it.
// Next is when a waiting job tries again.
type Unfinished struct {
	Kind, ID, Job, Name string
	Next                time.Time
}

const (
	WorkRunning      = "running"      // a job runs, or an earlier process left it running
	WorkUnconfirmed  = "unconfirmed"  // a waiting job has an outcome it still has to read back
	WorkAgentUpdate  = "agent_update" // an agent is replacing itself
	WorkNotification = "notification" // a message is on its way
)

// ListUnfinished returns the work in the way of a stop, oldest jobs first.
//
// Only work that something will still pick up counts. A job that succeeded,
// failed, was cancelled or needs attention is over: the scheduler never starts
// it again, so an unknown step, agent operation, order, DNS record or journal
// entry it left behind does not change by itself. Such records are carried as
// they are, still undecided, and an operator resolves them afterwards exactly as
// before. A job that waits for its next turn is equally safe, unless it has an
// intent or an unknown outcome that its next pass has to read back first. A job
// that only reads has nothing to read back: its next pass reads again. That also
// holds for one that a stop left running. A caller that needs the reading itself
// to be over asks the engine.
func ListUnfinished(ctx context.Context, q store.Querier, limit int) ([]Unfinished, error) {
	rows, err := q.QueryContext(ctx, "SELECT kind,id,job,name,next FROM ("+unfinished+") ORDER BY position,id LIMIT ?", limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Unfinished
	for rows.Next() {
		var w Unfinished
		var next int64
		if err := rows.Scan(&w.Kind, &w.ID, &w.Job, &w.Name, &next); err != nil {
			return nil, err
		}
		if next > 0 {
			w.Next = store.T(next)
		}
		out = append(out, w)
	}
	return out, rows.Err()
}

// A paused host moves the turn of a waiting job without touching its step, so
// their timers may differ. An order left open has a safe checkpoint only with its links and before its
// finalization was sent.
const unfinished = `SELECT 'running' AS kind,j.id AS id,j.id AS job,j.kind AS name,j.created_ms AS position,0 AS next
		FROM main.jobs j WHERE j.state NOT IN ('queued','succeeded','failed','cancelled','needs_attention')
			AND NOT (j.state='running' AND j.kind IN (` + store.ReadingJobs + `))
	UNION ALL SELECT 'unconfirmed',j.id,j.id,j.kind,j.created_ms,j.next_run_ms FROM main.jobs j WHERE j.state='queued' AND j.kind NOT IN (` + store.ReadingJobs + `) AND (
		EXISTS(SELECT 1 FROM main.steps s WHERE s.job_id=j.id AND (s.state IN ('intended','unknown')
			OR (s.state='retry' AND s.outcome<>'failed_retryable') OR (s.state='waiting' AND s.outcome<>'waiting')))
		OR EXISTS(SELECT 1 FROM main.worker_operations o WHERE o.job_id=j.id AND o.state<>'reported')
		OR EXISTS(SELECT 1 FROM main.acme_orders o WHERE o.job_id=j.id AND (o.state IN ('creating','finalizing') OR (o.state='open' AND NOT (
			o.order_url<>'' AND o.finalize_url<>'' AND o.finalize_sent_ms IS NULL
			AND j.kind='issue' AND j.subject_type='certificate' AND j.subject_id=o.certificate_id))))
		OR EXISTS(SELECT 1 FROM main.dns_records d JOIN main.acme_orders o ON o.id=d.order_id
			WHERE o.job_id=j.id AND d.state<>'removed' AND NOT (d.state='created' AND o.state='open'))
		OR EXISTS(SELECT 1 FROM main.adcs_requests r WHERE r.job_id=j.id AND r.state IN ('submitting','unknown'))
		OR EXISTS(SELECT 1 FROM main.deployment_bindings b JOIN main.deployments d ON d.id=b.deployment_id
			WHERE j.id IN (d.job_id,d.rollback_job_id) AND b.state IN ('binding','restoring'))
		OR EXISTS(SELECT 1 FROM main.service_apply_journal a WHERE a.job_id=j.id AND ` + store.OpenServiceApply + `))
	UNION ALL SELECT 'agent_update',u.id,'',coalesce(h.hostname,''),u.created_ms,0 FROM main.worker_agent_updates u
		LEFT JOIN main.worker_hosts h ON h.id=u.host_id WHERE u.state IN ('leased','downloaded')
	UNION ALL SELECT 'notification',n.id,'',n.channel_name,n.created_ms,0 FROM main.notification_outbox n WHERE n.state='sending'`
