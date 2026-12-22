package retention

import (
	"context"
	"database/sql"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// EndpointHistoryDays is the least time results of delivery checks are kept.
// The endpoint history report covers up to 366 days.
const EndpointHistoryDays = 400

// historyJobs are the background checks whose finished runs may go. They only
// read, their result is kept apart from the job, and no later work asks for an
// old one. Every other kind of job is the record of a change.
const historyJobs = `'monitor_probe','discovery_scan','discovery_ct_poll'`

// StoredHistory counts the finished background checks.
func StoredHistory(ctx context.Context, q store.Querier) (int, error) {
	var n int
	err := q.QueryRowContext(ctx, `SELECT count(*) FROM jobs WHERE kind IN (`+historyJobs+`) AND state IN ('succeeded','failed','cancelled')`).Scan(&n)
	return n, err
}

// The newest run of a schedule stays: it says when and how it last ended. So
// does a run whose observation is still shown.
const oldJobs = `SELECT j.id FROM jobs j WHERE j.kind IN (` + historyJobs + `) AND j.state IN ('succeeded','failed','cancelled') AND j.updated_ms<?
	AND j.rowid<(SELECT max(n.rowid) FROM jobs n WHERE n.kind=j.kind AND n.subject_id=j.subject_id)
	AND NOT EXISTS (SELECT 1 FROM monitor_observations m WHERE m.job_id=j.id) LIMIT ?`

// What a delivery showed first, when it first proved right, what was served
// last and how the last check ended stay for as long as the delivery does.
const oldObservations = `DELETE FROM observations WHERE rowid IN (
	SELECT o.seq FROM (SELECT rowid AS seq,checked_ms,
		min(rowid) OVER place AS first,
		min(CASE WHEN fingerprint_match=1 THEN rowid END) OVER place AS proved,
		max(CASE WHEN error='' AND served_leaf_fp<>'' THEN rowid END) OVER place AS served,
		max(rowid) OVER place AS last,
		row_number() OVER (PARTITION BY deployment_id,binding_id,host,port,sni,purpose ORDER BY checked_ms DESC,rowid DESC) AS recent
		FROM observations WINDOW place AS (PARTITION BY deployment_id,binding_id,host,port,sni,purpose)) o
	WHERE o.checked_ms<? AND o.recent>1 AND o.seq NOT IN (o.first,o.last,COALESCE(o.proved,0),COALESCE(o.served,0)) LIMIT ?)`

// DeleteHistory deletes up to limit finished background checks and up to limit
// replaced endpoint results that are older than the period. It returns how
// many it deleted, and whether more are left.
func DeleteHistory(ctx context.Context, tx *sql.Tx, now time.Time, days, limit int) (deleted int, more bool, err error) {
	rows, err := tx.QueryContext(ctx, oldJobs, store.Ms(now.AddDate(0, 0, -days)), limit)
	if err != nil {
		return 0, false, err
	}
	defer rows.Close()
	var jobs []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return 0, false, err
		}
		jobs = append(jobs, id)
	}
	if err := rows.Err(); err != nil {
		return 0, false, err
	}
	ids := store.JSONString(jobs)
	if len(jobs) > 0 {
		for _, table := range []string{"discovery_scan_attempts", "discovery_ct_calls", "discovery_ct_polls", "journal", "steps"} {
			if _, err := tx.ExecContext(ctx, `DELETE FROM `+table+` WHERE job_id IN (SELECT value FROM json_each(?))`, ids); err != nil {
				return 0, false, err
			}
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM jobs WHERE id IN (SELECT value FROM json_each(?))`, ids); err != nil {
			return 0, false, err
		}
	}
	res, err := tx.ExecContext(ctx, oldObservations, store.Ms(now.AddDate(0, 0, -max(days, EndpointHistoryDays))), limit)
	if err != nil {
		return 0, false, err
	}
	results, err := res.RowsAffected()
	return len(jobs) + int(results), len(jobs) == limit || int(results) == limit, err
}
