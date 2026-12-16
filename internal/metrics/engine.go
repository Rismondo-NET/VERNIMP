package metrics

import (
	"bytes"
	"context"
	"database/sql"
	"fmt"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// The runnable index bounds this read to active jobs. A retry or an external
// wait only starts contributing queue delay once its next run is due. Running
// is the durable state, which also includes unfinished work after a restart.
func writeEngineLoad(ctx context.Context, q store.Querier, out *bytes.Buffer, now time.Time) error {
	var due, scheduled, running int64
	var normal, high sql.NullInt64
	err := q.QueryRowContext(ctx, `
  SELECT count(*) FILTER (WHERE state='queued' AND next_run_ms<=?1),
         count(*) FILTER (WHERE state='queued' AND next_run_ms>?1),
         count(*) FILTER (WHERE state='running'),
         min(next_run_ms) FILTER (WHERE state='queued' AND next_run_ms<=?1 AND priority<=0),
         min(next_run_ms) FILTER (WHERE state='queued' AND next_run_ms<=?1 AND priority>0)
  FROM jobs WHERE state IN ('queued','running')`, store.Ms(now)).Scan(&due, &scheduled, &running, &normal, &high)
	if err != nil {
		return err
	}
	fmt.Fprintln(out, "# TYPE vernimp_engine_jobs gauge")
	fmt.Fprintf(out, "vernimp_engine_jobs{state=\"due\"} %d\n", due)
	fmt.Fprintf(out, "vernimp_engine_jobs{state=\"scheduled\"} %d\n", scheduled)
	fmt.Fprintf(out, "vernimp_engine_jobs{state=\"running\"} %d\n", running)
	fmt.Fprintln(out, "# TYPE vernimp_engine_oldest_queue_wait_seconds gauge")
	for _, sample := range []struct {
		priority string
		oldest   sql.NullInt64
	}{{"normal", normal}, {"high", high}} {
		var seconds float64
		if sample.oldest.Valid {
			seconds = now.Sub(store.T(sample.oldest.Int64)).Seconds()
		}
		fmt.Fprintf(out, "vernimp_engine_oldest_queue_wait_seconds{priority=%s} %g\n", label(sample.priority), seconds)
	}
	return nil
}
