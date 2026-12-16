package metrics

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

func TestEngineLoadAndDueWait(t *testing.T) {
	s := operationalMetricsService(t)
	ctx, now := t.Context(), s.Clock.Now()
	check := func(samples ...string) {
		t.Helper()
		data, err := s.collect(ctx)
		if err != nil {
			t.Fatal(err)
		}
		for _, want := range samples {
			if !strings.Contains(string(data), "\nvernimp_engine_"+want+"\n") {
				t.Errorf("missing engine gauge %s", want)
			}
		}
		if bytes.Contains(data, []byte("private-")) {
			t.Error("engine metrics exposed job details")
		}
	}
	check(`jobs{state="due"} 0`, `jobs{state="scheduled"} 0`, `jobs{state="running"} 0`, `oldest_queue_wait_seconds{priority="normal"} 0`, `oldest_queue_wait_seconds{priority="high"} 0`)
	for i, j := range []struct {
		state            string
		priority, offset int
	}{
		{"queued", 0, -1250}, {"queued", 0, 0}, {"queued", 1, -8000}, {"queued", 2, -5000}, {"queued", 1, 5000}, {"running", 1, -90000}, {"failed", 1, -96000},
	} {
		_, err := s.DB.SQL().ExecContext(ctx, `INSERT INTO jobs(id,kind,idempotency_key,subject_type,subject_id,state,priority,next_run_ms,created_ms,updated_ms)
   VALUES ('private-'||?1,'private-kind','private-'||?1,'private-type','private-id',?2,?3,?4,1,1)`, i, j.state, j.priority, store.Ms(now)+int64(j.offset))
		if err != nil {
			t.Fatal(err)
		}
	}
	check(`jobs{state="due"} 4`, `jobs{state="scheduled"} 1`, `jobs{state="running"} 1`, `oldest_queue_wait_seconds{priority="normal"} 1.25`, `oldest_queue_wait_seconds{priority="high"} 8`)
	s.Clock.(*clock.Fake).Advance(5 * time.Second)
	check(`jobs{state="due"} 5`, `jobs{state="scheduled"} 0`, `oldest_queue_wait_seconds{priority="high"} 13`)
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	var out bytes.Buffer
	if err := writeEngineLoad(cancelled, s.DB.SQL(), &out, now); !errors.Is(err, context.Canceled) || out.Len() != 0 {
		t.Fatalf("cancelled collection: %v, %d bytes", err, out.Len())
	}
}
