package engine

import (
	"context"
	"database/sql"
	"errors"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/remote"
)

func TestRunNowReadsAnOpenOutcomeBackFirst(t *testing.T) {
	t.Parallel()
	var log []string
	h := &script{steps: []Step{{Name: "write",
		Do: func(context.Context, Job) error {
			log = append(log, "do")
			return errors.New("connection reset")
		},
		Reconcile: func(context.Context, Job) (bool, error) { log = append(log, "reconcile"); return true, nil },
	}}}
	e, clk := setup(t, h)
	ctx := t.Context()
	j := submit(t, e, "x")
	run(t, e)
	run(t, e) // not due yet
	if len(log) != 1 || !state(t, e, j.ID).NextRun.After(clk.Now()) {
		t.Fatalf("the job does not wait: %v", log)
	}
	refused := errors.New("not yours")
	if _, err := e.RunNow(ctx, j.ID, "admin", func(context.Context, *sql.Tx, Job) error { return refused }); !errors.Is(err, refused) {
		t.Fatal(err)
	}
	run(t, e)
	if len(log) != 1 {
		t.Fatal("a refused request moved the attempt")
	}
	for range 2 { // the second finds it due and records nothing
		if got, err := e.RunNow(ctx, j.ID, "admin", nil); err != nil || got.NextRun.After(clk.Now()) || got.Attempt != j.Attempt {
			t.Fatal(got, err)
		}
	}
	var events int
	if err := e.DB.SQL().QueryRowContext(ctx, `SELECT count(*) FROM audit_log WHERE action='job.brought_forward' AND object_id=?`, j.ID).Scan(&events); err != nil || events != 1 {
		t.Fatal(events, err)
	}
	run(t, e)
	if state(t, e, j.ID).State != JobSucceeded || len(log) != 2 || log[1] != "reconcile" {
		t.Fatalf("log=%v", log)
	}
	if _, err := e.RunNow(ctx, j.ID, "admin", nil); !errors.Is(err, ErrNotWaiting) {
		t.Fatal(err)
	}
}

func TestRunNowCountsAsAnAttempt(t *testing.T) {
	t.Parallel()
	calls := 0
	h := &script{steps: []Step{{Name: "a", Do: func(context.Context, Job) error {
		calls++
		return remote.Errorf(remote.Retryable, "down")
	}}}}
	e, _ := setup(t, h)
	e.Policy.MaxAttempts = 3
	j := submit(t, e, "x")
	run(t, e)
	for range 2 {
		if _, err := e.RunNow(t.Context(), j.ID, "admin", nil); err != nil {
			t.Fatal(err)
		}
		run(t, e)
	}
	if calls != 3 || state(t, e, j.ID).State != JobNeedsAttention {
		t.Fatalf("calls=%d state=%s", calls, state(t, e, j.ID).State)
	}
	if _, err := e.RunNow(t.Context(), j.ID, "admin", nil); !errors.Is(err, ErrNotWaiting) {
		t.Fatal(err)
	}
}

func TestRunNowKeepsARequestedPause(t *testing.T) {
	t.Parallel()
	calls := 0
	step := func(host string) []Step {
		return []Step{{Name: "a", Hosts: func(context.Context, Job) ([]string, error) { return []string{host}, nil },
			Do: func(context.Context, Job) error {
				calls++
				return &remote.Error{Kind: remote.RateLimited, Host: host, RetryAfter: 10 * time.Minute, Msg: "429"}
			}}}
	}
	e, _ := setup(t, &script{steps: step("one.example.test:443")})
	e.Register("other", &script{steps: step("one.example.test:443")})
	first := submit(t, e, "x")
	run(t, e)
	second, _, err := e.Submit(t.Context(), JobSpec{Kind: "other", IdempotencyKey: "y"})
	if err != nil {
		t.Fatal(err)
	}
	run(t, e) // held by the pause of the same host
	for _, id := range []string{first.ID, second.ID} {
		var paused *HostPausedError
		if _, err := e.RunNow(t.Context(), id, "admin", nil); !errors.As(err, &paused) || paused.Host != "one.example.test:443" || paused.Until.IsZero() {
			t.Fatalf("%s: %v", id, err)
		}
	}
	run(t, e)
	if calls != 1 {
		t.Fatalf("calls=%d", calls)
	}
}
