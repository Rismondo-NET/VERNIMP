package engine

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/remote"
)

type recoveryScript struct{ *script }

func (recoveryScript) SlowRecovery(Job) bool { return true }

func TestRecoverySlowsWithinBudgetAndParksOnce(t *testing.T) {
	t.Parallel()
	const host = "service.example.test:443"
	calls := 0
	evidence := map[string]any{"endpoint": host}
	h := recoveryScript{&script{steps: []Step{{Name: "read", Do: func(context.Context, Job) error {
		calls++
		return cause.With(remote.FromStatus(503, "", time.Time{}, host, "busy", false), cause.DeviceUnreachable, evidence)
	}}}}}
	e, clk := setup(t, h)
	j := submit(t, e, "one")
	left := (5 + 10 + 20 + 160 + 320 + 640 + 810) * time.Second // until the last attempt
	for i, seconds := range []int{5, 10, 20, 160, 320, 640, 810, 0} {
		run(t, e)
		got := state(t, e, j.ID)
		info, _ := got.CauseEvidence["stepRetry"].(map[string]any)
		want := "quick"
		if seconds == 0 {
			want = "exhausted"
		} else if i >= 3 {
			want = "slow"
		}
		if calls != i+1 || got.CauseCode != cause.DeviceUnreachable || got.CauseEvidence["endpoint"] != host ||
			info["phase"] != want || info["attempts"] != float64(i+1) || info["limit"] != float64(8) {
			t.Fatalf("call %d, want %s, got %+v", calls, want, got)
		}
		if seconds == 0 {
			if got.State != JobNeedsAttention {
				t.Fatal(got.State)
			}
			break
		}
		remaining := got.NextRun.Sub(clk.Now().Truncate(time.Millisecond))
		if until := clk.Now().Add(left).UTC().Format(time.RFC3339); info["until"] != until {
			t.Fatalf("attempt %d gives up at %v, want %s", calls, info["until"], until)
		}
		left -= remaining
		if got.State != JobQueued || remaining != time.Duration(seconds)*time.Second {
			t.Fatalf("attempt %d: %s waits %s", calls, got.State, remaining)
		}
		if i == 3 {
			// A new engine must keep the persisted deadline and budget.
			e = New(e.DB, clk, e.Audit, e.Log)
			e.Concurrency = 1
			e.Random = func() float64 { return .5 }
			e.Register("k", h)
		}
		clk.Advance(remaining - time.Millisecond)
		run(t, e)
		if calls != i+1 {
			t.Fatal("retried early")
		}
		clk.Advance(time.Millisecond)
	}
	clk.Advance(24 * time.Hour)
	run(t, e)
	if calls != 8 || len(h.finished) != 1 || h.finished[0] != JobNeedsAttention || len(evidence) != 1 {
		t.Fatalf("calls=%d finished=%v original evidence=%v", calls, h.finished, evidence)
	}
}

func TestRecoveryResumesParkingWithoutAnotherCall(t *testing.T) {
	t.Parallel()
	calls := 0
	h := recoveryScript{&script{steps: []Step{{Name: "read", Do: func(context.Context, Job) error {
		calls++
		return &remote.Error{Kind: remote.Retryable, Host: "service.example.test:443", Msg: "busy"}
	}}}}}
	e, _ := setup(t, h)
	e.Policy.MaxAttempts = 1
	j := submit(t, e, "one")
	// Interrupt finish just after the journal and its cause have committed.
	if _, err := e.DB.SQL().ExecContext(t.Context(), `CREATE TRIGGER interrupt_finish BEFORE UPDATE OF cause_code ON jobs
		WHEN OLD.cause_code='device_unreachable' AND NEW.cause_code=OLD.cause_code
		BEGIN SELECT RAISE(FAIL,'interrupted'); END`); err != nil {
		t.Fatal(err)
	}
	if err := e.RunDue(t.Context()); err == nil || state(t, e, j.ID).State != JobRunning || len(h.finished) != 0 {
		t.Fatalf("expected interruption before finish: %v", err)
	}
	if _, err := e.DB.SQL().ExecContext(t.Context(), "DROP TRIGGER interrupt_finish"); err != nil {
		t.Fatal(err)
	}
	// Interrupt recovery itself after claiming the running job but before
	// reading the exhausted step. The durable cause must survive both stops.
	if _, err := e.DB.SQL().ExecContext(t.Context(), `CREATE TRIGGER interrupt_step BEFORE INSERT ON steps
		BEGIN SELECT RAISE(FAIL,'interrupted step lookup'); END`); err != nil {
		t.Fatal(err)
	}
	if err := e.RunDue(t.Context()); err == nil || state(t, e, j.ID).State != JobRunning || len(h.finished) != 0 {
		t.Fatalf("expected interruption after reclaim: %v", err)
	}
	if _, err := e.DB.SQL().ExecContext(t.Context(), "DROP TRIGGER interrupt_step"); err != nil {
		t.Fatal(err)
	}
	run(t, e)
	got := state(t, e, j.ID)
	info, _ := got.CauseEvidence["stepRetry"].(map[string]any)
	if got.State != JobNeedsAttention || got.CauseCode != cause.DeviceUnreachable || calls != 1 ||
		info["phase"] != "exhausted" || info["limit"] != float64(1) || info["attempts"] != float64(1) || len(h.finished) != 1 {
		t.Fatalf("replayed exhausted step: %d calls, %+v", calls, got)
	}
	if _, err := e.Retry(t.Context(), j.ID, "operator"); err != nil {
		t.Fatal(err)
	}
	run(t, e)
	if calls != 2 || state(t, e, j.ID).State != JobNeedsAttention {
		t.Fatal("explicit retry did not get exactly one fresh attempt")
	}
}

func TestRecoveryJitterStaysBelowCap(t *testing.T) {
	t.Parallel()
	p := Policy{BaseDelay: time.Second, MaxDelay: time.Minute, Jitter: .2}
	for _, n := range []int{1, 4, 5, 100} {
		low, mid, high := p.recoveryDelay(n, 0), p.recoveryDelay(n, .5), p.recoveryDelay(n, 1)
		if low <= 0 || low >= mid || mid >= high || high > p.MaxDelay {
			t.Errorf("failure %d: %s %s %s", n, low, mid, high)
		}
	}
}

func TestRecoveryRechecksGateAndHonorsHostDelay(t *testing.T) {
	t.Parallel()
	const host = "service.example.test:443"
	for _, end := range []string{"resume", "approval", "cancel", "unknown", "unauthorized", "terminal", "conflict"} {
		t.Run(end, func(t *testing.T) {
			calls, reads := 0, 0
			h := recoveryScript{&script{steps: []Step{{Name: "send",
				Do: func(context.Context, Job) error {
					calls++
					if calls <= 4 {
						return &remote.Error{Kind: remote.RateLimited, Host: host, RetryAfter: time.Hour}
					}
					switch end {
					case "unknown":
						return remote.FromStatus(503, "", time.Time{}, host, "lost", true)
					case "unauthorized":
						return remote.FromStatus(403, "", time.Time{}, host, "refused", true)
					case "terminal":
						return remote.Errorf(remote.Terminal, "terminal")
					case "conflict":
						return remote.Errorf(remote.Conflict, "conflict")
					}
					return nil
				},
				Reconcile: func(context.Context, Job) (bool, error) {
					reads++
					if reads == 1 {
						return false, &remote.Error{Kind: remote.Retryable, Host: host}
					}
					return true, nil
				},
			}}}}
			e, clk := setup(t, h)
			j := submit(t, e, "one")
			for range 4 {
				run(t, e)
				until, err := e.PausedUntil(t.Context(), host)
				if got := state(t, e, j.ID); err != nil || !got.NextRun.Equal(until) || until.Sub(clk.Now().Truncate(time.Millisecond)) != time.Hour {
					t.Fatalf("host pause %v job %+v err %v", until, got, err)
				}
				clk.Advance(time.Hour)
			}
			h.gate = &Wait{After: time.Minute, Free: true, Reason: "paused"}
			run(t, e)
			if got := state(t, e, j.ID); got.State != JobQueued || got.CauseEvidence["stepRetry"] != nil || calls != 4 {
				t.Fatalf("pause: %+v calls %d", got, calls)
			}
			h.gate = nil
			clk.Advance(time.Minute)
			want, count := JobSucceeded, 5
			switch end {
			case "approval":
				h.gate = &Parked{Code: cause.ApprovalMissing, Reason: "approval required"}
				want, count = JobNeedsAttention, 4
			case "cancel":
				if err := e.Cancel(t.Context(), j.ID, "admin", "stop"); err != nil {
					t.Fatal(err)
				}
				want, count = JobCancelled, 4
			case "unauthorized":
				want = JobNeedsAttention
			case "terminal", "conflict":
				want = JobFailed
			}
			run(t, e)
			if end == "unknown" {
				for _, delay := range []time.Duration{80 * time.Second, 160 * time.Second} {
					got := state(t, e, j.ID)
					if got.NextRun.Sub(clk.Now().Truncate(time.Millisecond)) != delay || got.CauseEvidence["stepRetry"] != nil {
						t.Fatalf("changed recovery for unknown write: %+v", got)
					}
					clk.Advance(delay)
					run(t, e)
				}
				if reads != 2 {
					t.Fatalf("read-back calls: %d", reads)
				}
			}
			clk.Advance(time.Hour)
			run(t, e)
			if got := state(t, e, j.ID); got.State != want || calls != count || got.CauseEvidence["stepRetry"] != nil {
				t.Fatalf("calls=%d job=%+v", calls, got)
			}
		})
	}
}

func TestRecoveryNeedsKnownRemoteFailure(t *testing.T) {
	t.Parallel()
	for _, failure := range []error{remote.Errorf(remote.Retryable, "local error"), errors.New("unknown")} {
		h := recoveryScript{&script{steps: []Step{{Name: "read", Do: func(context.Context, Job) error { return failure }}}}}
		e, clk := setup(t, h)
		j := submit(t, e, "one")
		for i := 1; i <= 4; i++ {
			run(t, e)
			got := state(t, e, j.ID)
			if got.CauseEvidence["stepRetry"] != nil || got.NextRun.Sub(clk.Now().Truncate(time.Millisecond)) != e.Policy.Backoff(i, .5) {
				t.Fatalf("unexpected recovery for %v: %+v", failure, got)
			}
			clk.Advance(time.Hour)
		}
	}
}
