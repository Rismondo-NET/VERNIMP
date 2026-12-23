package agent

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/clock"
)

type replyStep struct {
	action string
	reply  Reply
	age    time.Duration
}

func testLoop(t *testing.T, steps ...replyStep) (*Loop, *clock.Fake) {
	t.Helper()
	c := clock.NewFake(time.Date(2026, 12, 10, 0, 0, 0, 0, time.UTC))
	index := 0
	t.Cleanup(func() {
		if index != len(steps) {
			t.Errorf("used %d of %d exchanges", index, len(steps))
		}
	})
	l := NewLoop(c, func(req Request, _ time.Duration) (Reply, error) {
		t.Helper()
		if index >= len(steps) {
			t.Fatalf("unexpected exchange %q", req.Action)
		}
		step := steps[index]
		index++
		if req.Action != step.action {
			t.Fatalf("exchange %d = %q, want %q", index, req.Action, step.action)
		}
		if step.age > 0 {
			c.Advance(step.age)
		}
		return step.reply, nil
	}, "0.1.6", Reply{Hostname: "labhost", Server: "worker.lab:8444", Mode: "inspect", Expiry: c.Now().Add(60 * 24 * time.Hour)})
	return l, c
}

func TestExpiredPollLeaseDoesNotReachOperations(t *testing.T) {
	t.Parallel()
	l, c := testLoop(t,
		replyStep{"poll", Reply{Status: 200, LeaseSeconds: 12, Mode: "inspect"}, 10 * time.Second},
		replyStep{"finish", Reply{}, 0},
	)
	if _, err := l.cycle(context.Background()); err != nil {
		t.Fatal(err)
	}
	s := l.Status()
	if !s.LastContact.Equal(c.Now()) || s.Condition != "connected" {
		t.Fatalf("status = %+v", s)
	}
}

func TestIdlePollSettlesAChangeThatWaitedForPermission(t *testing.T) {
	t.Parallel()
	l, _ := testLoop(t,
		replyStep{"poll", Reply{Status: 204, Mode: "deliver", Settle: true}, 0},
		replyStep{"settle", Reply{Held: true}, 0},
		replyStep{"poll", Reply{Status: 204, Mode: "deliver"}, 0},
	)
	for range 2 {
		if _, err := l.cycle(context.Background()); err != nil {
			t.Fatal(err)
		}
		if s := l.Status(); l.held && s.Condition != "local_hold" {
			t.Fatalf("status = %+v", s)
		}
	}
}

// Without an answer from the server the mode and the roles are not known.
func TestFailedPollSettlesNothing(t *testing.T) {
	t.Parallel()
	for _, status := range []int{0, 403, 409, 503} {
		l, _ := testLoop(t, replyStep{"poll", Reply{Status: status, Settle: true}, 0})
		if _, err := l.cycle(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
}

func TestReportFailureDoesNotRepeatOperation(t *testing.T) {
	t.Parallel()
	l, _ := testLoop(t,
		replyStep{"poll", Reply{Status: 200, LeaseSeconds: 12}, 0},
		replyStep{"execute", Reply{HasReport: true, Failed: true}, 0},
		replyStep{"report", Reply{Status: 503, RetryAfter: 30}, 0},
		replyStep{"finish", Reply{}, 0},
	)
	if _, err := l.cycle(context.Background()); err != nil {
		t.Fatal(err)
	}
	if s := l.Status(); s.Condition != "operation_refused" {
		t.Fatalf("status = %+v", s)
	}
}

func TestOperationOverrunningLeaseFinishesWithoutReport(t *testing.T) {
	t.Parallel()
	l, _ := testLoop(t,
		replyStep{"poll", Reply{Status: 200, LeaseSeconds: 12}, 0},
		replyStep{"execute", Reply{HasReport: true}, 11 * time.Second},
		replyStep{"finish", Reply{}, 0},
	)
	if _, err := l.cycle(context.Background()); err != nil {
		t.Fatal(err)
	}
}

func TestPollAuthRefusalPreservesLastContact(t *testing.T) {
	t.Parallel()
	l, c := testLoop(t,
		replyStep{"poll", Reply{Status: 204, Mode: "inspect"}, 0},
		replyStep{"poll", Reply{Status: 403}, 40 * time.Second},
	)
	ctx := context.Background()
	start := c.Now()
	if delay, err := l.cycle(ctx); err != nil || delay < 30*time.Second {
		t.Fatalf("idle = %v, %v", delay, err)
	}
	if delay, err := l.cycle(ctx); err != nil || delay < 4*time.Minute-10*time.Second || delay > retryCeiling {
		t.Fatalf("suspended = %v, %v", delay, err)
	}
	if s := l.Status(); !s.LastContact.Equal(start) || s.Condition != "authentication_refused" {
		t.Fatalf("status = %+v", s)
	}
}

func TestBridgeFailureStopsLoop(t *testing.T) {
	t.Parallel()
	c := clock.NewFake(time.Date(2026, 12, 10, 0, 0, 0, 0, time.UTC))
	l := NewLoop(c, func(Request, time.Duration) (Reply, error) {
		return Reply{}, errors.New("bridge stopped")
	}, "0.1.6", Reply{Expiry: c.Now().Add(time.Hour)})
	if err := l.Run(context.Background()); err == nil {
		t.Fatal("dead operation process was retried")
	}
}

func TestStatusJSONUsesOnlyPublicMetadata(t *testing.T) {
	t.Parallel()
	l, _ := testLoop(t, replyStep{"poll", Reply{Status: 204, Mode: "inspect"}, 0})
	if _, err := l.cycle(context.Background()); err != nil {
		t.Fatal(err)
	}
	raw := string(l.Status().JSON())
	for _, field := range []string{`"hostname":"labhost"`, `"server":"worker.lab:8444"`, `"mode":"inspect"`, `"version":"0.1.6"`, `"condition":"connected"`, `"last_contact":"2026-12-10T00:00:00Z"`} {
		if !strings.Contains(raw, field) {
			t.Errorf("missing %s in %s", field, raw)
		}
	}
}
