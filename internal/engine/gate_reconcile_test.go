package engine

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/remote"
)

func TestTerminalGateAllowsReadBackOfUnknownWrite(t *testing.T) {
	t.Parallel()
	refusal := remote.Errorf(remote.Terminal, "the deployed version expired")
	for _, point := range []CrashPoint{BeforeOutcome, ""} {
		t.Run(string(point)+"-recover", func(t *testing.T) {
			ctx := t.Context()
			writes, reads := 0, 0
			h := &script{steps: []Step{{
				Name: "write",
				Do: func(context.Context, Job) error {
					writes++
					if point == "" {
						return remote.Errorf(remote.Unknown, "write answer lost")
					}
					return nil
				},
				Reconcile: func(context.Context, Job) (bool, error) {
					reads++
					return writes == 1, nil
				},
			}}}
			e, clk := setup(t, h)
			j := submit(t, e, "recover")
			e.Crash = func(_, _ string, at CrashPoint) bool { return at == point }
			err := e.RunDue(ctx)
			if point == "" && err != nil || point != "" && !errors.Is(err, ErrCrashed) {
				t.Fatalf("first pass: %v", err)
			}
			e.Crash = nil
			h.gate = refusal
			clk.Advance(time.Hour)
			run(t, e)
			steps, err := e.Steps(ctx, j.ID)
			if err != nil {
				t.Fatal(err)
			}
			if got := state(t, e, j.ID); got.State != JobNeedsAttention || steps[0].State != StepDone || reads != 1 || writes != 1 {
				t.Fatalf("job=%s step=%s, writes=%d reads=%d; want one write and a successful read-back", got.State, steps[0].State, writes, reads)
			}
		})
	}
}

func TestRefusedGateParksUnresolvedWrite(t *testing.T) {
	t.Parallel()
	refusals := map[string]error{
		"terminal":            cause.With(remote.Errorf(remote.Terminal, "version expired"), cause.VersionExpired, nil),
		"conflict":            remote.Errorf(remote.Conflict, "the binding changed"),
		"unauthorized":        remote.Errorf(remote.Unauthorized, "credential refused"),
		"rejected credential": cause.With(remote.Errorf(remote.Terminal, "credential refused"), cause.CredentialRejected, nil),
		"rejected EAB":        cause.With(remote.Errorf(remote.Terminal, "EAB refused"), cause.CAEABRejected, nil),
		"retryable":           remote.Errorf(remote.Retryable, "profile could not be read"),
		"rate limited":        remote.Errorf(remote.RateLimited, "host paused"),
		"unknown":             remote.Errorf(remote.Unknown, "gate unavailable"),
		"unclassified":        errors.New("profile lookup failed"),
		"parked":              &Parked{Code: cause.ApprovalMissing, Reason: "approval required"},
		"wait":                &Wait{After: time.Minute, Reason: "consumer paused", Free: true},
	}
	for name, refusal := range refusals {
		t.Run(name, func(t *testing.T) {
			for _, readBack := range []string{"missing", "incomplete", "refused"} {
				t.Run(readBack, func(t *testing.T) {
					ctx := t.Context()
					writes, reads := 0, 0
					step := Step{Name: "write", Do: func(context.Context, Job) error {
						writes++
						return remote.Errorf(remote.Unknown, "write answer lost")
					}}
					if readBack != "missing" {
						step.Reconcile = func(context.Context, Job) (bool, error) {
							reads++
							if readBack == "refused" {
								return false, remote.Errorf(remote.Unauthorized, "read refused")
							}
							return false, nil
						}
					}
					h := &script{steps: []Step{step}}
					e, clk := setup(t, h)
					j := submit(t, e, "park")
					run(t, e)
					h.gate = refusal
					clk.Advance(time.Hour)
					run(t, e)

					job := state(t, e, j.ID)
					steps, err := e.Steps(ctx, j.ID)
					if err != nil {
						t.Fatal(err)
					}
					wantReads, wantState := 1, JobNeedsAttention
					switch name {
					case "wait", "retryable", "rate limited", "unknown", "unclassified":
						wantReads, wantState = 0, JobQueued
					case "unauthorized", "rejected credential", "rejected EAB":
						wantReads = 0
					}
					if readBack == "missing" {
						wantReads = 0
					}
					wantRejected := 0
					if wantReads == 1 && readBack == "refused" {
						wantRejected = 1
					}
					if job.State != wantState || steps[0].State != StepUnknown ||
						writes != 1 || reads != wantReads || h.rejected != wantRejected {
						t.Fatalf("job=%s step=%s/%s writes=%d reads=%d rejected=%d", job.State, steps[0].State, steps[0].Outcome, writes, reads, h.rejected)
					}
					if wantState == JobNeedsAttention && (job.CauseCode != cause.Of(refusal).Code || !strings.Contains(job.LastError, refusal.Error())) {
						t.Fatalf("gate cause was lost: %s (%s)", job.CauseCode, job.LastError)
					}
				})
			}
		})
	}
}

func TestTerminalReadFailurePreservesUnknownWrite(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	h := &script{steps: []Step{{
		Name: "write",
		Do:   func(context.Context, Job) error { return remote.Errorf(remote.Unknown, "write answer lost") },
		Reconcile: func(context.Context, Job) (bool, error) {
			return false, remote.Errorf(remote.Unauthorized, "read credential rejected")
		},
	}}}
	e, clk := setup(t, h)
	j := submit(t, e, "read-refused")
	run(t, e)
	clk.Advance(time.Hour)
	run(t, e)
	steps, err := e.Steps(ctx, j.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got := state(t, e, j.ID); got.State != JobNeedsAttention || steps[0].State != StepUnknown || h.rejected != 1 {
		t.Fatalf("job=%s step=%s rejected=%d; want unknown write and the rejected read credential recorded", got.State, steps[0].State, h.rejected)
	}
}

// A rate-limit pause also holds read-only reconciliation. If the recovery
// cannot run while Gate refuses, its cause is kept for the operator.
func TestRecoveryRespectsHostPause(t *testing.T) {
	t.Parallel()
	for _, blocked := range []bool{false, true} {
		name := "gate allows"
		if blocked {
			name = "gate refuses"
		}
		t.Run(name, func(t *testing.T) {
			ctx := t.Context()
			reads := 0
			const host = "device.test:443"
			h := &script{steps: []Step{{
				Name:  "write",
				Hosts: func(context.Context, Job) ([]string, error) { return []string{host}, nil },
				Do:    func(context.Context, Job) error { return remote.Errorf(remote.Unknown, "write answer lost") },
				Reconcile: func(context.Context, Job) (bool, error) {
					reads++
					return true, nil
				},
			}}}
			e, clk := setup(t, h)
			j := submit(t, e, "paused-host")
			run(t, e)
			clk.Advance(time.Minute)
			until := clk.Now().Add(time.Minute).Truncate(time.Millisecond)
			if err := e.PauseHost(ctx, host, until, "429"); err != nil {
				t.Fatal(err)
			}
			want := JobQueued
			if blocked {
				h.gate = &Parked{Code: cause.ApprovalMissing, Reason: "approval required"}
				want = JobNeedsAttention
			}
			run(t, e)
			job := state(t, e, j.ID)
			steps, err := e.Steps(ctx, j.ID)
			if err != nil {
				t.Fatal(err)
			}
			if job.State != want || steps[0].State != StepUnknown || reads != 0 {
				t.Fatalf("job=%s step=%s reads=%d; want %s and no call to the paused host", job.State, steps[0].State, reads, want)
			}
			if blocked && job.CauseCode != cause.ApprovalMissing || !blocked && !job.NextRun.Equal(until) {
				t.Fatalf("unexpected pause result: cause=%s next run=%s", job.CauseCode, job.NextRun)
			}
		})
	}
}

func TestTerminalFailureParksJobWithLaterUnknownStep(t *testing.T) {
	t.Parallel()
	for _, journalState := range []string{StepIntended, StepUnknown} {
		t.Run(journalState, func(t *testing.T) {
			h := &script{
				gate:  remote.Errorf(remote.Terminal, "credential refused"),
				steps: []Step{{Name: "check"}, {Name: "write"}},
			}
			e, _ := setup(t, h)
			j := submit(t, e, "earlier-gate")
			if _, err := e.DB.SQL().ExecContext(t.Context(), `INSERT INTO steps(job_id,seq,name,state,idempotency_key)
				VALUES (?,1,'write',?,'initial-write')`, j.ID, journalState); err != nil {
				t.Fatal(err)
			}
			run(t, e)
			if got := state(t, e, j.ID); got.State != JobNeedsAttention || len(h.finished) != 1 || h.finished[0] != JobNeedsAttention {
				t.Fatalf("job=%s finished=%v; the previous write is still %s", got.State, h.finished, journalState)
			}
		})
	}
}

func TestRefusedGateKeepsParkedReadBackEvidence(t *testing.T) {
	t.Parallel()
	h := &script{steps: []Step{{
		Name: "write",
		Do:   func(context.Context, Job) error { return remote.Errorf(remote.Unknown, "write answer lost") },
		Reconcile: func(context.Context, Job) (bool, error) {
			return false, &Parked{Code: cause.WorkerBindSideEffect, Reason: "the host reported an incomplete check",
				Evidence: map[string]any{"hostReason": "binding_iis_not_applied"}}
		},
	}}}
	e, clk := setup(t, h)
	j := submit(t, e, "read-back-evidence")
	run(t, e)
	h.gate = &Parked{Code: cause.ApprovalMissing, Reason: "approval required"}
	clk.Advance(time.Hour)
	run(t, e)
	got := state(t, e, j.ID)
	ev, _ := got.CauseEvidence["readBackEvidence"].(map[string]any)
	if got.State != JobNeedsAttention || got.CauseCode != cause.ApprovalMissing ||
		got.CauseEvidence["readBackCode"] != cause.WorkerBindSideEffect || ev["hostReason"] != "binding_iis_not_applied" {
		t.Fatalf("gate and read-back result: state=%s code=%s evidence=%v", got.State, got.CauseCode, got.CauseEvidence)
	}
}

func TestRefusedGateKeepsItsCauseWhenHostsCannotBeLoaded(t *testing.T) {
	t.Parallel()
	lookupFails := false
	h := &script{steps: []Step{{
		Name: "write",
		Do:   func(context.Context, Job) error { return remote.Errorf(remote.Unknown, "write answer lost") },
		Hosts: func(context.Context, Job) ([]string, error) {
			if lookupFails {
				return nil, remote.Errorf(remote.Retryable, "cannot load the host profile")
			}
			return []string{"device.test:443"}, nil
		},
		Reconcile: func(context.Context, Job) (bool, error) {
			t.Error("read-back ran without the host's rate-limit information")
			return false, nil
		},
	}}}
	e, clk := setup(t, h)
	j := submit(t, e, "host-lookup")
	run(t, e)
	lookupFails = true
	h.gate = &Parked{Code: cause.ApprovalMissing, Reason: "approval required"}
	clk.Advance(time.Hour)
	run(t, e)
	got := state(t, e, j.ID)
	if got.State != JobNeedsAttention || got.CauseCode != cause.ApprovalMissing {
		t.Fatalf("job=%s cause=%s, want the gate's cause", got.State, got.CauseCode)
	}
}

func TestRefusedGateRecordsReadFailureAndHostRateLimit(t *testing.T) {
	t.Parallel()
	for _, kind := range []remote.Kind{remote.Unknown, remote.Retryable, remote.RateLimited} {
		t.Run(kind.String(), func(t *testing.T) {
			const host = "device.test:443"
			read := &remote.Error{Kind: kind, Host: host, Msg: "read failed"}
			if kind == remote.RateLimited {
				read.RetryAfter = time.Hour
			}
			h := &script{steps: []Step{{
				Name:      "write",
				Do:        func(context.Context, Job) error { return remote.Errorf(remote.Unknown, "write answer lost") },
				Reconcile: func(context.Context, Job) (bool, error) { return false, read },
			}}}
			e, clk := setup(t, h)
			j := submit(t, e, "read-failure")
			run(t, e)
			h.gate = &Parked{Code: cause.ApprovalMissing, Reason: "approval required"}
			clk.Advance(time.Hour)
			run(t, e)
			got := state(t, e, j.ID)
			evidence, _ := got.CauseEvidence["readBackEvidence"].(map[string]any)
			if got.State != JobNeedsAttention || got.CauseCode != cause.ApprovalMissing ||
				got.CauseEvidence["readBackCode"] != cause.Of(read).Code || evidence["endpoint"] != host {
				t.Errorf("gate and read evidence: state=%s code=%s evidence=%v", got.State, got.CauseCode, got.CauseEvidence)
			}
			until, err := e.PausedUntil(t.Context(), host)
			if err != nil {
				t.Fatal(err)
			}
			if kind == remote.RateLimited && !until.Equal(clk.Now().Add(time.Hour).Truncate(time.Millisecond)) || kind != remote.RateLimited && !until.IsZero() {
				t.Errorf("host pause: %v", until)
			}
		})
	}
}

func TestFinalReadBackDoesNotRunAnotherWrite(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name      string
		done      bool
		err       error
		wantState string
		wantStep  string
	}{
		{"new selection", true, nil, JobSucceeded, StepDone},
		{"previous selection", false, ErrReconciledIncomplete, JobNeedsAttention, StepWaiting},
		{"ambiguous selection", false, nil, JobNeedsAttention, StepUnknown},
	} {
		t.Run(tc.name, func(t *testing.T) {
			writes, reads, verifications := 0, 0, 0
			h := &script{steps: []Step{{
				Name: "write",
				Do: func(context.Context, Job) error {
					writes++
					return remote.Errorf(remote.Unknown, "write answer lost")
				},
				Reconcile: func(context.Context, Job) (bool, error) {
					reads++
					return tc.done, tc.err
				},
				ReadBackAllowed: func(context.Context, Job, bool) (bool, error) { return true, nil },
			}, {
				Name: "verify",
				Do: func(context.Context, Job) error {
					verifications++
					return nil
				},
			}}}
			e, clk := setup(t, h)
			e.Policy.MaxAttempts = 1
			j := submit(t, e, "last-read")
			run(t, e)
			if got := state(t, e, j.ID); got.State != JobQueued || reads != 0 || got.CauseCode != cause.DeviceUnreachable {
				t.Fatalf("want a queued read-back, got state=%s cause=%s reads=%d", got.State, got.CauseCode, reads)
			}
			clk.Advance(time.Hour)
			run(t, e)
			steps, err := e.Steps(t.Context(), j.ID)
			if err != nil {
				t.Fatal(err)
			}
			wantVerifications := 0
			if tc.done {
				wantVerifications = 1
			}
			if got := state(t, e, j.ID); got.State != tc.wantState || steps[0].State != tc.wantStep ||
				writes != 1 || reads != 1 || verifications != wantVerifications {
				t.Fatalf("job=%s step=%s writes=%d reads=%d verifications=%d", got.State, steps[0].State, writes, reads, verifications)
			}
		})
	}
}

func TestPendingReadBackIsNotReportedAsAFailure(t *testing.T) {
	t.Parallel()
	gate := &Parked{Code: cause.ApprovalMissing, Reason: "approval required"}
	if got := withReadBackEvidence(gate, &Wait{Free: true, Reason: "waiting for the host"}); got != gate {
		t.Fatalf("the pending read added failure evidence to %v", cause.Of(got))
	}
}
