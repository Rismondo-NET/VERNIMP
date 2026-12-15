package engine

import (
	"context"
	"database/sql"
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/remote"
)

// freshScript asks the retry to redo every named step, the way the ACME issuer
// does when an order failed before finalize (a new order is wanted).
type freshScript struct {
	*script
	fresh []string
}

func (s freshScript) Retrying(context.Context, *sql.Tx, Job) ([]string, error) { return s.fresh, nil }

// A terminal failure of a later step is known. The handler
// names the earlier, succeeded step as one to run again.
func TestRetryRedoesStepsTheHandlerNames(t *testing.T) {
	t.Parallel()
	for _, fresh := range [][]string{{"order"}, {"order", "validate"}} {
		t.Run(strings.Join(fresh, "+"), func(t *testing.T) {
			testRetryAfterKnownFailure(t, fresh)
		})
	}
}

func testRetryAfterKnownFailure(t *testing.T, fresh []string) {
	t.Helper()
	ctx := t.Context()
	orders, validations := 0, 0
	h := freshScript{script: &script{steps: []Step{
		{Name: "order", Do: func(context.Context, Job) error { orders++; return nil }},
		{Name: "validate", Do: func(context.Context, Job) error {
			validations++
			if validations == 1 {
				return remote.Errorf(remote.Terminal, "the CA marked the order invalid")
			}
			return nil
		}},
	}}, fresh: fresh}
	e, _ := setup(t, h)
	j := submit(t, e, "fresh")
	run(t, e)
	if got := state(t, e, j.ID); got.State != JobFailed {
		t.Fatalf("first run: %s", got.State)
	}
	if _, err := e.Retry(ctx, j.ID, "admin"); err != nil {
		t.Fatal(err)
	}
	run(t, e)
	if got := state(t, e, j.ID); orders != 2 || validations != 2 || got.State != JobSucceeded {
		t.Fatalf("want two orders and validations and successful retry, got orders=%d validations=%d job=%s", orders, validations, got.State)
	}
}

func TestRetryKeepsEarlierSuccessOnlyBeforeUnknownStepsLeftInPlace(t *testing.T) {
	t.Parallel()
	for _, redo := range []bool{false, true} {
		name, fresh := "preserve", []string{"verify"}
		wantChecks, wantReads := 1, 1
		if redo {
			name, fresh = "reset", append(fresh, "bind")
			wantChecks, wantReads = 2, 0
		}
		t.Run(name, func(t *testing.T) {
			checks, writes, reads := 0, 0, 0
			h := freshScript{script: &script{steps: []Step{
				{Name: "verify", Do: func(context.Context, Job) error { checks++; return nil }},
				{Name: "bind", Do: func(context.Context, Job) error {
					writes++
					if writes == 1 {
						return remote.Errorf(remote.Unknown, "write answer lost")
					}
					return nil
				}, Reconcile: func(context.Context, Job) (bool, error) { reads++; return true, nil }},
			}}, fresh: fresh}
			e, _ := setup(t, h)
			e.Policy.MaxAttempts = 1
			j := submit(t, e, "retry-unknown")
			run(t, e)
			if got := state(t, e, j.ID); got.State != JobNeedsAttention {
				t.Fatalf("want parked unknown bind, got %s", got.State)
			}
			if _, err := e.Retry(t.Context(), j.ID, "admin"); err != nil {
				t.Fatal(err)
			}
			run(t, e)
			if got := state(t, e, j.ID); got.State != JobSucceeded || checks != wantChecks || reads != wantReads || writes != 2-wantReads {
				t.Fatalf("job=%s checks=%d reads=%d writes=%d", got.State, checks, reads, writes)
			}
		})
	}
}

func TestRetryVerificationFailureLeavesUnreconciledControlBindParked(t *testing.T) {
	t.Parallel()
	verifications, binds, reads := 0, 0, 0
	h := freshScript{script: &script{steps: []Step{
		{Name: "verify", Do: func(context.Context, Job) error {
			verifications++
			if verifications > 1 {
				return remote.Errorf(remote.Terminal, "verification refused")
			}
			return nil
		}},
		{Name: "bind_control", Do: func(context.Context, Job) error {
			binds++
			return remote.Errorf(remote.Unknown, "write answer lost")
		}, Reconcile: func(context.Context, Job) (bool, error) {
			reads++
			return false, ErrReconciledIncomplete
		}, ReadBackAllowed: func(context.Context, Job, bool) (bool, error) { return true, nil }},
	}}, fresh: []string{"verify"}}
	e, clk := setup(t, h)
	e.Policy.MaxAttempts = 1
	j := submit(t, e, "verification-first")
	run(t, e)
	clk.Advance(time.Hour)
	run(t, e)
	if got := state(t, e, j.ID); got.State != JobNeedsAttention {
		t.Fatalf("want a known incomplete bind, got %s", got.State)
	}
	if _, err := e.Retry(t.Context(), j.ID, "admin"); err != nil {
		t.Fatal(err)
	}
	run(t, e)
	steps, err := e.Steps(t.Context(), j.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got := state(t, e, j.ID); got.State != JobNeedsAttention || steps[1].State != StepUnknown ||
		verifications != 2 || binds != 1 || reads != 1 {
		t.Fatalf("job=%s control bind=%s verify=%d bind=%d reads=%d", got.State, steps[1].State, verifications, binds, reads)
	}
}
