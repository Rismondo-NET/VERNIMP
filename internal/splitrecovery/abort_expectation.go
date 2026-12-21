package splitrecovery

import (
	"context"
	"errors"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

const (
	abortExpectationFile    = "migration.abort-expected"
	abortExpectationPending = ".migration.abort-expected.pending"
	abortExpectationFormat  = "offline-split-abort-expectation-v1"
	abortExpectationPurpose = "offline combined to split coordinator abort expectation v1"
)

var errAbortExpectation = errors.New("the offline abort expectation could not be confirmed; inspect the original coordinator record")

// WriteAbortExpectation records only the intended aborted/4 outcome before the
// terminal original commit. Under the offline locks the caller must establish
// FlipReserved independently, verify AbortPreparation, then check the actual
// writer's register and migration.aborted event at X. Never retry on error.
func WriteAbortExpectation(ctx context.Context, dir string, installation *vault.Vault, w FlipWitness, head audit.Head, changedMS int64) error {
	return abortExpectation(ctx, dir, installation, w, head, changedMS, true)
}

// CheckAbortExpectation checks the same coordinator slot and its reservation
// against caller-supplied facts. A match is not proof of commit, monotonic
// progress, absence of later effects, or permission to start or repeat work.
func CheckAbortExpectation(ctx context.Context, dir string, installation *vault.Vault, w FlipWitness, head audit.Head, changedMS int64) error {
	return abortExpectation(ctx, dir, installation, w, head, changedMS, false)
}

func abortExpectation(ctx context.Context, dir string, installation *vault.Vault, w FlipWitness, head audit.Head, changedMS int64, publish bool) error {
	if ctx == nil {
		return errAbortExpectation
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	// X and F are alternative successors of B. Safe abort can outlive the
	// preview window, but cannot predate the original precommit witness.
	p := w.Ref.Prepared
	if !validHead(head) || head.Seq-1 != p.CombinedHead.Seq || changedMS < w.FlipMS ||
		head.Hash == w.FlipHead.Hash || head.Hash == p.CombinedHead.Hash || head.Hash == p.PlatformHead.Hash ||
		head.Hash == p.Intent.ChainHead.Hash || head.Hash == w.Ref.Plan.H0.Hash {
		return errAbortExpectation
	}
	file := exclusiveEvidence{abortExpectationFile, abortExpectationPending, abortExpectationPurpose}
	decision := coordinatorDecision{file, abortExpectationFormat, head, changedMS, errAbortExpectation}
	return decision.check(ctx, dir, installation, w, publish)
}
