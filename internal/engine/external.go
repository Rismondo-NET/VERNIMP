package engine

import "context"

// ExternalCall identifies one ordered call inside a journaled step. A step
// returning Wait must re-enter at the same call sequence, consuming prior
// results before it reaches its next uncompleted call.
type ExternalCall struct {
	JobID, Step                string
	JobAttempt, Attempt, Index int
	Reconciling                bool
}

type externalKey struct{}

func externalStep(ctx context.Context, job Job, rec StepRecord, reconcile bool) context.Context {
	return context.WithValue(ctx, externalKey{}, &ExternalCall{JobID: job.ID, Step: rec.Name, JobAttempt: job.Attempt, Attempt: rec.Attempts, Reconciling: reconcile})
}

// StepAttempt is the attempt of the step that ctx belongs to. A step that waited
// runs again in the same attempt, with the answers it already has.
func StepAttempt(ctx context.Context) int {
	if p, ok := ctx.Value(externalKey{}).(*ExternalCall); ok {
		return p.Attempt
	}
	return 0
}

// NextExternalCall claims a call slot in the serial execution of this step.
func NextExternalCall(ctx context.Context) (ExternalCall, bool) {
	p, ok := ctx.Value(externalKey{}).(*ExternalCall)
	if !ok {
		return ExternalCall{}, false
	}
	p.Index++
	return *p, true
}
