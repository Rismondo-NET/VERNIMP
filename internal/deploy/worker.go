package deploy

import (
	"context"
	"database/sql"
	"errors"
	"slices"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters"
	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/engine"
	"github.com/Rismondo-NET/VERNIMP/internal/remote"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/workerchan"
)

// A configured-selection mismatch policy belongs to the adapter, not to a
// special case in the delivery machine. Other mismatches still compensate.
type configuredMismatch interface {
	PreviousStillServedCause(adapters.Binding) string
}

func previousStillServed(s subject, places []store.DeploymentBinding, mismatches []problem) cause.Cause {
	a, ok := s.adapter.(configuredMismatch)
	if !ok {
		return cause.Cause{}
	}
	byID := make(map[string]store.DeploymentBinding, len(places))
	for _, p := range places {
		byID[p.BindingID] = p
	}
	var why cause.Cause
	for _, m := range mismatches {
		p := byID[m.BindingID]
		if m.Unobserved != "" || m.Served == "" || m.Served != p.ReplacesFingerprint || p.ConfiguredFP != m.Expected {
			return cause.Cause{}
		}
		code := a.PreviousStillServedCause(selection(p))
		if code == "" || (why.Code != "" && why.Code != code) {
			return cause.Cause{}
		}
		if why.Code == "" {
			why = cause.Cause{Code: code, Evidence: (&notServing{problems: mismatches}).Cause().Evidence}
		}
	}
	return why
}

type configuredMismatchParked struct{ *engine.Parked }

func (p *configuredMismatchParked) Unwrap() error { return p.Parked }

func (d *Deployer) parkConfiguredMismatch(ctx context.Context, s subject, why cause.Cause) error {
	msg := cause.Sentence(why, false)
	if err := d.alert(ctx, s.consumer.ID, ConditionNotServing+s.cert.ID, []string{msg}); err != nil {
		return err
	}
	// Do not claim the whole delivery is bound if a later binding phase has
	// yet to select its leaf. Normal gateway-only deliveries have no such phase.
	if !slices.ContainsFunc(s.places, func(p store.DeploymentBinding) bool {
		return p.State != store.BindBound && p.State != store.BindVerified
	}) {
		if err := d.reached(ctx, s.dep.ID, "bound"); err != nil {
			return err
		}
	}
	// The engine parks this verification without spending retry attempts.
	return &configuredMismatchParked{&engine.Parked{Reason: msg, Code: why.Code, Evidence: why.Evidence}}
}

// asksHost reports whether the writes of a delivery are done by an agent that
// reports on them, which a read-back of the selection does not replace.
func (d *Deployer) asksHost(s subject) bool {
	return s.adapter.Manifest().Capabilities.AsyncExternalActor && d.Workers != nil
}

// hostBind is how the host's last bind of object to a place ended. The zero
// value for a delivery no agent writes.
func (d *Deployer) hostBind(ctx context.Context, s subject, job engine.Job, step string, p store.DeploymentBinding, object string) (workerchan.BindOutcome, error) {
	if !d.asksHost(s) || p.ControlChannel {
		return workerchan.BindOutcome{}, nil
	}
	sel := selection(p)
	out, err := d.Workers.LastBind(ctx, s.conn.ID, workerchan.Binding{Kind: sel.Kind, Params: sel.Params}, object, job.ID, job.Attempt, step)
	if err == nil && !out.Current && out.Job != "" && job.Attempt == 0 && step == stepBind {
		// The last write came from the delivery this place was separated from.
		var root string
		root, err = d.rootJob(ctx, s)
		out.Current = err == nil && root == out.Job
	}
	if err != nil {
		return out, remote.New(remote.Retryable, "read worker report history", err)
	}
	return out, nil
}

// hostSaid adds what the host reported about a failed bind to evidence.
func hostSaid(evidence map[string]any, out workerchan.BindOutcome) map[string]any {
	if out.Reason != "" {
		evidence["hostReason"] = out.Reason
	}
	if out.Detail != "" {
		evidence["hostDetail"] = out.Detail
	}
	if len(out.Also) > 0 {
		evidence["hostAlso"] = out.Also
	}
	if out.Held {
		evidence["held"] = true
	}
	return evidence
}

// parkWritten parks a delivery whose write the read-back shows in place although
// the host reported it failed: a side effect or a failed check on the host is
// for a person to look at, and the selection alone does not make it delivered.
func parkWritten(p store.DeploymentBinding, out workerchan.BindOutcome, restore bool) error {
	evidence := hostSaid(map[string]any{"binding": p.Key}, out)
	if restore {
		evidence["restore"] = true
	}
	why := cause.Cause{Code: cause.WorkerBindSideEffect, Evidence: evidence}
	if cause.SaysWritten(out.Reason) {
		why.Code = out.Reason
	}
	return &configuredMismatchParked{&engine.Parked{Reason: cause.Sentence(why, false), Code: why.Code, Evidence: why.Evidence}}
}

func (d *Deployer) parkWorkerWrite(ctx context.Context, s subject, job engine.Job, step, kind, code string, limit int, said ...workerchan.BindOutcome) error {
	if !s.adapter.Manifest().Capabilities.AsyncExternalActor || d.Workers == nil {
		return nil
	}
	if kind == workerchan.ImportPFX {
		// Another attempt cannot bring the key back.
		last, err := d.Workers.LastFailure(ctx, job.ID, job.Attempt, step, kind)
		if err != nil {
			return remote.New(remote.Retryable, "read worker report history", err)
		}
		if last.Reason == cause.LocalKeyMissing {
			return d.parkKeyMissing(ctx, s)
		}
	}
	count, err := d.Workers.FailedWrites(ctx, job.ID, job.Attempt, step, kind)
	if err != nil {
		return remote.New(remote.Retryable, "read worker report history", err)
	}
	if count += refusedHere(said, s.dep.SeparatedFrom != "" && count == 0); count < limit {
		return nil
	}
	// A bind names what the host said per place; an import has only the report.
	if len(said) == 0 {
		why, err := d.Workers.LastFailure(ctx, job.ID, job.Attempt, step, kind)
		if err != nil {
			return remote.New(remote.Retryable, "read worker report history", err)
		}
		said = []workerchan.BindOutcome{{Failed: true, Current: true, FailureReason: why}}
	}
	why := workerWriteFailure(code, count, step == stepRestore, said)
	return &configuredMismatchParked{&engine.Parked{Reason: cause.Sentence(why, false), Code: why.Code, Evidence: why.Evidence}}
}

// parkKeyMissing stops a delivery whose key was made on the computer and is not
// there any more. A delivery never orders again by itself.
func (d *Deployer) parkKeyMissing(ctx context.Context, s subject) error {
	why := cause.Cause{Code: cause.LocalKeyMissing, Evidence: map[string]any{"computer": s.conn.Name, "certificateId": s.cert.ID}}
	versions, err := store.ListVersions(ctx, d.DB.SQL(), s.cert.ID)
	if err != nil {
		return remote.New(remote.Retryable, "read the versions", err)
	}
	for _, v := range versions {
		if v.ID == s.ver.ID {
			why.Evidence["version"] = v.Number
		}
	}
	return &configuredMismatchParked{&engine.Parked{Reason: cause.Sentence(why, false), Code: why.Code, Evidence: why.Evidence}}
}

// writtenOnce stops before a write that a person has to ask for again. A place
// that the agent reported done in this attempt and that the read-back shows with
// another certificate was changed by somebody since, often back to the former
// one on purpose: that is never written over again (cause.BindingReplaced). For
// kinds with WrittenOnce one report of this attempt is enough, done or failed.
// The agent says lease_expired only before its write, so that one does not
// count, and neither does a write that was never answered. seen is what the
// read-back found at the place.
func (d *Deployer) writtenOnce(ctx context.Context, s subject, job engine.Job, step string, p store.DeploymentBinding, object string, seen []string) error {
	if !d.asksHost(s) {
		return nil
	}
	kind, _ := s.adapter.Manifest().BindingKind(p.Kind)
	// The usual first write is settled by the job alone, without the host's history.
	if s.dep.SeparatedFrom == "" {
		wrote, err := d.Workers.HasWrite(ctx, job.ID, workerchan.Bind)
		if err != nil {
			return remote.New(remote.Retryable, "read worker report history", err)
		}
		if !wrote {
			return nil
		}
	}
	out, err := d.hostBind(ctx, s, job, step, p, object)
	if err != nil || !out.Current || out.Lost || out.Reason == cause.AgentLeaseExpired || out.StepAttempt == engine.StepAttempt(ctx) {
		return err // The last: this is the answer to the write that the step waited for.
	}
	switch {
	case !out.Failed && kind.WrittenOnce != "":
		out.Reason = kind.WrittenOnce
	case !out.Failed:
		out.Reason = cause.BindingReplaced
	case kind.WrittenOnce == "":
		return nil // A failed write is repeated up to its limit.
	}
	why := workerWriteFailure(cause.WorkerBindRefused, 1, step == stepRestore, []workerchan.BindOutcome{out})
	if out.Reason == cause.BindingReplaced && !slices.ContainsFunc(seen, func(o string) bool { return o != "" }) {
		why.Evidence["selected"] = "none" // say what was seen, not who changed it
	}
	return &configuredMismatchParked{&engine.Parked{Reason: cause.Sentence(why, false), Code: why.Code, Evidence: why.Evidence}}
}

func parkRefused(step string, out workerchan.BindOutcome) error {
	why := workerWriteFailure(cause.WorkerBindRefused, 1, step == stepRestore, []workerchan.BindOutcome{out})
	return &configuredMismatchParked{&engine.Parked{Reason: cause.Sentence(why, false), Code: why.Code, Evidence: why.Evidence}}
}

// refusedAfterWrite stops a delivery of a kind with WrittenOnce whose host has
// answered a change, or the read after it, with a reason that only a person ends.
// The answer is in the journal, so the host is not asked again.
func (d *Deployer) refusedAfterWrite(ctx context.Context, s subject, job engine.Job, step string, places []store.DeploymentBinding) error {
	for _, p := range places {
		if kind, _ := s.adapter.Manifest().BindingKind(p.Kind); kind.WrittenOnce == "" || !d.asksHost(s) {
			continue
		}
		sel := selection(p)
		why, err := d.Workers.RefusedAfterWrite(ctx, workerchan.Binding{Kind: sel.Kind, Params: sel.Params}, job.ID, job.Attempt, step)
		if err != nil {
			return remote.New(remote.Retryable, "read worker report history", err)
		}
		if cause.NeedsPerson(why.Reason) {
			return parkRefused(step, workerchan.BindOutcome{Failed: true, Current: true, FailureReason: why})
		}
	}
	return nil
}

func workerWriteFailure(code string, count int, restore bool, said []workerchan.BindOutcome) cause.Cause {
	evidence := refusedEvidence(count, said)
	if restore {
		evidence["restore"] = true
	}
	reason, _ := evidence["hostReason"].(string)
	if specific := cause.AgentFailureCause(reason); specific != "" {
		code = specific
	} else if cause.IsHostRefusal(reason) {
		code = cause.WorkerRefusedByHost
	}
	return cause.Cause{Code: code, Evidence: evidence}
}

// refusedEvidence is what a refused write shows. Only what the host said to this
// attempt counts: an earlier attempt's reason, or its hold, may be long gone.
func refusedEvidence(count int, said []workerchan.BindOutcome) map[string]any {
	evidence := map[string]any{"reports": count}
	for _, out := range said {
		if out.Current {
			hostSaid(evidence, out)
		}
	}
	return evidence
}

func workerReplacementExpiry(ctx context.Context, q store.Querier, fingerprint string, reported time.Time) (time.Time, bool, error) {
	if fingerprint == "" {
		return reported, false, nil
	}
	var ms int64
	err := q.QueryRowContext(ctx, `SELECT not_after_ms FROM versions WHERE fingerprint=? LIMIT 1`, fingerprint).Scan(&ms)
	if errors.Is(err, sql.ErrNoRows) {
		return reported, !reported.IsZero(), nil
	}
	if err != nil {
		return time.Time{}, false, err
	}
	return store.T(ms), false, nil
}
