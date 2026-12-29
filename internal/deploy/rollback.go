package deploy

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters"
	"github.com/Rismondo-NET/VERNIMP/internal/approval"
	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	causes "github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/engine"
	"github.com/Rismondo-NET/VERNIMP/internal/pki"
	"github.com/Rismondo-NET/VERNIMP/internal/remote"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/workerchan"
)

// A rollback is a delivery back to what was selected before: the same target,
// the same journal, the same read-back before anything is repeated, and a probe
// by this server at the end. It selects objects that already exist; nothing is
// imported or removed.

const (
	stepRestore = "restore"
	stepProbe   = "probe"
)

// LockKey is the lock of every job that writes to one device: deliveries and
// rollbacks of all consumers that share a device run one at a time. It is the
// connection profile's and never changes, see store.DeviceLockKey.
func LockKey(p store.ConnectionProfile) string { return store.DeviceLockKey(p) }

// LockKeyOf reads the profile and returns its lock key. Inside the transaction
// that submits the job, so that the key is never older than the job.
func LockKeyOf(ctx context.Context, q store.Querier, connectionProfileID string) (string, error) {
	p, err := store.GetConnectionProfile(ctx, q, connectionProfileID)
	if err != nil {
		return "", err
	}
	return LockKey(p), nil
}

// RollbackSpec is the job that rolls one deployment back. attempt is that of the
// deployment's own job, so one run of a deployment is rolled back once however
// often it is asked for. lockKey is the lock of the device, see LockKey.
func RollbackSpec(dep store.Deployment, lockKey string, attempt int, actor, action string) engine.JobSpec {
	return engine.JobSpec{
		Kind: KindRollback, IdempotencyKey: RollbackKey(dep.ID, attempt), SubjectType: "deployment", SubjectID: dep.ID,
		LockKey: lockKey, Params: map[string]string{ParamDeployment: dep.ID, "action": action}, Actor: actor,
		// Ahead of newer deliveries that wait for the same consumer.
		Priority: 1,
	}
}

// RollbackKey is the idempotency key of a rollback.
func RollbackKey(deploymentID string, attempt int) string {
	return "rollback:" + deploymentID + ":" + strconv.Itoa(attempt)
}

// RollbackHandler is the engine handler of rollback jobs.
func (d *Deployer) RollbackHandler() engine.Handler { return rollback{d} }

type rollback struct{ d *Deployer }

// Gate implements engine.Handler. The expiry of the version being undone does
// not matter.
func (r rollback) Gate(ctx context.Context, job engine.Job, _ string) error {
	s, err := r.d.load(ctx, job)
	if err != nil {
		return err
	}
	if err := pauseGate(s); err != nil {
		return err
	}
	// The first setup of a binding is undone only by the target's own
	// recovery of it: a rollback would select "nothing" in a place that
	// never had a managed selection.
	if first, err := IsInitialization(ctx, r.d.DB.SQL(), s.dep); err != nil {
		return remote.New(remote.Retryable, "read the delivery's job", err)
	} else if first {
		why := causes.Cause{Code: causes.InitializeNoRollback, Evidence: map[string]any{"deployment": s.dep.ID}}
		return &engine.Parked{Reason: causes.Sentence(why, false), Code: why.Code, Evidence: why.Evidence}
	}
	places := RestorablePlaces(s.adapter.Manifest(), s.dep, s.places)
	// A manual rollback restores what its approval named, no more: when the
	// places the delivery changed are not the ones it was approved for, nothing is
	// written until a new approval names them.
	if want, ok := job.Params[ParamPlaces]; ok && want != PlacesParam(placeIDs(places)) {
		return &engine.Parked{Reason: "the places this delivery changed are no longer the ones the rollback was approved for; a new approval has to name them",
			Code: causes.RollbackPlacesChanged, Evidence: map[string]any{"deployment": s.dep.ID}}
	}
	if err := r.d.checkPriorAtomicWrite(ctx, s, selections(pending(s)), "", s.dep.ID); err != nil {
		return err
	}
	if job.Params["action"] == approval.ActionRollbackCompensating {
		if err := r.d.coversTheDelivery(ctx, job, s); err != nil {
			return err
		}
	} else if err := CheckRollbackOwnership(ctx, r.d.DB.SQL(), s.dep, places); err != nil {
		return remote.New(remote.Conflict, "rollback ownership", err)
	}
	s.places = places
	return r.d.gate(ctx, job, s)
}

// coversTheDelivery checks what a compensating rollback claims: that it undoes
// the delivery job of this very deployment, and runs under the approval that
// delivery ran under. The approval gate lets such a job through on the
// delivery's admission alone, so the claim has to be true; otherwise nothing is
// written and the job is parked with the reason.
func (d *Deployer) coversTheDelivery(ctx context.Context, job engine.Job, s subject) error {
	park := func(format string, args ...any) error {
		return &engine.Parked{Reason: "this rollback is not the compensation of a delivery of this deployment: " + fmt.Sprintf(format, args...),
			Code: causes.RollbackNotForDelivery, Evidence: map[string]any{"deployment": s.dep.ID, "coversJob": job.Params["covers_job"]}}
	}
	id := job.Params["covers_job"]
	if id == "" {
		return park("it names no delivery job")
	}
	covered, err := engine.JobIn(ctx, d.DB.SQL(), id)
	if errors.Is(err, store.ErrNotFound) {
		return park("the delivery job %s does not exist", id)
	}
	if err != nil {
		return remote.New(remote.Retryable, "load the delivery job", err)
	}
	switch {
	case covered.Kind != Kind:
		return park("job %s is a %s job, not a delivery", id, covered.Kind)
	case covered.ID != s.dep.JobID || covered.SubjectID != s.dep.ID || covered.Params[ParamDeployment] != s.dep.ID:
		return park("job %s is not the delivery job of deployment %s", id, s.dep.ID)
	case covered.ApprovalID != job.ApprovalID:
		return park("it runs under approval %q and the delivery ran under %q", job.ApprovalID, covered.ApprovalID)
	}
	return nil
}

// Steps implements engine.Handler.
func (r rollback) Steps(job engine.Job) []engine.Step {
	steps := []engine.Step{{Name: stepRestore, Do: r.restore, Reconcile: r.reconcileRestore, Hosts: r.d.hosts}}
	if job.Params[ParamAtomicApply] == "true" {
		steps = append(steps, r.d.serviceApplyStep(stepApply, true, false))
	}
	return append(steps, engine.Step{Name: stepProbe, Do: r.probe})
}

// pending are the places still to be restored, the management connection last.
func pending(s subject) []store.DeploymentBinding {
	return slices.DeleteFunc(RestorablePlaces(s.adapter.Manifest(), s.dep, s.places), func(p store.DeploymentBinding) bool { return p.State == store.BindRestored })
}

func placeIDs(places []store.DeploymentBinding) []string {
	ids := make([]string, len(places))
	for i, p := range places {
		ids[i] = p.BindingID
	}
	return ids
}

// restored reports whether a place is back: the new object is gone from it and
// the previous one is selected.
func restored(p store.DeploymentBinding, st adapters.State, object string) bool {
	return !st.Selects(p.Key, object) && st.Selects(p.Key, rollbackSelection(p))
}

func rollbackSelection(p store.DeploymentBinding) string {
	if p.Factory != nil {
		return p.Factory.Selection
	}
	return p.Replaces
}

func rollbackFingerprint(p store.DeploymentBinding) string {
	if p.Factory != nil {
		if cert := rollbackFactory(p); cert != nil {
			return cert.Fingerprint
		}
		return ""
	}
	return p.ReplacesFingerprint
}

func rollbackPin(s subject, p store.DeploymentBinding) string {
	if p.Factory != nil {
		if cert := rollbackFactory(p); cert != nil {
			return cert.SPKI
		}
		return ""
	}
	return s.dep.ManagementPinBefore
}

func rollbackFactory(p store.DeploymentBinding) *adapters.FactoryCertificate {
	if p.Factory == nil {
		return nil
	}
	return checkedFactory(adapters.FactoryCertificate(*p.Factory))
}

func (r rollback) reconcileRestore(ctx context.Context, job engine.Job) (bool, error) {
	s, t, req, err := r.d.connected(ctx, job)
	if err != nil {
		return false, err
	}
	places := pending(s)
	if err := r.d.refusedAfterWrite(ctx, s, job, stepRestore, places); err != nil {
		return false, notRestored(err)
	}
	outcomes, err := r.d.uploadOutcomes(ctx, s, t, job, places, s.back)
	if err != nil {
		return false, err
	}
	st, held, err := r.readRestores(ctx, s, t, job, places)
	if err != nil {
		return false, err
	}
	if err := r.recordConfigured(ctx, s, places, st); err != nil {
		return false, err
	}
	places, stuck := withoutHeld(places, held)
	for _, p := range places {
		// The delivered certificate is still selected there if the target
		// undid the restore, so the place is bound to it as before.
		if err := r.d.settleUpload(ctx, s, job, p, outcomes, restored(p, st, s.dep.ObjectName), store.BindBound,
			newManagementPin(p, rollbackPin(s, p), pki.SPKIFingerprint(req.Bundle.Leaf))); err != nil {
			return false, err
		}
	}
	var refused []workerchan.BindOutcome
	again, missing := false, false
	for _, p := range places {
		out, err := r.d.hostBind(ctx, s, job, stepRestore, p, p.Replaces)
		if err != nil {
			return false, err
		}
		if !restored(p, st, s.dep.ObjectName) {
			if s.adapter.Manifest().Capabilities.EventuallyConsistentReadBack && p.State == store.BindRestoring {
				return false, unobservedRestore()
			}
			missing = true
			refused = append(refused, out)
			continue
		}
		if out.Failed && out.Current {
			return false, parkWritten(p, out, true)
		}
		again = again || out.Unconfirmed()
	}
	if missing {
		return false, r.d.parkWorkerWrite(ctx, s, job, stepRestore, workerchan.Bind, causes.WorkerBindRefused, 1, refused...)
	}
	if again {
		return false, nil
	}
	if job.Params[ParamAtomicApply] == "true" {
		return true, nil
	}
	if err := r.markRestored(ctx, s, places); err != nil {
		return false, err
	}
	return stuck == nil, stuck
}

// readRestores reads the places of a rollback. A service that cannot be read, or
// whose host refused this restore already, is in held with its cause: the others
// are put back all the same, and it is not written again by itself.
func (r rollback) readRestores(ctx context.Context, s subject, t adapters.Target, job engine.Job, places []store.DeploymentBinding) (adapters.State, map[string]error, error) {
	st, held, err := r.d.readPlaces(ctx, s, t, places)
	if err != nil || len(places) < 2 {
		return st, held, err
	}
	for _, p := range places {
		if held[p.Key] != nil || !s.separable(p) {
			continue
		}
		out, err := r.d.hostBind(ctx, s, job, stepRestore, p, p.Replaces)
		if err != nil {
			return st, nil, err
		}
		if !out.Failed || !out.Current || out.Reason == causes.AgentLeaseExpired {
			continue
		}
		why := parkWritten(p, out, true)
		if !restored(p, st, s.dep.ObjectName) {
			why = r.d.parkWorkerWrite(ctx, s, job, stepRestore, workerchan.Bind, causes.WorkerBindRefused, 1, out)
			var parked *engine.Parked
			if why != nil && !errors.As(why, &parked) {
				return st, nil, why
			}
		}
		if held = keepHeld(held, p, why); why == nil {
			delete(held, p.Key)
		}
	}
	return st, held, nil
}

func keepHeld(held map[string]error, p store.DeploymentBinding, why error) map[string]error {
	if held == nil {
		held = map[string]error{}
	}
	held[p.Key] = why
	return held
}

// withoutHeld returns the places that can be put back now, and why the first of
// the others cannot.
func withoutHeld(places []store.DeploymentBinding, held map[string]error) ([]store.DeploymentBinding, error) {
	var free []store.DeploymentBinding
	var stuck error
	for _, p := range places {
		if why := held[p.Key]; why == nil {
			free = append(free, p)
		} else if stuck == nil {
			stuck = why
		}
	}
	return free, stuck
}

func (r rollback) restore(ctx context.Context, job engine.Job) error {
	d := r.d
	s, t, req, err := d.connected(ctx, job)
	if err != nil {
		return err
	}
	places := pending(s)
	st, held, err := r.readRestores(ctx, s, t, job, places)
	if err != nil {
		return err
	}
	if err := r.recordConfigured(ctx, s, places, st); err != nil {
		return err
	}
	several := len(places) > 1
	places, stuck := withoutHeld(places, held)
	for _, p := range places {
		// A place that is already back, but whose bind the host did not report done,
		// is asked about again: that writes nothing. The expiry rule below holds for
		// it as for a write.
		again := false
		if restored(p, st, s.dep.ObjectName) {
			out, err := d.hostBind(ctx, s, job, stepRestore, p, p.Replaces)
			if err != nil {
				return err
			}
			if !out.Unconfirmed() {
				continue
			}
			again = true
		} else if err := d.writtenOnce(ctx, s, job, stepRestore, p, p.Replaces, st.Bindings[p.Key]); err != nil {
			return notRestored(err)
		}
		conservative := s.adapter.Manifest().Capabilities.EventuallyConsistentReadBack
		if conservative && p.State == store.BindRestoring {
			return unobservedRestore()
		}
		if !again {
			if err := checkChange(ctx, s.adapter, t, p, adapters.Change{From: s.dep.ObjectName, To: rollbackSelection(p), Planned: p.Previous, Restoring: true}); err != nil {
				return fmt.Errorf("%s: %w", p.Key, err)
			}
		}
		if !again && !st.Selects(p.Key, s.dep.ObjectName) {
			return remote.Errorf(remote.Conflict, "%s was changed by someone else since; it is left as it is", p.Key)
		}
		if err := d.checkRollbackRevoked(ctx, p.ReplacesFingerprint); err != nil {
			return err
		}
		// An expiry that is not known is never taken to mean "not expired": the
		// previous object is restored only when its end of validity is known and
		// still ahead.
		expiry, reported := p.ReplacesNotAfter, false
		if factory := rollbackFactory(p); factory != nil {
			expiry = factory.NotAfter
		}
		if s.adapter.Manifest().Capabilities.AsyncExternalActor {
			expiry, reported, err = workerReplacementExpiry(ctx, d.DB.SQL(), p.ReplacesFingerprint, expiry)
			if err != nil {
				return remote.New(remote.Retryable, "read previous certificate expiry", err)
			}
		}
		if again && (p.Replaces != "" && expiry.IsZero() || !expiry.IsZero() && !d.Clock.Now().Before(expiry)) {
			// It is selected already, so the words below, which say nothing was restored, would be wrong.
			return remote.Errorf(remote.Terminal, "%s: the previous certificate %q is selected again, but the host did not confirm it and it is not known to be still valid; it does not count as restored", p.Key, p.Replaces)
		}
		if p.Replaces != "" && expiry.IsZero() {
			return remote.Errorf(remote.Terminal, "%s: it is not known when the previous certificate %q expires; it is not restored", p.Key, p.Replaces)
		}
		if !expiry.IsZero() && !d.Clock.Now().Before(expiry) {
			at := expiry.UTC().Format(time.RFC3339)
			if reported {
				why := causes.Cause{Code: causes.WorkerReportedExpiry, Evidence: map[string]any{"binding": p.Key, "notAfter": at, "fingerprint": p.ReplacesFingerprint}}
				return causes.With(remote.Errorf(remote.Terminal, "%s", causes.Sentence(why, false)), why.Code, why.Evidence)
			}
			return remote.Errorf(remote.Terminal, "%s: the previous certificate %q expired on %s; it is not restored", p.Key, p.Replaces, at)
		}
		change := map[string]adapters.Change{p.Key: {From: s.dep.ObjectName, To: rollbackSelection(p), DeliveredVersion: s.delivered[p.Key]}}
		write := func(t adapters.Target) error {
			if atomic, ok := s.adapter.(adapters.AtomicBindingAdapter); ok {
				return d.restoreAtomic(ctx, s, t, atomic, p, change[p.Key])
			}
			c := change[p.Key]
			c.FromFingerprint, c.ToFingerprint = s.ver.Fingerprint, rollbackFingerprint(p)
			return s.adapter.Rollback(ctx, t, []adapters.Binding{selection(p)}, map[string]adapters.Change{p.Key: c})
		}
		if err := checkWrite(ctx, s.adapter, t, p, change[p.Key]); err != nil {
			var alone *adapters.PlaceError
			own := several && s.separable(p) && errors.As(err, &alone)
			if err = notRestored(err); own {
				held = keepHeld(held, p, err)
				continue
			}
			return fmt.Errorf("%s: %w", p.Key, err)
		}
		pin := ""
		if p.ControlChannel {
			// The key the listener had before has to be accepted before it is
			// restored. It is recorded by the plan whatever verifies the profile;
			// without it the restore would lock this server out.
			if pin = rollbackPin(s, p); pin == "" {
				return remote.Errorf(remote.Terminal, "the key the management listener had before is not known; restoring it would lock this server out")
			}
		}
		// Only now is the place marked: a check that refuses leaves it as it was.
		_, keepsOutcome := s.adapter.(adapters.UploadOutcomeAdapter)
		if keepsOutcome {
			c := change[p.Key]
			c.OperationID, err = d.beginUpload(ctx, job, p, store.BindRestoring, s.adapter)
			change[p.Key] = c
		} else {
			err = d.mark(ctx, []store.DeploymentBinding{p}, store.BindRestoring)
		}
		if err != nil {
			return err
		}
		if !p.ControlChannel {
			if err := write(t); err != nil {
				if conservative && remote.KindOf(err) != remote.Unknown {
					if markErr := d.mark(ctx, []store.DeploymentBinding{p}, p.State); markErr != nil {
						return markErr
					}
				}
				return fmt.Errorf("%s: %w", p.Key, err)
			}
			continue
		}
		err = d.controlWrite(ctx, s.conn.ID, pin, write)
		if keepsOutcome {
			if endErr := d.refusedUpload(ctx, s, job, p, store.BindBound,
				newManagementPin(p, pin, pki.SPKIFingerprint(req.Bundle.Leaf)), err); endErr != nil {
				return endErr
			}
		}
		return err
	}
	if len(held) != 0 {
		var refused error
		if places, refused = withoutHeld(places, held); stuck == nil {
			stuck = refused
		}
		if len(places) == 0 {
			return stuck
		}
	}
	st, late, err := r.d.readPlaces(ctx, s, t, places)
	if err != nil {
		return err
	}
	if err := r.recordConfigured(ctx, s, places, st); err != nil {
		return err
	}
	places, unread := withoutHeld(places, late)
	if stuck == nil {
		stuck = unread
	}
	for _, p := range places {
		if !restored(p, st, s.dep.ObjectName) {
			if s.adapter.Manifest().Capabilities.EventuallyConsistentReadBack {
				return unobservedRestore()
			}
			return remote.Errorf(remote.Retryable, "the target does not show the previous selection at %s", p.Key)
		}
	}
	if job.Params[ParamAtomicApply] == "true" {
		return nil
	}
	if err := r.markRestored(ctx, s, places); err != nil {
		return err
	}
	return stuck
}

// notRestored says of a refusal that it stopped a rollback, so that the job, the
// delivery and the alert name what is in place now.
func notRestored(err error) error {
	var parked *engine.Parked
	if !errors.As(err, &parked) || parked.Code == "" {
		return err
	}
	evidence := maps.Clone(parked.Evidence)
	if evidence == nil {
		evidence = map[string]any{}
	}
	evidence["restore"] = true
	why := causes.Cause{Code: parked.Code, Evidence: evidence}
	return &restoreRefused{&engine.Parked{Reason: causes.Sentence(why, false), Code: why.Code, Evidence: why.Evidence}}
}

type restoreRefused struct{ *engine.Parked }

func (p *restoreRefused) Unwrap() error { return p.Parked }

func unobservedRestore() error {
	return causes.With(remote.Errorf(remote.Unknown, "the target has not shown the restored selection; only read-back will be retried"), "binding_upload_read_back_pending", nil)
}

func (r rollback) recordConfigured(ctx context.Context, s subject, places []store.DeploymentBinding, st adapters.State) error {
	if err := s.checkVersions(st, places, true); err != nil {
		return err
	}
	if _, atomic := s.adapter.(adapters.AtomicBindingAdapter); atomic {
		if err := checkAtomicEndpoints(s.adapter.Manifest(), places, st); err != nil {
			return err
		}
		if st.Fingerprints == nil {
			st.Fingerprints = make(map[string]string)
		}
		for _, p := range places {
			if p.Factory != nil && rollbackFactory(p) == nil {
				return remote.Errorf(remote.Terminal, "the factory rollback certificate could not be validated")
			}
			if st.Fingerprints[p.Key] != "" || st.EmptySelections[p.Key] {
				continue
			}
			// Inferred when the device reports only its native selection.
			switch {
			case st.Selects(p.Key, s.dep.ObjectName):
				st.Fingerprints[p.Key] = s.ver.Fingerprint
			case st.Selects(p.Key, rollbackSelection(p)):
				st.Fingerprints[p.Key] = rollbackFingerprint(p)
			}
		}
	}
	return r.d.recordConfigured(ctx, s.dep.ID, places, st)
}

func (r rollback) markRestored(ctx context.Context, s subject, places []store.DeploymentBinding) error {
	d := r.d
	if _, atomic := s.adapter.(adapters.AtomicBindingAdapter); !atomic || len(places) == 0 {
		return d.mark(ctx, places, store.BindRestored)
	}
	return d.DB.Tx(ctx, func(tx *sql.Tx) error {
		if err := d.updateIn(ctx, tx, s.dep.ID, func(*store.Deployment) {}); err != nil {
			return err
		}
		if recorder, ok := s.adapter.(adapters.RollbackEvidenceAdapter); ok {
			if err := d.recordRollbackEvidenceIn(ctx, tx, s, places, recorder); err != nil {
				return err
			}
		}
		return markIn(ctx, tx, places, store.BindRestored)
	})
}

func (d *Deployer) recordRollbackEvidenceIn(ctx context.Context, tx *sql.Tx, s subject, places []store.DeploymentBinding, recorder adapters.RollbackEvidenceAdapter) error {
	current, err := s.request()
	if err != nil {
		return err
	}
	versions, err := store.ListVersions(ctx, tx, s.cert.ID)
	if err != nil {
		return err
	}
	for _, p := range places {
		fp := rollbackFingerprint(p)
		i := slices.IndexFunc(versions, func(v store.Version) bool { return v.Fingerprint == fp })
		if fp == "" || i < 0 {
			continue
		}
		previous, err := requestVersion(versions[i])
		if err != nil {
			return err
		}
		evidence := recorder.RollbackEvidence(current.Bundle, previous.Bundle)
		if len(evidence) == 0 {
			continue
		}
		evidence["binding"], evidence["fromFingerprint"], evidence["toFingerprint"] = p.Key, current.Fingerprint, previous.Fingerprint
		if err := d.Audit.AppendTx(ctx, tx, audit.Event{Actor: "system", Action: "deployment.rollback_certificate_names",
			ObjectType: "deployment", ObjectID: s.dep.ID, Detail: evidence}); err != nil {
			return err
		}
	}
	return nil
}

// probe ends a rollback the way a delivery ends: with what the endpoints serve.
func (r rollback) probe(ctx context.Context, job engine.Job) error {
	d := r.d
	s, err := d.load(ctx, job)
	if err != nil {
		return err
	}
	var places []store.DeploymentBinding
	control, pin := "", ""
	for _, p := range RestorablePlaces(s.adapter.Manifest(), s.dep, s.places) {
		if p.State != store.BindRestored || rollbackFingerprint(p) == "" {
			continue
		}
		if p.ControlChannel {
			control, pin = rollbackFingerprint(p), rollbackPin(s, p)
		}
		places = append(places, p)
	}
	mismatch, err := d.observe(ctx, s, places, "rollback", rollbackFingerprint)
	if err != nil {
		return err
	}
	if len(mismatch) > 0 {
		if _, atomic := s.adapter.(adapters.AtomicBindingAdapter); atomic {
			if remaining := s.dep.Updated.Add(s.adapter.Manifest().Capabilities.VerificationPropagationDelay).Sub(d.Clock.Now()); remaining > 0 {
				return &engine.Wait{After: min(remaining, 15*time.Second), Reason: "waiting for the restored certificate to reach the serving endpoint", Free: true}
			}
			return &notServing{problems: mismatch, err: remote.Errorf(remote.Terminal, "the target shows the restored selection but it was not verified before the propagation deadline")}
		}
		return &notServing{problems: mismatch, err: remote.Errorf(remote.Retryable, "after restoring the previous selection: %s", strings.Join(texts(mismatch), "; "))}
	}
	if control == "" {
		return nil
	}
	req, err := s.request()
	if err != nil {
		return err
	}
	return d.replacePin(ctx, s, pki.SPKIFingerprint(req.Bundle.Leaf), pin, control)
}

// Rejected implements engine.Handler.
func (r rollback) Rejected(ctx context.Context, job engine.Job, step string, cause *remote.Error) error {
	return r.d.Rejected(ctx, job, step, cause)
}

// Finished implements engine.Handler. A rollback that fails parks the
// deployment for an operator, with both causes.
func (r rollback) Finished(ctx context.Context, job engine.Job, step string, cause error) error {
	d := r.d
	dep, err := store.GetDeployment(ctx, d.DB.SQL(), job.Params[ParamDeployment])
	if errors.Is(err, store.ErrNotFound) {
		return nil
	}
	if err != nil {
		return err
	}
	if job.State != engine.JobSucceeded {
		msg := fmt.Sprintf("%s; the rollback failed at step %s: %v", dep.Cause, step, cause)
		if err := d.update(ctx, dep.ID, func(x *store.Deployment) {
			x.State, x.LastError = StateNeedsAttention, msg
			x.FailureEvidence = map[string]any{"deliveryCode": dep.FailureCode, "deliveryEvidence": dep.FailureEvidence, "rollbackCode": causes.Of(cause).Code}
			x.FailureCode = causes.RollbackFailed
			// The previous certificate is back, and the host reported a problem with
			// writing it: say that, not that putting it back failed.
			// The same for a refusal before the write, and for a service that does
			// not run: the cause names the way on.
			var refused *restoreRefused
			if why := causes.Of(cause); causes.SaysWritten(why.Code) || why.Code == causes.NetworkPolicyServerNotRunning || errors.As(cause, &refused) {
				x.FailureCode, x.FailureEvidence = why.Code, maps.Clone(why.Evidence)
				x.FailureEvidence["deliveryCode"] = dep.FailureCode
			}
		}); err != nil {
			return err
		}
		return d.alert(ctx, dep.ConsumerID, ConditionFailed+dep.CertificateID, []string{msg})
	}
	msg := "rolled back: " + dep.Cause
	places, err := store.ListDeploymentBindings(ctx, d.DB.SQL(), dep.ID)
	if err != nil {
		return err
	}
	consumer, err := store.GetConsumer(ctx, d.DB.SQL(), dep.ConsumerID)
	if err != nil {
		return err
	}
	a, err := d.Adapters.Get(consumer.Adapter)
	if err != nil {
		return err
	}
	ApplyProbePolicy(d.Adapters, consumer.Adapter, places)
	var unverified []string
	for _, p := range places {
		if p.RestoredUnverified() {
			unverified = append(unverified, p.Key)
		}
	}
	if len(unverified) > 0 {
		msg += "; restored but not verified by a probe: " + strings.Join(unverified, ", ")
	}
	rolledBackStage := "imported" // a separately imported certificate remains unselected
	if _, atomic := a.(adapters.AtomicBindingAdapter); atomic {
		rolledBackStage = "issued"
	}
	failure := msg
	if dep.FailureCode == causes.RolledBackByAdmin && len(unverified) == 0 {
		failure = ""
	}
	if err := d.completeWithReadBack(ctx, dep, func(x *store.Deployment) {
		x.State, x.LastError = StateRolledBack, msg
		x.Stage, x.Bound, x.Verified = rolledBackStage, time.Time{}, time.Time{}
	}, failure); err != nil {
		return err
	}
	if !slices.ContainsFunc(places, func(p store.DeploymentBinding) bool {
		return p.State == store.BindWriting || p.State == store.BindRestoring
	}) {
		if err := d.Audit.CloseAlert(ctx, d.DB.SQL(), "job", dep.JobID, causes.PriorAtomicUploadUnresolved); err != nil {
			return err
		}
	}
	return d.settleDelivery(ctx, dep.ID, false, true)
}

// Retrying implements engine.Handler.
func (r rollback) Retrying(ctx context.Context, tx *sql.Tx, job engine.Job) ([]string, error) {
	if err := checkServiceApplyRetry(job); err != nil {
		return nil, err
	}
	d := r.d
	dep, err := store.GetDeployment(ctx, tx, job.Params[ParamDeployment])
	if err != nil {
		return nil, err
	}
	if dep.State == StateSuperseded {
		return nil, supersededError(dep.SupersededBy)
	}
	openApply, err := HasOpenServiceApply(ctx, tx, job.ID)
	if err != nil || openApply || job.CauseCode == causes.ServiceApplyUnknown {
		return nil, err
	}
	places, err := store.ListDeploymentBindings(ctx, tx, dep.ID)
	if err != nil {
		return nil, err
	}
	consumer, err := store.GetConsumer(ctx, tx, dep.ConsumerID)
	if err != nil {
		return nil, err
	}
	a, err := d.Adapters.Get(consumer.Adapter)
	if err != nil {
		return nil, err
	}
	if err := CheckRollbackOwnership(ctx, tx, dep, RestorablePlaces(a.Manifest(), dep, places)); err != nil {
		return nil, err
	}
	return []string{stepProbe}, d.updateIn(ctx, tx, dep.ID, func(x *store.Deployment) { x.State, x.LastError = StateRollingBack, x.Cause })
}
