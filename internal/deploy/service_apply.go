package deploy

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters"
	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/engine"
	"github.com/Rismondo-NET/VERNIMP/internal/pki"
	"github.com/Rismondo-NET/VERNIMP/internal/remote"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

func (d *Deployer) serviceApplyStep(name string, restoring, control bool) engine.Step {
	return engine.Step{
		Name: name, Hosts: d.hosts,
		Do: func(ctx context.Context, job engine.Job) error {
			_, err := d.applyServices(ctx, job, restoring, control, true)
			return err
		},
		Reconcile: func(ctx context.Context, job engine.Job) (bool, error) {
			return d.applyServices(ctx, job, restoring, control, false)
		},
	}
}

func (d *Deployer) applyServices(ctx context.Context, job engine.Job, restoring, control, write bool) (bool, error) {
	s, t, req, err := d.connected(ctx, job)
	if err != nil {
		return false, err
	}
	a, ok := s.adapter.(adapters.BindingApplyAdapter)
	if !ok {
		return false, remote.Errorf(remote.Terminal, "the adapter cannot apply the journaled selection")
	}
	_, atomic := a.(adapters.AtomicBindingAdapter)
	places := s.phase(control)
	switch {
	case restoring:
		places = pending(s)
	case atomic:
		places = append(s.phase(false), s.phase(true)...)
	}
	if len(places) == 0 && restoring {
		return true, nil
	}
	if err := CheckServiceApply(ctx, d.DB.SQL(), s.conn.ID, placeIDs(places), job.ID); err != nil {
		return false, err
	}
	st, err := a.ReadBack(ctx, t, s.dep.ObjectName, selections(places))
	if err != nil {
		return false, err
	}
	if atomic {
		if err := checkAtomicEndpoints(a.Manifest(), places, st); err != nil {
			return false, err
		}
	}
	for _, p := range places {
		c := adapters.Change{From: p.Replaces, To: s.dep.ObjectName}
		pin := pki.SPKIFingerprint(req.Bundle.Leaf)
		if restoring {
			c = adapters.Change{From: s.dep.ObjectName, To: rollbackSelection(p)}
			pin = rollbackPin(s, p)
		}
		done, err := d.applyService(ctx, job, a, t, s.conn.ID, p, c, pin, st, write)
		if err != nil || !done {
			return false, err
		}
	}
	if restoring {
		return true, (rollback{d}).markRestored(ctx, s, places)
	}
	if !atomic {
		return true, d.bound(ctx, s, control)
	}
	for _, p := range places {
		if p.State != store.BindVerified && p.State != store.BindBound {
			if err := d.mark(ctx, []store.DeploymentBinding{p}, store.BindBound); err != nil {
				return false, err
			}
		}
	}
	return true, d.atomicBound(ctx, s)
}

type serviceApplyIntent struct {
	id, selection, evidence, state string
}

// A restart decision remains open until the job records a new intent. The
// earlier decision then stays in the journal as part of the history.
const openServiceApply = `(j.state='intended' OR (j.state='restart' AND NOT EXISTS (
	SELECT 1 FROM service_apply_journal newer
	WHERE newer.job_id=j.job_id AND newer.binding_id=j.binding_id AND newer.seq>j.seq)))`

func hasOpenServiceApply(ctx context.Context, q store.Querier, jobID string) (bool, error) {
	var open bool
	err := q.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM service_apply_journal j WHERE j.job_id=? AND `+openServiceApply+`)`, jobID).Scan(&open)
	return open, err
}

// CheckServiceApply prevents changes to a binding while another job still owns
// its restart. An authorized restart remains reserved until it is performed.
func CheckServiceApply(ctx context.Context, q store.Querier, connectionID string, bindingIDs []string, exceptJob string) error {
	if len(bindingIDs) == 0 {
		return nil
	}
	var jobID, bindingID string
	err := q.QueryRowContext(ctx, `SELECT j.job_id, j.binding_id FROM service_apply_journal j
		JOIN bindings b ON b.id=j.binding_id
		WHERE b.connection_profile_id=? AND b.id IN (SELECT value FROM json_each(?)) AND j.job_id<>? AND `+openServiceApply+`
		ORDER BY j.seq LIMIT 1`, connectionID, store.JSONString(bindingIDs), exceptJob).Scan(&jobID, &bindingID)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return remote.New(remote.Retryable, "check for an unresolved service restart", err)
	}
	why := cause.Cause{Code: cause.ServiceApplyBlocked, Evidence: map[string]any{"jobId": jobID, "bindingId": bindingID}}
	return &engine.Parked{Reason: cause.Sentence(why, false), Code: why.Code, Evidence: why.Evidence}
}

func readServiceApply(ctx context.Context, q store.Querier, jobID, bindingID string) (serviceApplyIntent, error) {
	var intent serviceApplyIntent
	err := q.QueryRowContext(ctx, `SELECT intent_id, selection, prior_evidence, state FROM service_apply_journal
		WHERE job_id=? AND binding_id=? ORDER BY seq DESC LIMIT 1`, jobID, bindingID).
		Scan(&intent.id, &intent.selection, &intent.evidence, &intent.state)
	if errors.Is(err, sql.ErrNoRows) {
		err = nil
	}
	return intent, err
}

func (d *Deployer) applyService(ctx context.Context, job engine.Job, a adapters.BindingApplyAdapter, t adapters.Target, connectionID string, p store.DeploymentBinding, c adapters.Change, pin string, st adapters.State, write bool) (bool, error) {
	intent, err := readServiceApply(ctx, d.DB.SQL(), job.ID, p.BindingID)
	if err != nil {
		return false, remote.New(remote.Retryable, "read service apply journal", err)
	}
	if intent.id != "" && intent.state != "superseded" && intent.selection != c.To {
		return false, remote.Errorf(remote.Conflict, "the apply journal belongs to another selection")
	}
	b := selection(p)
	evidence := serviceApplyEvidence(a, b, p.BindingID, intent.id)
	observeOnly := evidence["observeOnly"] == true
	if intent.state == "superseded" {
		var release releasedServiceApply
		if json.Unmarshal([]byte(intent.evidence), &release) == nil && release.Code != "" && release.Attempt == job.Attempt {
			return false, parkServiceApply(release.Code, release.Evidence)
		}
	}
	if !st.Selects(p.Key, c.To) {
		if observeOnly && intent.state == "intended" {
			if st.Fingerprints[p.Key] != "" {
				return false, d.activationFailed(ctx, job, p, intent, st, evidence)
			}
			if remaining, ok := d.activationRemaining(intent.evidence); ok && remaining > 0 {
				return false, waitForActivation(remaining, evidence)
			}
			return false, parkServiceApply(cause.ServiceApplyUnknown, evidence)
		}
		return false, remote.Errorf(remote.Conflict, "the binding selection changed before apply")
	}
	switch intent.state {
	case "applied", "confirmed":
		return true, nil
	case "intended":
		served := st.ServedFingerprints[p.Key]
		if observeOnly && c.From != "" && served != "" && served != c.To && served != c.From {
			return false, d.activationFailed(ctx, job, p, intent, st, evidence)
		}
		c.ApplyEvidence = json.RawMessage(intent.evidence)
		applied, err := a.Applied(ctx, t, b, c)
		if observeOnly && !applied {
			if remaining, ok := d.activationRemaining(intent.evidence); ok {
				switch {
				case remaining > 0 && remote.KindOf(err) == remote.Retryable:
					return false, waitForActivation(remaining, evidence)
				case remaining <= 0 && err == nil && served != "" && served != c.To:
					return false, d.activationFailed(ctx, job, p, intent, st, evidence)
				}
			}
		}
		if err != nil && (remote.KindOf(err) == remote.Retryable || remote.KindOf(err) == remote.RateLimited || remote.KindOf(err) == remote.Unauthorized) {
			return false, err
		}
		if err != nil || !applied {
			return false, parkServiceApply(cause.ServiceApplyUnknown, evidence)
		}
		return true, d.recordServiceApply(ctx, intent.id)
	case "", "superseded":
		// A selection can be saved before the service starts using it, even
		// when the adapter plans no selection change for this delivery.
		applied, err := a.Applied(ctx, t, b, c)
		if err != nil || applied {
			return applied, err
		}
	}
	if !write {
		return false, nil
	}
	if p.ControlChannel && pin == "" {
		return false, remote.Errorf(remote.Terminal, "the management key after apply is unknown")
	}
	perform := func(target adapters.Target) error {
		if evidence, ok := a.(adapters.ApplyEvidenceAdapter); ok {
			c.ApplyEvidence, err = evidence.CaptureApply(ctx, target, b, c)
			if err != nil {
				return err
			}
			if len(c.ApplyEvidence) > 4096 || len(c.ApplyEvidence) != 0 && !json.Valid(c.ApplyEvidence) {
				return remote.Errorf(remote.Terminal, "the adapter did not supply bounded JSON apply evidence")
			}
		}
		intentID := store.NewID("app")
		_, err := d.DB.SQL().ExecContext(ctx, `INSERT INTO service_apply_journal (intent_id,job_id,binding_id,selection,prior_evidence,state,intended_ms)
			VALUES (?,?,?,?,?,'intended',?)`, intentID, job.ID, p.BindingID, c.To, string(c.ApplyEvidence), store.Ms(d.Clock.Now()))
		if err != nil {
			return remote.New(remote.Retryable, "record service apply intent", err)
		}
		if err := a.Apply(ctx, target, b, c); err != nil {
			// A single apply can restart several services. The error may be
			// definitive about the final call alone.
			return remote.New(remote.Unknown, "service apply needs read-back", err)
		}
		return d.recordServiceApply(ctx, intentID)
	}
	if p.ControlChannel {
		return false, d.controlWrite(ctx, connectionID, pin, perform)
	}
	if err := perform(t); err != nil {
		return false, err
	}
	return true, nil
}

func serviceApplyEvidence(a adapters.BindingApplyAdapter, b adapters.Binding, bindingID, intentID string) map[string]any {
	caps := a.Manifest().Capabilities
	observeOnly := caps.ApplyObserveOnly
	if mode, ok := a.(adapters.BindingApplyMode); ok {
		observeOnly = mode.ApplyObserveOnly(b)
	}
	evidence := map[string]any{"bindingId": bindingID, "applyIntent": intentID}
	if observeOnly {
		evidence["observeOnly"] = true
		if caps.ApplyObserveNote != "" {
			evidence["observeNote"] = caps.ApplyObserveNote
		}
	}
	return evidence
}

func parkServiceApply(code string, evidence map[string]any) *engine.Parked {
	return &engine.Parked{Reason: cause.Sentence(cause.Cause{Code: code, Evidence: evidence}, false), Code: code, Evidence: evidence}
}

func (d *Deployer) activationRemaining(evidence string) (time.Duration, bool) {
	var deadline time.Time
	if json.Unmarshal([]byte(evidence), &deadline) != nil || deadline.IsZero() {
		return 0, false
	}
	return deadline.Sub(d.Clock.Now()), true
}

func waitForActivation(remaining time.Duration, evidence map[string]any) error {
	// This window runs independently of the retry budget for failed calls.
	return cause.With(&engine.Wait{After: min(remaining, 15*time.Second), Reason: "waiting for certificate activation"},
		cause.ServiceApplyUnknown, evidence)
}

// Keep the original deadline and the disposition together. If the process
// stops before the engine records the parked outcome, the same attempt parks
// again without creating another reservation.
type releasedServiceApply struct {
	Attempt  int            `json:"attempt"`
	Code     string         `json:"code"`
	Evidence map[string]any `json:"evidence"`
	Prior    string         `json:"prior"`
}

func (d *Deployer) activationFailed(ctx context.Context, job engine.Job, p store.DeploymentBinding, intent serviceApplyIntent, st adapters.State, evidence map[string]any) error {
	const code = cause.ServiceApplyNotActivated
	err := d.DB.Tx(ctx, func(tx *sql.Tx) error {
		return d.releaseServiceApply(ctx, tx, job, p, intent, st, evidence, code, "system", "")
	})
	if err != nil {
		return remote.New(remote.Retryable, "record the unactivated certificate", err)
	}
	return parkServiceApply(code, evidence)
}

func (d *Deployer) releaseServiceApply(ctx context.Context, tx *sql.Tx, job engine.Job, p store.DeploymentBinding, intent serviceApplyIntent,
	st adapters.State, evidence map[string]any, code, actor, reason string) error {
	configured := st.Fingerprints[p.Key]
	observed := configured != "" || st.EmptySelections[p.Key]
	if observed {
		evidence["configuredFingerprint"] = configured
	}
	evidence["servedFingerprint"] = st.ServedFingerprints[p.Key]
	evidence["expectedFingerprint"] = intent.selection
	now := d.Clock.Now()
	release := releasedServiceApply{Attempt: job.Attempt, Code: code, Evidence: evidence, Prior: intent.evidence}
	result, err := tx.ExecContext(ctx, `UPDATE service_apply_journal SET state='superseded', decided_ms=?, prior_evidence=?
		WHERE intent_id=? AND job_id=? AND state='intended'`, store.Ms(now), store.JSONString(release), intent.id, job.ID)
	if err != nil {
		return err
	}
	if count, err := result.RowsAffected(); err != nil || count != 1 {
		return errors.New("this activation is no longer waiting for a decision")
	}
	if observed {
		if err := store.SetDeploymentBindingConfigured(ctx, tx, p.DeploymentID, p.Key, configured, now); err != nil {
			return err
		}
	}
	// The upload reached read-back before the activation intent was opened.
	// Clear the write-in-progress barrier while leaving the deployment stage
	// and its verification to the normal job path.
	if p.State == store.BindWriting || p.State == store.BindRestoring {
		if err := store.SetDeploymentBindingState(ctx, tx, p.DeploymentID, p.Key, store.BindBound); err != nil {
			return err
		}
	}
	detail := map[string]any{"job": job.ID, "bindingId": p.BindingID, "applyIntent": intent.id, "decision": code,
		"servedFingerprint": evidence["servedFingerprint"], "expectedFingerprint": intent.selection}
	if observed {
		detail["configuredFingerprint"] = configured
	}
	if reason != "" {
		detail["reason"] = reason
	}
	return d.Audit.AppendTx(ctx, tx, audit.Event{Actor: actor, Action: "deployment.service_apply_closed", ObjectType: "deployment",
		ObjectID: job.SubjectID, Detail: audit.MCPDetail(ctx, detail)})
}

func (d *Deployer) recordServiceApply(ctx context.Context, intent string) error {
	if _, err := d.DB.SQL().ExecContext(ctx, `UPDATE service_apply_journal SET state='applied', decided_ms=? WHERE intent_id=? AND state='intended'`,
		store.Ms(d.Clock.Now()), intent); err != nil {
		return remote.New(remote.Unknown, "record service apply outcome", err)
	}
	return nil
}

// ApplyResolution resolves precisely the intent shown on the parked job.
type ApplyResolution struct {
	Intent   string
	Decision string
	Reason   string
}

const StopWaitingForActivation = "stop_waiting"

// StopServiceApply takes one guarded observation while the caller holds the
// device lock. Closing the reservation and recording the reason are atomic.
func (d *Deployer) StopServiceApply(ctx context.Context, job engine.Job, actor string, resolution ApplyResolution) error {
	if !canStopServiceApply(job, resolution.Intent) {
		return errors.New("this activation is no longer waiting for a decision")
	}
	reason := strings.TrimSpace(resolution.Reason)
	if reason == "" || len(reason) > 500 {
		return errors.New("give a reason of at most 500 bytes")
	}
	s, t, _, err := d.connected(ctx, job)
	if err != nil {
		return err
	}
	a, ok := s.adapter.(adapters.BindingApplyAdapter)
	if !ok {
		return errors.New("the target does not support activation read-back")
	}
	for _, p := range s.places {
		if job.CauseEvidence["bindingId"] != p.BindingID {
			continue
		}
		intent, err := readServiceApply(ctx, d.DB.SQL(), job.ID, p.BindingID)
		if err != nil {
			return err
		}
		evidence := serviceApplyEvidence(a, selection(p), p.BindingID, intent.id)
		if intent.id != resolution.Intent || intent.state != "intended" || evidence["observeOnly"] != true {
			break
		}
		st, err := a.ReadBack(ctx, t, intent.selection, selections([]store.DeploymentBinding{p}))
		if err != nil {
			return err
		}
		if err := checkAtomicEndpoints(a.Manifest(), []store.DeploymentBinding{p}, st); err != nil {
			return err
		}
		if st.ServedFingerprints[p.Key] == intent.selection {
			return errors.New("the endpoint already serves the expected certificate. Use Check again if the job is parked")
		}
		if st.Fingerprints[p.Key] == "" {
			return errors.New("the configured certificate could not be observed. Check again when it is available")
		}
		return d.DB.Tx(ctx, func(tx *sql.Tx) error {
			current, err := engine.JobIn(ctx, tx, job.ID)
			if err != nil {
				return err
			}
			if current.Attempt != job.Attempt || !canStopServiceApply(current, resolution.Intent) {
				return errors.New("this activation is no longer waiting for a decision")
			}
			const code = cause.ServiceApplyWaitStopped
			if err := d.releaseServiceApply(ctx, tx, job, p, intent, st, evidence, code, actor, reason); err != nil {
				return err
			}
			delete(evidence, "applyIntent")
			why := parkServiceApply(code, evidence)
			step := stepApply
			if job.Kind == Kind && job.Params[ParamAtomicBinding] != "true" && p.ControlChannel {
				step = stepApplyControl
			}
			if err := engine.ParkJobIn(ctx, tx, d.Audit, d.Clock.Now(), current, actor, step, why); err != nil {
				return err
			}
			return d.recordDeliveryFailureIn(ctx, tx, s.dep, StateNeedsAttention, step, why.Reason, why.Cause())
		})
	}
	return errors.New("this activation is no longer waiting for a decision")
}

func canStopServiceApply(job engine.Job, intent string) bool {
	return (job.Kind == Kind || job.Kind == KindRollback) &&
		(job.State == engine.JobQueued || job.State == engine.JobNeedsAttention) &&
		job.CauseCode == cause.ServiceApplyUnknown && job.CauseEvidence["observeOnly"] == true &&
		intent != "" && job.CauseEvidence["applyIntent"] == intent
}

func checkServiceApplyRetry(job engine.Job) error {
	switch job.CauseCode {
	case cause.ServiceApplyNotActivated, cause.ServiceApplyWaitStopped:
		return errors.New("the activation reservation is closed. Roll back or preview a new delivery")
	}
	return nil
}

// ResolveServiceApply records the operator's decision in the retry transaction,
// after the job's existing approval and role checks. It does not call the device.
func (d *Deployer) ResolveServiceApply(ctx context.Context, tx *sql.Tx, job engine.Job, actor string, resolution *ApplyResolution) error {
	observeOnly := job.CauseEvidence["observeOnly"] == true
	if resolution == nil {
		if job.CauseCode == cause.ServiceApplyUnknown && !observeOnly {
			return errors.New("choose Confirm the service was restarted or Restart again")
		}
		if job.Kind != Kind && job.Kind != KindRollback {
			return nil
		}
		open, err := hasOpenServiceApply(ctx, tx, job.ID)
		if err != nil || !open {
			return err
		}
		return d.resumeServiceApply(ctx, tx, job)
	}
	expected, _ := job.CauseEvidence["applyIntent"].(string)
	if job.State != engine.JobNeedsAttention || job.CauseCode != cause.ServiceApplyUnknown || expected == "" {
		return errors.New("this job has no service-apply decision pending")
	}
	if resolution.Intent != expected {
		return errors.New("this service apply intent is no longer waiting for a decision")
	}
	if observeOnly {
		if resolution.Decision != "check_again" {
			return errors.New("choose Check again to read back certificate activation")
		}
		// Keep the intended row open: only read-back can establish activation.
		return d.resumeServiceApply(ctx, tx, job)
	}
	var decision string
	switch resolution.Decision {
	case "confirm_restarted":
		decision = "confirmed"
	case "restart_again":
		decision = "restart"
	default:
		return errors.New("choose Confirm the service was restarted or Restart again")
	}
	result, err := tx.ExecContext(ctx, `UPDATE service_apply_journal SET state=?,decided_ms=? WHERE intent_id=? AND job_id=? AND state='intended'
		AND EXISTS (SELECT 1 FROM jobs WHERE id=? AND state='needs_attention' AND cause_code=?)`,
		decision, store.Ms(d.Clock.Now()), expected, job.ID, job.ID, cause.ServiceApplyUnknown)
	if err != nil {
		return err
	}
	if count, err := result.RowsAffected(); err != nil || count != 1 {
		return errors.New("this service apply intent is no longer waiting for a decision")
	}
	if err := d.resumeServiceApply(ctx, tx, job); err != nil {
		return err
	}
	return d.Audit.AppendTx(ctx, tx, audit.Event{Actor: actor, Action: "deployment.service_apply_resolved", ObjectType: "deployment",
		ObjectID: job.SubjectID, Detail: audit.MCPDetail(ctx, map[string]any{"job": job.ID, "applyIntent": expected, "decision": resolution.Decision,
			"bindingId": job.CauseEvidence["bindingId"]})})
}

func (d *Deployer) resumeServiceApply(ctx context.Context, tx *sql.Tx, job engine.Job) error {
	state := StatePending
	if job.Kind == KindRollback {
		state = StateRollingBack
	}
	return d.updateIn(ctx, tx, job.SubjectID, func(dep *store.Deployment) { dep.State, dep.LastError = state, "" })
}
