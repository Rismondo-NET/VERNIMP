package deploy

import (
	"context"
	"database/sql"
	"errors"
	"slices"
	"strconv"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters"
	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/engine"
	"github.com/Rismondo-NET/VERNIMP/internal/remote"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

const KindAtomicRecovery = "read_back_delivery"

const (
	recoverySourceID   = "blocked_job"
	recoveryAttempt    = "blocked_attempt"
	recoveredForVerify = "upload_recovered_for_verify"
)

// AtomicRecoverySpec schedules one bounded read-back job for this parked
// attempt. A later admission of the same or another version shares its cap.
func AtomicRecoverySpec(ctx context.Context, tx *sql.Tx, hold *engine.Parked, connection string) (engine.JobSpec, bool, error) {
	jobID, _ := hold.Evidence["job"].(string)
	original, err := engine.JobIn(ctx, tx, jobID)
	if errors.Is(err, store.ErrNotFound) {
		return engine.JobSpec{}, false, nil
	}
	if err != nil {
		return engine.JobSpec{}, false, err
	}
	eligible, err := canRecoverAtomicUpload(ctx, tx, original)
	if err != nil || !eligible {
		return engine.JobSpec{}, false, err
	}
	lock, err := LockKeyOf(ctx, tx, connection)
	if err != nil {
		return engine.JobSpec{}, false, err
	}
	attempt := strconv.Itoa(original.Attempt)
	return engine.JobSpec{
		Kind: KindAtomicRecovery, IdempotencyKey: KindAtomicRecovery + ":" + original.ID + ":" + attempt,
		SubjectType: "deployment", SubjectID: original.SubjectID, LockKey: lock, Priority: 1,
		Params: map[string]string{ParamDeployment: original.SubjectID, recoverySourceID: original.ID, recoveryAttempt: attempt},
	}, true, nil
}

func canRecoverAtomicUpload(ctx context.Context, q store.Querier, job engine.Job) (bool, error) {
	if job.Kind != Kind || job.State != engine.JobNeedsAttention ||
		job.Params[ParamAtomicBinding] != "true" || job.Params[ParamAtomicApply] == "true" {
		return false, nil
	}
	var exists bool
	err := q.QueryRowContext(ctx, `SELECT EXISTS (
		SELECT 1 FROM deployments d JOIN deployment_bindings p ON p.deployment_id=d.id
		JOIN steps s ON s.job_id=d.job_id WHERE d.id=? AND d.job_id=? AND d.state=? AND d.rollback_job_id=''
		AND p.state=? AND p.superseded_by='' AND s.name=? AND s.state IN (?,?)
		AND EXISTS (SELECT 1 FROM steps plan WHERE plan.job_id=d.job_id AND plan.name=? AND plan.state=?))`,
		job.SubjectID, job.ID, StateNeedsAttention, store.BindWriting, stepBind, engine.StepIntended, engine.StepUnknown,
		stepPlan, engine.StepDone).Scan(&exists)
	return exists, err
}

type atomicRecovery struct {
	deployer *Deployer
	jobs     *engine.Engine
}

func (d *Deployer) AtomicRecoveryHandler(jobs *engine.Engine) engine.Handler {
	return &atomicRecovery{deployer: d, jobs: jobs}
}

func (r *atomicRecovery) Steps(engine.Job) []engine.Step {
	return []engine.Step{{Name: "read_back", Do: r.read, Hosts: r.deployer.hosts}}
}

func (r *atomicRecovery) Gate(context.Context, engine.Job, string) error { return nil }

func (r *atomicRecovery) Rejected(ctx context.Context, job engine.Job, step string, err *remote.Error) error {
	return r.deployer.Rejected(ctx, job, step, err)
}

// An operator retries the original job. Retrying this helper would remove the
// cap even though the original write is still the same attempt.
func (r *atomicRecovery) Retrying(context.Context, *sql.Tx, engine.Job) ([]string, error) {
	return nil, engine.ErrNotRetryable
}

func (r *atomicRecovery) source(ctx context.Context, q store.Querier, recovery engine.Job) (engine.Job, bool, error) {
	job, err := engine.JobIn(ctx, q, recovery.Params[recoverySourceID])
	if errors.Is(err, store.ErrNotFound) {
		return job, false, nil
	}
	if err != nil || strconv.Itoa(job.Attempt) != recovery.Params[recoveryAttempt] {
		return job, false, err
	}
	ok, err := canRecoverAtomicUpload(ctx, q, job)
	return job, ok, err
}

func (r *atomicRecovery) read(ctx context.Context, recovery engine.Job) error {
	d := r.deployer
	job, ok, err := r.source(ctx, d.DB.SQL(), recovery)
	if err != nil || !ok {
		return err
	}
	s, err := d.load(ctx, job)
	if err != nil {
		return err
	}
	if err := pauseGate(s); err != nil {
		return err
	}
	caps := s.adapter.Manifest().Capabilities
	if !caps.EventuallyConsistentReadBack || caps.AsyncExternalActor {
		return remote.Errorf(remote.Terminal, "this adapter does not support automatic upload read-back")
	}
	t, err := d.target(ctx, s.conn.ID)
	if err != nil {
		return err
	}
	req, err := requestVersion(s.ver)
	if err != nil {
		return err
	}
	places := slices.DeleteFunc(slices.Clone(s.places), func(p store.DeploymentBinding) bool {
		return p.State != store.BindWriting || p.SupersededBy != ""
	})
	st, err := s.adapter.ReadBack(ctx, t, s.dep.ObjectName, selections(places))
	if err != nil {
		return err
	}
	if err := checkAtomicEndpoints(s.adapter.Manifest(), places, st); err != nil {
		return err
	}
	ambiguous := false
	err = d.DB.Tx(ctx, func(tx *sql.Tx) error {
		// An operator may have retried or rolled back while the read was in
		// flight. Only the exact parked attempt can accept this evidence.
		_, ok, err := r.source(ctx, tx, recovery)
		if err != nil || !ok {
			return err
		}
		for _, p := range places {
			state, observed := recoveredAtomicSelection(p, s.dep.ObjectName, st)
			if state == store.BindBound {
				// A repaired chain is not settled by the selection, which was
				// right before. Another upload is the operator's decision.
				repair, err := readChainRepair(ctx, tx, job.ID, p.BindingID)
				if err != nil {
					return err
				}
				if repair.Sent != 0 {
					missing, reported := st.MissingChain(p.Key, req.Bundle)
					if observed, _ = repair.over(caps, d.Clock.Now(), reported && len(missing) == 0); observed {
						if err := d.recordChainRepairIn(ctx, tx, s, p, req.Bundle, st); err != nil {
							return err
						}
					}
				}
			}
			if !observed {
				ambiguous = true
				continue
			}
			fp := st.Fingerprints[p.Key]
			if fp == "" && state == store.BindBound {
				fp = s.ver.Fingerprint // the adapter matched the target-native identifier
			}
			if fp != "" || st.EmptySelections[p.Key] {
				if err := store.SetDeploymentBindingConfigured(ctx, tx, s.dep.ID, p.Key, fp, d.Clock.Now()); err != nil {
					return err
				}
			}
			if err := store.SetDeploymentBindingState(ctx, tx, s.dep.ID, p.Key, state); err != nil {
				return err
			}
		}
		if ambiguous {
			return nil
		}
		return r.settled(ctx, tx, job, s.dep)
	})
	if err == nil && ambiguous {
		return atomicUploadPending(caps.CanConfirmUploadNotApplied)
	}
	return err
}

func recoveredAtomicSelection(p store.DeploymentBinding, intended string, st adapters.State) (string, bool) {
	if st.Selects(p.Key, intended) {
		return store.BindBound, true
	}
	// A stale read can show the previous selection even after an upload.
	if !st.SettledSelections[p.Key] {
		return "", false
	}
	return store.BindPlanned, showsPreviousSelection(p, st)
}

func showsPreviousSelection(p store.DeploymentBinding, st adapters.State) bool {
	got, previous := st.Bindings[p.Key], p.Previous
	if st.EmptySelections[p.Key] && !slices.ContainsFunc(previous, func(name string) bool { return name != "" }) {
		return true
	}
	return len(got) > 0 && slices.Equal(got, previous) && slices.ContainsFunc(got, func(name string) bool { return name != "" })
}

func (r *atomicRecovery) settled(ctx context.Context, tx *sql.Tx, job engine.Job, dep store.Deployment) error {
	d := r.deployer
	places, err := store.ListDeploymentBindings(ctx, tx, dep.ID)
	if err != nil {
		return err
	}
	var incomplete *engine.Parked
	if slices.ContainsFunc(places, func(p store.DeploymentBinding) bool {
		return p.SupersededBy != "" || p.State != store.BindBound && p.State != store.BindVerified
	}) {
		why := cause.Cause{Code: cause.AtomicUploadIncomplete}
		incomplete = &engine.Parked{Code: why.Code, Reason: cause.Sentence(why, false)}
		if err := d.recordDeliveryFailureIn(ctx, tx, dep, StateNeedsAttention, stepBind, incomplete.Reason, why); err != nil {
			return err
		}
	} else {
		// The next pass is verification only. It must not enqueue compensation
		// on behalf of this automatic recovery, even when its gate now refuses.
		if _, err := tx.ExecContext(ctx, `UPDATE jobs SET params=json_set(params,?, 'true') WHERE id=?`, "$."+recoveredForVerify, job.ID); err != nil {
			return err
		}
		if err := d.updateIn(ctx, tx, dep.ID, func(dep *store.Deployment) {
			dep.State, dep.LastError, dep.Cause, dep.FailureCode, dep.FailureEvidence = StatePending, "", "", "", nil
			if dep.LastBind.IsZero() {
				dep.LastBind = d.Clock.Now()
			}
		}); err != nil {
			return err
		}
		if err := d.reachedIn(ctx, tx, dep.ID, "bound"); err != nil {
			return err
		}
	}
	if err := r.jobs.SettleParkedStepTx(ctx, tx, job, stepBind, incomplete); err != nil {
		return err
	}
	return d.Audit.CloseAlert(ctx, tx, "job", job.ID, cause.PriorAtomicUploadUnresolved)
}

func (r *atomicRecovery) Finished(ctx context.Context, recovery engine.Job, _ string, failure error) error {
	if failure == nil {
		return nil
	}
	d := r.deployer
	return d.DB.Tx(ctx, func(tx *sql.Tx) error {
		job, ok, err := r.source(ctx, tx, recovery)
		if err != nil || !ok {
			return err
		}
		why := cause.Cause{Code: cause.PriorAtomicUploadUnresolved, Evidence: map[string]any{
			"job": job.ID, "recoveryStopped": true, "readBackCode": cause.Of(failure).Code,
		}}
		return d.Audit.RaiseAlertWithEvidence(ctx, tx, "job", job.ID, why.Code, cause.Sentence(why, false), why.Evidence)
	})
}
