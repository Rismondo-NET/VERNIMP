package deploy

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters"
	"github.com/Rismondo-NET/VERNIMP/internal/approval"
	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/engine"
	"github.com/Rismondo-NET/VERNIMP/internal/remote"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

var ErrUploadResolutionUnavailable = errors.New("this binding has no parked upload to confirm")
var ErrUploadSelectionChanged = errors.New("read-back did not show the previous certificate selection")
var ErrUploadPropagationPending = errors.New("the upload is still within its propagation window")

const atomicUploadIntent = "deployment.upload_intended"

type UploadSelection struct {
	PreviousSelection []string  `json:"previousSelection"`
	CheckedAt         time.Time `json:"checkedAt"`
	Attempt           int       `json:"attempt"`
	AvailableAt       time.Time `json:"availableAt"`
	CanConfirm        bool      `json:"canConfirm"`
}

func (d *Deployer) markAtomicUploadIntent(ctx context.Context, job engine.Job, place store.DeploymentBinding, confirmable bool) error {
	if !confirmable {
		return d.mark(ctx, []store.DeploymentBinding{place}, store.BindWriting)
	}
	return d.DB.Tx(ctx, func(tx *sql.Tx) error {
		if err := store.SetDeploymentBindingState(ctx, tx, place.DeploymentID, place.Key, store.BindWriting); err != nil {
			return err
		}
		return d.Audit.AppendTx(ctx, tx, audit.Event{Actor: "system", Action: atomicUploadIntent,
			ObjectType: "deployment", ObjectID: place.DeploymentID,
			Detail: map[string]any{"job": job.ID, "binding": place.BindingID, "attempt": job.Attempt}})
	})
}

func uploadConfirmationWindow(ctx context.Context, q store.Querier, job engine.Job, bindingID string, delay time.Duration) (intentAt, availableAt time.Time, err error) {
	var ms int64
	err = q.QueryRowContext(ctx, `SELECT ts_ms FROM audit_log
		WHERE object_id=? AND action=? AND json_extract(detail,'$.binding')=? AND json_extract(detail,'$.job')=?
		ORDER BY seq DESC LIMIT 1`, job.SubjectID, atomicUploadIntent, bindingID, job.ID).Scan(&ms)
	if errors.Is(err, sql.ErrNoRows) {
		// Older deliveries only recorded the enclosing bind step's intent.
		// Start their wait at the later park time, which covers any time
		// the step spent on earlier places or preparing the upload.
		var legacy sql.NullInt64
		err = q.QueryRowContext(ctx, `SELECT intent_ms FROM steps WHERE job_id=? AND name=?`, job.ID, stepBind).Scan(&legacy)
		if errors.Is(err, sql.ErrNoRows) || err == nil && !legacy.Valid {
			return time.Time{}, time.Time{}, ErrUploadResolutionUnavailable
		}
		if err != nil {
			return time.Time{}, time.Time{}, err
		}
		intentAt = store.FromNullMs(legacy)
		if job.Updated.After(intentAt) {
			return intentAt, job.Updated.Add(delay), nil
		}
		ms = legacy.Int64
	}
	if err != nil {
		return time.Time{}, time.Time{}, err
	}
	intentAt = store.T(ms)
	return intentAt, intentAt.Add(delay), nil
}

func propagationPendingError(at time.Time) error {
	return fmt.Errorf("%w. Confirmation is available from %s", ErrUploadPropagationPending, at.UTC().Format(time.RFC3339Nano))
}

func uploadPlace(places []store.DeploymentBinding, bindingID string) (store.DeploymentBinding, bool) {
	for _, p := range places {
		if p.BindingID == bindingID && p.State == store.BindWriting && p.SupersededBy == "" {
			return p, true
		}
	}
	return store.DeploymentBinding{}, false
}

// UploadResolutionScope checks the exact place and job through the caller's
// transaction. An empty binding ID only checks whether to show the check action.
func (d *Deployer) UploadResolutionScope(ctx context.Context, q store.Querier, depID, bindingID string) (engine.Job, approval.Scope, error) {
	var job engine.Job
	var sc approval.Scope
	dep, err := store.GetDeployment(ctx, q, depID)
	if err != nil {
		return job, sc, err
	}
	if dep.JobID == "" || dep.State != StateNeedsAttention {
		return job, sc, ErrUploadResolutionUnavailable
	}
	job, err = engine.JobIn(ctx, q, dep.JobID)
	if err != nil {
		return job, sc, err
	}
	ok, err := canRecoverAtomicUpload(ctx, q, job)
	if err != nil {
		return job, sc, err
	}
	if !ok {
		return job, sc, ErrUploadResolutionUnavailable
	}
	consumer, err := store.GetConsumer(ctx, q, dep.ConsumerID)
	if err != nil {
		return job, sc, err
	}
	a, err := d.Adapters.Get(consumer.Adapter)
	if err != nil || consumer.Paused || !a.Manifest().Capabilities.CanConfirmUploadNotApplied {
		return job, sc, ErrUploadResolutionUnavailable
	}
	if bindingID == "" {
		return job, sc, nil
	}
	places, err := store.ListDeploymentBindings(ctx, q, dep.ID)
	if err != nil {
		return job, sc, err
	}
	p, ok := uploadPlace(places, bindingID)
	if !ok {
		return job, sc, ErrUploadResolutionUnavailable
	}
	bindings, err := store.ListBindings(ctx, q, consumer.ID, dep.CertificateID)
	if err != nil {
		return job, sc, err
	}
	if !slices.ContainsFunc(bindings, func(b store.Binding) bool {
		return b.ID == bindingID && (adapters.Binding{Kind: b.Kind, Params: b.Params}).Key() == p.Key
	}) {
		return job, sc, ErrUploadResolutionUnavailable
	}
	cert, err := store.GetCertificate(ctx, q, dep.CertificateID)
	if err != nil {
		return job, sc, err
	}
	return job, approval.Scope{Action: approval.ActionConfirmUploadNotApplied, Certificate: cert.ID, CAProfile: cert.CAProfileID,
		Consumer: consumer.ID, Connection: consumer.ConnectionProfileID, Bindings: []string{bindingID}, Job: job.ID, JobAttempt: job.Attempt}, nil
}

// ResolveUpload reads under the device's lock. Only an administrator's
// explicit confirmation can settle a negative, eventually consistent read.
func (d *Deployer) ResolveUpload(ctx context.Context, jobs *engine.Engine, job engine.Job, bindingID, actor string, confirm bool) (UploadSelection, error) {
	var out UploadSelection
	s, err := d.load(ctx, job)
	if err != nil {
		return out, err
	}
	p, ok := uploadPlace(s.places, bindingID)
	if !ok || s.consumer.Paused {
		return out, ErrUploadResolutionUnavailable
	}
	delay := s.adapter.Manifest().Capabilities.VerificationPropagationDelay
	_, availableAt, err := uploadConfirmationWindow(ctx, d.DB.SQL(), job, bindingID, delay)
	if err != nil {
		return out, err
	}
	if confirm {
		if d.Clock.Now().Before(availableAt) {
			return out, propagationPendingError(availableAt)
		}
		current, scope, err := d.UploadResolutionScope(ctx, d.DB.SQL(), s.dep.ID, bindingID)
		if err != nil {
			return out, err
		}
		if current.ID != job.ID || current.Attempt != job.Attempt {
			return out, ErrUploadResolutionUnavailable
		}
		need, err := d.Approvals.Need(ctx, d.DB.SQL(), scope)
		if err != nil {
			return out, err
		}
		if !need.Covered() {
			return out, &approval.RequiredError{Scope: scope, Need: need}
		}
	}
	if err := d.waitForHost(ctx, s); err != nil {
		return out, err
	}
	ctx = remote.TrackCredentials(ctx)
	t, err := d.target(ctx, s.conn.ID)
	var st adapters.State
	places := []store.DeploymentBinding{p}
	if err == nil {
		st, err = s.adapter.ReadBack(ctx, t, s.dep.ObjectName, selections(places))
	}
	if err != nil {
		if re, ok := remote.As(err); ok {
			switch re.Kind {
			case remote.Unauthorized:
				err = errors.Join(err, d.Rejected(ctx, job, stepBind, re))
			case remote.RateLimited:
				if re.Host != "" {
					delay := max(re.RetryAfter, jobs.Policy.Backoff(1, jobs.Random()))
					err = errors.Join(err, jobs.PauseHost(ctx, re.Host, d.Clock.Now().Add(delay), err.Error()))
				}
			}
		}
		return out, err
	}
	if err := checkAtomicEndpoints(s.adapter.Manifest(), places, st); err != nil {
		return out, err
	}
	if st.Selects(p.Key, s.dep.ObjectName) || !showsPreviousSelection(p, st) {
		return out, ErrUploadSelectionChanged
	}
	checkedAt := d.Clock.Now()
	out = UploadSelection{PreviousSelection: append([]string{}, st.Bindings[p.Key]...), CheckedAt: checkedAt,
		Attempt: job.Attempt, AvailableAt: availableAt, CanConfirm: !checkedAt.Before(availableAt)}
	if !confirm {
		return out, nil
	}
	err = d.DB.Tx(ctx, func(tx *sql.Tx) error {
		current, scope, err := d.UploadResolutionScope(ctx, tx, s.dep.ID, bindingID)
		if err != nil {
			return err
		}
		if current.ID != job.ID || current.Attempt != job.Attempt || scope.Connection != s.conn.ID {
			return ErrUploadResolutionUnavailable
		}
		intentAt, availableAt, err := uploadConfirmationWindow(ctx, tx, current, bindingID, delay)
		if err != nil {
			return err
		}
		now := d.Clock.Now()
		if now.Before(availableAt) || checkedAt.Before(availableAt) {
			return propagationPendingError(availableAt)
		}
		approvalID, err := d.Approvals.Admit(ctx, tx, scope, actor, job.ID)
		if err != nil {
			return err
		}
		if err := markIn(ctx, tx, places, store.BindPlanned); err != nil {
			return err
		}
		if st.EmptySelections[p.Key] {
			if err := store.SetDeploymentBindingConfigured(ctx, tx, s.dep.ID, p.Key, "", out.CheckedAt); err != nil {
				return err
			}
		}
		if err := d.Audit.AppendTx(ctx, tx, audit.Event{Actor: actor, Action: "deployment.upload_confirmed_not_applied",
			ObjectType: "deployment", ObjectID: s.dep.ID, Detail: map[string]any{
				"job": job.ID, "attempt": job.Attempt, "binding": bindingID, "approval": approvalID,
				"previousSelection": out.PreviousSelection, "checkedAt": out.CheckedAt,
				"intentAt": intentAt, "elapsedMs": now.Sub(intentAt).Milliseconds(),
			}}); err != nil {
			return err
		}
		stillOpen, err := canRecoverAtomicUpload(ctx, tx, current)
		if err != nil || stillOpen {
			return err
		}
		return (&atomicRecovery{deployer: d, jobs: jobs}).settled(ctx, tx, job, s.dep)
	})
	return out, err
}
