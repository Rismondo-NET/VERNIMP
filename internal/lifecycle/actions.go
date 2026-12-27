package lifecycle

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/acme"
	"github.com/Rismondo-NET/VERNIMP/internal/adapters"
	"github.com/Rismondo-NET/VERNIMP/internal/adcs"
	"github.com/Rismondo-NET/VERNIMP/internal/approval"
	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/backup"
	causes "github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/deploy"
	"github.com/Rismondo-NET/VERNIMP/internal/engine"
	"github.com/Rismondo-NET/VERNIMP/internal/remote"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/workerchan"
)

// ConditionExpiring is raised when a certificate is close to expiry without a
// newer version.
const ConditionExpiring = "expiring"

func (s *Service) certificate(ctx context.Context, id string) (store.Certificate, error) {
	return s.certificateForJob(ctx, s.DB.SQL(), id, "")
}

func (s *Service) certificateForJob(ctx context.Context, q store.Querier, id, job string) (store.Certificate, error) {
	c, err := store.CertificateForJob(ctx, q, id, job)
	if err != nil {
		return c, err
	}
	if c.Archived {
		return c, conflictf("restore the archived certificate first")
	}
	ca, err := store.GetCAProfile(ctx, q, c.CAProfileID)
	if err != nil {
		return c, err
	}
	return c, s.Environments.CheckCAProfile(ctx, q, ca)
}

// ConditionApproval is the alert of work that waits for an approval nobody has
// given.
const ConditionApproval = "approval_missing"

// admit is the admission step of a job: in the transaction that creates it, the
// approval that covers it is found and, when single-use, spent.
func (s *Service) admit(sc approval.Scope, actor string) func(context.Context, *sql.Tx, string) (string, error) {
	return func(ctx context.Context, tx *sql.Tx, jobID string) (string, error) {
		if err := recheckTeamAuthorization(ctx, tx); err != nil {
			return "", err
		}
		if sc.Action == approval.ActionIssue {
			if _, err := s.checkIssueOwner(ctx, tx, sc.Certificate, jobID); err != nil {
				return "", err
			}
			version, err := store.LatestVersion(ctx, tx, sc.Certificate)
			if err != nil && !errors.Is(err, store.ErrNotFound) {
				return "", err
			}
			if err == nil && s.Clock.Now().Before(version.NotAfter) {
				return "", conflictf("a valid version exists; redeploy it, or use force renewal for a new one")
			}
			if err := s.checkOrderNames(ctx, tx, sc.Certificate, jobID); err != nil {
				return "", err
			}
		}
		grant, err := s.Approvals.Admit(ctx, tx, sc, actor, jobID)
		if err == nil && (sc.Action == approval.ActionIssue || sc.Action == approval.ActionForceRenew) {
			if req, ok := ctx.Value(portalIssueKey{}).(store.CertificateRequest); ok && req.Production && grant != req.ApprovalID {
				return "", conflictf("the approval does not belong to this request")
			}
			err = s.linkRequestIssue(ctx, tx, sc.Certificate, jobID)
		}
		return grant, err
	}
}

// require refuses, before anything is changed, an action that no approval covers.
// The approval is spent later, in the transaction that records the intent; this
// only keeps a refused request from leaving anything behind.
func (s *Service) require(ctx context.Context, sc approval.Scope) error {
	n, err := s.Approvals.Need(ctx, s.DB.SQL(), sc)
	if err != nil {
		return err
	}
	if !n.Covered() {
		return &approval.RequiredError{Scope: sc, Need: n}
	}
	return nil
}

// issueScope is what issuing a certificate involves.
func issueScope(action string, c store.Certificate) approval.Scope {
	return approval.Scope{Action: action, Certificate: c.ID, CAProfile: c.CAProfileID, DNSProfiles: c.DNSProfileIDs, TemplateVersionID: c.TemplateVersionID}
}

// deliveryScope is what delivering a certificate to a consumer involves.
func (s *Service) deliveryScope(ctx context.Context, q store.Querier, action string, c store.Certificate, consumer store.Consumer) (approval.Scope, error) {
	sc := approval.Scope{Action: action, Certificate: c.ID, CAProfile: c.CAProfileID, Consumer: consumer.ID, Connection: consumer.ConnectionProfileID, TemplateVersionID: c.TemplateVersionID}
	bindings, err := store.ListBindings(ctx, q, consumer.ID, c.ID)
	if err != nil {
		return sc, err
	}
	for _, b := range bindings {
		sc.Bindings = append(sc.Bindings, b.ID)
	}
	return sc, nil
}

func (s *Service) issueJobs(ctx context.Context, certificateID string) ([]engine.Job, error) {
	return s.Engine.JobsOf(ctx, acme.Kind, certificateID) // newest first, all of them
}

func (s *Service) submitIssue(ctx context.Context, actor string, c store.Certificate, key, action string) (engine.Job, bool, error) {
	spec, err := s.issueSpec(ctx, actor, c, key, action)
	if err != nil {
		return engine.Job{}, false, err
	}
	return s.Engine.Submit(ctx, spec)
}

func (s *Service) issueSpec(ctx context.Context, actor string, c store.Certificate, key, action string) (engine.JobSpec, error) {
	params, err := s.issueParams(ctx, c, action)
	if err != nil {
		return engine.JobSpec{}, err
	}
	return engine.JobSpec{
		Kind: acme.Kind, IdempotencyKey: key, SubjectType: "certificate", SubjectID: c.ID,
		LockKey: "certificate:" + c.ID, Params: params, Actor: actor,
		Admit: s.admit(issueScope(action, c), actor),
	}, nil
}

func renewalKey(certificateID, afterVersion string, failures int) string {
	if afterVersion == "" {
		afterVersion = "none"
	}
	return fmt.Sprintf("issue:%s:after:%s:%d", certificateID, afterVersion, failures)
}

// doIssue requests a first certificate, or one to replace an expired version. It
// never issues while a valid version exists.
func (s *Service) doIssue(ctx context.Context, actor, certificateID string) (engine.Job, bool, error) {
	var none engine.Job
	cert, err := s.certificate(ctx, certificateID)
	if err != nil {
		return none, false, err
	}
	after := ""
	if v, err := store.LatestVersion(ctx, s.DB.SQL(), certificateID); err == nil {
		if s.Clock.Now().Before(v.NotAfter) {
			return none, false, conflictf("a valid version exists; redeploy it, or use force renewal for a new one")
		}
		after = v.ID
	} else if !errors.Is(err, store.ErrNotFound) {
		return none, false, err
	}
	jobs, err := s.issueJobs(ctx, certificateID)
	if err != nil {
		return none, false, err
	}
	failures := 0
	var paused []string
	recovery, err := s.IssueRecovery(ctx, jobs)
	if err != nil {
		return none, false, err
	}
	for _, j := range jobs {
		switch j.State {
		case engine.JobQueued, engine.JobRunning:
			return j, false, nil
		case engine.JobNeedsAttention:
			// A clock hold never ordered anything. A closed ACME job cannot
			// be retried. A new approved issuance replaces either hold.
			if j.CauseCode != causes.ClockOffset && recovery[j.ID] != "closed" {
				return none, false, conflictf("issue job %s needs attention; retry it", j.ID)
			}
			paused = append(paused, j.ID)
			failures++
		case engine.JobFailed, engine.JobCancelled:
			failures++
		}
	}
	// The pause is withdrawn only once the issuance that replaces it exists: a
	// request that is refused leaves it as it was.
	job, created, err := s.submitIssue(ctx, actor, cert, renewalKey(certificateID, after, failures), approval.ActionIssue)
	if err != nil {
		return job, created, err
	}
	for _, id := range paused {
		if err := s.Engine.Cancel(ctx, id, actor, "replaced by an issuance an administrator asked for"); err != nil {
			return job, created, err
		}
	}
	return job, created, nil
}

// doForceRenew orders a new certificate although a valid one exists. It is its
// own administrator action; retry and redeploy never reach it.
//
// prepare is the one of forceRenewAs.
func (s *Service) doForceRenew(ctx context.Context, actor, certificateID, requestKey string, choice ReissueChoice, prepare func(tx *sql.Tx, jobID string) error) (engine.Job, bool, error) {
	var none engine.Job
	cert, err := s.certificate(ctx, certificateID)
	if err != nil {
		return none, false, err
	}
	if requestKey == "" {
		requestKey = store.NewID("req")
	}
	return s.forceRenewAs(ctx, actor, cert, requestKey, choice, prepare)
}

// forceRenewAs orders a certificate as cert describes it. prepare stores that
// description, and whatever belongs to it, in the transaction that creates the
// job: the change and the order exist together or not at all.
func (s *Service) forceRenewAs(ctx context.Context, actor string, cert store.Certificate, requestKey string, choice ReissueChoice, prepare func(tx *sql.Tx, jobID string) error) (engine.Job, bool, error) {
	var none engine.Job
	certificateID := cert.ID
	key := "force:" + certificateID + ":" + requestKey
	spec, err := s.issueSpec(ctx, actor, cert, key, approval.ActionForceRenew)
	if err != nil {
		return none, false, err
	}
	if choice.Delivery != "" {
		spec.Params[approval.ReissueDeliveryParam] = choice.Delivery
	}
	if !choice.change.Empty() {
		spec.Params[store.ChangeParam] = store.JSONString(choice.change)
	}
	if choice.yields {
		spec.Priority = -1
	}
	admit := spec.Admit
	if choice.Delivery == approval.ReissueAfter {
		// A later retry can change the job's approval without changing which
		// confirmation named the bindings for the resulting version.
		spec.Params[approval.ReissueApprovalParam] = choice.ApprovalID
		admit = func(ctx context.Context, tx *sql.Tx, jobID string) (string, error) {
			return s.Approvals.SpendReissue(ctx, tx, choice.ApprovalID, actor, jobID, cert, choice.item)
		}
	}
	spec.Admit = func(ctx context.Context, tx *sql.Tx, id string) (string, error) {
		if prepare != nil {
			if err := prepare(tx, id); err != nil {
				return "", err
			}
		}
		if err := s.checkOrderNames(ctx, tx, certificateID, id); err != nil {
			return "", err
		}
		grant, err := admit(ctx, tx, id)
		if err != nil {
			return "", err
		}
		jobs, err := s.checkIssueOwner(ctx, tx, certificateID, id)
		if err != nil {
			return "", err
		}
		// Force-renew keys are supplied by the caller. Unlike scheduled
		// keys they do not capture which version the operator replaced.
		if _, err := tx.ExecContext(ctx, `UPDATE jobs SET params=json_set(params,'$.after_version',COALESCE((
			SELECT id FROM versions WHERE certificate_id=? ORDER BY created_ms DESC,rowid DESC LIMIT 1),''))
			WHERE id=?`, certificateID, id); err != nil {
			return "", err
		}
		for _, j := range jobs {
			if j.ID == id {
				continue
			}
			if j.State == engine.JobNeedsAttention {
				if err := s.abandonIssue(ctx, tx, j); errors.Is(err, acme.ErrFinalised) {
					if h, ok := s.issuers().forJob(j).(replacementConflict); ok {
						message, err := h.ReplacementConflict(ctx, tx, j.ID)
						if err != nil {
							return "", err
						}
						return "", conflictf("%s", message)
					}
					return "", errCollectFirst
				} else if err != nil {
					return "", err
				}
				if err := s.Engine.CancelIn(ctx, tx, j.ID, actor, "replaced by a forced renewal"); err != nil {
					return "", err
				}
			}
		}
		return grant, nil
	}
	return s.Engine.Submit(ctx, spec)
}

// deliver creates the deployment and its job for one version and consumer. The
// deployment id follows from the key, so repeating the call changes nothing.
func (s *Service) deliver(ctx context.Context, actor, key string, v store.Version, consumerID, mode, action string, acknowledgements map[string]string) (store.Deployment, engine.Job, bool, error) {
	return s.deliverVersion(ctx, actor, key, v, consumerID, mode, action, acknowledgements, false, nil)
}

var errAlreadyDelivered = errors.New("delivery of this version already exists")
var errDeliveryChanged = errors.New("scheduled delivery changed before admission")

func (s *Service) deliverVersion(ctx context.Context, actor, key string, v store.Version, consumerID, mode, action string, acknowledgements map[string]string, reissue bool, review *RedeployReview) (store.Deployment, engine.Job, bool, error) {
	sum := sha256.Sum256([]byte(key))
	id := "dep_" + hex.EncodeToString(sum[:12])
	now := s.Clock.Now()
	params := map[string]string{deploy.ParamDeployment: id, "action": action}
	if reissue {
		params[approval.ReissueDeliveryParam] = approval.ReissueAfter
	}
	if mode != "" {
		params[deploy.ParamMode] = mode
	}
	var job engine.Job
	var created bool
	consumer, err := store.GetConsumer(ctx, s.DB.SQL(), consumerID)
	if err != nil {
		return store.Deployment{}, job, false, err
	}
	adapter, err := s.Adapters.Get(consumer.Adapter)
	if err != nil {
		return store.Deployment{}, job, false, err
	}
	if adapter.Manifest().Capabilities.ReceivesPrivateKey {
		if err := checkVersionKey(ctx, s.DB.SQL(), v, consumer.ConnectionProfileID); err != nil {
			return store.Deployment{}, job, false, err
		}
	}
	if _, atomic := adapter.(adapters.AtomicBindingAdapter); atomic {
		if mode == deploy.ModeImport {
			return store.Deployment{}, job, false, invalid("this target uploads and selects the certificate together; import-only is not supported")
		}
		params[deploy.ParamAtomicBinding] = "true"
	}
	if _, applies := adapter.(adapters.BindingApplyAdapter); applies {
		params[deploy.ParamAtomicApply] = "true"
	}
	if len(acknowledgements) != 0 {
		params[deploy.ParamLossyRollback] = store.JSONString(acknowledgements)
		params[deploy.ParamLossyActor] = actor
	}
	cert, err := store.GetCertificate(ctx, s.DB.SQL(), v.CertificateID)
	if err != nil {
		return store.Deployment{}, job, false, err
	}
	scope, err := s.deliveryScope(ctx, s.DB.SQL(), action, cert, consumer)
	if err != nil {
		return store.Deployment{}, job, false, err
	}
	scheduled := actor == "system" && action == approval.ActionDeliver
	if scheduled {
		params[deploy.ParamScheduled] = deploy.ForScheduler
		if err := checkSwitchDelivery(ctx, s.DB.SQL(), actor, consumerID, v, nil); err != nil {
			return store.Deployment{}, job, false, err
		}
		// A wake-up or restart can find the delivery still blocked. Establish
		// that without inserting a deployment that would have to roll back.
		if adapter.Manifest().Capabilities.AsyncExternalActor {
			if err := workerchan.CheckDeliveryMode(ctx, s.DB.SQL(), consumer.ConnectionProfileID); err != nil {
				return store.Deployment{}, job, false, err
			}
		}
		if !reissue {
			bindings, err := store.ListBindings(ctx, s.DB.SQL(), consumerID, v.CertificateID)
			if err != nil {
				return store.Deployment{}, job, false, err
			}
			autoScope, err := s.Approvals.ManualDeliveryScope(ctx, s.DB.SQL(), scope, v.ID)
			if err != nil {
				return store.Deployment{}, job, false, err
			}
			autoScope.Untouched = untouched(bindings, key)
			if err := s.require(ctx, autoScope); err != nil {
				return store.Deployment{}, job, false, err
			}
		}
	}
	// The deployment, its job and the link between them are one transaction: a
	// crash cannot leave a deployment that no job will ever run.
	var held *engine.Parked
	err = s.DB.Tx(ctx, func(tx *sql.Tx) error {
		if err := recheckTeamAuthorization(ctx, tx); err != nil {
			return err
		}
		if err := requireUnarchived(ctx, tx, v.CertificateID); err != nil {
			return err
		}
		if mode != deploy.ModeImport {
			if err := checkSwitchDelivery(ctx, tx, actor, consumerID, v, review); err != nil {
				return err
			}
		}
		if review != nil {
			bindings, err := store.ListBindings(ctx, tx, consumerID, v.CertificateID)
			if err != nil {
				return err
			}
			if review.VersionID != v.ID || !deploy.PinDeliveryBindings(params, bindings, review.Bindings) {
				return conflictf("the version or bindings changed. Review the certificate again")
			}
			if review.BindingSwitch {
				// A renewal or an endpoint edit can occur between switching and
				// explicit delivery. Validate the actual leaf and destinations.
				live, err := store.GetConsumer(ctx, tx, consumerID)
				if err != nil {
					return err
				}
				current, err := store.GetCertificate(ctx, tx, v.CertificateID)
				if err != nil {
					return err
				}
				if live.Paused || current.Paused || live.Environment != current.Environment || live.Adapter != consumer.Adapter {
					return conflictf("resume delivery and review the current destination")
				}
				for _, b := range bindings {
					if err := s.checkSwitchVersion(ctx, tx, adapter, b, current, v); err != nil {
						return err
					}
				}
			}
			// Admit exactly the destinations pinned above, including the
			// connection whose identity the reviewer saw.
			scope.Bindings = nil
			for _, b := range bindings {
				if b.ConnectionProfileID != scope.Connection {
					return conflictf("the connection changed. Review the certificate again")
				}
				scope.Bindings = append(scope.Bindings, b.ID)
			}
		}
		var release []string
		if action == approval.ActionDeliver {
			var err error
			if scheduled && strings.HasPrefix(key, redeliveryPrefix) {
				if err := s.admitRedelivery(ctx, tx, consumerID, key, v, params); err != nil {
					return err
				}
			}
			release, err = prepareFirstDelivery(ctx, tx, v, consumerID, key, actor == "system", scope.Bindings, params)
			if err != nil {
				return err
			}
			targets := strings.Split(params[deploy.ParamDeliveryTargets], ",")
			scope.Untouched = slices.DeleteFunc(slices.Clone(scope.Bindings), func(id string) bool { return slices.Contains(targets, id) })
			if mode == "" {
				if err := s.markRedelivery(ctx, tx, v, consumerID, scheduled, params); err != nil {
					return err
				}
			}
		}
		// A manual delivery may have won the race since the scheduler read
		// the pair. A subsequent pass handles any newly requested places.
		if scheduled {
			// A renewal can finish while this pass is still planning deliveries.
			// Never queue its predecessor or spend approval after a pause.
			var current bool
			if err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM certificates c
				JOIN bindings b ON b.certificate_id=c.id JOIN active_consumers u ON u.id=b.consumer_id
				WHERE c.id=? AND c.paused=0 AND u.id=? AND u.paused=0 AND u.connection_profile_id=?
				AND ?=(SELECT id FROM versions WHERE certificate_id=c.id ORDER BY created_ms DESC,rowid DESC LIMIT 1))`,
				v.CertificateID, consumerID, consumer.ConnectionProfileID, v.ID).Scan(&current); err != nil {
				return err
			}
			if !current {
				return errDeliveryChanged
			}
		}
		if reissue || scheduled && !strings.HasPrefix(key, "first:") && !strings.HasPrefix(key, redeliveryPrefix) {
			exists, err := operatorDelivered(ctx, tx, v.ID, consumerID)
			if err != nil {
				return err
			}
			if exists {
				return errAlreadyDelivered
			}
		}
		if revoked, err := store.VersionDeliveryBlocked(ctx, tx, v.ID); err != nil || revoked {
			if err != nil {
				return err
			}
			return conflictf("this certificate version has been revoked, is on hold for ACME revocation, or its private key leaked")
		}
		if v.ImportRestriction != "" {
			var bindings []store.Binding
			if mode != deploy.ModeImport {
				var err error
				bindings, err = store.ListBindings(ctx, tx, consumerID, v.CertificateID)
				if err != nil {
					return err
				}
			}
			if err := store.CheckImportedVersionPlacement(ctx, tx, v, bindings, nil); err != nil {
				if errors.Is(err, store.ErrDiscoveryImportPlacement) {
					why := causes.Cause{Code: causes.DiscoveryImportRestricted}
					return causes.With(conflictf("%s", causes.Sentence(why, false)), why.Code, nil)
				}
				return err
			}
			if v.ImportRestriction != store.DiscoveryImportExpired && !now.Before(v.NotAfter) {
				return conflictf("this version has expired")
			}
		}
		if adapter.Manifest().Capabilities.AsyncExternalActor {
			if err := workerchan.CheckDeliveryMode(ctx, tx, consumer.ConnectionProfileID); err != nil {
				return err
			}
		}
		if adapter.Manifest().Capabilities.EventuallyConsistentReadBack {
			bindings, err := store.ListBindings(ctx, tx, consumer.ID, cert.ID)
			if err != nil {
				return err
			}
			places := make([]adapters.Binding, 0, len(bindings))
			for _, b := range bindings {
				places = append(places, adapters.Binding{Kind: b.Kind, Params: b.Params})
			}
			hold, err := deploy.UnresolvedAtomicWrite(ctx, tx, consumer.ConnectionProfileID, places, id, id)
			if err != nil {
				return err
			}
			if hold != nil {
				recovery, eligible, err := deploy.AtomicRecoverySpec(ctx, tx, hold, consumer.ConnectionProfileID)
				if err != nil {
					return err
				}
				if eligible {
					recovery.Actor = actor
					check, _, err := s.Engine.SubmitTx(ctx, tx, recovery)
					if err != nil {
						return err
					}
					hold.Evidence["recoveryChecking"] = check.State == engine.JobQueued || check.State == engine.JobRunning
					hold.Evidence["recoveryStopped"] = check.State == engine.JobNeedsAttention || check.State == engine.JobFailed
					hold.Reason = causes.Sentence(hold.Cause(), false)
				}
				// Commit only the independent read-back job. The requested
				// delivery must still pass admission on a later pass.
				held = hold
				return nil
			}
		}
		// Read the current window in the admission transaction, after any
		// independent recovery read-back. Existing jobs never pass this gate.
		if scheduled {
			live, err := store.GetConsumer(ctx, tx, consumerID)
			if err != nil {
				return err
			}
			rule, err := ScheduleIn(ctx, tx, live, v.CertificateID)
			if err != nil {
				return err
			}
			if _, _, closed := OutsideDeliveryWindow(rule, s.Clock.Now()); closed {
				return errOutsideWindow
			}
		}
		err := store.CreateDeployment(ctx, tx, store.Deployment{
			ID: id, VersionID: v.ID, ConsumerID: consumerID, CertificateID: v.CertificateID, Mode: mode, Created: now, Updated: now,
		})
		if err != nil && !errors.Is(err, store.ErrConflict) {
			return err
		}
		// The lock is read in the transaction that submits the job: a device
		// that is identified meanwhile moves the waiting jobs, this one included.
		lock, err := deploy.LockKeyOf(ctx, tx, consumer.ConnectionProfileID)
		if err != nil {
			return err
		}
		job, created, err = s.Engine.SubmitTx(ctx, tx, engine.JobSpec{
			Kind: deploy.Kind, IdempotencyKey: key, SubjectType: "deployment", SubjectID: id,
			LockKey: lock, Params: params, Actor: actor,
			Admit: func(ctx context.Context, tx *sql.Tx, jobID string) (string, error) {
				// Admission only runs for a new job. Replaying a request key
				// still returns the job it created, even after it finished.
				if review != nil && review.BindingSwitch {
					result, err := tx.ExecContext(ctx, `UPDATE binding_switches SET pending=0 WHERE pending=1 AND binding_id IN (SELECT id FROM bindings WHERE consumer_id=? AND certificate_id=?)`, consumerID, v.CertificateID)
					if err != nil {
						return "", err
					}
					if n, err := result.RowsAffected(); err != nil || n == 0 {
						return "", conflictf("the switch is no longer waiting for delivery. Review the current jobs")
					}
				} else if review != nil {
					if err := review.checkPrevious(ctx, tx, consumerID, v.CertificateID, id); err != nil {
						return "", err
					}
				}
				if mode != deploy.ModeImport {
					if err := deploy.CheckServiceApply(ctx, tx, scope.Connection, scope.Bindings, jobID); err != nil {
						return "", serviceApplyConflict(err)
					}
				}
				if reissue {
					return s.Approvals.AdmitReissueDelivery(ctx, tx, v, scope, jobID)
				}
				sc, err := s.Approvals.ManualDeliveryScope(ctx, tx, scope, v.ID)
				if err != nil {
					return "", err
				}
				return s.Approvals.Admit(ctx, tx, sc, actor, jobID)
			},
		})
		if err != nil {
			return err
		}
		if created {
			if err := s.releaseFirstDelivery(ctx, tx, actor, job.ID, release); err != nil {
				return err
			}
		}
		if created && actor != "system" && !audit.Scheduled(ctx) {
			if _, err := s.deliveredNow(ctx, tx, actor, job.ID); err != nil {
				return err
			}
		}
		if created && mode != deploy.ModeImport {
			linked := scope.Bindings
			if targets := params[deploy.ParamDeliveryTargets]; targets != "" {
				linked = strings.Split(targets, ",")
			}
			if err := linkRequestDelivery(ctx, tx, id, v, consumerID, scope.Connection, linked); err != nil {
				return err
			}
		}
		_, err = tx.ExecContext(ctx, `UPDATE deployments SET job_id=? WHERE id=? AND job_id=''`, job.ID, id)
		return err
	})
	if err != nil {
		return store.Deployment{}, job, false, err
	}
	if held != nil {
		return store.Deployment{}, job, false, causes.With(conflictf("%s", held.Reason), held.Code, held.Evidence)
	}
	dep, err := store.GetDeployment(ctx, s.DB.SQL(), id)
	return dep, job, created, err
}

func serviceApplyConflict(err error) error {
	if causes.Of(err).Code == causes.ServiceApplyBlocked {
		return fmt.Errorf("%w: %w", ErrConflict, err)
	}
	return err
}

// doRedeploy delivers an existing, still valid version again. It never contacts a
// certificate authority.
func (s *Service) doRedeploy(ctx context.Context, actor, versionID, consumerID, requestKey string, acknowledgements map[string]string, review *RedeployReview) (store.Deployment, engine.Job, bool, error) {
	var dep store.Deployment
	var job engine.Job
	v, err := store.GetVersion(ctx, s.DB.SQL(), versionID)
	if err != nil {
		return dep, job, false, err
	}
	cert, err := s.certificate(ctx, v.CertificateID)
	if err != nil {
		return dep, job, false, err
	}
	consumer, err := store.GetConsumer(ctx, s.DB.SQL(), consumerID)
	if err != nil {
		return dep, job, false, err
	}
	bindings, err := store.ListBindings(ctx, s.DB.SQL(), consumer.ID, cert.ID)
	if err != nil {
		return dep, job, false, err
	}
	if len(bindings) == 0 {
		return dep, job, false, conflictf("the certificate is not paired with this consumer; an administrator has to create the binding")
	}
	if v.ImportRestriction == "" && !s.Clock.Now().Before(v.NotAfter) {
		return dep, job, false, conflictf("this version has expired")
	}
	if requestKey == "" {
		requestKey = store.NewID("req")
	}
	return s.deliverVersion(ctx, actor, "redeploy:"+v.ID+":"+consumer.ID+":"+requestKey, v, consumer.ID, "", approval.ActionDeliver, acknowledgements, false, review)
}

func (r RedeployReview) checkPrevious(ctx context.Context, tx *sql.Tx, consumerID, certificateID, submitting string) error {
	// ListDeployments uses the same newest-first order as the console.
	history, err := store.ListDeployments(ctx, tx, consumerID)
	if err != nil {
		return err
	}
	for _, d := range history {
		if d.CertificateID != certificateID || d.Retired || d.ID == submitting {
			continue
		}
		if d.ID == r.PreviousDeploymentID && d.Mode == "deploy" && d.State == deploy.StateSucceeded &&
			d.SupersededBy == "" && d.RollbackJobID == "" && d.VersionID != r.VersionID {
			return nil
		}
		break
	}
	return conflictf("the previous delivery changed. Review the certificate and its jobs before continuing")
}

// doImportOnly stages and imports a version on a consumer and selects it nowhere.
// It needs no pairing, so it is an administrator action: the certificate and its
// private key go to the target and nothing that is served changes. The
// deployment ends at "imported".
func (s *Service) doImportOnly(ctx context.Context, actor, versionID, consumerID, requestKey string) (store.Deployment, engine.Job, bool, error) {
	var dep store.Deployment
	var job engine.Job
	v, err := store.GetVersion(ctx, s.DB.SQL(), versionID)
	if err != nil {
		return dep, job, false, err
	}
	if _, err := s.certificate(ctx, v.CertificateID); err != nil {
		return dep, job, false, err
	}
	consumer, err := store.GetConsumer(ctx, s.DB.SQL(), consumerID)
	if err != nil {
		return dep, job, false, err
	}
	if adapter, err := s.Adapters.Get(consumer.Adapter); err == nil && adapter.Manifest().Capabilities.AsyncExternalActor {
		return dep, job, false, conflictf("an asynchronous delivery must name an approved binding")
	}
	if v.ImportRestriction == "" && !s.Clock.Now().Before(v.NotAfter) {
		return dep, job, false, conflictf("this version has expired")
	}
	if requestKey == "" {
		requestKey = store.NewID("req")
	}
	return s.deliver(ctx, actor, "import:"+v.ID+":"+consumer.ID+":"+requestKey, v, consumer.ID, deploy.ModeImport, approval.ActionImportOnly, nil)
}

// rollbackScope is what rolling back a delivery involves. A rollback is the
// rollback of a delivery: the newest delivery of the binding's certificate to the
// consumer that included this binding and changed a selection. What is
// restored is every place that delivery changed, and the scope, and so the
// approval, name all of them.
func (s *Service) rollbackScope(ctx context.Context, q store.Querier, action string, consumer store.Consumer, bindingID string) (approval.Scope, store.Deployment, error) {
	var none store.Deployment
	bindings, err := store.ListConsumerBindings(ctx, q, consumer.ID)
	if err != nil {
		return approval.Scope{}, none, err
	}
	i := slices.IndexFunc(bindings, func(b store.Binding) bool { return b.ID == bindingID })
	if i < 0 {
		return approval.Scope{}, none, store.ErrNotFound
	}
	cert, err := s.certificate(ctx, bindings[i].CertificateID)
	if err != nil {
		return approval.Scope{}, none, err
	}
	dep, _, err := s.rollbackTarget(ctx, consumer.ID, cert.ID, bindingID)
	if err != nil {
		return approval.Scope{}, none, err
	}
	sc, err := s.deploymentRollbackScope(ctx, q, action, consumer, cert, dep)
	return sc, dep, err
}

func (s *Service) deploymentRollbackScope(ctx context.Context, q store.Querier, action string, consumer store.Consumer, cert store.Certificate, dep store.Deployment) (approval.Scope, error) {
	if first, err := initializationDelivery(ctx, q, dep); err != nil || first {
		if err == nil {
			err = refusal(conflictf, causes.InitializeNoRollback, map[string]any{"deployment": dep.ID})
		}
		return approval.Scope{}, err
	}
	all, err := store.ListDeploymentBindings(ctx, q, dep.ID)
	if err != nil {
		return approval.Scope{}, err
	}
	adapter, err := s.Adapters.Get(consumer.Adapter)
	if err != nil {
		return approval.Scope{}, err
	}
	places := deploy.RestorablePlaces(adapter.Manifest(), dep, all)
	if err := deploy.CheckRollbackOwnership(ctx, q, dep, places); err != nil {
		return approval.Scope{}, conflictf("%v", err)
	}
	if len(places) == 0 {
		return approval.Scope{}, conflictf("delivery %s has no places to restore", dep.ID)
	}
	sc := approval.Scope{Action: action, Certificate: cert.ID, CAProfile: cert.CAProfileID, Consumer: consumer.ID, Connection: consumer.ConnectionProfileID, Deployment: dep.ID}
	for _, p := range places {
		leaked, err := store.CertificateKeyLeaked(ctx, q, p.ReplacesFingerprint)
		if err != nil {
			return approval.Scope{}, err
		}
		sc.Bindings = append(sc.Bindings, p.BindingID)
		sc.Places = append(sc.Places, approval.Place{BindingID: p.BindingID, Kind: p.Kind, Params: p.Params, ControlChannel: p.ControlChannel,
			Current: dep.ObjectName, Restores: p.Replaces, LeakedKey: leaked})
	}
	return sc, nil
}

// doRollback restores what the newest delivery of a binding's certificate to the
// consumer selected before it changed anything. It is the same stages back to
// the recorded values and ends in a probe by this server. Asking again for the
// same delivery returns the same job. The binding names the delivery; the
// rollback restores every place that delivery changed, the management binding
// among them, so the approval has to name the delivery and all of them.
func (s *Service) doRollback(ctx context.Context, actor, consumerID, bindingID string) (store.Deployment, engine.Job, bool, error) {
	var none store.Deployment
	var noJob engine.Job
	consumer, err := store.GetConsumer(ctx, s.DB.SQL(), consumerID)
	if err != nil {
		return none, noJob, false, err
	}
	if err := workerchan.CheckDeliveryMode(ctx, s.DB.SQL(), consumer.ConnectionProfileID); err != nil {
		return none, noJob, false, err
	}
	scope, dep, err := s.rollbackScope(ctx, s.DB.SQL(), approval.ActionRollback, consumer, bindingID)
	if err != nil {
		return none, noJob, false, err
	}
	return s.submitRollback(ctx, actor, consumer, dep, scope, bindingID, nil)
}

func (s *Service) submitRollback(ctx context.Context, actor string, consumer store.Consumer, dep store.Deployment, scope approval.Scope, bindingID string, review *RollbackReview) (store.Deployment, engine.Job, bool, error) {
	var none store.Deployment
	var noJob engine.Job
	conn, err := store.GetConnectionProfile(ctx, s.DB.SQL(), consumer.ConnectionProfileID)
	if err != nil {
		return none, noJob, false, err
	}
	deliveryJob, err := s.Engine.Job(ctx, dep.JobID)
	if err != nil {
		return none, noJob, false, err
	}
	key := deploy.RollbackKey(dep.ID, deliveryJob.Attempt)
	if job, err := s.Engine.JobByKey(ctx, key); err == nil {
		switch job.State {
		case engine.JobFailed, engine.JobNeedsAttention:
			return dep, job, false, conflictf("the rollback job %s did not finish; retry it", job.ID)
		}
		return dep, job, false, nil
	}
	active, err := s.Engine.Active(ctx)
	if err != nil {
		return none, noJob, false, err
	}
	for _, j := range active {
		if j.LockKey == deploy.LockKey(conn) && j.Kind == deploy.Kind {
			return none, noJob, false, conflictf("a delivery to this device is still running (job %s)", j.ID)
		}
	}
	if err := s.require(ctx, scope); err != nil {
		return none, noJob, false, err
	}
	spec := deploy.RollbackSpec(dep, deploy.LockKey(conn), deliveryJob.Attempt, actor, approval.ActionRollback)
	spec.Params[deploy.ParamPlaces] = deploy.PlacesParam(scope.Bindings)
	if deliveryJob.Params[deploy.ParamAtomicApply] == "true" {
		spec.Params[deploy.ParamAtomicApply] = "true"
	}
	spec.Admit = func(ctx context.Context, tx *sql.Tx, jobID string) (string, error) {
		if err := requireUnarchived(ctx, tx, dep.CertificateID); err != nil {
			return "", err
		}
		if err := workerchan.CheckDeliveryMode(ctx, tx, consumer.ConnectionProfileID); err != nil {
			return "", err
		}
		if err := deploy.CheckServiceApply(ctx, tx, scope.Connection, scope.Bindings, jobID); err != nil {
			return "", serviceApplyConflict(err)
		}
		current, err := store.GetDeployment(ctx, tx, dep.ID)
		if err != nil {
			return "", err
		}
		planned, err := store.ListDeploymentBindings(ctx, tx, dep.ID)
		if err != nil {
			return "", err
		}
		adapter, err := s.Adapters.Get(consumer.Adapter)
		if err != nil {
			return "", err
		}
		changed := deploy.RestorablePlaces(adapter.Manifest(), current, planned)
		if review != nil {
			if err := review.check(ctx, tx, current, planned, changed); err != nil {
				return "", err
			}
		}
		if err := deploy.CheckRollbackOwnership(ctx, tx, current, changed); err != nil {
			return "", conflictf("%v", err)
		}
		delivery, err := engine.JobIn(ctx, tx, current.JobID)
		if err != nil {
			return "", err
		}
		ids := make([]string, len(changed))
		for i, p := range changed {
			ids[i] = p.BindingID
		}
		if current.State != dep.State || delivery.Attempt != deliveryJob.Attempt || delivery.State == engine.JobRunning ||
			delivery.State == engine.JobQueued || deploy.PlacesParam(ids) != spec.Params[deploy.ParamPlaces] {
			return "", conflictf("delivery %s changed while preparing rollback; open the delivery again", dep.ID)
		}
		a, err := s.Adapters.Get(consumer.Adapter)
		if err != nil {
			return "", err
		}
		if a.Manifest().Capabilities.EventuallyConsistentReadBack {
			var places []adapters.Binding
			for _, p := range changed {
				places = append(places, adapters.Binding{Kind: p.Kind, Params: p.Params})
			}
			hold, err := deploy.UnresolvedAtomicWrite(ctx, tx, consumer.ConnectionProfileID, places, "", dep.ID)
			if err != nil {
				return "", err
			}
			if hold != nil {
				return "", causes.With(conflictf("%s", hold.Reason), hold.Code, hold.Evidence)
			}
		}
		return s.Approvals.Admit(ctx, tx, scope, actor, jobID)
	}
	var job engine.Job
	var created bool
	err = s.DB.Tx(ctx, func(tx *sql.Tx) error {
		if err := recheckTeamAuthorization(ctx, tx); err != nil {
			return err
		}
		job, created, err = s.Engine.SubmitTx(ctx, tx, spec)
		if err != nil || !created {
			return err
		}
		d, err := store.GetDeployment(ctx, tx, dep.ID)
		if err != nil {
			return err
		}
		d.State, d.Cause, d.RollbackJobID, d.Updated = deploy.StateRollingBack, "rolled back by an administrator", job.ID, s.Clock.Now()
		d.FailureCode, d.FailureEvidence = causes.RolledBackByAdmin, map[string]any{"requestedBy": actor}
		if err := store.UpdateDeployment(ctx, tx, d); err != nil {
			return err
		}
		dep = d
		return s.Audit.AppendTx(ctx, tx, audit.Event{Actor: actor, Action: "deployment.rollback_requested", ObjectType: "deployment", ObjectID: d.ID,
			Detail: map[string]any{"job": job.ID, "consumer": consumer.ID, "binding": bindingID, "places": scope.Places}})
	})
	return dep, job, created, err
}

// rollbackTarget is the newest delivery of a certificate to a consumer that
// changed anything a rollback could restore.
func (s *Service) rollbackTarget(ctx context.Context, consumerID, certificateID, bindingID string) (store.Deployment, []store.DeploymentBinding, error) {
	consumer, err := store.GetConsumer(ctx, s.DB.SQL(), consumerID)
	if err != nil {
		return store.Deployment{}, nil, err
	}
	adapter, err := s.Adapters.Get(consumer.Adapter)
	if err != nil {
		return store.Deployment{}, nil, err
	}
	all, err := store.ListDeployments(ctx, s.DB.SQL(), consumerID)
	if err != nil {
		return store.Deployment{}, nil, err
	}
	for _, d := range all { // newest first
		if d.CertificateID != certificateID || d.Mode == deploy.ModeImport || d.State == deploy.StateSuperseded || d.JobID == "" {
			continue
		}
		places, err := store.ListDeploymentBindings(ctx, s.DB.SQL(), d.ID)
		if err != nil {
			return d, nil, err
		}
		// A later delivery may include this place without changing it.
		// Do not offer a rollback that would restore only other services.
		if changed := deploy.RestorablePlaces(adapter.Manifest(), d, places); len(changed) > 0 {
			if bindingID != "" && !slices.ContainsFunc(changed, func(p store.DeploymentBinding) bool { return p.BindingID == bindingID }) {
				continue
			}
			return d, changed, nil
		}
	}
	return store.Deployment{}, nil, conflictf("no delivery of this certificate to this consumer changed anything that could be restored")
}

// RollbackAvailable applies the same destination filter as rollbackScope.
func (s *Service) RollbackAvailable(ctx context.Context, b store.Binding) bool {
	d, places, err := s.rollbackTarget(ctx, b.ConsumerID, b.CertificateID, b.ID)
	if err == nil {
		var first bool
		first, err = initializationDelivery(ctx, s.DB.SQL(), d)
		if first {
			return false
		}
	}
	return err == nil && d.State != deploy.StateRollingBack && d.State != deploy.StateRolledBack &&
		deploy.CheckRollbackOwnership(ctx, s.DB.SQL(), d, places) == nil
}

// MinDNSFixedDelay is the least wait for a DNS record that cannot be looked for.
const MinDNSFixedDelay = 10 * time.Second

// Policy returns the operator-adjustable behaviour.
func (s *Service) Policy(ctx context.Context) (store.Policy, error) {
	return store.GetPolicy(ctx, s.DB.SQL())
}

// doSetPolicy changes the behaviour. change gets the values that are stored now,
// so what it leaves alone keeps what somebody else saved a moment ago.
func (s *Service) doSetPolicy(ctx context.Context, actor string, change func(*store.Policy) error) error {
	return s.DB.Tx(ctx, func(tx *sql.Tx) error {
		p, err := store.GetPolicy(ctx, tx)
		if err != nil {
			return err
		}
		if err := change(&p); err != nil {
			return err
		}
		if err := checkPolicy(p); err != nil {
			return err
		}
		if err := store.SetPolicy(ctx, tx, p); err != nil {
			return err
		}
		current, err := store.GetPolicy(ctx, tx)
		if err != nil {
			return err
		}
		return s.Audit.AppendTx(ctx, tx, audit.Event{Actor: actor, Action: "policy.changed", ObjectType: "policy", ObjectID: "policy",
			Detail: map[string]any{"auto_rollback": p.AutoRollback, "renewal_attempts": p.RenewalAttempts, "renewal_spacing_hours": int(p.RenewalSpacing / time.Hour),
				"dns_fixed_delay_seconds": int(p.DNSFixedDelay / time.Second), "backup_max_age_days": p.BackupMaxAgeDays, "approval_notice_days": p.ApprovalNoticeDays, "expiry_alert_days": current.ExpiryAlertDays,
				"redelivery": current.Redelivery, "redelivery_attempts": current.RedeliveryAttempts,
				"continue_held": current.ContinueHeld, "inspect_days": current.InspectDays}})
	})
}

func checkPolicy(p store.Policy) error {
	if p.BackupMaxAgeDays < 0 || p.BackupMaxAgeDays > backup.MaxAgeDays {
		return invalid("backupMaxAgeDays must be between 0 and %d", backup.MaxAgeDays)
	}
	if p.RenewalAttempts < 1 || p.RenewalAttempts > 20 {
		return invalid("renewalAttempts must be between 1 and 20")
	}
	if p.RenewalSpacing < time.Hour || p.RenewalSpacing > 30*24*time.Hour {
		return invalid("the spacing of renewal attempts must be between 1 hour and 30 days")
	}
	if p.ApprovalNoticeDays < 0 || p.ApprovalNoticeDays > 30 {
		return invalid("approvalNoticeDays must be between 1 and 30")
	}
	if p.InspectDays < 0 || p.InspectDays > 90 {
		return invalid("inspectDays must be between 0 and 90")
	}
	if p.ExpiryAlertDays < 0 || p.ExpiryAlertDays > 365 {
		return invalid("expiryAlertDays must be between 1 and 365")
	}
	if p.RedeliveryAttempts < 0 || p.RedeliveryAttempts > MaxRedeliveryAttempts {
		return invalid("redeliveryAttempts must be between 1 and %d", MaxRedeliveryAttempts)
	}
	if p.DNSFixedDelay < MinDNSFixedDelay || p.DNSFixedDelay > time.Hour {
		return invalid("the fixed DNS delay must be between %d seconds and 1 hour", int(MinDNSFixedDelay/time.Second))
	}
	return nil
}

// jobScope is what a job involves, read from the objects it is about.
func (s *Service) jobScope(ctx context.Context, j engine.Job) (approval.Scope, error) {
	if initializationJob(j) {
		// Never the scope of an ordinary delivery: the first setup's own.
		return s.initializationJobScope(ctx, s.DB.SQL(), j)
	}
	switch j.Kind {
	case deploy.KindRetire:
		return deploy.RetirementJobScope(ctx, s.DB.SQL(), j)
	case acme.Kind:
		return s.issueJobScope(ctx, s.DB.SQL(), j)
	case deploy.Kind, deploy.KindRollback:
		dep, err := store.GetDeployment(ctx, s.DB.SQL(), j.SubjectID)
		if err != nil {
			return approval.Scope{}, err
		}
		c, err := s.certificate(ctx, dep.CertificateID)
		if err != nil {
			return approval.Scope{}, err
		}
		consumer, err := store.GetConsumer(ctx, s.DB.SQL(), dep.ConsumerID)
		if err != nil {
			return approval.Scope{}, err
		}
		sc, err := s.deliveryScope(ctx, s.DB.SQL(), j.Params["action"], c, consumer)
		if err == nil && j.Kind == deploy.Kind {
			return s.Approvals.ManualDeliveryScope(ctx, s.DB.SQL(), sc, dep.VersionID)
		}
		return sc, err
	}
	return approval.Scope{Action: j.Params["action"]}, nil
}

func (s *Service) issueJobScope(ctx context.Context, q store.Querier, j engine.Job) (approval.Scope, error) {
	c, err := s.certificateForJob(ctx, q, j.SubjectID, j.ID)
	return issueScope(j.Params["action"], c), err
}

// retry puts a job back in the queue. A production job that still runs under an
// approval that covers it needs nothing more; one whose approval is gone needs a
// standing approval that allows retrying it, or a single-use one for this retry.
func (s *Service) retry(ctx context.Context, actor string, j engine.Job, options *RetryOptions) (engine.Job, error) {
	if options == nil {
		options = &RetryOptions{}
	}
	if err := rootChangeStartsAtCA(j); err != nil {
		return j, err
	}
	var scope approval.Scope
	var err error
	if options.repair != nil && options.repair.order != nil {
		scope, err = s.issueJobScope(ctx, options.repair.order, j)
	} else {
		scope, err = s.jobScope(ctx, j)
	}
	if err != nil {
		return j, err
	}
	// A person's retry of a renewal paused for the clock would only pause again;
	// forced renewal is the action of an operator who is present.
	if actor != "system" && j.CauseCode == causes.ClockOffset {
		return j, conflictf("this renewal is paused because of the clock; correct the clock, or use force renewal")
	}
	connection := scope.Connection
	if initializationJob(j) {
		// The first setup of a binding resumes only when a person asks.
		if actor == "system" {
			return j, conflictf("the first setup of a binding is resumed only by an administrator")
		}
		consumer, err := store.GetConsumer(ctx, s.DB.SQL(), scope.Consumer)
		if err != nil {
			return j, err
		}
		connection = consumer.ConnectionProfileID
	}
	checkMode := func(ctx context.Context, q store.Querier) error {
		if (j.Kind == deploy.Kind || j.Kind == deploy.KindRollback || initializationJob(j)) && connection != "" {
			return workerchan.CheckDeliveryMode(ctx, q, connection)
		}
		return nil
	}
	if err := checkMode(ctx, s.DB.SQL()); err != nil {
		return j, err
	}
	var check func(context.Context, *sql.Tx, engine.Job) error
	if options.automatic != nil {
		check = func(ctx context.Context, tx *sql.Tx, job engine.Job) error {
			return s.checkResume(ctx, tx, job, options.automatic)
		}
	}
	admit := func(ctx context.Context, tx *sql.Tx, job engine.Job) (string, error) {
		if err := recheckTeamAuthorization(ctx, tx); err != nil {
			return "", err
		}
		if (job.SubjectType == "deployment" || initializationJob(job)) && scope.Certificate != "" {
			if err := requireUnarchived(ctx, tx, scope.Certificate); err != nil {
				return "", err
			}
		}
		if err := checkMode(ctx, tx); err != nil {
			return "", err
		}
		if initializationJob(job) {
			if err := requireGlobalAdministrator(ctx, tx, actor); err != nil {
				return "", err
			}
		}
		if job.Kind == acme.Kind && actor == "system" && scope.Action == approval.ActionRenew {
			if job.State != j.State || job.Attempt != j.Attempt {
				return "", errRenewalChanged
			}
			if err := s.checkScheduledRenewal(ctx, tx, job.SubjectID, job.ID, job.IdempotencyKey); err != nil {
				return "", err
			}
		} else if job.Kind == acme.Kind {
			jobs, err := s.checkIssueOwner(ctx, tx, job.SubjectID, job.ID)
			if err != nil {
				return "", err
			}
			for _, later := range jobs[:slices.IndexFunc(jobs, func(other engine.Job) bool { return other.ID == job.ID })] {
				if later.State == engine.JobSucceeded && later.Params[store.ChangeParam] != "" {
					return "", conflictf("a later order has changed this certificate. Renew it instead")
				}
			}
		}
		if err := s.Deployer.ResolveServiceApply(ctx, tx, job, actor, options.Resolution); err != nil {
			return "", err
		}
		// A delivery that is taken up again verifies where the bindings are
		// verified now, also at places a rollback had put back.
		if job.Kind == deploy.Kind {
			if options.RecoveryConnectionID != "" {
				if err := s.reviewCredentialRetry(ctx, tx, job, actor, options); err != nil {
					return "", err
				}
			} else if options.repair != nil {
				if err := deploy.PinShownBindings(ctx, tx, job, options.ReviewedBindings); err != nil {
					return "", err
				}
			} else if err := deploy.PinRetryBindings(ctx, tx, job, options.ReviewedBindings); err != nil {
				return "", err
			}
			if err := s.refreshEndpoints(ctx, tx, job.Params[deploy.ParamDeployment]); err != nil {
				return "", err
			}
		}
		if job.Kind == deploy.Kind {
			// A person decides about the time of this attempt, not the maintenance
			// window. A repair continues many at once, and a setup goes on without
			// its author. Both keep to the window.
			mark := ""
			if actor == "system" || audit.Scheduled(ctx) || options.repair != nil && options.repair.closed {
				mark = deploy.StartsInWindow
			} else if _, err := s.deliveredNow(ctx, tx, actor, job.ID); err != nil {
				return "", err
			}
			if err := deploy.SetScheduled(ctx, tx, job.ID, mark); err != nil {
				return "", err
			}
		}
		if options.automatic != nil {
			return s.admitResume(ctx, tx, job)
		}
		if err := takeReissuePlace(ctx, tx, job); err != nil {
			return "", err
		}
		grant, err := s.admitRetry(ctx, tx, job, scope, actor)
		if err == nil && job.Kind == deploy.Kind && actor != "system" && options.RecoveryConnectionID == "" && grant != "" && grant != job.ApprovalID && job.ApprovalID != "" && job.Params[deploy.ParamDeliveryTargets] != "" {
			err = s.reissueRetryTargets(ctx, tx, job, scope, grant)
		}
		if err == nil && job.Kind == acme.Kind && scope.Action == approval.ActionRenew && renewalHeld(job) {
			// RetryWith increments the job's retry number even when all it
			// does is release a hold. Remember that distinction atomically.
			_, err = tx.ExecContext(ctx, `UPDATE jobs SET params=json_set(params,?,?) WHERE id=?`,
				"$."+renewalHoldsParam, strconv.Itoa(releasedRenewalHolds(job)+1), job.ID)
		}
		if err == nil && job.Kind == acme.Kind && scope.Action == approval.ActionRenew {
			err = s.withdrawStopped(ctx, tx, job.SubjectID, job.ID)
		}
		return grant, err
	}
	refusal := func(err error) error {
		if errors.Is(err, errKeyReplaced) && actor == "system" {
			return errRenewalChanged
		}
		// Once the device sees the refusal its failed job is cancelled.
		// The same next step applies on either side of that transition.
		if approval.IsDeviceOrder(j) && (errors.Is(err, adcs.ErrOrderClosed) || j.State == engine.JobCancelled && errors.Is(err, engine.ErrNotRetryable)) {
			return conflictf("this AD CS order is closed. The device must send a new request")
		}
		if !errors.Is(err, acme.ErrOrderClosed) && !errors.Is(err, adcs.ErrRequestMoved) && !errors.Is(err, adcs.ErrOrderClosed) && !errors.Is(err, adcs.ErrNameNotAllowed) {
			return err
		}
		if actor == "system" && scope.Action == approval.ActionRenew {
			return errRenewalChanged
		}
		if errors.Is(err, adcs.ErrOrderClosed) || errors.Is(err, adcs.ErrNameNotAllowed) {
			return conflictf("%v", err)
		}
		return conflictf("%s. Review the current certificate before ordering again.", err)
	}
	if options.repair != nil {
		options.repair.start = func(tx *sql.Tx) (bool, error) {
			return true, refusal(s.Engine.RetryIn(ctx, tx, j.ID, actor, check, admit))
		}
		return j, nil
	}
	retried, err := s.Engine.RetryChecked(ctx, j.ID, actor, check, admit)
	return retried, refusal(err)
}

// admitRetry applies the original approval's retry window and spends a fresh
// grant when necessary. Recovery records its decision in the same transaction.
func (s *Service) admitRetry(ctx context.Context, tx *sql.Tx, job engine.Job, scope approval.Scope, actor string) (string, error) {
	if initializationJob(job) {
		// Only the approval the first setup was started under resumes it, and
		// only within its retry window. No retry approval, standing approval
		// or MCP policy stands in for it.
		if approval.IsMCP(ctx) {
			return "", approval.ErrInitializeBindingMCP
		}
		id, err := s.Approvals.CheckRetry(ctx, tx, job, scope)
		var parked *engine.Parked
		if errors.As(err, &parked) {
			if scope.Initialization.Mode == approval.InitializePinCurrent {
				open, err := workerchan.HasPinLease(ctx, tx, job)
				if err != nil {
					return "", err
				}
				if open {
					return "", conflictf("%s. The earlier preparation has an unresolved write. Keep the binding in place and ask the host administrator to check the agent journal and service selection before any further changes",
						strings.TrimSuffix(parked.Reason, "."))
				}
			}
			return "", conflictf("%s. The first setup of a binding resumes only under the approval it was started with, within %s of starting; run the preflight again and start a new first setup",
				strings.TrimSuffix(parked.Reason, "."), approval.RetryWindow)
		}
		return id, err
	}
	if job.Kind == deploy.KindRetire {
		// Check and spend against the same receipt in the retry transaction.
		var err error
		scope, err = deploy.RetirementJobScope(ctx, tx, job)
		if err != nil {
			return "", err
		}
	}
	if job.ApprovalID == "" && (job.CauseCode == causes.ApprovalMissing || job.CauseCode == causes.ClockOffset) && scope.Action == approval.ActionRenew {
		// A renewal that never passed admission needs its initial grant.
		return s.Approvals.Admit(ctx, tx, scope, actor, job.ID)
	}
	if !approval.IsMCP(ctx) {
		id, err := s.Approvals.CheckRetry(ctx, tx, job, scope)
		var parked *engine.Parked
		if !errors.As(err, &parked) {
			return id, err
		}
		if job.Params[approval.SCEPProfileParam] != "" {
			return "", conflictf("%s", parked.Reason) // a retry approval would not help
		}
	}
	// A generic job retry cannot authorize removal. The replacement grant
	// must name the same action and objects as the gate before removal.
	if job.Kind != deploy.KindRetire {
		scope.Action, scope.Job, scope.JobAction = approval.ActionRetry, job.ID, job.Params["action"]
	}
	return s.Approvals.Admit(ctx, tx, scope, actor, job.ID)
}

// doRetry resumes a failed or parked job on what it already has. Retrying is
// the action that started the job again, not a weaker one: the role is checked
// here, against the job itself, so that no route to a retry can leave it out.
func (s *Service) doRetry(ctx context.Context, actor string, scope authz.Scope, jobID string, options RetryOptions) (engine.Job, error) {
	resolution := options.Resolution
	j, err := s.Engine.Job(ctx, jobID)
	if err != nil {
		return j, err
	}
	resource := authz.OwnedResource{Type: j.SubjectType, ID: j.SubjectID}
	action := authz.RetryAction(j.Kind, j.Params["action"])
	if options.RecoveryConnectionID != "" && !authz.Allow(scope.Global, authz.Manage) {
		return j, authz.ErrRole
	}
	if initializationJob(j) {
		// An installation-wide administrator, at the console: a team role or
		// an MCP token never resumes a first setup.
		if !authz.Allow(scope.Global, action) {
			return j, authz.ErrRole
		}
		if approval.IsMCP(ctx) {
			return j, approval.ErrInitializeBindingMCP
		}
		if resolution != nil {
			return j, invalid("the first setup of a binding takes no service restart decision")
		}
	}
	ctx, err = withTeamAuthorization(ctx, s.DB.SQL(), func(ctx context.Context, q store.Querier) (string, error) {
		if j.Kind == acme.Kind {
			return scope.AuthorizeCertificateOrder(ctx, q, action, j.SubjectID)
		}
		return scope.AuthorizeResources(ctx, q, action, resource)
	})
	if err != nil {
		return j, err
	}
	if err := s.checkRestore(ctx); err != nil {
		return j, err
	}
	if (options.ReviewedBindings != nil || options.RecoveryConnectionID != "") && (j.Kind != deploy.Kind || resolution != nil) {
		return j, invalid("only a delivery retry takes a binding review")
	}
	if resolution != nil && resolution.Decision == deploy.StopWaitingForActivation {
		if _, err := scope.AuthorizeResources(ctx, s.DB.SQL(), authz.Manage, resource); err != nil {
			return j, err
		}
		if reason := strings.TrimSpace(resolution.Reason); reason == "" || len(reason) > 500 {
			return j, invalid("give a reason of at most 500 bytes")
		}
		release, ok := s.Engine.TryReadLock(j.LockKey)
		if !ok {
			return j, conflictf("the device is busy; try again after the current read-back")
		}
		defer release()
		if err := s.Deployer.StopServiceApply(ctx, j, actor, *resolution); err != nil {
			return j, conflictf("%v", err)
		}
		return s.Engine.Job(ctx, j.ID)
	}
	return s.retryExplained(ctx, actor, j, options)
}

// retryExplained is retry with refusals that a person can read.
func (s *Service) retryExplained(ctx context.Context, actor string, j engine.Job, options RetryOptions) (engine.Job, error) {
	out, err := s.retry(ctx, actor, j, &options)
	if err = retryRefusal(j, options, err); err == nil && options.repair != nil {
		start := options.repair.start
		options.repair.start = func(tx *sql.Tx) (bool, error) {
			started, err := start(tx)
			return started, retryRefusal(j, options, err)
		}
	}
	return out, err
}

// retryRefusal is what a person is told when a retry is refused.
func retryRefusal(j engine.Job, options RetryOptions, err error) error {
	if (initializationJob(j) || options.RecoveryConnectionID != "") && errors.Is(err, authz.ErrRole) {
		// The account no longer acts as an administrator: a refusal of the
		// role, not a conflict.
		return err
	}
	var req *approval.RequiredError
	code := causes.Of(err).Code
	if err != nil && !errors.Is(err, ErrConflict) && !errors.Is(err, store.ErrNotFound) && !errors.As(err, &req) && !errors.Is(err, approval.ErrUnavailable) &&
		code != causes.HostInspectOnly && code != causes.RollbackOutcomeUnknown {
		return conflictf("%v", err)
	}
	return err
}

// Schedule submits what is due: renewals, delivery of new versions along
// existing pairings, expiry alerts and clean-up of challenge records.
// Every submission is idempotent, so it may run at any time and after a crash.
func (s *Service) Schedule(ctx context.Context) error {
	s.approvalSchedule.mu.Lock()
	defer s.approvalSchedule.mu.Unlock()
	if held, err := s.UpdatePending(); err != nil {
		return err
	} else if held {
		return s.localExpiry(ctx, true)
	}
	policy, err := s.Policy(ctx)
	if err != nil {
		return err
	}
	backupAge := policy.BackupMaxAgeDays
	if s.Environments.TenantNetworks != nil {
		// Backups cover the installation. A tenant has none of its own, so the
		// check is off there and closes an alert brought in by a conversion.
		backupAge = 0
	}
	staleErr := backup.CheckStaleness(ctx, s.DB, s.Audit, s.Clock, backupAge)
	if s.Environments.TenantNetworks == nil {
		// The scheduled backup runs in its own process. Only this one can also
		// send what its alerts say.
		staleErr = errors.Join(staleErr, s.retention.Check(ctx, s.DB, s.Audit))
	}
	paused, err := backup.Quarantined(ctx, s.DB.SQL())
	if err != nil {
		return errors.Join(staleErr, err)
	}
	if s.IssuingCA != nil {
		staleErr = errors.Join(staleErr, s.IssuingCA.CheckRestoreCRLs(ctx, paused))
	}
	if paused {
		return errors.Join(staleErr, s.localExpiry(ctx, true))
	}
	if err := s.correctRetryTimes(ctx); err != nil {
		return errors.Join(staleErr, err)
	}
	staleErr = errors.Join(staleErr, store.FillPurposes(ctx, s.DB))
	expiryErr := s.Approvals.Sweep(ctx)
	pass, err := s.beginApprovalPass(ctx)
	if err != nil {
		return errors.Join(staleErr, expiryErr, err)
	}
	certs, err := store.ListCertificates(ctx, s.DB.SQL())
	if err != nil {
		return errors.Join(staleErr, expiryErr, err)
	}
	errs := []error{staleErr, expiryErr}
	if s.Deployer != nil && !s.Clock.Now().Before(s.approvalSchedule.nextCleanup) {
		s.approvalSchedule.nextCleanup = s.Clock.Now().Add(time.Minute)
		errs = append(errs, (deploy.Retirement{D: s.Deployer}).Schedule(ctx))
	}
	errs = append(errs, s.scheduledNetworkCheck(ctx), s.checkRevokedInUse(ctx), s.checkLeakedKeys(ctx), s.checkStoredCredentials(ctx))
	errs = append(errs, s.scheduleADCSLists(ctx))
	if s.Enrollment != nil {
		errs = append(errs, s.Enrollment.Sweep(ctx))
	}
	if s.SCEP != nil {
		errs = append(errs, s.SCEP.Sweep(ctx))
	}
	if s.IssuingCA != nil {
		errs = append(errs, s.IssuingCA.CheckExpiry(ctx), s.IssuingCA.RefreshCRLs(ctx))
	}
	deliveryScanOK := true
	if s.Discovery != nil {
		errs = append(errs, s.Discovery.Schedule(ctx))
		errs = append(errs, s.Discovery.ScheduleCT(ctx))
	}
	if s.Monitor != nil {
		errs = append(errs, s.Monitor.Schedule(ctx))
	}
	open, err := s.openScheduledAlerts(ctx)
	errs = append(errs, err)
	clocks := map[string]*clockState{}
	profiles := map[string]bool{}
	cas := map[string]store.CAProfile{}
	ids := make([]string, len(certs))
	for i := range certs {
		ids[i] = certs[i].ID
	}
	restored, err := restoredTimings(ctx, s.DB.SQL(), ids)
	if err != nil {
		return errors.Join(append(errs, err)...)
	}
	for _, c := range certs {
		if c.Archived {
			continue
		}
		now := s.Clock.Now()
		allowed, checked := profiles[c.CAProfileID]
		if !checked {
			var profile store.CAProfile
			profile, err = store.GetCAProfile(ctx, s.DB.SQL(), c.CAProfileID)
			if err == nil {
				cas[c.CAProfileID] = profile
				allowed, err = s.scheduledCA(ctx, profile)
			}
			errs = append(errs, err)
			if !allowed && err != nil {
				deliveryScanOK = false
			}
			profiles[c.CAProfileID] = allowed
		}
		var forcePending bool
		manual := cas[c.CAProfileID].Source == store.CASourceManual
		if allowed && !c.Paused && !manual {
			forcePending, err = s.resumeParkedForceRenewal(ctx, c)
			if err != nil {
				errs = append(errs, err)
				forcePending = true
			}
		}
		v, err := store.CurrentVersion(ctx, s.DB.SQL(), c.ID)
		if errors.Is(err, store.ErrNotFound) {
			continue // first issuance is requested by an administrator
		}
		if err != nil {
			errs = append(errs, err)
			deliveryScanOK = false
			continue
		}
		if !allowed {
			// Nothing renews this one, so its end must not come unannounced.
			errs = append(errs, s.checkExpiry(ctx, open, policy, v, v.NotAfter.Sub(now), manual))
			continue
		}
		errs = append(errs, s.Approvals.KeepStanding(ctx, v))
		if manual {
			if s.Monitor != nil {
				errs = append(errs, s.checkExpiry(ctx, open, policy, v, v.NotAfter.Sub(s.Clock.Now()), true))
			}
			if !c.Paused && now.Before(v.NotAfter) {
				if err := s.deliverAll(ctx, pass, c, v); err != nil {
					errs = append(errs, err)
					deliveryScanOK = false
				}
			}
			continue
		}
		check, err := s.Issuer.CheckClock(ctx, c)
		if err == nil && check.Unconfirmed && !c.Paused {
			check, err = s.probeClock(ctx, c, check)
		}
		if err != nil {
			errs = append(errs, err)
			deliveryScanOK = false
			continue
		}
		// Whether a version can still be delivered is judged on the CA's time if
		// that is used, and on this clock otherwise. The warning does not wait to
		// know which is right: it is given when either says the end is near.
		valid := check.CATime().Before(v.NotAfter)
		left := v.NotAfter.Sub(now)
		if check.Measured && check.Distrust != acme.ClockImplausible {
			left = min(left, v.NotAfter.Sub(now.Add(-check.Estimate.Offset())))
		}
		errs = append(errs, s.checkExpiry(ctx, open, policy, v, left, false))
		if c.Paused {
			noteClock(clocks, c, check)
			errs = append(errs, s.clearRenewalApprovalAlerts(ctx, open, c.ID))
			continue
		}
		known := renewalFacts{cas: cas, clocks: map[string]acme.ClockCheck{c.ID: check}, restored: restored}
		if c.RenewBeforeDays == 0 && valid && cas[c.CAProfileID].Source == store.CASourceACME {
			due, err := s.Issuer.RenewalInfoDue(ctx, v.ID)
			if err == nil && due {
				known.clocks = nil // the answer of the CA carries its time
				var ca store.CAProfile
				if ca, err = store.GetCAProfile(ctx, s.DB.SQL(), c.CAProfileID); err == nil {
					err = s.Issuer.RefreshRenewalInfo(ctx, ca, v)
				}
			}
			errs = append(errs, err)
		}
		// The policy is as old as the pass. That is enough to see that nothing is
		// due, and then nothing is ordered in this pass, even if the time comes
		// while it runs. Whatever is done rests on a plan of its own.
		plan, err := s.planRenewal(ctx, known, policy.RenewalShare, c, v)
		at := s.Clock.Now()
		idle := err == nil && plan.idle(at)
		if err == nil && !idle {
			plan, err = s.RenewalPlan(ctx, c, v)
		}
		// Before anything is ordered, or while a renewal waits for the clock, the
		// CA is asked its time and the plan is made again on the answer.
		if err == nil && !idle && !plan.Starts.IsZero() && (plan.Clock.Stop != "" || !s.Clock.Now().Before(plan.OrderAt())) {
			var asked bool
			if asked, err = s.probe(ctx, c); err == nil && asked {
				plan, err = s.RenewalPlan(ctx, c, v)
			}
		}
		if err != nil {
			errs = append(errs, err)
		} else {
			noteClock(clocks, c, plan.Clock)
			errs = append(errs, s.checkEarlyRenewal(ctx, open, c, v, plan), s.checkClockSkew(ctx, open, c, v, plan), s.checkRenewalExtension(ctx, open, c, v, plan))
			if !idle {
				at = s.Clock.Now()
			}
			stop := plan.Clock.Parked(c.CAProfileID)
			switch {
			case forcePending:
				// The outstanding force renewal owns issuance for this certificate.
			case plan.Starts.IsZero() || plan.RestoreNote != "" && at.Before(plan.OrderAt()):
				// An ARI replacement admitted before the floor may already
				// have been issued. Only collect that same order.
				owner, err := acme.CollectionJob(ctx, s.DB.SQL(), c.ID)
				if err == nil && owner != "" {
					err = s.runRenewal(ctx, pass, c.ID, v.ID, false, stop, owner)
				}
				errs = append(errs, err)
			case at.Before(plan.OrderAt()):
				if stop == nil {
					errs = append(errs, s.endClockPause(ctx, c, v))
				}
			default:
				// "Early" is a fact about the order, not about the CA's window: it
				// is recorded only when the order really goes out before the floor.
				errs = append(errs, s.renew(ctx, pass, c.ID, v.ID, plan.early && at.Before(plan.floor.Add(plan.shift)), stop))
			}
			errs = append(errs, s.renewalNotice(ctx, open, pass, c, v.ID, plan, at, policy.ApprovalNoticeDays))
		}
		if valid {
			if err := s.deliverAll(ctx, pass, c, v); err != nil {
				errs = append(errs, err)
				deliveryScanOK = false
			}
		}
	}
	if deliveryScanOK {
		errs = append(errs, s.deliveryApprovalAlerts(ctx, pass))
	} else {
		// A partial scan may have missed a consumer that is still parked.
		for work, wait := range pass.previous {
			if work.action == approval.ActionDeliver && pass.waits[work].revision == "" {
				pass.waits[work] = wait
			}
		}
		if last := s.refusedDeliveries.Load(); last != nil {
			for pair, version := range *last {
				if pass.refused[pair] == "" {
					pass.refused[pair] = version
				}
			}
		}
	}
	s.refusedDeliveries.Store(&pass.refused)
	s.approvalSchedule.waits = pass.waits
	errs = append(errs, s.continueHeld(ctx))
	errs = append(errs, s.watchHostCertificates(ctx, policy), s.watchFoundCertificates(ctx, policy))
	errs = append(errs, s.runCAReissues(ctx))
	errs = append(errs, s.scheduleRequestPortal(ctx))
	errs = append(errs, s.scheduleSystemSetups(ctx))
	errs = append(errs, s.clockAlerts(ctx, clocks))
	errs = append(errs, s.Issuer.SweepWithEngine(ctx, s.Engine))
	errs = append(errs, s.scheduleManagedProbes(ctx))
	errs = append(errs, s.localExpiry(ctx, false))
	return errors.Join(errs...)
}

// scheduledCA says whether this environment still allows the CA. If a changed
// setting took that away, its certificates stop, and somebody has to know.
func (s *Service) scheduledCA(ctx context.Context, ca store.CAProfile) (bool, error) {
	q := s.DB.SQL()
	err := s.Environments.CheckCAProfile(ctx, q, ca)
	if errors.Is(err, authz.ErrEnvironment) {
		return false, s.Audit.RaiseAlert(ctx, q, "ca_profile", ca.ID, causes.IssuingCATrustChanged,
			fmt.Sprintf("Certificates from %s are neither renewed nor delivered. %v", ca.Name, err))
	}
	if err != nil {
		return false, err
	}
	return true, s.Audit.CloseAlert(ctx, q, "ca_profile", ca.ID, causes.IssuingCATrustChanged)
}

// probe asks the CA of a certificate for its time, if that is due.
func (s *Service) probe(ctx context.Context, c store.Certificate) (bool, error) {
	ca, err := store.GetCAProfile(ctx, s.DB.SQL(), c.CAProfileID)
	if err != nil || ca.Source != store.CASourceACME {
		return false, err
	}
	return s.Issuer.ProbeClock(ctx, ca)
}

// probeClock is probe followed by a new check when the CA was asked.
func (s *Service) probeClock(ctx context.Context, c store.Certificate, check acme.ClockCheck) (acme.ClockCheck, error) {
	asked, err := s.probe(ctx, c)
	if err != nil || !asked {
		return check, err
	}
	return s.Issuer.CheckClock(ctx, c)
}

// renewalJitter is how much longer than the policy's spacing a retry may wait,
// as a fraction of it. The spacing is a minimum; the extra is what keeps many
// certificates that failed together from asking the CA again together.
const renewalJitter = 0.25

// spaced is the wait before the next renewal attempt of a certificate. It is
// derived from the certificate and the attempt, not drawn anew at every look of
// the scheduler: the same attempt waits the same time however often it is asked.
func spaced(spacing time.Duration, certificateID string, attempt int) time.Duration {
	sum := sha256.Sum256([]byte(fmt.Sprintf("renewal-spacing|%s|%d", certificateID, attempt)))
	fraction := float64(binary.BigEndian.Uint32(sum[:4])) / float64(1<<32) // [0,1)
	return spacing + time.Duration(fraction*renewalJitter*float64(spacing))
}

// After the policy's attempts a renewal is tried once a day, or at the policy's
// spacing if that is longer. Close to the end of the certificate a quarter of
// the time left is the most it waits, down to an hour.
const (
	lateRenewalSpacing = 24 * time.Hour
	minRenewalSpacing  = time.Hour
)

func renewalSpacing(policy store.Policy, attempts int, left time.Duration) time.Duration {
	wait := policy.RenewalSpacing
	if attempts >= policy.RenewalAttempts {
		wait = max(wait, lateRenewalSpacing)
	}
	if left <= 0 {
		return wait // nothing is left to save by hurrying
	}
	return max(min(wait, left/4), minRenewalSpacing)
}

// renew orders the renewal of the newest version when it is due. An attempt
// that ended without a certificate (failed for good, or parked after its own
// retries) is followed by the next one once the policy's spacing has passed.
// When the policy's attempts are used up the last job waits for a person as
// needs_attention, with one alert that is updated in place, and further
// attempts follow at longer waits until the certificate expires. A certificate
// that expires earlier still gets the policy's attempts, and no more.
//
// With stop set the dates do not allow an order: a first attempt is stored
// parked and spends no approval, and nothing already there is withdrawn, so that
// a pause never throws away an attempt and the approval it holds.
func (s *Service) renew(ctx context.Context, pass *approvalPass, certificateID, afterVersion string, early bool, stop *engine.Parked) error {
	return s.runRenewal(ctx, pass, certificateID, afterVersion, early, stop, "")
}

// collectOnly names a previously finalized job. Its retry still goes through
// the normal limits, credential checks and approval gate, but must never
// fall through to submission of a new order.
func (s *Service) runRenewal(ctx context.Context, pass *approvalPass, certificateID, afterVersion string, early bool, stop *engine.Parked, collectOnly string) error {
	policy, err := s.Policy(ctx)
	if err != nil {
		return err
	}
	jobs, err := s.issueJobs(ctx, certificateID)
	if err != nil {
		return err
	}
	prefix := fmt.Sprintf("issue:%s:after:%s:", certificateID, afterVersion)
	submitted, attempts, last := 0, 0, -1
	for i, j := range jobs {
		if j.State == engine.JobQueued || j.State == engine.JobRunning {
			return nil
		}
		if strings.HasPrefix(j.IdempotencyKey, prefix) {
			submitted++
			if j.State == engine.JobCancelled && j.LastError == backup.WithdrawnRenewal {
				continue // the reservation used a key but never attempted issuance
			}
			spent := 1 + j.Attempt - releasedRenewalHolds(j)
			if renewalHeld(j) {
				spent--
				if j.State == engine.JobCancelled && spent == 0 {
					continue // an initial hold withdrawn before admission
				}
			}
			attempts += spent
			if last < 0 {
				last = i
			}
		}
	}
	if collectOnly != "" && (last < 0 || jobs[last].ID != collectOnly || jobs[last].Params["action"] != approval.ActionRenew) {
		return nil
	}
	cert, err := store.GetCertificate(ctx, s.DB.SQL(), certificateID)
	if err != nil {
		return err
	}
	if retired, err := store.IssuingCAIsRetired(ctx, s.DB.SQL(), cert.CAProfileID); err != nil || retired {
		return err
	}
	if len(jobs) > 0 {
		profile, err := store.GetCAProfile(ctx, s.DB.SQL(), cert.CAProfileID)
		if err != nil {
			return err
		}
		if h, ok := s.issuers().bySource(profile.Source).(issuerSubmission); ok {
			if blocked, err := h.BlocksAutomaticReplacement(ctx, certificateID); err != nil || blocked {
				return err
			}
		}
	}
	if last < 0 {
		return s.submitRenewal(ctx, pass, cert, renewalKey(certificateID, afterVersion, submitted), early, stop, engine.Job{})
	}
	prev := jobs[last]
	h, hasSubmissionPolicy := s.issuers().forJob(prev).(issuerSubmission)
	outcomeOpen := false
	if hasSubmissionPolicy {
		ended := prev
		if attempts >= policy.RenewalAttempts {
			// Only the stored request tells a confirmed failure that was parked
			// below from one whose outcome at the CA is open. The cause can be
			// the same, and an open request is a person's to resolve.
			if outcomeOpen, err = h.SubmissionOutcomeOpen(ctx, s.DB.SQL(), prev.ID); err != nil {
				return err
			}
			if !outcomeOpen && prev.State == engine.JobNeedsAttention && h.RenewalFailureCondition(failedJob(prev)) != "" {
				ended = failedJob(prev)
			}
		}
		if h.StopsAutomaticRetry(ended) {
			return nil
		}
	}
	if prev.State == engine.JobSucceeded {
		return nil
	}
	if prev.State == engine.JobNeedsAttention && prev.CauseCode == causes.IssuingCAExpiring {
		if stop != nil {
			return nil
		}
		return s.resumeAfterCAChange(ctx, cert, prev)
	}
	if prev.State == engine.JobNeedsAttention && prev.CauseCode == causes.ClockOffset {
		if stop != nil {
			return nil
		}
		return s.resumeApprovalRenewal(ctx, pass, cert, prev)
	}
	if stop != nil && last >= 0 {
		return nil
	}
	now := s.Clock.Now()
	if prev.State == engine.JobNeedsAttention && prev.CauseCode == causes.ApprovalMissing {
		return s.resumeApprovalRenewal(ctx, pass, cert, prev)
	}
	version, err := store.GetVersion(ctx, s.DB.SQL(), afterVersion)
	if err != nil {
		return err
	}
	limits, err := store.CurrentIssuingCAPolicy(ctx, s.DB.SQL(), cert.CAProfileID)
	if err != nil {
		return err
	}
	if current, err := s.correctRenewalWait(ctx, &prev, now); err != nil || !current {
		return err
	}
	next := prev.Updated.Add(spaced(renewalSpacing(policy, attempts, version.NotAfter.Sub(prev.Updated)), certificateID, attempts))
	if limits.Revision > 1 && !limits.Created.Before(prev.Updated) {
		next = now // the CA has said no, or not, under other limits
	}
	if attempts >= policy.RenewalAttempts {
		// The job is parked, and the one alert of this certificate asks for a
		// person. The renewal is still tried until the certificate expires.
		lastError := prev.LastError
		reason := fmt.Sprintf("Automatic renewal has not succeeded. Attempts so far: %d. VERNIMP keeps trying while the certificate is valid", attempts)
		if !now.Before(version.NotAfter) {
			reason = fmt.Sprintf("Automatic renewal has not succeeded and the certificate has expired. Attempts: %d. Nothing more is tried automatically", attempts)
		}
		if outcomeOpen {
			reason = fmt.Sprintf("Automatic renewal has stopped. Attempts: %d. The CA may still hold the last request. Check it at the CA before you retry the job", attempts)
		}
		condition, message, evidence := acme.ConditionIssuance, reason+". Last error: "+lastError, map[string]any(nil)
		if hasSubmissionPolicy {
			if known := h.RenewalFailureCondition(failedJob(prev)); known != "" {
				condition, evidence = known, prev.CauseEvidence
				message = reason + ". " + strings.TrimPrefix(lastError, remote.Terminal.String()+": ")
			}
		}
		// Park stores its reason in last_error. Preserve the actual failure
		// there so the next scheduler pass still has it for the alert.
		if err := s.Engine.Park(ctx, prev.ID, "system", lastError); err != nil {
			return err
		}
		if err := s.Audit.RaiseAlertEpisode(ctx, s.DB.SQL(), "certificate", certificateID, condition, message, evidence); err != nil {
			return err
		}
		if outcomeOpen || !now.Before(version.NotAfter) {
			return nil
		}
	}
	if now.Before(next) {
		return nil
	}
	// A terminal download failure can leave a failed job even though the
	// CA accepted its finalise. Retry that job just like a parked download.
	if prev.State == engine.JobNeedsAttention || prev.State == engine.JobFailed {
		switch prev.CauseCode {
		case causes.CredentialRejected, causes.CAEABRequired, causes.CAEABRejected, causes.DNSKeyRejected, causes.DNSProviderAuth:
			if blocked, err := s.renewalCredentialRejected(ctx, cert, prev); err != nil || blocked {
				return err
			}
			return s.resumeRenewal(ctx, prev)
		}
		sent, err := s.issueMayHaveSubmitted(ctx, prev)
		if err != nil {
			return err
		}
		if sent {
			return s.resumeRenewal(ctx, prev)
		}
	}
	if collectOnly != "" {
		return nil
	}
	return s.submitRenewal(ctx, pass, cert, renewalKey(certificateID, afterVersion, submitted), early, stop, prev)
}

// failedJob is the job as it was before the attempt limit parked it.
func failedJob(j engine.Job) engine.Job {
	j.State = engine.JobFailed
	return j
}

func (s *Service) submitRenewal(ctx context.Context, pass *approvalPass, c store.Certificate, key string, early bool, stop *engine.Parked, prev engine.Job) error {
	sc := issueScope(approval.ActionRenew, c)
	params, err := s.issueParams(ctx, c, approval.ActionRenew)
	if err != nil {
		return err
	}
	if early {
		params[acme.ParamEarlyReplacement] = "true"
	}
	job, _, err := s.Engine.Submit(ctx, engine.JobSpec{
		Kind: acme.Kind, IdempotencyKey: key, SubjectType: "certificate", SubjectID: c.ID,
		LockKey: "certificate:" + c.ID, Params: params,
		Actor: "system", ParkOnRefusal: true,
		Admit: func(ctx context.Context, tx *sql.Tx, id string) (string, error) {
			if err := s.checkScheduledRenewal(ctx, tx, c.ID, id, key); err != nil {
				return "", err
			}
			// A crash or refused insert must leave the parked order and its
			// cooldown intact. Reject a concurrent retry before retiring it.
			if prev.ID != "" {
				current, err := engine.JobIn(ctx, tx, prev.ID)
				if err != nil {
					return "", err
				}
				if current.State != prev.State || current.Attempt != prev.Attempt {
					return "", errRenewalChanged
				}
				if current.State == engine.JobNeedsAttention {
					if err := s.abandonIssue(ctx, tx, current); err != nil {
						return "", err
					}
					if err := s.Engine.CancelIn(ctx, tx, current.ID, "system", "replaced by the next renewal attempt"); err != nil {
						return "", err
					}
				}
			}
			if stop != nil {
				return "", stop
			}
			grant, err := s.Approvals.Admit(ctx, tx, sc, "system", id)
			var req *approval.RequiredError
			if errors.As(err, &req) {
				return "", &engine.Parked{Code: causes.ApprovalMissing, Reason: req.Error(),
					Evidence: map[string]any{"action": sc.Action, "objects": req.Need.ProductionObjects, "why": "no approval covers it"}}
			}
			if err == nil {
				err = s.withdrawStopped(ctx, tx, c.ID, id)
			}
			return grant, err
		},
	})
	if errors.Is(err, errRenewalChanged) || errors.Is(err, adcs.ErrRequestMoved) {
		return nil
	}
	if err == nil && job.State == engine.JobNeedsAttention && job.CauseCode == causes.ApprovalMissing {
		work := approvalWork{certificate: c.ID, action: approval.ActionRenew}
		sc.Job = job.ID
		pass.remember(work, job.ID, []approval.Scope{sc}, approvalAlert{})
	} else if err == nil && job.State == engine.JobQueued {
		delete(pass.previous, approvalWork{certificate: c.ID, action: approvalNotice})
	}
	return err
}

func (s *Service) resumeApprovalRenewal(ctx context.Context, pass *approvalPass, c store.Certificate, job engine.Job) error {
	work := approvalWork{certificate: c.ID, action: approval.ActionRenew}
	if pass.waiting(work, job.ID) {
		return nil
	}
	scope := issueScope(approval.ActionRenew, c)
	scope.Job = job.ID
	var err error
	if job.ApprovalID == "" {
		err = s.require(ctx, scope)
	} else {
		// A previously admitted renewal can also lose its grant. Check the
		// existing retry rules before preparing its parked order for a retry.
		_, err = s.Approvals.CheckRetry(ctx, s.DB.SQL(), job, scope)
		var parked *engine.Parked
		if errors.As(err, &parked) {
			retryScope := scope
			retryScope.Action, retryScope.JobAction = approval.ActionRetry, job.Params["action"]
			err = s.require(ctx, retryScope)
		}
	}
	if err == nil {
		_, err = s.retry(ctx, "system", job, nil)
	}
	if errors.Is(err, errRenewalChanged) {
		return nil
	}
	if errors.Is(err, approval.ErrRequired) {
		pass.remember(work, job.ID, []approval.Scope{scope}, approvalAlert{})
		return nil
	}
	if err == nil {
		delete(pass.previous, approvalWork{certificate: c.ID, action: approvalNotice})
	}
	return err
}

func (s *Service) resumeParkedForceRenewal(ctx context.Context, c store.Certificate) (bool, error) {
	job, err := s.Engine.LatestJobOf(ctx, acme.Kind, c.ID)
	if errors.Is(err, store.ErrNotFound) {
		return false, nil
	}
	if err != nil || job.Params["action"] != approval.ActionForceRenew || job.State != engine.JobNeedsAttention {
		return false, err
	}
	// What AD CS may have received holds the renewal back.
	request, err := adcs.ManagedRequest(ctx, s.DB.SQL(), job)
	if err != nil || request.Open || request.Answered {
		return true, err
	}
	// A person decides about a stopped change, and the certificate renews as it is.
	if job.Params[store.ChangeParam] != "" || job.CauseCode != causes.IssuingCAExpiring {
		return false, nil
	}
	return true, s.resumeAfterCAChange(ctx, c, job)
}

func (s *Service) resumeAfterCAChange(ctx context.Context, c store.Certificate, job engine.Job) error {
	generation, err := store.ActiveIssuingCAGeneration(ctx, s.DB.SQL(), c.CAProfileID)
	if errors.Is(err, store.ErrNotFound) {
		return nil
	}
	if err != nil {
		return err
	}
	policy, err := store.CurrentIssuingCAPolicy(ctx, s.DB.SQL(), c.CAProfileID)
	if err != nil || generation.ID == job.CauseEvidence["generation"] && policy.ID == job.CauseEvidence["policy"] {
		return err
	}
	return s.resumeRenewal(ctx, job)
}

// A missing approval keeps the existing renewal parked. The schedule's notice
// owns its alert, including gaps in delivery scope even after renewal can run.
func (s *Service) resumeRenewal(ctx context.Context, prev engine.Job) error {
	_, err := s.retry(ctx, "system", prev, nil)
	if errors.Is(err, approval.ErrRequired) || errors.Is(err, errRenewalChanged) || errors.Is(err, errReissuePlace) {
		return nil
	}
	return err
}

func (s *Service) deliverAll(ctx context.Context, pass *approvalPass, c store.Certificate, v store.Version) error {
	if revoked, err := store.VersionDeliveryBlocked(ctx, s.DB.SQL(), v.ID); err != nil || revoked {
		return err
	}
	reissue, err := s.Approvals.DeliveryAfterReissue(ctx, s.DB.SQL(), v)
	if err != nil {
		return err
	}
	// Then a person starts the first delivery. A failed one is still followed.
	byPerson := reissue.Choice == approval.ReissueLater || reissue.Changed
	consumers, err := store.ListCertificateConsumers(ctx, s.DB.SQL(), c.ID)
	if err != nil {
		return err
	}
	var errs []error
	for _, consumer := range consumers {
		if !consumer.Paused {
			errs = append(errs, s.deliverTo(ctx, pass, c, v, consumer, reissue.Choice == approval.ReissueAfter, byPerson))
		}
	}
	return errors.Join(errs...)
}

// deliverTo starts what is due for one consumer. An error stays with that
// consumer: the others of the certificate are still served.
func (s *Service) deliverTo(ctx context.Context, pass *approvalPass, c store.Certificate, v store.Version, consumer store.Consumer, afterReissue, byPerson bool) error {
	bindings, err := store.ListBindings(ctx, s.DB.SQL(), consumer.ID, c.ID)
	if err != nil {
		return err
	}
	if !slices.ContainsFunc(bindings, func(b store.Binding) bool { return b.FirstDelivery != store.FirstDeliveryHold }) {
		return nil
	}
	if afterReissue || byPerson {
		awaits, err := store.AwaitsNewDevice(ctx, s.DB.SQL(), consumer.ID, c.ID)
		if err != nil {
			return err
		}
		if awaits {
			// Connecting the replacement asked for this delivery, however the
			// version was issued.
			afterReissue, byPerson = false, false
		}
	}
	key, first, err := s.firstKey(ctx, v, consumer, bindings, afterReissue)
	if err != nil {
		return err
	}
	if first && byPerson {
		pass.refuse(consumer.ID, v)
	} else if first {
		if err := s.deliverNow(ctx, pass, c, v, consumer, afterReissue, key, nil); err != nil {
			return err
		}
	}
	due, err := s.dueRedeliveries(ctx, consumer, c, v)
	if err != nil {
		return err
	}
	for _, r := range due {
		if err := s.deliverNow(ctx, pass, c, v, consumer, false, redeliveryPrefix+r.DeploymentID, r); err != nil {
			return err
		}
	}
	return nil
}

// firstKey names the delivery of the version that comes first for the pair.
// first is false if the pair was served before, and only a failed delivery is
// followed.
func (s *Service) firstKey(ctx context.Context, v store.Version, consumer store.Consumer, bindings []store.Binding, afterReissue bool) (key string, first bool, err error) {
	key = "deploy:" + v.ID + ":" + consumer.ID
	pending := requestedBindings(bindings)
	first = true
	if _, err := s.Engine.JobByKey(ctx, key); err == nil && len(pending) == 0 {
		first = false
	} else if err != nil && !errors.Is(err, store.ErrNotFound) {
		return key, false, err
	}
	// A delivery of this version an operator started counts as this one: the
	// scheduler neither repeats it on the device nor keeps asking for an
	// approval it no longer needs.
	done, err := operatorDelivered(ctx, s.DB.SQL(), v.ID, consumer.ID)
	if err != nil || !done || !first {
		return key, first, err
	}
	if len(pending) == 0 || afterReissue {
		return key, false, nil
	}
	ended, err := store.DeliveriesOfReplacedDevice(ctx, s.DB.SQL(), consumer.ID)
	return firstDeliveryKey(v.ID, consumer.ID, pending, ended), first, err
}

// deliverNow starts one delivery of the pair: its first, with the given key, or
// the one that follows r. What holds it back is recorded and is no error.
func (s *Service) deliverNow(ctx context.Context, pass *approvalPass, c store.Certificate, v store.Version, consumer store.Consumer, reissue bool, key string, r *Redelivery) error {
	work := approvalWork{certificate: c.ID, consumer: consumer.ID, action: approval.ActionDeliver}
	if pass.waiting(work, v.ID) {
		pass.refuse(consumer.ID, v)
		return nil
	}
	var err error
	switch refused := r.refusal(s.Clock.Now()); {
	case refused != nil:
		err = refused
	case r != nil && r.resume != "":
		err = s.resumeDelivery(ctx, r)
	default:
		// The approval of a reissue covers its first delivery. A repeated one
		// needs an approval that covers deliveries.
		_, _, _, err = s.deliverVersion(ctx, "system", key, v, consumer.ID, "", approval.ActionDeliver, nil, reissue, nil)
	}
	if errors.Is(err, errAlreadyDelivered) || errors.Is(err, errOutsideWindow) || errors.Is(err, errDeliveryChanged) {
		return nil
	}
	why := causes.Of(err)
	if why.Code == causes.ServiceApplyBlocked || why.Code == causes.DiscoveryImportRestricted {
		pass.refuse(consumer.ID, v)
		return nil
	}
	if why.Code == causes.PriorAtomicUploadUnresolved {
		// A scheduled read-back opens its own job alert only if it stops
		// without settling the outcome. Keep the existing consumer alert
		// for holds that this recovery cannot read (for example restores).
		if _, scheduled := why.Evidence["recoveryChecking"]; scheduled {
			err = s.Audit.CloseAlert(ctx, s.DB.SQL(), "consumer", consumer.ID, why.Code)
		} else {
			pass.refuse(consumer.ID, v)
			message := err.Error()
			err = s.DB.Tx(ctx, func(tx *sql.Tx) error {
				if err := s.Audit.RaiseAlertWithEvidence(ctx, tx, "consumer", consumer.ID, why.Code, message, why.Evidence); err != nil {
					return err
				}
				return store.SetAlertEvidence(ctx, tx, "consumer", consumer.ID, why.Code, why.Evidence)
			})
		}
		if err != nil {
			return err
		}
		return nil
	}
	if err == nil {
		if err := s.Audit.CloseAlert(ctx, s.DB.SQL(), "consumer", consumer.ID, causes.PriorAtomicUploadUnresolved); err != nil {
			return err
		}
	}
	if why.Code == causes.HostInspectOnly {
		pass.refuse(consumer.ID, v)
		if err := s.Audit.RaiseAlert(ctx, s.DB.SQL(), "consumer", consumer.ID, causes.HostInspectOnly, err.Error()); err != nil {
			return err
		}
		return nil
	}
	if closeErr := s.Audit.CloseAlert(ctx, s.DB.SQL(), "consumer", consumer.ID, causes.HostInspectOnly); closeErr != nil {
		return closeErr
	}
	var req *approval.RequiredError
	if errors.As(err, &req) {
		pass.refuse(consumer.ID, v)
		bindings, err := store.ListBindings(ctx, s.DB.SQL(), consumer.ID, c.ID)
		if err != nil {
			return err
		}
		first, err := s.Approvals.FirstDeliveryHelps(ctx, s.DB.SQL(), req.Scope, requestedBindings(bindings))
		if err != nil {
			return err
		}
		evidence := map[string]any{"action": req.Scope.Action, "certificate": c.ID, "certificateName": c.Name, "consumer": consumer.ID, "consumerName": consumer.Name,
			"approval_kind": req.Need.Required, "first": first}
		pass.remember(work, v.ID, []approval.Scope{req.Scope}, approvalAlert{
			message:  causes.Sentence(causes.Cause{Code: causes.ApprovalMissing, Evidence: evidence}, false),
			stored:   store.JSONString(map[string]any{"certificateId": c.ID, "certificateName": c.Name, "consumerId": consumer.ID, "action": req.Scope.Action, "first": first}),
			evidence: evidence,
			refusal:  req,
		})
		return nil
	}
	return err
}

// operatorDelivered reports whether a delivery (not an import-only one) of the
// version to the consumer exists, whatever its outcome: a failed or rolled-back
// one is the operator's to retry, not the scheduler's to repeat.
func operatorDelivered(ctx context.Context, q store.Querier, versionID, consumerID string) (bool, error) {
	var exists bool
	err := q.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM deployments WHERE version_id=? AND consumer_id=? AND mode<>? AND job_id<>'')`,
		versionID, consumerID, deploy.ModeImport).Scan(&exists)
	return exists, err
}

// Run schedules and executes until ctx ends.
func (s *Service) Run(ctx context.Context, interval time.Duration) {
	pass := s.SchedulerPass(interval)
	for {
		pass(ctx)
		if err := s.Clock.Sleep(ctx, interval); err != nil {
			return
		}
	}
}

// SchedulerPass returns one serial callback per run. The caller waits interval
// after completion, never between starts. Only the hourly expiry cursor persists.
func (s *Service) SchedulerPass(interval time.Duration) func(context.Context) {
	var nextCredentialExpiryCheck time.Time
	return func(ctx context.Context) {
		release, allowed := func() (func(), bool) {
			if s.UpdateWork != nil {
				return s.UpdateWork()
			}
			return func() {}, true
		}()
		if allowed {
			func() {
				defer release()
				if now := s.Clock.Now(); !now.Before(nextCredentialExpiryCheck) {
					nextCredentialExpiryCheck = now.Add(time.Hour)
					if err := s.CheckConnectionCertificateExpiry(ctx); err != nil && ctx.Err() == nil {
						s.Log.Error("connection certificate expiry check failed")
					}
				}
				s.runSchedulerPass(ctx, interval)
			}()
		} else if held, err := s.UpdatePending(); err == nil && held {
			// A refused admission must never fall through to Schedule, even
			// if the hold disappears while we are checking local dates.
			func() {
				s.approvalSchedule.mu.Lock()
				defer s.approvalSchedule.mu.Unlock()
				err = s.localExpiry(ctx, true)
			}()
			if err != nil && ctx.Err() == nil {
				s.Log.Error("local expiry check failed")
			}
		}
	}
}
