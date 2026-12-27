package lifecycle

import (
	"context"
	"database/sql"
	"errors"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/approval"
	causes "github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/deploy"
	"github.com/Rismondo-NET/VERNIMP/internal/engine"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

func requestedBindings(bindings []store.Binding) []string {
	var ids []string
	for _, b := range bindings {
		if b.FirstDelivery == store.FirstDeliveryAutomatic {
			ids = append(ids, b.ID)
		}
	}
	return ids
}

// A new place can request the current version after it has already been
// delivered elsewhere on the consumer. Never repeat the older job or its
// places. Its failure or rollback still belongs to the operator.
func firstDeliveryKey(version, consumer string, ids []string, ended int) string {
	key := "first:" + version + ":" + consumer + ":" + deploy.PlacesParam(ids)
	if ended > 0 { // the first delivery to a replaced device is not the one to the old device
		key += ":" + strconv.Itoa(ended)
	}
	return key
}

// Re-read the set inside admission. Approval still covers the full pairing,
// including any held siblings. A scheduled plan can only narrow that set.
func prepareFirstDelivery(ctx context.Context, tx *sql.Tx, v store.Version, consumer, key string, scheduled bool, scope []string, params map[string]string) ([]string, error) {
	bindings, err := store.ListBindings(ctx, tx, consumer, v.CertificateID)
	if err != nil {
		return nil, err
	}
	var targets, release []string
	extra := scheduled && strings.HasPrefix(key, "first:")
	if extra {
		pending := requestedBindings(bindings)
		ended, err := store.DeliveriesOfReplacedDevice(ctx, tx, consumer)
		if err != nil {
			return nil, err
		}
		if len(pending) == 0 || firstDeliveryKey(v.ID, consumer, pending, ended) != key {
			return nil, errAlreadyDelivered // another admission or a changed set
		}
	}
	// A repeated delivery keeps to the places of the one it follows.
	places := strings.Split(params[deploy.ParamDeliveryTargets], ",")
	again := scheduled && strings.HasPrefix(key, redeliveryPrefix) && params[deploy.ParamDeliveryTargets] != ""
	for _, b := range bindings {
		if !slices.Contains(scope, b.ID) {
			return nil, conflictf("the bindings changed. Review the delivery again")
		}
		if again && !slices.Contains(places, b.ID) {
			continue
		}
		if scheduled && (b.FirstDelivery == store.FirstDeliveryHold || extra && b.FirstDelivery != store.FirstDeliveryAutomatic) {
			continue
		}
		targets = append(targets, b.ID)
		if b.FirstDelivery != "" {
			release = append(release, b.ID)
		}
	}
	if len(bindings) != len(scope) {
		return nil, conflictf("the bindings changed. Review the delivery again")
	}
	if len(targets) == 0 {
		if scheduled {
			return nil, errAlreadyDelivered
		}
		return nil, conflictf("the bindings changed. Review the delivery again")
	}
	// A later job can release new bindings before this job plans. Even an
	// ordinary manual delivery must stay within the set admitted here.
	params[deploy.ParamDeliveryTargets] = deploy.PlacesParam(targets)
	return release, nil
}

// Call only after a new job has passed admission, in the same transaction.
// Replaying an idempotency key cannot release a subsequently saved binding.
func (s *Service) releaseFirstDelivery(ctx context.Context, tx *sql.Tx, actor, job string, ids []string) error {
	for _, id := range ids {
		if _, err := tx.ExecContext(ctx, `UPDATE bindings SET first_delivery='' WHERE id=? AND first_delivery<>''`, id); err != nil {
			return err
		}
		if err := s.Approvals.EndFirstDelivery(ctx, tx, actor, id, job); err != nil {
			return err
		}
	}
	return nil
}

// A fresh standing grant can explicitly authorize the changed pairing on
// retry of a combined reissue. Never broaden a saved plan or release holds.
func (s *Service) reissueRetryTargets(ctx context.Context, tx *sql.Tx, job engine.Job, scope approval.Scope, grant string) error {
	old, err := s.Approvals.Get(ctx, tx, job.ApprovalID)
	if err != nil || old.Action != approval.ActionReissueDeliver {
		return err
	}
	fresh, err := s.Approvals.Get(ctx, tx, grant)
	if err != nil || fresh.Kind != approval.Standing {
		return err
	}
	places, err := store.ListDeploymentBindings(ctx, tx, job.SubjectID)
	if err != nil || len(places) > 0 {
		return err
	}
	bindings, err := store.ListBindings(ctx, tx, scope.Consumer, scope.Certificate)
	if err != nil {
		return err
	}
	var targets []string
	for _, b := range bindings {
		if b.FirstDelivery != "" {
			continue
		}
		if !slices.Contains(scope.Bindings, b.ID) || !slices.Contains(fresh.BindingIDs, b.ID) {
			return conflictf("the bindings changed. Review the delivery again")
		}
		targets = append(targets, b.ID)
	}
	if len(targets) == 0 {
		return conflictf("no active binding remains for this delivery")
	}
	_, err = tx.ExecContext(ctx, `UPDATE jobs SET params=json_set(params,?,?) WHERE id=?`, "$."+deploy.ParamDeliveryTargets, deploy.PlacesParam(targets), job.ID)
	return err
}

// withFirstDelivery adds the first delivery to the approval of a pairing, where
// that delivery needs one. The person who approves "deliver" is then not asked
// for it again when the certificate has been issued.
func (s *Service) withFirstDelivery(ctx context.Context, q store.Querier, c store.Certificate, sc *approval.Scope) error {
	production, err := approval.ProductionObjects(ctx, q, *sc)
	if err == nil && len(production) != 0 {
		sc.FirstDelivery = approval.FirstDeliveryOf(c)
	}
	return err
}

// firstDeliveryScope is the approval for the places of a system that wait for
// their first delivery of a certificate.
func (s *Service) firstDeliveryScope(ctx context.Context, q store.Querier, c store.Certificate, consumer store.Consumer) (approval.Scope, error) {
	sc := approval.Scope{Action: approval.ActionFirstDelivery, Certificate: c.ID, CAProfile: c.CAProfileID, Consumer: consumer.ID, Connection: consumer.ConnectionProfileID,
		FirstDelivery: approval.FirstDeliveryOf(c)}
	bindings, err := store.ListBindings(ctx, q, consumer.ID, c.ID)
	sc.Bindings = requestedBindings(bindings)
	if err == nil && len(sc.Bindings) == 0 {
		err = conflictf("no place on this system waits for its first delivery")
	}
	return sc, err
}

// firstDeliveryHelps says whether an approval of the first delivery lets the
// scheduler deliver the version. It does not where the delivery needs an approval
// of its own, or reaches another place that no approval covers.
func (s *Service) firstDeliveryHelps(ctx context.Context, q store.Querier, c store.Certificate, consumer store.Consumer, v store.Version) (bool, error) {
	sc, err := s.firstScope(ctx, q, c, consumer, v)
	if err != nil {
		return false, err
	}
	bindings, err := store.ListBindings(ctx, q, consumer.ID, c.ID)
	if err != nil {
		return false, err
	}
	return s.Approvals.FirstDeliveryHelps(ctx, q, sc, requestedBindings(bindings))
}

// untouched are the places of a pair that a delivery with this key leaves alone.
func untouched(bindings []store.Binding, key string) []string {
	var out []string
	for _, b := range bindings {
		if b.FirstDelivery == store.FirstDeliveryHold || strings.HasPrefix(key, "first:") && b.FirstDelivery == "" || strings.HasPrefix(key, redeliveryPrefix) && b.FirstDelivery != "" {
			out = append(out, b.ID)
		}
	}
	return out
}

// FirstDeliveryStep says what a requested first delivery waits for, as a step of
// a setup does: for something that ends by itself, or for a person, with the
// cause and the one thing to do about it. It never waits without an end. It is
// nil if none is requested. scheduleOf is what the reader has from Schedules.
func (s *Service) FirstDeliveryStep(ctx context.Context, b store.Binding, scheduleOf ScheduleReader) (*SetupStep, error) {
	if b.FirstDelivery != store.FirstDeliveryAutomatic {
		return nil, nil
	}
	db := s.DB.SQL()
	st := &SetupStep{Key: "place", State: SetupWaiting}
	cert, err := store.GetCertificate(ctx, db, b.CertificateID)
	if err != nil {
		return nil, err
	}
	consumer, err := store.GetConsumer(ctx, db, b.ConsumerID)
	if err != nil {
		return nil, err
	}
	version, err := store.LatestVersion(ctx, db, cert.ID)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return nil, err
	}
	blocked := false
	if version.ID != "" {
		if blocked, err = store.VersionDeliveryBlocked(ctx, db, version.ID); err != nil {
			return nil, err
		}
	}
	if version.ID == "" || blocked || !s.Clock.Now().Before(version.NotAfter) {
		job, err := s.CurrentIssueJob(ctx, cert.ID)
		if err != nil && !errors.Is(err, store.ErrNotFound) {
			return nil, err
		}
		if job.ID == "" || job.State == engine.JobSucceeded {
			st.person("order", causes.FirstDeliveryNotOrdered, map[string]any{"certificateId": cert.ID})
			return st, nil
		}
		setupJob(st, job)
		return st, nil
	}
	rule, err := scheduleOf(consumer, cert.ID)
	if err != nil {
		return nil, err
	}
	return st, s.firstDeliveryStep(ctx, cert, consumer, b, version, b.Created, rule, st)
}

// firstDeliveryStep looks at a certificate that can be delivered. since is when
// the wait began, if nothing else is later. What holds it is decided where it is
// for a repeated delivery.
func (s *Service) firstDeliveryStep(ctx context.Context, cert store.Certificate, consumer store.Consumer, b store.Binding, version store.Version, since time.Time, rule Schedule, st *SetupStep) error {
	q, now := s.DB.SQL(), s.Clock.Now()
	at := map[string]any{"consumerId": consumer.ID, "certificateId": cert.ID, "connectionProfileId": consumer.ConnectionProfileID}
	r := &Redelivery{State: RedeliveryScheduled, Places: []string{b.ID}}
	if err := s.planRedelivery(ctx, q, consumer, version, rule, r, now); err != nil {
		return err
	}
	switch r.Reason {
	case "":
	case redeliveryPaused:
		if !consumer.Paused {
			delete(at, "consumerId")
		}
		st.person("resume", causes.SetupDeliveryPaused, at)
		return nil
	case redeliveryApproval:
		helps, err := s.firstDeliveryHelps(ctx, q, cert, consumer, version)
		if err != nil {
			return err
		}
		if !helps {
			at["reason"] = "own"
			st.person("deliver", causes.FirstDeliveryApproval, at)
			return nil
		}
		if at["reason"], err = s.Approvals.FirstDeliveryState(ctx, q, b); err == nil {
			st.person("approve", causes.FirstDeliveryApproval, at)
		}
		return err
	case redeliveryInspect:
		st.person("deliver", causes.HostInspectOnly, at)
		return nil
	default:
		at["state"], at["reason"] = r.State, r.Reason
		st.person("", causes.FirstDeliveryHeld, at)
		if r.Reason == redeliveryUnsettled || r.Reason == redeliveryHost {
			st.State = SetupWaiting
		}
		return nil
	}
	if r.Next.After(now) {
		st.OpensAt = &r.Next
		return nil
	}
	// What only the admission of a new delivery refuses.
	err := deploy.CheckServiceApply(ctx, q, consumer.ConnectionProfileID, []string{b.ID}, "")
	if err == nil && version.ImportRestriction != "" {
		bindings, listed := store.ListBindings(ctx, q, consumer.ID, cert.ID)
		if listed != nil {
			return listed
		}
		if err = store.CheckImportedVersionPlacement(ctx, q, version, bindings, nil); errors.Is(err, store.ErrDiscoveryImportPlacement) {
			st.person("order", causes.DiscoveryImportRestricted, at)
			return nil
		}
	}
	if why := causes.Of(err); why.Code == causes.ServiceApplyBlocked {
		st.person("", why.Code, why.Evidence)
		return nil
	} else if err != nil {
		return err
	}
	// The scheduler says with an alert when an earlier upload has no known end.
	var unresolved bool
	var approved int64
	if err := q.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM alerts WHERE object_type='consumer' AND object_id=? AND state='open' AND condition=?),
		COALESCE((SELECT MAX(created_ms) FROM approvals WHERE certificate_id=? AND state='active'),0)`,
		consumer.ID, causes.PriorAtomicUploadUnresolved, cert.ID).Scan(&unresolved, &approved); err != nil {
		return err
	}
	if unresolved {
		st.person("deliver", causes.PriorAtomicUploadUnresolved, at)
		return nil
	}
	replaced, err := store.DeviceReplacements(ctx, q, now.Add(-setupStartTime))
	if err != nil {
		return err
	}
	for _, t := range []time.Time{version.Created, b.Created, store.T(approved), replaced[consumer.ConnectionProfileID]} {
		if t.After(since) {
			since = t
		}
	}
	if now.Sub(since) > setupStartTime {
		st.person("deliver", causes.SetupDeliveryNotStarted, at)
	}
	return nil
}
