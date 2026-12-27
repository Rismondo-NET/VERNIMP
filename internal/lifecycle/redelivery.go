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
	"github.com/Rismondo-NET/VERNIMP/internal/workerchan"
)

// A delivery the scheduler started and that ended in a verified rollback is
// started again by the scheduler, with growing waits and up to the limit of the
// renewal policy. One that stopped before anything was written because the
// system did not answer goes on with its own job. Everything is read from the
// stored deliveries, so a restart loses and repeats nothing.
//
// A series belongs to the bindings it could not serve. What happens at another
// binding of the same certificate and consumer neither ends it nor uses it up.
// The page, the scheduler and the transaction that starts the attempt ask the
// same function, redeliveries.

// MaxRedeliveryAttempts bounds the limit an administrator can set.
const MaxRedeliveryAttempts = 30

const (
	// paramRedelivery marks the jobs that may be followed by another attempt.
	// Jobs from before this feature lack it: an update starts no deliveries.
	paramRedelivery      = "redelivery"
	redeliveryAutomatic  = "automatic" // started by the scheduler
	redeliveryByOperator = "operator"  // a person stepped into a series
	// redeliveryPrefix and the ID of the delivery it follows are the key of a
	// repeated delivery: each delivery is followed once.
	redeliveryPrefix = "redeliver:"
	// paramResumed counts how often the scheduler continued the job. What a
	// person retries does not count.
	paramResumed = "resumed"
)

// The states of the next automatic attempt.
const (
	RedeliveryScheduled = "scheduled"
	RedeliveryHeld      = "held"      // goes on by itself once Reason is over
	RedeliveryStopped   = "stopped"   // waits for a person
	RedeliveryExhausted = "exhausted" // the limit is reached
	RedeliveryOff       = "off"
)

// Why no attempt runs, beside the state.
const (
	redeliveryPaused      = "paused"
	redeliveryCredential  = "credential"
	redeliveryUnsettled   = "unsettled"
	redeliveryApproval    = "approval"
	redeliveryInspect     = "inspect_only"
	redeliveryHost        = "host_identity"
	redeliverySwitch      = "switch_pending"
	redeliveryUnproved    = "restore_not_checked"
	redeliveryByAdmin     = "rolled_back_by_administrator"
	redeliveryEarlier     = "not_automatic"
	redeliveryNeedsPerson = "cause"
	redeliveryOutside     = "changed_outside"
	redeliveryRevoked     = "revoked"
	redeliveryExpired     = "expired"
	redeliveryWindow      = "window_invalid"
	redeliveryShortWindow = "window_too_short"
	redeliveryPlaces      = "bindings_changed"
	// redeliveryRetry goes with a state that ends the attempts of a stopped
	// job: a person retries that job instead of delivering again.
	redeliveryRetry = "retry"
)

// Redelivery is what follows a delivery of the newest version that did not
// reach the consumer. It is nil when nothing needs to follow. Without a
// DeploymentID it is the first delivery to Places, which waits for the same.
type Redelivery struct {
	State  string
	Reason string
	// Attempts were made by the scheduler after the first delivery, of Limit.
	Attempts, Limit int
	// Next is when the next attempt may start, zero when none is planned.
	Next time.Time
	// Restored says that the previous certificates were put back and checked.
	// Served names them by binding. The first of them ends at ServedUntil.
	Restored     bool
	Served       map[string]store.RestoredPlace
	ServedUntil  time.Time
	DeploymentID string
	VersionID    string
	// Places are the bindings this delivery is the newest one of.
	Places []string
	// Severity of the alert about it, from RedeliveryStatus: empty when the
	// alert is an error for its own reason.
	Severity string

	resume  string    // the stopped job to continue, else a new delivery starts
	attempt int       // the run of that job that was judged
	marked  bool      // it belongs to a series of the scheduler
	at      time.Time // when the attempt is due, also while something holds it
	refused error     // what the admission would answer now
}

// Urgent says that the alert asks for a person: nothing more happens by itself,
// or the served certificate ends before the attempts are likely to help.
func (r *Redelivery) Urgent(notice time.Duration, now time.Time) bool {
	if r.State == RedeliveryStopped || r.State == RedeliveryExhausted || r.State == RedeliveryOff {
		return true
	}
	return !r.ServedUntil.IsZero() && r.ServedUntil.Before(now.Add(notice))
}

// InAlert says that the alert of the failed delivery tells what follows it.
// Without a restored certificate or a delivery to continue, the alert names the
// place that needs a person.
func (r *Redelivery) InAlert() bool { return r.Restored || r.resume != "" }

func (r *Redelivery) due(now time.Time) bool {
	return r != nil && r.State == RedeliveryScheduled && !now.Before(r.at)
}

// refusal is the answer to an attempt that would start now without its hold.
func (r *Redelivery) refusal(now time.Time) error {
	if r == nil || r.State != RedeliveryHeld || now.Before(r.at) {
		return nil
	}
	return r.refused
}

// redeliveryWait grows with the attempts: 1, 6 and 24 hours, then daily. Close
// to the end of the served certificate a quarter of the time left is the most it
// waits, down to an hour. Past that end every hour counts.
func redeliveryWait(attempts int, left *time.Duration) time.Duration {
	wait := 24 * time.Hour
	switch attempts {
	case 0:
		wait = time.Hour
	case 1:
		wait = 6 * time.Hour
	}
	if left == nil {
		return wait
	}
	return max(min(wait, *left/4), minRenewalSpacing)
}

// DeliveryPair is a certificate at one of its consumers.
type DeliveryPair = store.DeliveryPair

// RedeliveryFacts names the newest deliveries of some pairs. Reading them takes
// the same statements for one pair as for many. What follows a delivery that
// was rolled back or can go on is read when it is judged.
type RedeliveryFacts struct {
	newest   map[string]store.VersionHead // by certificate
	bindings map[DeliveryPair][]store.Binding
	attempts map[string]store.Deployment // by binding
	jobs     map[string]engine.Job
	// scheduleOf is read with the jobs, which decide whether anything is judged.
	scheduleOf func(c store.Consumer, certificateID string) Schedule
}

// RedeliveryFacts reads them for RedeliveryStatusFrom.
func (s *Service) RedeliveryFacts(ctx context.Context, pairs []DeliveryPair) (f RedeliveryFacts, err error) {
	if len(pairs) == 0 {
		return f, nil
	}
	err = s.DB.Read(ctx, func(tx *sql.Tx) (err error) {
		f, err = readRedeliveryFacts(ctx, tx, pairs, nil)
		return err
	})
	return f, err
}

// readRedeliveryFacts reads the windows as well, unless a reader has them.
func readRedeliveryFacts(ctx context.Context, q store.Querier, pairs []DeliveryPair, scheduleOf func(store.Consumer, string) Schedule) (RedeliveryFacts, error) {
	f := RedeliveryFacts{scheduleOf: scheduleOf, bindings: map[DeliveryPair][]store.Binding{}}
	wanted, certificates := map[DeliveryPair]bool{}, make([]string, len(pairs))
	for i, p := range pairs {
		wanted[p], certificates[i] = true, p.CertificateID
	}
	var err error
	if f.newest, err = store.CertificateVersionHeads(ctx, q, certificates); err != nil {
		return f, err
	}
	bindings, err := store.BindingsOfCertificates(ctx, q, certificates)
	if err != nil {
		return f, err
	}
	var submitted []store.Binding
	for _, b := range bindings {
		pair := DeliveryPair{ConsumerID: b.ConsumerID, CertificateID: b.CertificateID}
		if !wanted[pair] || b.FirstDelivery != "" {
			continue // its first delivery has not been submitted
		}
		f.bindings[pair], submitted = append(f.bindings[pair], b), append(submitted, b)
	}
	if len(submitted) == 0 {
		return f, nil
	}
	if f.attempts, err = store.LatestBindingAttempts(ctx, q, submitted, deploy.ModeImport); err != nil {
		return f, err
	}
	var jobs []string
	for _, d := range f.attempts {
		if unserved(d, f.newest[d.CertificateID].Version) {
			jobs = append(jobs, d.JobID)
		}
	}
	if len(jobs) == 0 {
		return f, nil
	}
	if f.jobs, err = engine.JobsIn(ctx, q, jobs); err != nil || f.scheduleOf != nil {
		return f, err
	}
	f.scheduleOf, err = Schedules(ctx, q)
	return f, err
}

// unserved says that delivery d of version v ended without reaching the consumer.
func unserved(d store.Deployment, v store.Version) bool {
	return d.VersionID == v.ID && d.JobID != "" && (d.State == deploy.StateRolledBack || stoppedDelivery(d))
}

func stoppedDelivery(d store.Deployment) bool {
	return d.State == deploy.StateFailed || d.State == deploy.StateNeedsAttention
}

// redeliveries judges the newest delivery of each binding of the consumer for
// version v, which has to be the newest of its certificate. Bindings that were
// served by the same delivery share one answer. q may be the admission
// transaction: the same judgement decides there again.
func (s *Service) redeliveries(ctx context.Context, q store.Querier, consumer store.Consumer, v store.Version) ([]*Redelivery, error) {
	facts, err := readRedeliveryFacts(ctx, q, []DeliveryPair{{ConsumerID: consumer.ID, CertificateID: v.CertificateID}}, nil)
	if err != nil {
		return nil, err
	}
	return s.judgeDeliveries(ctx, q, facts, consumer, v)
}

func (s *Service) judgeDeliveries(ctx context.Context, q store.Querier, facts RedeliveryFacts, consumer store.Consumer, v store.Version) ([]*Redelivery, error) {
	if facts.newest[v.CertificateID].Version.ID != v.ID {
		return nil, nil
	}
	var deliveries []store.Deployment
	places := map[string][]string{}
	for _, b := range facts.bindings[DeliveryPair{ConsumerID: consumer.ID, CertificateID: v.CertificateID}] {
		d, attempted := facts.attempts[b.ID]
		if !attempted {
			continue
		}
		if places[d.ID] == nil {
			deliveries = append(deliveries, d)
		}
		places[d.ID] = append(places[d.ID], b.ID)
	}
	var out []*Redelivery
	for _, d := range deliveries {
		job, kept := facts.jobs[d.JobID] // else the history of the job was cleaned up
		if !kept || d.SupersededBy != "" || !unserved(d, v) {
			continue
		}
		r, err := s.redelivery(ctx, q, consumer, v, facts.scheduleOf(consumer, v.CertificateID), d, job, places[d.ID])
		if err != nil {
			return nil, err
		}
		if r != nil {
			out = append(out, r)
		}
	}
	return out, nil
}

// redelivery is what follows delivery d of job at the places it is the newest
// one of. It is nil when nothing needs to follow.
func (s *Service) redelivery(ctx context.Context, q store.Querier, consumer store.Consumer, v store.Version, rule Schedule, d store.Deployment, job engine.Job, places []string) (*Redelivery, error) {
	stopped, mark := stoppedDelivery(d), job.Params[paramRedelivery]
	outside := d.FailureCode == causes.ServedChangedOutside
	if stopped && (mark == "" || !outside && !causes.EndsByItself(d.FailureCode)) {
		// Such a delivery has its own actions. Only one that provably wrote
		// nothing and met no answer goes on by itself.
		return nil, nil
	}
	policy, err := store.GetPolicy(ctx, q)
	if err != nil {
		return nil, err
	}
	r := &Redelivery{State: RedeliveryScheduled, Limit: policy.RedeliveryAttempts, DeploymentID: d.ID, VersionID: v.ID, Places: places}
	if r.Attempts, err = redeliveryAttempts(ctx, q, consumer.ID, v.ID, places); err != nil {
		return nil, err
	}
	ended := job.Updated
	r.marked = mark != ""
	if stopped {
		if outside {
			r.State, r.Reason = RedeliveryStopped, redeliveryOutside
			return r, nil
		}
		why, _, err := closureBlocker(ctx, q, d, true)
		if err != nil || why != "" {
			return nil, err
		}
		r.resume, r.attempt = job.ID, job.Attempt
		if job.Params[approval.ReissueDeliveryParam] == approval.ReissueAfter {
			if reissue, err := s.Approvals.DeliveryAfterReissue(ctx, q, v); err != nil {
				return nil, err
			} else if reissue.Changed {
				r.State, r.Reason = RedeliveryStopped, redeliveryPlaces
				return r, nil
			}
		}
	} else if ended, err = s.judgeRollback(ctx, q, d, r); err != nil {
		return nil, err
	}
	if r.State != RedeliveryScheduled {
		return r, nil
	}
	if mark == "" {
		r.State, r.Reason = RedeliveryStopped, redeliveryEarlier
		return r, nil
	}
	if !policy.Redelivery || r.Attempts >= r.Limit {
		r.end(policy)
		return r, nil
	}
	var left *time.Duration
	if !r.ServedUntil.IsZero() {
		remaining := r.ServedUntil.Sub(ended)
		left = &remaining
	}
	at := ended.Add(spaced(redeliveryWait(r.Attempts, left), consumer.ID+"|"+v.ID, r.Attempts))
	return r, s.planRedelivery(ctx, q, consumer, v, rule, r, at)
}

// end says that no attempt runs because of the setting or its limit.
func (r *Redelivery) end(policy store.Policy) {
	r.State = RedeliveryExhausted
	if !policy.Redelivery {
		r.State = RedeliveryOff
	}
	if r.resume != "" {
		r.Reason = redeliveryRetry
	}
}

// planRedelivery sets when the attempt starts: at the given time, in the
// maintenance window, and not while something else has to end first.
func (s *Service) planRedelivery(ctx context.Context, q store.Querier, consumer store.Consumer, v store.Version, rule Schedule, r *Redelivery, at time.Time) error {
	opens, short, closed := OutsideDeliveryWindow(rule, later(at, s.Clock.Now()))
	at = later(at, opens)
	r.at = at.Truncate(time.Second) // as it is shown
	if err := s.holdRedelivery(ctx, q, consumer, v, r); err != nil {
		return err
	}
	if r.State == RedeliveryScheduled && closed && opens.IsZero() {
		r.State, r.Reason = RedeliveryHeld, redeliveryWindow
		if short {
			r.Reason = redeliveryShortWindow
		}
	}
	if r.State == RedeliveryScheduled {
		r.Next = r.at
	}
	return nil
}

// redeliveryAttempts counts what the scheduler did after the initial delivery of
// the version, at the place where it did most: the deliveries that repeat an
// earlier one, and each time it continued a stopped one, also one a person
// started. What a person submits or retries does not count.
func redeliveryAttempts(ctx context.Context, q store.Querier, consumerID, versionID string, places []string) (int, error) {
	done, err := store.ListAutomaticAttempts(ctx, q, versionID, consumerID, deploy.ParamFollows, paramResumed)
	if err != nil {
		return 0, err
	}
	most := 0
	for _, place := range places {
		attempts := 0
		for _, d := range done {
			if (d.Targets == "" || slices.Contains(strings.Split(d.Targets, ","), place)) && !slices.Contains(strings.Split(d.Separated, ","), place) {
				attempts += d.Attempts
			}
		}
		most = max(most, attempts)
	}
	return most, nil
}

// judgeRollback fills in what the rollback left behind and whether another
// attempt makes sense. It returns when the rollback ended.
func (s *Service) judgeRollback(ctx context.Context, q store.Querier, d store.Deployment, r *Redelivery) (time.Time, error) {
	ended := d.Updated
	if rollback, err := engine.JobIn(ctx, q, d.RollbackJobID); err == nil {
		ended = rollback.Updated
	} else if !errors.Is(err, store.ErrNotFound) {
		return ended, err
	}
	places, err := store.ListDeploymentBindings(ctx, q, d.ID)
	if err != nil {
		return ended, err
	}
	if consumer, err := store.GetConsumer(ctx, q, d.ConsumerID); err != nil {
		return ended, err
	} else {
		deploy.ApplyProbePolicy(s.Adapters, consumer.Adapter, places)
	}
	served, err := store.RestoredPlaces(ctx, q, d.ID)
	if err != nil {
		return ended, err
	}
	r.Served = map[string]store.RestoredPlace{}
	for _, id := range r.Places {
		place := served[id]
		r.Served[id] = place
		if !place.Until.IsZero() && (r.ServedUntil.IsZero() || place.Until.Before(r.ServedUntil)) {
			r.ServedUntil = place.Until
		}
	}
	r.Restored = !slices.ContainsFunc(places, store.DeploymentBinding.RestoredUnverified)
	code := d.FailureCode
	if why, ok := d.FailureEvidence["deliveryCode"].(string); ok && code == causes.DeliveryOutcomeUnknown {
		code = why
	}
	switch {
	case d.FailureCode == causes.RolledBackByAdmin:
		r.State, r.Reason = RedeliveryStopped, redeliveryByAdmin
	case !r.Restored:
		r.State, r.Reason = RedeliveryStopped, redeliveryUnproved
	case causes.NeedsCorrection(code):
		r.State, r.Reason = RedeliveryStopped, redeliveryNeedsPerson
	}
	return ended, nil
}

// holdRedelivery keeps a planned attempt back while something has to end first
// that is not a matter of time. The attempt goes on by itself afterwards. What
// the admission of the attempt would refuse is decided here as well, so that
// nobody reads a plan the scheduler does not follow, or the other way round.
func (s *Service) holdRedelivery(ctx context.Context, q store.Querier, consumer store.Consumer, v store.Version, r *Redelivery) error {
	hold := func(state, reason string) error {
		r.State, r.Reason = state, reason
		return nil
	}
	cert, err := store.GetCertificate(ctx, q, v.CertificateID)
	if err != nil {
		return err
	}
	if consumer.Paused || cert.Paused {
		return hold(RedeliveryHeld, redeliveryPaused)
	}
	if blocked, err := store.VersionDeliveryBlocked(ctx, q, v.ID); err != nil {
		return err
	} else if blocked {
		return hold(RedeliveryStopped, redeliveryRevoked)
	}
	if !s.Clock.Now().Before(v.NotAfter) {
		return hold(RedeliveryStopped, redeliveryExpired)
	}
	if switches, err := store.BindingSwitches(ctx, q, consumer.ID, v.CertificateID); err != nil {
		return err
	} else {
		for _, pending := range switches {
			if pending {
				return hold(RedeliveryStopped, redeliverySwitch)
			}
		}
	}
	connection, err := store.GetConnectionProfile(ctx, q, consumer.ConnectionProfileID)
	if err != nil {
		return err
	}
	if connection.Status == store.StatusCredentialRejected {
		return hold(RedeliveryHeld, redeliveryCredential)
	}
	if open, err := store.DeliveryUnsettled(ctx, q, consumer.ID, v.CertificateID, r.DeploymentID, r.Places); err != nil {
		return err
	} else if open {
		return hold(RedeliveryHeld, redeliveryUnsettled)
	}
	scopeOf := s.automaticScope
	if r.DeploymentID == "" {
		scopeOf = s.firstScope
	}
	scope, err := scopeOf(ctx, q, cert, consumer, v)
	if err != nil {
		return err
	}
	need, err := s.Approvals.Need(ctx, q, scope)
	if err != nil {
		return err
	}
	if !need.Covered() {
		r.refused = &approval.RequiredError{Scope: scope, Need: need}
		return hold(RedeliveryHeld, redeliveryApproval)
	}
	if adapter, err := s.Adapters.Get(consumer.Adapter); err != nil || !adapter.Manifest().Capabilities.AsyncExternalActor {
		return err
	}
	if err := workerchan.CheckHostIdentity(ctx, q, consumer.ConnectionProfileID, s.Clock.Now()); causes.EndsByItself(causes.Of(err).Code) {
		return hold(RedeliveryHeld, redeliveryHost)
	} else if err != nil {
		return err
	}
	if err := workerchan.CheckDeliveryMode(ctx, q, consumer.ConnectionProfileID); causes.Of(err).Code == causes.HostInspectOnly {
		r.refused = err
		return hold(RedeliveryHeld, redeliveryInspect)
	} else if err != nil {
		return err
	}
	return nil
}

// RedeliveryStatus is what follows the newest deliveries of version v to the
// consumer, for a reader, with how urgent the alert about each is. scheduleOf is
// what the reader has from Schedules.
func (s *Service) RedeliveryStatus(ctx context.Context, consumer store.Consumer, v store.Version, scheduleOf func(c store.Consumer, certificateID string) Schedule) ([]*Redelivery, error) {
	var facts RedeliveryFacts
	err := s.DB.Read(ctx, func(tx *sql.Tx) (err error) {
		facts, err = readRedeliveryFacts(ctx, tx, []DeliveryPair{{ConsumerID: consumer.ID, CertificateID: v.CertificateID}}, scheduleOf)
		return err
	})
	if err != nil || facts.newest[v.CertificateID].Version.ID != v.ID {
		return nil, err
	}
	return s.RedeliveryStatusFrom(ctx, facts, consumer, v.CertificateID)
}

// RedeliveryStatusFrom is RedeliveryStatus for the newest version of one of the
// pairs that the facts were read for.
func (s *Service) RedeliveryStatusFrom(ctx context.Context, facts RedeliveryFacts, consumer store.Consumer, certificateID string) ([]*Redelivery, error) {
	q, v := s.DB.SQL(), facts.newest[certificateID].Version
	if v.ID == "" {
		return nil, nil
	}
	all, err := s.judgeDeliveries(ctx, q, facts, consumer, v)
	if err != nil {
		return nil, err
	}
	for _, r := range all {
		if err := s.rate(ctx, q, v, r); err != nil {
			return nil, err
		}
	}
	return all, nil
}

// rate sets how urgent the alert about r is.
func (s *Service) rate(ctx context.Context, q store.Querier, v store.Version, r *Redelivery) error {
	if !r.Restored {
		return nil
	}
	policy, err := s.Policy(ctx)
	if err != nil {
		return err
	}
	r.Severity = "warning"
	if r.Urgent(policy.ExpiryNotice(r.ServedUntil.Sub(servedSince(ctx, q, v.CertificateID, r)), true), s.Clock.Now()) {
		r.Severity = "error"
	}
	return nil
}

// DeliveryApproved reports whether an automatic delivery of the version to the
// consumer has the approval it needs.
func (s *Service) DeliveryApproved(ctx context.Context, consumer store.Consumer, v store.Version) (bool, error) {
	need, err := s.deliveryNeed(ctx, consumer, v)
	return need.Covered(), err
}

func (s *Service) deliveryNeed(ctx context.Context, consumer store.Consumer, v store.Version) (approval.Need, error) {
	q := s.DB.SQL()
	cert, err := store.GetCertificate(ctx, q, v.CertificateID)
	if err != nil {
		return approval.Need{}, err
	}
	scope, err := s.firstScope(ctx, q, cert, consumer, v)
	if err != nil {
		return approval.Need{}, err
	}
	return s.Approvals.Need(ctx, q, scope)
}

// RenewalApproved says about a version that a renewal issued and a place that
// was served before whether the scheduler delivers it there by itself, and
// whether a person could do so without another approval.
func (s *Service) RenewalApproved(ctx context.Context, consumer store.Consumer, v store.Version, binding string) (byItself, byPerson bool, err error) {
	r, err := s.Approvals.DeliveryAfterReissue(ctx, s.DB.SQL(), v)
	if err != nil {
		return false, false, err
	}
	need, err := s.deliveryNeed(ctx, consumer, v)
	if err != nil {
		return false, false, err
	}
	switch byPerson = need.Covered(); {
	case r.Changed, r.Choice == approval.ReissueLater:
	case r.Choice == approval.ReissueAfter:
		byItself = r.Admits(need) && slices.Contains(r.Approval.BindingIDs, binding)
	default:
		byItself = byPerson
	}
	return byItself, byPerson, nil
}

// firstScope is automaticScope for the delivery of the version that comes first.
func (s *Service) firstScope(ctx context.Context, q store.Querier, cert store.Certificate, consumer store.Consumer, v store.Version) (approval.Scope, error) {
	scope, err := s.automaticScope(ctx, q, cert, consumer, v)
	if err != nil {
		return scope, err
	}
	bindings, err := store.ListBindings(ctx, q, consumer.ID, cert.ID)
	if err != nil {
		return scope, err
	}
	key, _, err := s.firstKey(ctx, v, consumer, bindings, false)
	scope.Untouched = untouched(bindings, key)
	return scope, err
}

// automaticScope is what the scheduler needs an approval for when it delivers
// the version, as a new delivery or by continuing a stopped one. An approval
// that was spent before pays for neither: only a person may use it again, within
// the retry window.
func (s *Service) automaticScope(ctx context.Context, q store.Querier, cert store.Certificate, consumer store.Consumer, v store.Version) (approval.Scope, error) {
	scope, err := s.deliveryScope(ctx, q, approval.ActionDeliver, cert, consumer)
	if err != nil {
		return scope, err
	}
	bindings, err := store.ListBindings(ctx, q, consumer.ID, cert.ID)
	if err != nil {
		return scope, err
	}
	scope.Untouched = untouched(bindings, redeliveryPrefix)
	return s.Approvals.ManualDeliveryScope(ctx, q, scope, v.ID)
}

// markRedelivery decides, in the transaction that creates a delivery, whether
// its rollback may be followed by another automatic attempt. A person who steps
// into a running series does not end it, and does not use it up either. Without
// one the delivery stays the person's own.
func (s *Service) markRedelivery(ctx context.Context, tx *sql.Tx, v store.Version, consumerID string, scheduled bool, params map[string]string) error {
	if scheduled {
		params[paramRedelivery] = redeliveryAutomatic
		return nil
	}
	consumer, err := store.GetConsumer(ctx, tx, consumerID)
	if err != nil {
		return err
	}
	all, err := s.redeliveries(ctx, tx, consumer, v)
	if err != nil {
		return err
	}
	targets := strings.Split(params[deploy.ParamDeliveryTargets], ",")
	for _, r := range all {
		if r.marked && r.State != RedeliveryStopped &&
			slices.ContainsFunc(r.Places, func(id string) bool { return slices.Contains(targets, id) }) {
			params[paramRedelivery] = redeliveryByOperator
		}
	}
	return nil
}

// admittedRedelivery repeats the judgement in the transaction that starts the
// attempt. Whatever happened since the scheduler looked ends it here.
func (s *Service) admittedRedelivery(ctx context.Context, tx *sql.Tx, consumerID, versionID, deploymentID string) (*Redelivery, error) {
	consumer, err := store.GetConsumer(ctx, tx, consumerID)
	if err != nil {
		return nil, err
	}
	v, err := store.GetVersion(ctx, tx, versionID)
	if err != nil {
		return nil, err
	}
	all, err := s.redeliveries(ctx, tx, consumer, v)
	if err != nil {
		return nil, err
	}
	for _, r := range all {
		if r.DeploymentID != deploymentID {
			continue
		}
		if err := r.refusal(s.Clock.Now()); err != nil {
			return nil, err
		}
		if r.due(s.Clock.Now()) {
			return r, nil
		}
	}
	return nil, errDeliveryChanged
}

// admitRedelivery is the admission of a new delivery that repeats an earlier one.
func (s *Service) admitRedelivery(ctx context.Context, tx *sql.Tx, consumerID, key string, v store.Version, params map[string]string) error {
	r, err := s.admittedRedelivery(ctx, tx, consumerID, v.ID, strings.TrimPrefix(key, redeliveryPrefix))
	if err != nil {
		return err
	}
	if r.resume != "" {
		return errDeliveryChanged
	}
	params[deploy.ParamFollows] = r.DeploymentID
	params[deploy.ParamDeliveryTargets] = deploy.PlacesParam(r.Places)
	return nil
}

// dueRedeliveries keeps the alert of the failed delivery current and returns
// what the scheduler acts on now: attempts to start, and ones whose admission
// is refused, which has to be told.
func (s *Service) dueRedeliveries(ctx context.Context, consumer store.Consumer, c store.Certificate, v store.Version) ([]*Redelivery, error) {
	all, err := s.redeliveries(ctx, s.DB.SQL(), consumer, v)
	if err != nil {
		return nil, err
	}
	now := s.Clock.Now()
	var due []*Redelivery
	for _, r := range all {
		if err := s.redeliveryAlert(ctx, consumer, c, v, r); err != nil {
			return nil, err
		}
		if r.due(now) || r.refusal(now) != nil {
			due = append(due, r)
		}
	}
	return due, nil
}

// resumeDelivery continues a stopped delivery that r was judged for. Its retry
// decides everything again in its own transaction.
func (s *Service) resumeDelivery(ctx context.Context, r *Redelivery) error {
	job, err := s.Engine.Job(ctx, r.resume)
	if err != nil {
		return err
	}
	_, err = s.retry(ctx, "system", job, &RetryOptions{automatic: r})
	if errors.Is(err, approval.ErrRequired) || causes.Of(err).Code == causes.HostInspectOnly {
		return err
	}
	if errors.Is(err, ErrConflict) || errors.Is(err, store.ErrConflict) || errors.Is(err, engine.ErrNotRetryable) {
		return errDeliveryChanged
	}
	return err
}

// checkResume runs before the retry resets the stopped delivery. It accepts the
// very run the scheduler chose, and only while it is still due and allowed.
func (s *Service) checkResume(ctx context.Context, tx *sql.Tx, job engine.Job, chosen *Redelivery) error {
	d, err := store.GetDeployment(ctx, tx, chosen.DeploymentID)
	if err != nil {
		return err
	}
	r, err := s.admittedRedelivery(ctx, tx, d.ConsumerID, d.VersionID, d.ID)
	if err != nil {
		return err
	}
	if r.resume != job.ID || r.attempt != chosen.attempt {
		return errDeliveryChanged
	}
	done, _ := strconv.Atoi(job.Params[paramResumed])
	_, err = tx.ExecContext(ctx, `UPDATE jobs SET params=json_set(params,?,?) WHERE id=?`, "$."+paramResumed, strconv.Itoa(done+1), job.ID)
	return err
}

// admitResume finds the approval the continued delivery runs under from now on.
func (s *Service) admitResume(ctx context.Context, tx *sql.Tx, job engine.Job) (string, error) {
	d, err := store.GetDeployment(ctx, tx, job.SubjectID)
	if err != nil {
		return "", err
	}
	consumer, err := store.GetConsumer(ctx, tx, d.ConsumerID)
	if err != nil {
		return "", err
	}
	cert, err := store.GetCertificate(ctx, tx, d.CertificateID)
	if err != nil {
		return "", err
	}
	v, err := store.GetVersion(ctx, tx, d.VersionID)
	if err != nil {
		return "", err
	}
	scope, err := s.automaticScope(ctx, tx, cert, consumer, v)
	if err != nil {
		return "", err
	}
	return s.Approvals.Admit(ctx, tx, scope, "system", job.ID)
}

// redeliveryAlert keeps the alert of the failed delivery current: it carries
// what happens next, and it becomes an error when nobody but a person can help
// or the served certificate is about to end.
func (s *Service) redeliveryAlert(ctx context.Context, consumer store.Consumer, c store.Certificate, v store.Version, r *Redelivery) error {
	if !r.InAlert() {
		return nil
	}
	// The consumer has one alert for the certificate. It is about the newest
	// failure, also when another binding waits as well.
	if about, _, err := store.UnresolvedDeliveryFailure(ctx, s.DB.SQL(), consumer.ID, c.ID); err != nil || about != r.DeploymentID {
		return err
	}
	if err := s.rate(ctx, s.DB.SQL(), v, r); err != nil {
		return err
	}
	evidence := map[string]any{"redelivery": r.State, "deployment": r.DeploymentID, "attempts": r.Attempts, "limit": r.Limit}
	if r.Reason != "" {
		evidence["redeliveryReason"] = r.Reason
	}
	if r.State == RedeliveryScheduled {
		evidence["next_attempt_at"] = r.Next.UTC().Format(time.RFC3339)
	}
	if !r.ServedUntil.IsZero() {
		evidence["served_until"] = r.ServedUntil.UTC().Format(time.RFC3339)
	}
	if r.Severity != "" {
		evidence["severity"] = r.Severity
	}
	condition := deploy.ConditionFailed + c.ID
	stored := store.JSONString(evidence)
	return s.DB.Tx(ctx, func(tx *sql.Tx) error {
		var message, before string
		err := tx.QueryRowContext(ctx, `SELECT message,renewal_evidence FROM alerts
			WHERE object_type='consumer' AND object_id=? AND condition=? AND state='open'`, consumer.ID, condition).Scan(&message, &before)
		if errors.Is(err, sql.ErrNoRows) || err == nil && before == stored {
			return nil
		}
		if err != nil {
			return err
		}
		if err := s.Audit.RaiseAlertEpisode(ctx, tx, "consumer", consumer.ID, condition, message, evidence); err != nil {
			return err
		}
		return store.SetAlertEvidence(ctx, tx, "consumer", consumer.ID, condition, evidence)
	})
}

// servedSince is the start of the certificate that ends first of those served
// again, or its end when it is not one of ours: its life is unknown then.
func servedSince(ctx context.Context, q store.Querier, certificateID string, r *Redelivery) time.Time {
	versions, err := store.ListVersions(ctx, q, certificateID)
	if err != nil {
		return r.ServedUntil
	}
	for _, v := range versions {
		for _, place := range r.Served {
			if place.Fingerprint == v.Fingerprint && place.Until.Equal(r.ServedUntil) {
				return v.NotBefore
			}
		}
	}
	return r.ServedUntil
}
