package lifecycle

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters"
	"github.com/Rismondo-NET/VERNIMP/internal/approval"
	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	causes "github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/deploy"
	"github.com/Rismondo-NET/VERNIMP/internal/engine"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/workerchan"
)

// The first setup of one service binding, as an operator runs it. It is an
// action of its own, never a step of an ordinary delivery:
//
//  1. a preflight reads the place on the host and writes nothing there;
//  2. its result is read back, with what it established and why;
//  3. a preview runs every check of the start, reads only, and says what
//     the first setup would do and what stands in the way;
//  4. the start gives a fresh single-use approval for exactly that first
//     setup (approval.CreateInitializeBindingTx, which needs a confirmation
//     made just now) and spends it on the job in the same transaction;
//  5. a stopped job resumes only through Retry, only under that same
//     approval, and only by an administrator.
//
// Everything here is generic: whether a place can be set up this way is the
// adapter's answer (adapters.BindingInitializer), and what the preflight
// observed is the worker channel's (workerchan.Assess). Only global
// administrators act; a team role never stands in for it.

// initializationApprovalTTL bounds the approval the start gives. It is given
// and spent in one transaction, so it is never seen active by anyone else; the
// bound only matters for a job that has not been admitted.
const initializationApprovalTTL = 10 * time.Minute

// initializationHostParam is the job parameter naming the worker host the
// approval names (deploy contract: deploy.ParamWorkerHost).
const initializationHostParam = "worker_host"

// BindingInitializations is the delivery side of the first setup of a
// binding: the job that imports (first activation only) and pins the
// certificate, then verifies it. The application wires it; nil refuses every
// first setup.
type BindingInitializations interface {
	// CheckInitialization reads only. It refuses what SubmitInitialization
	// would refuse before spending the approval, and returns the endpoints this
	// server probes after the first setup, found without contacting the target.
	CheckInitialization(ctx context.Context, q store.Querier, sc approval.Scope) ([]store.Endpoint, error)
	// SubmitInitialization creates the job and, except for pin_current, the
	// deployment that sc names (approval.InitializeBindingScope) and spends
	// the approval in the job's admission, with exactly sc. The same
	// requestKey returns the same job.
	SubmitInitialization(ctx context.Context, tx *sql.Tx, eng *engine.Engine, sc approval.Scope, actor, requestKey string) (store.Deployment, engine.Job, bool, error)
}

// ---- inputs and views ----

// BindingPreflightInput asks for one preflight. VersionID names the version a
// first setup evaluates. A preparation leaves it for a separate delivery.
type BindingPreflightInput struct {
	VersionID  string `json:"versionId,omitempty"`
	RequestKey string `json:"requestKey,omitempty"`
}

// Preflight statuses.
const (
	PreflightWaiting  = "waiting"  // queued, or offered to the agent and not reported
	PreflightObserved = "observed" // the agent reported what it observed
	PreflightFailed   = "failed"   // the agent reported a failure, or the job stopped
)

// PreflightAssessment is what an observed preflight allows. It is derived
// from observations; nothing in it is verified.
type PreflightAssessment struct {
	State        string `json:"state"`
	Reason       string `json:"reason,omitempty"`
	Sentence     string `json:"sentence,omitempty"`
	Baseline     string `json:"baseline,omitempty"`
	NeedsImport  bool   `json:"needsImport"`
	LocalConsent bool   `json:"localConsent"`
}

// PreflightFailure is a failed preflight: the agent's reason, its detail and
// the sentence the console shows.
type PreflightFailure struct {
	Reason   string `json:"reason,omitempty"`
	Detail   string `json:"detail,omitempty"`
	Sentence string `json:"sentence"`
}

// BindingInitializationOffer is the first setup an observed preflight allows
// in principle: exactly what a preview and a start take as input.
type BindingInitializationOffer struct {
	Preflight string `json:"preflight"`
	Mode      string `json:"mode"`
	Baseline  string `json:"baseline"`
	Target    string `json:"target"`
	VersionID string `json:"versionId"`
}

// BindingPreflightView is one preflight of one binding.
type BindingPreflightView struct {
	WaitStage  string `json:"waitStage,omitempty"`
	JobID      string `json:"jobId"`
	JobState   string `json:"jobState"`
	Status     string `json:"status"`
	ConsumerID string `json:"consumerId"`
	BindingID  string `json:"bindingId"`
	HostID     string `json:"hostId"`
	Target     string `json:"target,omitempty"`
	VersionID  string `json:"versionId,omitempty"`
	// Preflight is the ID of the observation a first setup names.
	Preflight  string     `json:"preflight,omitempty"`
	ObservedAt *time.Time `json:"observedAt,omitempty"`
	// Superseded: the host was given a later preflight of the place or a
	// write since. Stale: older than a first setup may be approved on.
	Superseded bool                        `json:"superseded"`
	Stale      bool                        `json:"stale"`
	Assessment *PreflightAssessment        `json:"assessment,omitempty"`
	Facts      *workerchan.PreflightResult `json:"facts,omitempty"`
	Failure    *PreflightFailure           `json:"failure,omitempty"`
	// Offer is present only when the preflight established a first setup of
	// the named version and is neither superseded nor stale.
	Offer *BindingInitializationOffer `json:"offer,omitempty"`
}

// BindingInitializationInput names the first setup an operator reviewed: the
// preflight, the version, the explicit intent and, when there is one, the
// served fingerprint the preflight showed.
type BindingInitializationInput struct {
	Preflight string `json:"preflight"`
	VersionID string `json:"versionId"`
	Mode      string `json:"mode"`
	Baseline  string `json:"baseline"`
}

// BindingInitializationStart starts the reviewed first setup.
type BindingInitializationStart struct {
	BindingInitializationInput
	Reason     string `json:"reason"`
	RequestKey string `json:"requestKey"`
}

// InitializationBlocker is one reason the first setup cannot start now.
type InitializationBlocker struct {
	Code    string `json:"code,omitempty"`
	Message string `json:"message"`
	err     error
}

// BindingInitializationPreview is what the start would do, read without
// changing anything. Ready only when nothing blocks.
type BindingInitializationPreview struct {
	Ready             bool             `json:"ready"`
	ConsumerID        string           `json:"consumerId"`
	BindingID         string           `json:"bindingId"`
	HostID            string           `json:"hostId"`
	Preflight         string           `json:"preflight"`
	VersionID         string           `json:"versionId"`
	CertificateID     string           `json:"certificateId"`
	Mode              string           `json:"mode"`
	Baseline          string           `json:"baseline"`
	Target            string           `json:"target"`
	Pins              string           `json:"pins"`
	NeedsImport       bool             `json:"needsImport"`
	LocalConsent      bool             `json:"localConsent"`
	CanSelectServed   bool             `json:"canSelectServed,omitempty"`
	ObservedAt        *time.Time       `json:"observedAt,omitempty"`
	Endpoints         []store.Endpoint `json:"endpoints"`
	Production        bool             `json:"production"`
	ProductionObjects []string         `json:"productionObjects"`
	// Named is what the single-use approval of the start names.
	Named           []approval.Ref          `json:"named"`
	ApprovalMessage string                  `json:"approvalMessage,omitempty"`
	Steps           []string                `json:"steps"`
	Blockers        []InitializationBlocker `json:"blockers"`
}

// BindingInitializationStarted is a started first setup: the approval it
// gave and spent, its job, and a deployment only when delivering the version.
type BindingInitializationStarted struct {
	ApprovalID string           `json:"approvalId"`
	Deployment store.Deployment `json:"deployment,omitzero"`
	Job        engine.Job       `json:"job"`
}

// ---- actions ----

// PreflightBinding asks the agent of the binding's host to read the place
// and report what it observes. It writes nothing on the host.
func (a Acting) PreflightBinding(ctx context.Context, consumerID, bindingID string, in BindingPreflightInput) (BindingPreflightView, error) {
	if err := a.allowWork(ctx, authz.Manage); err != nil {
		return BindingPreflightView{}, err
	}
	return a.s.doPreflightBinding(ctx, a.who.ID, consumerID, bindingID, in)
}

// BindingPreflight reads one preflight of a binding and what it allows.
func (a Acting) BindingPreflight(ctx context.Context, consumerID, bindingID, jobID string) (BindingPreflightView, error) {
	if err := a.allow(authz.Read); err != nil {
		return BindingPreflightView{}, err
	}
	return a.s.doBindingPreflight(ctx, consumerID, bindingID, jobID)
}

// PreviewBindingInitialization runs every check of the start and reads only.
func (a Acting) PreviewBindingInitialization(ctx context.Context, consumerID, bindingID string, in BindingInitializationInput) (BindingInitializationPreview, error) {
	if err := a.allow(authz.Manage); err != nil {
		return BindingInitializationPreview{}, err
	}
	return a.s.doPreviewBindingInitialization(ctx, a.who.ID, consumerID, bindingID, in)
}

// StartBindingInitialization gives the single-use approval of the reviewed
// first setup and starts it. The context carries a confirmation made for it
// just now (approval.WithConfirmation).
func (a Acting) StartBindingInitialization(ctx context.Context, consumerID, bindingID string, in BindingInitializationStart) (BindingInitializationStarted, error) {
	if err := a.allowWork(ctx, authz.Manage); err != nil {
		return BindingInitializationStarted{}, err
	}
	return a.s.doStartBindingInitialization(ctx, a.who.ID, consumerID, bindingID, in)
}

// ---- the binding, its host and its preflights ----

type initSubject struct {
	consumer store.Consumer
	binding  store.Binding
	cert     store.Certificate
	adapter  adapters.Adapter
	host     workerchan.Host
}

func (i initSubject) place() workerchan.Binding {
	return workerchan.Binding{Kind: i.binding.Kind, Params: i.binding.Params}
}

// initializationSubject reads the binding of the consumer and the worker host
// that manages its device, and refuses a place its adapter cannot set up.
func (s *Service) initializationSubject(ctx context.Context, q store.Querier, consumerID, bindingID string) (initSubject, error) {
	var i initSubject
	var err error
	if i.consumer, err = store.GetConsumer(ctx, q, consumerID); err != nil {
		return i, err
	}
	if i.binding, err = consumerBinding(ctx, q, consumerID, bindingID); err != nil {
		return i, err
	}
	if i.cert, err = store.GetCertificate(ctx, q, i.binding.CertificateID); err != nil {
		return i, err
	}
	if i.adapter, err = s.Adapters.Get(i.consumer.Adapter); err != nil {
		return i, err
	}
	setup, ok := i.adapter.(adapters.BindingInitializer)
	if !ok || !setup.InitializationKind(adapters.Binding{Kind: i.binding.Kind, Params: i.binding.Params}) {
		return i, refusal(conflictf, causes.InitializeKindUnsupported, map[string]any{"binding": i.binding.ID})
	}
	hostID, err := store.WorkerHostIDForConnection(ctx, q, i.consumer.ConnectionProfileID)
	if errors.Is(err, store.ErrNotFound) {
		return i, conflictf("no agent manages the device of consumer %s; enroll and confirm its host first", i.consumer.ID)
	}
	if err != nil {
		return i, err
	}
	i.host, err = workerchan.GetHost(ctx, q, hostID)
	return i, err
}

// checkInitializationHost refuses a host that may not run a first setup now:
// one whose source address no longer passes, one this server may talk to
// only because an administrator reviewed its address (that association is no
// right to probe it), and one whose agent does not run the first setup.
func (s *Service) checkInitializationHost(i initSubject) error {
	h := i.host
	if err := s.workerAddressAllowed(h); err != nil {
		return err
	}
	addr, err := netip.ParseAddr(h.Address)
	if err != nil {
		return invalid("the worker address must be an IP literal")
	}
	addr = addr.Unmap()
	if s.Environments.DevicePolicy(h.Environment, h.Environment == store.EnvLab).Check(addr.String(), addr) != nil {
		if s.Environments.AgentsOnly(h.Environment, addr) {
			return causes.With(conflictf("the network of host %s is assigned to this tenant for hosts with an agent only. This server does not connect there, so a first setup could not be verified. "+
				"Ask the platform administrator to assign the network for connections as well", h.Hostname),
				causes.EndpointNotAllowed, map[string]any{"address": addr.String(), "reason": "agents_only", "workerHost": h.ID})
		}
		return causes.With(conflictf("host %s is reached only through the address an administrator reviewed when adopting it from a network in no configured environment. "+
			"That lets its agent talk to this server; it does not let this server probe the host, so a first setup could not be verified. "+
			"Add the host's network to the %s device addresses first", h.Hostname, h.Environment),
			causes.EndpointNotAllowed, map[string]any{"address": addr.String(), "reason": "outside", "workerHost": h.ID})
	}
	if !h.SupportsBindingInitialization() {
		return refusal(conflictf, causes.InitializeAgentUnsupported, map[string]any{"binding": i.binding.ID})
	}
	return nil
}

// preflightJobOf reads a preflight job and refuses one that is not of this
// binding on this host.
func preflightJobOf(ctx context.Context, q store.Querier, i initSubject, jobID string) (engine.Job, error) {
	j, err := engine.JobIn(ctx, q, jobID)
	if err != nil {
		return j, err
	}
	var b workerchan.Binding
	if j.Kind != workerchan.PreflightJobKind || j.SubjectType != "worker_host" || j.SubjectID != i.host.ID ||
		j.Params["connection"] != i.consumer.ConnectionProfileID || json.Unmarshal([]byte(j.Params["binding"]), &b) != nil || !samePlace(b, i.place()) {
		return j, store.ErrNotFound
	}
	return j, nil
}

func samePlace(a, b workerchan.Binding) bool {
	if a.Params == nil {
		a.Params = map[string]string{}
	}
	if b.Params == nil {
		b.Params = map[string]string{}
	}
	return a.Kind == b.Kind && maps.Equal(a.Params, b.Params)
}

// newerPreflight returns a preflight job of the same place on the host that
// was submitted after job and may still report, or has: its evidence is the
// newer one. A later job that failed or was cancelled never described the
// host; if its operation was leased, the record says superseded.
func newerPreflight(ctx context.Context, q store.Querier, i initSubject, job string) (string, error) {
	later, err := store.LaterJobsOfSubject(ctx, q, workerchan.PreflightJobKind, "worker_host", i.host.ID, job)
	if err != nil {
		return "", err
	}
	for _, j := range later {
		if j.State == engine.JobFailed || j.State == engine.JobCancelled {
			continue
		}
		var b workerchan.Binding
		if j.Params == nil || json.Unmarshal([]byte(j.Params["binding"]), &b) != nil || samePlace(b, i.place()) {
			return j.ID, nil
		}
	}
	return "", nil
}

func (s *Service) doPreflightBinding(ctx context.Context, actor, consumerID, bindingID string, in BindingPreflightInput) (BindingPreflightView, error) {
	var view BindingPreflightView
	if s.Workers == nil {
		return view, conflictf("enable the worker HTTPS listener first")
	}
	q := s.DB.SQL()
	i, err := s.initializationSubject(ctx, q, consumerID, bindingID)
	if err != nil {
		return view, err
	}
	if err := s.checkInitializationHost(i); err != nil {
		return view, err
	}
	target := ""
	if in.VersionID != "" {
		v, err := s.initializationVersion(ctx, q, i, in.VersionID)
		if err != nil {
			return view, err
		}
		target = v.Fingerprint
	}
	j, _, err := s.Workers.SubmitPreflight(ctx, s.Engine, i.host.ID, i.place(), target, actor, strings.TrimSpace(in.RequestKey))
	switch {
	case errors.Is(err, workerchan.ErrInitializationUnsupported):
		return view, refusal(conflictf, causes.InitializeAgentUnsupported, map[string]any{"binding": i.binding.ID})
	case errors.Is(err, workerchan.ErrConflict):
		return view, conflictf("the preflight needs an active host with a valid identity and an acknowledged restore")
	case errors.Is(err, workerchan.ErrInvalid):
		return view, invalid("binding %s is not a place on this host that can be preflighted", i.binding.ID)
	case err != nil:
		return view, err
	}
	return s.preflightView(ctx, q, i, j)
}

// initializationVersion reads a version of the binding's certificate that a
// first setup may put in place: not expired, not revoked, and, if it was
// imported for one binding, imported for this one.
func (s *Service) initializationVersion(ctx context.Context, q store.Querier, i initSubject, versionID string) (store.Version, error) {
	v, err := store.GetVersion(ctx, q, versionID)
	if errors.Is(err, store.ErrNotFound) || (err == nil && v.CertificateID != i.binding.CertificateID) {
		return v, invalid("version %s is not a version of the certificate paired in binding %s", versionID, i.binding.ID)
	}
	if err != nil {
		return v, err
	}
	if !s.Clock.Now().Before(v.NotAfter) {
		return v, conflictf("version %s has expired", v.ID)
	}
	if v.ImportRestriction != "" && v.ImportBindingID != i.binding.ID {
		return v, invalid("version %s may only be put in place at the binding it was imported from", v.ID)
	}
	revoked, err := store.VersionDeliveryBlocked(ctx, q, v.ID)
	if err != nil {
		return v, err
	}
	if revoked {
		return v, conflictf("version %s has been revoked, is on hold for ACME revocation, or its private key leaked", v.ID)
	}
	return v, nil
}

func (s *Service) doBindingPreflight(ctx context.Context, consumerID, bindingID, jobID string) (BindingPreflightView, error) {
	q := s.DB.SQL()
	i, err := s.initializationSubject(ctx, q, consumerID, bindingID)
	if err != nil {
		return BindingPreflightView{}, err
	}
	j, err := preflightJobOf(ctx, q, i, jobID)
	if err != nil {
		return BindingPreflightView{}, err
	}
	return s.preflightView(ctx, q, i, j)
}

// preflightView reads what became of a preflight job.
func (s *Service) preflightView(ctx context.Context, q store.Querier, i initSubject, j engine.Job) (BindingPreflightView, error) {
	v := BindingPreflightView{JobID: j.ID, JobState: j.State, Status: PreflightWaiting, ConsumerID: i.consumer.ID, BindingID: i.binding.ID,
		HostID: i.host.ID, Target: j.Params["target"]}
	if v.Target != "" {
		id, err := store.VersionIDOfCertificate(ctx, q, i.binding.CertificateID, v.Target)
		if err != nil && !errors.Is(err, store.ErrNotFound) {
			return v, err
		}
		v.VersionID = id
	}
	op, err := store.LatestJobOperation(ctx, q, j.ID, workerchan.PreflightBinding)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return v, err
	}
	stopped := j.State == engine.JobFailed || j.State == engine.JobCancelled || j.State == engine.JobNeedsAttention
	switch {
	case err == nil && op.State == "reported" && op.Status == "ok":
	case err == nil && op.State == "reported" && op.Status == "failed":
		v.Status = PreflightFailed
		var why workerchan.FailureReason
		_ = json.Unmarshal([]byte(op.Result), &why)
		v.Failure = &PreflightFailure{Reason: why.Reason, Detail: why.Detail, Sentence: preflightSentence(why.Reason, j.LastError)}
		return v, nil
	case stopped:
		v.Status = PreflightFailed
		v.Failure = &PreflightFailure{Reason: j.CauseCode, Sentence: preflightSentence(j.CauseCode, j.LastError)}
		return v, nil
	default:
		// Report only the progress of this authorized read. Other work on
		// the same host may be outside the viewer's scope.
		switch {
		case errors.Is(err, store.ErrNotFound):
			v.WaitStage = "queued"
		case op.State == "offered":
			v.WaitStage = "offered"
		case op.State == "leased":
			v.WaitStage = "collected"
		}
		return v, nil
	}
	rec, err := workerchan.ReadPreflight(ctx, q, op.ID)
	if errors.Is(err, workerchan.ErrPreflightNotFound) || errors.Is(err, workerchan.ErrUnavailable) {
		// Reported, and not a report this server can read: nothing is known.
		v.Status = PreflightFailed
		v.Failure = &PreflightFailure{Sentence: "The agent's report of this preflight could not be read, so nothing was established. Run the preflight again."}
		return v, nil
	}
	if err != nil {
		return v, err
	}
	observed := rec.OfferedAt
	v.Status, v.Preflight, v.ObservedAt, v.Superseded = PreflightObserved, rec.OperationID, &observed, rec.Superseded
	v.Stale = s.Clock.Now().Sub(observed) > approval.InitializeObservationMaxAge
	facts := rec.Result
	v.Facts = &facts
	as := rec.Assessment
	v.Assessment = &PreflightAssessment{State: as.State, Reason: as.Reason, Baseline: as.Baseline, NeedsImport: as.NeedsImport, LocalConsent: as.LocalConsent}
	if as.Reason != "" {
		v.Assessment.Sentence = causes.Sentence(causes.Cause{Code: as.Reason}, false)
	}
	mode, baseline, ok := as.Initialization()
	if ok && rec.Target != "" && (mode != approval.InitializeAdoptServed || baseline == rec.Target) && v.VersionID != "" && !v.Superseded && !v.Stale {
		v.Offer = &BindingInitializationOffer{Preflight: rec.OperationID, Mode: mode, Baseline: baseline, Target: rec.Target, VersionID: v.VersionID}
	}
	return v, nil
}

func preflightSentence(code, fallback string) string {
	if code != "" {
		return causes.Sentence(causes.Cause{Code: code}, false)
	}
	if fallback != "" {
		return fallback
	}
	return "The preflight did not complete, so nothing was established. Run it again."
}

// ---- review: every check of the start ----

// reviewPhase selects what a review runs.
type reviewPhase int

const (
	// reviewFull: preview and the start before the approval is given:
	// everything, the deliver side's own checks and the endpoints included.
	reviewFull reviewPhase = iota
	// reviewInTx: the transaction that gives and spends the approval. Giving
	// it runs the approval's own checks there, the deliver side checks again
	// itself, and admission checks the approval scope.
	reviewInTx
)

type initializationReview struct {
	scope    approval.Scope
	version  store.Version
	record   workerchan.PreflightRecord
	preview  BindingInitializationPreview
	blockers []InitializationBlocker
}

func (r *initializationReview) block(err error) {
	if err == nil {
		return
	}
	msg := err.Error()
	for _, b := range r.blockers {
		if b.Message == msg {
			return
		}
	}
	r.blockers = append(r.blockers, InitializationBlocker{Code: causes.Of(err).Code, Message: msg, err: err})
}

// first is the error of the first blocker, or nil.
func (r *initializationReview) first() error {
	if len(r.blockers) == 0 {
		return nil
	}
	return r.blockers[0].err
}

// reviewInitialization checks one reviewed first setup against what holds
// now. An input that cannot name one first setup is an error; everything else
// that stands in the way is a blocker, so a preview can show all of them.
func (s *Service) reviewInitialization(ctx context.Context, q store.Querier, actor string, i initSubject, in BindingInitializationInput, phase reviewPhase) (initializationReview, error) {
	var r initializationReview
	in.Preflight, in.VersionID, in.Mode, in.Baseline = strings.TrimSpace(in.Preflight), strings.TrimSpace(in.VersionID), strings.TrimSpace(in.Mode), strings.TrimSpace(in.Baseline)
	switch {
	case in.Preflight == "":
		return r, invalid("name the preflight the first setup is based on")
	case in.VersionID == "":
		return r, invalid("name the version the preflight evaluated")
	case in.Mode != approval.InitializeAdoptServed && in.Mode != approval.InitializeFirstActivation && in.Mode != approval.InitializePinCurrent:
		return r, invalid("choose adopt_served, pin_current or first_activation explicitly")
	case in.Mode != approval.InitializeFirstActivation && in.Baseline == "":
		return r, invalid("name the served fingerprint the preflight showed")
	case in.Mode == approval.InitializeFirstActivation && in.Baseline != "":
		return r, invalid("a first activation replaces nothing; it names no served fingerprint")
	}
	v, err := store.GetVersion(ctx, q, in.VersionID)
	if errors.Is(err, store.ErrNotFound) || (err == nil && v.CertificateID != i.binding.CertificateID) {
		return r, invalid("version %s is not a version of the certificate paired in binding %s", in.VersionID, i.binding.ID)
	}
	if err != nil {
		return r, err
	}
	init := approval.BindingInitialization{Observation: in.Preflight, Mode: in.Mode, Baseline: in.Baseline, Target: v.Fingerprint}
	if _, ok := approval.ParseBindingInitialization(init.Ref().ID); !ok {
		return r, invalid("the preflight ID or the served fingerprint is not well formed")
	}
	r.version = v
	r.scope = approval.InitializeBindingScope(i.cert.ID, v.ID, i.consumer.ID, i.host.ID, i.binding.ID, init)
	p := &r.preview
	p.ConsumerID, p.BindingID, p.HostID, p.Preflight, p.VersionID, p.CertificateID = i.consumer.ID, i.binding.ID, i.host.ID, in.Preflight, v.ID, i.cert.ID
	p.Mode, p.Baseline, p.Target, p.Pins = in.Mode, in.Baseline, v.Fingerprint, init.Pins()
	p.Endpoints, p.ProductionObjects, p.Named, p.Steps, p.Blockers = []store.Endpoint{}, []string{}, r.scope.Named(), []string{}, []InitializationBlocker{}

	// Holds that stop every outbound change.
	r.block(s.checkRestoreIn(ctx, q))
	if err := requireUnarchived(ctx, q, i.cert.ID); err != nil {
		r.block(err)
	}
	if i.consumer.Paused {
		r.block(conflictf("consumer %s is paused; resume it first", i.consumer.ID))
	}
	if i.cert.Paused {
		r.block(conflictf("certificate %s is paused; resume it first", i.cert.ID))
	}
	if _, err := s.initializationVersion(ctx, q, i, v.ID); err != nil {
		r.block(err)
	}

	// The host: its source, the right to probe it, its agent, its mode.
	r.block(s.checkInitializationHost(i))
	if i.host.State != "active" || !s.Clock.Now().Before(i.host.NotAfter) {
		r.block(conflictf("worker host %s is not active", i.host.ID))
	} else if i.host.Mode != workerchan.ModeDeliver {
		r.block(conflictf("worker host %s only inspects; let it deliver first", i.host.ID))
	}
	if err := workerchan.CheckDeliveryMode(ctx, q, i.consumer.ConnectionProfileID); err != nil {
		r.block(err)
	}

	// The preflight: this place, this host, this version, the newest, recent,
	// with the host permission for exactly the reviewed intent.
	if err := s.reviewPreflight(ctx, q, i, &r, init); err != nil {
		return r, err
	}

	if phase == reviewFull {
		s.reviewDelivery(ctx, q, i, &r)
		s.reviewApproval(ctx, q, actor, &r)
	}
	p.Steps = initializationSteps(i, r.scope.Initialization, p.NeedsImport, p.Endpoints)
	if id := r.record.ReplacesPin; id != "" {
		p.Steps = append([]string{fmt.Sprintf("Cancel stopped preparation %s. The agent has no open write for it.", id)}, p.Steps...)
	}
	p.Blockers = r.blockers
	if p.Blockers == nil {
		p.Blockers = []InitializationBlocker{}
	}
	p.Ready = len(r.blockers) == 0
	return r, nil
}

func (s *Service) reviewPreflight(ctx context.Context, q store.Querier, i initSubject, r *initializationReview, init approval.BindingInitialization) error {
	p := &r.preview
	rec, err := workerchan.ReadPreflight(ctx, q, init.Observation)
	if errors.Is(err, workerchan.ErrPreflightNotFound) || errors.Is(err, workerchan.ErrUnavailable) {
		r.block(invalid("preflight %s is not a successful explicit preflight", init.Observation))
		return nil
	}
	if err != nil {
		return err
	}
	r.record = rec
	observed := rec.OfferedAt
	p.ObservedAt, p.NeedsImport, p.LocalConsent = &observed, rec.Assessment.NeedsImport, rec.Result.Consent
	if rec.HostID != i.host.ID || !samePlace(rec.Binding, i.place()) {
		r.block(invalid("preflight %s did not read binding %s on worker host %s", rec.OperationID, i.binding.ID, i.host.ID))
		return nil
	}
	if rec.Target != init.Target {
		r.block(invalid("preflight %s did not evaluate version %s; run a preflight for that version", rec.OperationID, r.version.ID))
		return nil
	}
	newer, err := newerPreflight(ctx, q, i, rec.JobID)
	if err != nil {
		return err
	}
	if newer != "" {
		r.block(conflictf("preflight job %s of the same binding is newer; review its result instead", newer))
	}
	if rec.Superseded {
		r.block(conflictf("preflight %s is superseded by later work on the host; run the preflight again", rec.OperationID))
	}
	if s.Clock.Now().Sub(observed) > approval.InitializeObservationMaxAge {
		r.block(conflictf("preflight %s is older than %s; run the preflight again", rec.OperationID, approval.InitializeObservationMaxAge))
	}
	p.CanSelectServed = rec.Result.CanSelectServed != nil && *rec.Result.CanSelectServed && (init.Mode == workerchan.PreflightPinCurrent || init.Mode == workerchan.PreflightAdoptServed)
	if !rec.Result.SetupAllowed(init.Mode) {
		r.block(refusal(conflictf, causes.InitializeConsentRequired, map[string]any{"binding": i.binding.ID}))
	}
	mode, baseline, ok := rec.Assessment.Initialization()
	switch {
	case !ok:
		why := fmt.Sprintf("preflight %s allows no first setup (%s)", rec.OperationID, rec.Assessment.State)
		if rec.Assessment.Reason != "" {
			why += ": " + causes.Sentence(causes.Cause{Code: rec.Assessment.Reason}, false)
		}
		r.block(causes.With(conflictf("%s", why), rec.Assessment.Reason, map[string]any{"binding": i.binding.ID}))
	case mode != init.Mode:
		r.block(conflictf("preflight %s established %s, not %s; choose what it established", rec.OperationID, mode, init.Mode))
	case baseline != init.Baseline:
		r.block(refusal(conflictf, causes.InitializeAdoptOtherLeaf, map[string]any{"binding": i.binding.ID, "baseline": baseline, "target": init.Target}))
	case mode == approval.InitializeAdoptServed && baseline != init.Target:
		r.block(refusal(conflictf, causes.InitializeAdoptOtherLeaf, map[string]any{"binding": i.binding.ID, "baseline": baseline, "target": init.Target}))
	}
	return nil
}

// reviewDelivery asks the delivery side what it refuses and where it will
// verify, and refuses an endpoint this server may not probe.
func (s *Service) reviewDelivery(ctx context.Context, q store.Querier, i initSubject, r *initializationReview) {
	if s.Initializations == nil {
		r.block(fmt.Errorf("%w: this server cannot run the first setup of a binding yet", ErrConflict))
		return
	}
	endpoints, err := s.Initializations.CheckInitialization(ctx, q, r.scope)
	if err != nil {
		r.block(err)
		return
	}
	r.preview.Endpoints = slices.Clone(endpoints)
	if len(endpoints) == 0 {
		r.block(refusal(conflictf, causes.BindingWithoutEndpoint, map[string]any{"binding": i.binding.ID}))
		return
	}
	r.block(s.checkEndpointAddresses(ctx, i.consumer, adapters.Binding{Kind: i.binding.Kind, Params: i.binding.Params}, endpoints))
}

// reviewApproval says what the approval names and whether it can be given.
func (s *Service) reviewApproval(ctx context.Context, q store.Querier, actor string, r *initializationReview) {
	n, err := s.Approvals.Need(ctx, q, r.scope)
	if err != nil {
		r.block(err)
	} else {
		r.preview.Production, r.preview.ApprovalMessage = n.Production, n.Message
		r.preview.ProductionObjects = append([]string{}, n.ProductionObjects...)
		r.preview.Named = n.Named
	}
	r.block(s.Approvals.CheckInitializeBinding(ctx, q, actor, "", initializationApprovalTTL, r.scope))
}

// initializationSteps says in words what the start does.
func initializationSteps(i initSubject, init approval.BindingInitialization, needsImport bool, endpoints []store.Endpoint) []string {
	where := fmt.Sprintf("binding %s on host %s", i.binding.ID, i.host.Hostname)
	steps := []string{fmt.Sprintf("Give a single-use approval for this first setup of %s and spend it on the job that carries it out.", where),
		"Read the binding again on the host; if it no longer shows what the preflight showed, stop without writing."}
	switch init.Mode {
	case approval.InitializePinCurrent:
		return append(steps,
			fmt.Sprintf("Pin only the certificate currently served (%s) using its existing local key. No key is sent.", init.Baseline),
			fmt.Sprintf("Read the selection and its key link again. Delivery of the intended version (%s) needs a separate review.", init.Target))
	case approval.InitializeAdoptServed:
		steps = append(steps, fmt.Sprintf("Pin the certificate that is served now (%s) in the binding. Nothing is imported and no key changes.", init.Baseline))
	case approval.InitializeFirstActivation:
		if needsImport {
			steps = append(steps, fmt.Sprintf("Import the approved version (%s) with its private key on the host.", init.Target))
		}
		steps = append(steps, fmt.Sprintf("Pin the approved version (%s) in the empty binding.", init.Target))
	}
	verify := "Probe the binding from this server and record what it serves; only that observation marks it verified."
	if len(endpoints) > 0 {
		hosts := make([]string, len(endpoints))
		for k, e := range endpoints {
			hosts[k] = fmt.Sprintf("%s:%d", e.Host, e.Port)
		}
		verify = fmt.Sprintf("Probe %s from this server and record what it serves; only that observation marks the binding verified.", strings.Join(hosts, ", "))
	}
	return append(steps, verify)
}

func (s *Service) doPreviewBindingInitialization(ctx context.Context, actor, consumerID, bindingID string, in BindingInitializationInput) (BindingInitializationPreview, error) {
	q := s.DB.SQL()
	i, err := s.initializationSubject(ctx, q, consumerID, bindingID)
	if err != nil {
		return BindingInitializationPreview{}, err
	}
	r, err := s.reviewInitialization(ctx, q, actor, i, in, reviewFull)
	return r.preview, err
}

// ---- start ----

func (s *Service) doStartBindingInitialization(ctx context.Context, actor, consumerID, bindingID string, in BindingInitializationStart) (BindingInitializationStarted, error) {
	var out BindingInitializationStarted
	if approval.IsMCP(ctx) {
		return out, approval.ErrInitializeBindingMCP
	}
	reason := strings.TrimSpace(in.Reason)
	if reason == "" {
		return out, invalid("say why this first setup is made")
	}
	key := strings.TrimSpace(in.RequestKey)
	if key == "" {
		key = store.NewID("req")
	}
	q := s.DB.SQL()
	i, err := s.initializationSubject(ctx, q, consumerID, bindingID)
	if err != nil {
		return out, err
	}
	// The full review reads only and runs outside the transaction: the
	// delivery side's own checks and the endpoint policy belong to it.
	r, err := s.reviewInitialization(ctx, q, actor, i, in.BindingInitializationInput, reviewFull)
	if err != nil {
		return out, err
	}
	if err := r.first(); err != nil {
		return out, err
	}
	// One transaction gives the approval, spends it on the job and records
	// both: a failure or a crash before the commit leaves no approval, no job
	// and no audit row of either, so nothing is left to withdraw.
	err = s.DB.Tx(ctx, func(tx *sql.Tx) error {
		if err := recheckTeamAuthorization(ctx, tx); err != nil {
			return err
		}
		if err := requireGlobalAdministrator(ctx, tx, actor); err != nil {
			return err
		}
		// Read again in the transaction: nothing that changed since the
		// review may slip in before the approval is given and spent.
		now, err := s.initializationSubject(ctx, tx, consumerID, bindingID)
		if err != nil {
			return err
		}
		again, err := s.reviewInitialization(ctx, tx, actor, now, in.BindingInitializationInput, reviewInTx)
		if err != nil {
			return err
		}
		if err := again.first(); err != nil {
			return err
		}
		if !sameInitializationScope(again.scope, r.scope) || again.record.ReplacesPin != r.record.ReplacesPin {
			return conflictf("the binding changed while the first setup was being started; review it again")
		}
		if id := again.record.ReplacesPin; id != "" {
			if err := s.Engine.CancelIn(ctx, tx, id, actor, "replaced by a newly reviewed setup of this binding"); err != nil {
				return err
			}
		}
		// The fresh confirmation, its session check, the account and every
		// check of giving the approval run here, in this transaction.
		given, err := s.Approvals.CreateInitializeBindingTx(ctx, tx, actor, reason, initializationApprovalTTL, r.scope)
		if err != nil {
			return err
		}
		dep, job, _, err := s.Initializations.SubmitInitialization(ctx, tx, s.Engine, r.scope, actor, key)
		if err != nil {
			return err
		}
		// The job runs under the approval given just now, spent for it, and
		// under no other.
		var state, usedBy string
		if err := tx.QueryRowContext(ctx, `SELECT state,used_by FROM approvals WHERE id=?`, given.ID).Scan(&state, &usedBy); err != nil {
			return err
		}
		if state != approval.StateUsed || usedBy != job.ID || job.ApprovalID != given.ID {
			return conflictf("the first setup of binding %s is already under way as job %s; it was not started again", bindingID, job.ID)
		}
		out = BindingInitializationStarted{ApprovalID: given.ID, Deployment: dep, Job: job}
		return s.releaseFirstDelivery(ctx, tx, actor, job.ID, []string{bindingID})
	})
	if err != nil {
		return BindingInitializationStarted{}, err
	}
	return out, nil
}

func sameInitializationScope(a, b approval.Scope) bool {
	return a.Action == b.Action && a.Certificate == b.Certificate && a.Version == b.Version && a.Consumer == b.Consumer &&
		a.WorkerHost == b.WorkerHost && slices.Equal(a.Bindings, b.Bindings) && a.Initialization == b.Initialization
}

// requireGlobalAdministrator reads the account as it is now: disabled,
// demoted or limited to teams or requests, it no longer acts as an
// administrator, whatever its session says.
func requireGlobalAdministrator(ctx context.Context, q store.Querier, actor string) error {
	u, err := store.GetUser(ctx, q, actor)
	if errors.Is(err, store.ErrNotFound) {
		return authz.ErrRole
	}
	if err != nil {
		return err
	}
	if u.Disabled || !authz.Allow(authz.Role(u.Role), authz.Manage) {
		return authz.ErrRole
	}
	return nil
}

// ---- jobs of a first setup ----

// initializationJob reports whether a job carries the first setup of a
// binding.
func initializationJob(j engine.Job) bool {
	return j.Params["action"] == approval.ActionInitializeBinding
}

// initializationJobScope is the approval scope a first-setup job was admitted
// with, rebuilt from what the job persisted and never from the pairings as
// they are now.
func (s *Service) initializationJobScope(ctx context.Context, q store.Querier, j engine.Job) (approval.Scope, error) {
	if j.SubjectType == "binding" {
		return deploy.InitializationScope(ctx, q, j)
	}
	if j.SubjectType != "deployment" || (j.Params[deploy.ParamDeployment] != "" && j.Params[deploy.ParamDeployment] != j.SubjectID) {
		return approval.Scope{}, invalid("job %s is not the job of one first setup", j.ID)
	}
	dep, err := store.GetDeployment(ctx, q, j.SubjectID)
	if err != nil {
		return approval.Scope{}, err
	}
	init, ok := approval.ParseBindingInitialization(j.Params[workerchan.InitializationParam])
	if !ok {
		return approval.Scope{}, invalid("job %s does not name a reviewed first setup", j.ID)
	}
	return approval.InitializeBindingScope(dep.CertificateID, dep.VersionID, dep.ConsumerID, j.Params[initializationHostParam],
		j.Params[workerchan.InitializationBindingParam], init), nil
}

// initializationDelivery reports whether a delivery is the first setup of a
// binding. Such a delivery is never rolled back: if it did not take effect,
// the agent removed its own entry again.
func initializationDelivery(ctx context.Context, q store.Querier, dep store.Deployment) (bool, error) {
	if dep.JobID == "" {
		return false, nil
	}
	j, err := engine.JobIn(ctx, q, dep.JobID)
	if errors.Is(err, store.ErrNotFound) {
		return false, nil
	}
	return err == nil && initializationJob(j), err
}
