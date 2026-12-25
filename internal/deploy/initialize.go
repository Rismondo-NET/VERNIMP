package deploy

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"maps"
	"slices"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/acme"
	"github.com/Rismondo-NET/VERNIMP/internal/adapters"
	"github.com/Rismondo-NET/VERNIMP/internal/approval"
	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	causes "github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/engine"
	"github.com/Rismondo-NET/VERNIMP/internal/remote"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/workerchan"
)

// The first setup of one binding: the first time this server selects a
// certificate in a place it has never managed. It is its own job kind with
// its own handler, admitted only by the single-use approval of exactly that
// first setup (approval.ActionInitializeBinding). Ordinary delivery, a
// standing approval, the retry of another job and a rollback never run its
// steps, and it never runs theirs.
//
// The job keeps the reviewed intent in its parameters and rebuilds the exact
// approved scope from them before every step. Every step reads the place
// again before it changes anything: the import of a first activation's key and
// the one initializing write happen only while the place still shows exactly
// what was approved. An unknown outcome is read back before anything is sent
// again, and a repeat of the same write only resumes what the target recorded.
// Verified means what this server's own probe observed, nothing else.
//
// Nothing here knows the kind of target: the adapter implements
// adapters.BindingInitializer.

// KindInitialize is the job kind of the first setup of one binding.
const KindInitialize = "initialize_binding"

// ParamWorkerHost is the worker host the approval names, kept with the job.
const ParamWorkerHost = "worker_host"

const (
	stepInitCheck   = "check"
	stepInitImport  = stepImport
	stepInitialize  = "initialize"
	stepInitVerify  = "verify"
	initAuditAction = "deployment.binding_initialized"
)

// InitializationRequest is what a person approved for one first setup.
type InitializationRequest struct {
	BindingID string
	VersionID string
	// WorkerHost is the host that runs the target's writes ("" when the
	// target has none). It must be the one the approval names.
	WorkerHost     string
	Initialization approval.BindingInitialization
	Actor          string
	// RequestKey makes the request idempotent: the same key returns the same
	// deployment and job.
	RequestKey string

	// approved is the scope the caller reviewed, when it gave one: the
	// request is refused unless the store still names the same objects.
	approved *approval.Scope
}

// TxSubmitter accepts a job in the caller's transaction (*engine.Engine).
type TxSubmitter interface {
	SubmitTx(ctx context.Context, tx *sql.Tx, spec engine.JobSpec) (engine.Job, bool, error)
}

// ErrInitializationRefused is the refusal of a first setup that cannot work
// whatever is approved. It wraps the cause.
var ErrInitializationRefused = errors.New("this binding cannot be set up for the first time")

func initRefused(code string, evidence map[string]any) error {
	why := causes.Cause{Code: code, Evidence: evidence}
	return causes.With(fmt.Errorf("%w: %s", ErrInitializationRefused, causes.Sentence(why, false)), code, evidence)
}

// initSubject is what one first setup is about, read from the store.
type initSubject struct {
	binding  store.Binding
	version  store.Version
	cert     store.Certificate
	consumer store.Consumer
	adapter  adapters.Adapter
	init     approval.BindingInitialization
	// endpoints is where this server verifies the place afterwards.
	endpoints []store.Endpoint
}

func (r InitializationRequest) scope(s initSubject) approval.Scope {
	return approval.InitializeBindingScope(s.cert.ID, s.version.ID, s.consumer.ID, r.WorkerHost, s.binding.ID, r.Initialization)
}

// readInitSubject reads and checks what can be checked without the target.
func (d *Deployer) readInitSubject(ctx context.Context, q store.Querier, r InitializationRequest) (initSubject, error) {
	var s initSubject
	var err error
	if _, ok := approval.ParseBindingInitialization(r.Initialization.Ref().ID); !ok {
		return s, fmt.Errorf("%w: the reviewed preflight and intent are incomplete", approval.ErrInvalid)
	}
	if s.binding, err = store.GetBinding(ctx, q, r.BindingID); err != nil {
		return s, err
	}
	if s.version, err = store.GetVersion(ctx, q, r.VersionID); err != nil {
		return s, err
	}
	if s.cert, err = store.GetCertificate(ctx, q, s.binding.CertificateID); err != nil {
		return s, err
	}
	if s.consumer, err = store.GetConsumer(ctx, q, s.binding.ConsumerID); err != nil {
		return s, err
	}
	if s.adapter, err = d.Adapters.Get(s.consumer.Adapter); err != nil {
		return s, err
	}
	s.init = r.Initialization
	evidence := map[string]any{"binding": s.binding.ID}
	bi, ok := s.adapter.(adapters.BindingInitializer)
	place := adapters.Binding{Kind: s.binding.Kind, Params: s.binding.Params}
	if !ok || !bi.InitializationKind(place) {
		return s, initRefused(causes.InitializeKindUnsupported, evidence)
	}
	if kind, _ := s.adapter.Manifest().BindingKind(s.binding.Kind); !kind.Initialization || kind.AffectsControlChannel || kind.CertificateStore {
		return s, initRefused(causes.InitializeKindUnsupported, evidence)
	}
	if a := r.approved; a != nil && (a.Certificate != s.cert.ID || a.Consumer != s.consumer.ID) {
		return s, fmt.Errorf("%w: binding %s no longer belongs to the reviewed certificate and consumer", approval.ErrInvalid, s.binding.ID)
	}
	if s.version.CertificateID != s.cert.ID || s.version.Fingerprint != r.Initialization.Target {
		return s, fmt.Errorf("%w: version %s is not the approved version of the binding's certificate", approval.ErrInvalid, s.version.ID)
	}
	if r.Initialization.Mode == approval.InitializeAdoptServed && r.Initialization.Target != r.Initialization.Baseline {
		return s, initRefused(causes.InitializeAdoptOtherLeaf, map[string]any{"binding": s.binding.ID,
			"baseline": r.Initialization.Baseline, "target": r.Initialization.Target})
	}
	if s.adapter.Manifest().Capabilities.ReceivesPrivateKey && r.Initialization.Mode != approval.InitializeAdoptServed && s.version.KeySecretID == "" {
		custody, err := store.CertificateKeyCustody(ctx, q, s.cert.ID)
		if err != nil {
			return s, err
		}
		if custody.ConnectionID == "" || !custody.DeliversTo(s.consumer.ConnectionProfileID) {
			return s, fmt.Errorf("%w: this certificate version uses a private key held outside VERNIMP", approval.ErrInvalid)
		}
	}
	if revoked, err := store.VersionDeliveryBlocked(ctx, q, s.version.ID); err != nil || revoked {
		if err != nil {
			return s, err
		}
		return s, fmt.Errorf("%w: this certificate version has been revoked, is on hold for ACME revocation, or its private key leaked", approval.ErrInvalid)
	}
	if s.consumer.Paused {
		return s, fmt.Errorf("%w: the consumer is paused", approval.ErrUnavailable)
	}
	ca, err := store.GetCAProfile(ctx, q, s.version.IssuedBy(s.cert))
	if err != nil {
		return s, err
	}
	if err := d.Environments.CheckCAProfile(ctx, q, ca); err != nil {
		return s, err
	}
	if s.adapter.Manifest().Capabilities.AsyncExternalActor {
		if err := workerchan.CheckDeliveryMode(ctx, q, s.consumer.ConnectionProfileID); err != nil {
			return s, err
		}
	}
	if s.endpoints = initEndpoints(s.adapter, bi, s.binding); len(s.endpoints) == 0 {
		return s, initRefused(causes.BindingWithoutEndpoint, evidence)
	}
	return s, nil
}

// initEndpoints is where this server verifies the place after its first
// setup: the binding's own endpoints, or, for a kind that takes its endpoint
// from the target, the one the adapter finds from the place alone. The target
// is not contacted.
func initEndpoints(a adapters.Adapter, bi adapters.BindingInitializer, b store.Binding) []store.Endpoint {
	if kind, _ := a.Manifest().BindingKind(b.Kind); !kind.EndpointFromTarget {
		return slices.Clone(b.Endpoints)
	}
	e, ok := bi.InitializationEndpoint(adapters.Binding{Kind: b.Kind, Params: b.Params})
	if !ok {
		return nil
	}
	return []store.Endpoint{{Host: e.Host, Port: e.Port, SNI: e.SNI}}
}

// CheckInitialization says whether SubmitInitialization would refuse, and
// what the approval requires, without writing anything. It reads the store
// only; the target is read by the job.
func (d *Deployer) CheckInitialization(ctx context.Context, q store.Querier, r InitializationRequest) (approval.Need, error) {
	s, err := d.readInitSubject(ctx, q, r)
	if err != nil {
		return approval.Need{}, err
	}
	return d.Approvals.Need(ctx, q, r.scope(s))
}

// InitializationDeploymentID is the deployment a request key creates.
func InitializationDeploymentID(requestKey string) string {
	sum := sha256.Sum256([]byte("initialize_binding:" + requestKey))
	return "dep_" + hex.EncodeToString(sum[:12])
}

// SubmitInitialization admits one first setup under its own approval. A
// preparation has a binding subject and no deployment to credit or verify.
func (d *Deployer) SubmitInitialization(ctx context.Context, tx *sql.Tx, eng TxSubmitter, r InitializationRequest) (store.Deployment, engine.Job, bool, error) {
	var job engine.Job
	if r.RequestKey == "" {
		return store.Deployment{}, job, false, fmt.Errorf("%w: a first setup needs a request key", approval.ErrInvalid)
	}
	id := InitializationDeploymentID(r.RequestKey)
	pin := r.Initialization.Mode == approval.InitializePinCurrent
	if !pin {
		if existing, err := store.GetDeployment(ctx, tx, id); err == nil && existing.JobID != "" {
			j, err := engine.JobIn(ctx, tx, existing.JobID)
			return existing, j, false, err
		} else if err != nil && !errors.Is(err, store.ErrNotFound) {
			return store.Deployment{}, job, false, err
		}
	}
	s, err := d.readInitSubject(ctx, tx, r)
	if err != nil {
		return store.Deployment{}, job, false, err
	}
	sc := r.scope(s)
	if r.approved != nil {
		// The approval is spent with exactly what the caller reviewed.
		sc = *r.approved
	}
	lock, err := LockKeyOf(ctx, tx, s.consumer.ConnectionProfileID)
	if err != nil {
		return store.Deployment{}, job, false, err
	}
	params := map[string]string{
		"action":                              approval.ActionInitializeBinding,
		workerchan.InitializationParam:        r.Initialization.Ref().ID,
		workerchan.InitializationBindingParam: s.binding.ID,
		ParamWorkerHost:                       r.WorkerHost,
	}
	subjectType, subjectID, action := "deployment", id, "deployment.binding_initialization_queued"
	if pin {
		subjectType, subjectID, action = "binding", s.binding.ID, "binding.pin_current_queued"
		params["certificate"], params["version"], params["consumer"] = s.cert.ID, s.version.ID, s.consumer.ID
	} else {
		params[ParamDeployment] = id
		now := d.Clock.Now()
		err = store.CreateDeployment(ctx, tx, store.Deployment{ID: id, VersionID: s.version.ID, ConsumerID: s.consumer.ID,
			CertificateID: s.cert.ID, Created: now, Updated: now})
		if err != nil && !errors.Is(err, store.ErrConflict) {
			return store.Deployment{}, job, false, err
		}
	}
	job, created, err := eng.SubmitTx(ctx, tx, engine.JobSpec{
		Kind: KindInitialize, IdempotencyKey: "initialize_binding:" + r.RequestKey, SubjectType: subjectType, SubjectID: subjectID,
		LockKey: lock, Params: params, Actor: r.Actor,
		Admit: func(ctx context.Context, tx *sql.Tx, jobID string) (string, error) {
			apv, err := d.Approvals.Admit(ctx, tx, sc, r.Actor, jobID)
			if err != nil {
				return "", err
			}
			return apv, d.Audit.AppendTx(ctx, tx, audit.Event{Actor: r.Actor, Action: action,
				ObjectType: subjectType, ObjectID: subjectID, Detail: map[string]any{"job": jobID, "binding": s.binding.ID, "version": s.version.ID,
					"mode": r.Initialization.Mode, "baseline": r.Initialization.Baseline, "target": r.Initialization.Target,
					"preflight": r.Initialization.Observation, "approval": apv}})
		},
	})
	if err != nil || pin {
		return store.Deployment{}, job, created, err
	}
	if _, err := tx.ExecContext(ctx, `UPDATE deployments SET job_id=? WHERE id=? AND job_id=''`, job.ID, id); err != nil {
		return store.Deployment{}, job, false, err
	}
	dep, err := store.GetDeployment(ctx, tx, id)
	return dep, job, created, err
}

// Initializations is the first setup of a binding as the operator flow asks
// for it: by the approval scope the operator reviewed
// (approval.InitializeBindingScope). It satisfies lifecycle's
// BindingInitializations.
type Initializations struct{ d *Deployer }

// Initializations returns the scope-keyed view of the first setup.
func (d *Deployer) Initializations() Initializations { return Initializations{d} }

// request is the first setup sc names. sc must be exactly a first-setup
// scope; the store must still name its certificate and consumer.
func (Initializations) request(sc approval.Scope, actor, requestKey string) (InitializationRequest, error) {
	if sc.Action != approval.ActionInitializeBinding || len(sc.Bindings) != 1 || sc.Version == "" {
		return InitializationRequest{}, fmt.Errorf("%w: the scope is not the first setup of one binding", approval.ErrInvalid)
	}
	approved := sc
	return InitializationRequest{BindingID: sc.Bindings[0], VersionID: sc.Version, WorkerHost: sc.WorkerHost,
		Initialization: sc.Initialization, Actor: actor, RequestKey: requestKey, approved: &approved}, nil
}

// CheckInitialization refuses what SubmitInitialization would refuse before
// the approval is spent, and returns the endpoints this server verifies
// afterwards. It reads the store only.
func (i Initializations) CheckInitialization(ctx context.Context, q store.Querier, sc approval.Scope) ([]store.Endpoint, error) {
	r, err := i.request(sc, "", "")
	if err != nil {
		return nil, err
	}
	s, err := i.d.readInitSubject(ctx, q, r)
	if err != nil {
		return nil, err
	}
	return s.endpoints, nil
}

// SubmitInitialization creates the job of the first setup sc names, in tx,
// and spends the approval with exactly sc. The same request key returns the
// same deployment and job.
func (i Initializations) SubmitInitialization(ctx context.Context, tx *sql.Tx, eng *engine.Engine, sc approval.Scope, actor, requestKey string) (store.Deployment, engine.Job, bool, error) {
	r, err := i.request(sc, actor, requestKey)
	if err != nil {
		return store.Deployment{}, engine.Job{}, false, err
	}
	return i.d.SubmitInitialization(ctx, tx, eng, r)
}

// IsInitialization reports whether a deployment is the first setup of a
// binding. Such a deployment is never rolled back: the agent's own recovery
// undoes a first setup that did not take effect.
func IsInitialization(ctx context.Context, q store.Querier, dep store.Deployment) (bool, error) {
	if dep.JobID == "" {
		return false, nil
	}
	var kind string
	err := q.QueryRowContext(ctx, `SELECT kind FROM jobs WHERE id=?`, dep.JobID).Scan(&kind)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	return kind == KindInitialize, err
}

// initJob is the reviewed first setup a job carries.
type initJob struct {
	init    approval.BindingInitialization
	binding string
	host    string
}

func readInitJob(job engine.Job) (initJob, error) {
	init, ok := approval.ParseBindingInitialization(job.Params[workerchan.InitializationParam])
	if !ok || job.Kind != KindInitialize || job.Params["action"] != approval.ActionInitializeBinding || job.Params[workerchan.InitializationBindingParam] == "" {
		return initJob{}, remote.Errorf(remote.Terminal, "the job does not carry one reviewed first setup")
	}
	return initJob{init: init, binding: job.Params[workerchan.InitializationBindingParam], host: job.Params[ParamWorkerHost]}, nil
}

func (j initJob) adapters() adapters.Initialization {
	return adapters.Initialization{Mode: j.init.Mode, Baseline: j.init.Baseline, Target: j.init.Target}
}

// InitializationScope rebuilds the exact approved scope of a first-setup job
// from what the job keeps, never from the current pairings. The gate checks
// the job against it before every step; an operator retry is checked against
// it with approval.Service.CheckRetry.
func InitializationScope(ctx context.Context, q store.Querier, job engine.Job) (approval.Scope, error) {
	j, err := readInitJob(job)
	if err != nil {
		return approval.Scope{}, err
	}
	if j.init.Mode == approval.InitializePinCurrent || job.SubjectType == "binding" {
		return workerchan.PinCurrentScope(job)
	}
	dep, err := store.GetDeployment(ctx, q, job.Params[ParamDeployment])
	if err != nil {
		return approval.Scope{}, err
	}
	if job.SubjectType != "deployment" || job.SubjectID != dep.ID {
		return approval.Scope{}, remote.Errorf(remote.Terminal, "the job is not the first setup of its deployment")
	}
	return approval.InitializeBindingScope(dep.CertificateID, dep.VersionID, dep.ConsumerID, j.host, j.binding, j.init), nil
}

// InitializationHandler is the engine handler of first-setup jobs.
func (d *Deployer) InitializationHandler() engine.Handler { return initializer{d} }

type initializer struct{ d *Deployer }

func (h initializer) Steps(job engine.Job) []engine.Step {
	d := h.d
	check := engine.Step{Name: stepInitCheck, Do: h.check, Hosts: d.hosts}
	write := engine.Step{Name: stepInitialize, Do: h.initialize, Reconcile: h.reconcileInitialize, ReadBackAllowed: d.readBackAllowed, Hosts: d.hosts}
	if job.SubjectType == "binding" {
		return []engine.Step{check, write}
	}
	return []engine.Step{check,
		{Name: stepInitImport, Do: h.importTarget, Reconcile: h.reconcileImport, Hosts: d.hosts}, write,
		{Name: stepInitVerify, Do: h.verify, Hosts: d.hosts}}
}

// Gate is the usual check before anything outbound, with the approval of the
// first setup rebuilt from the job.
func (h initializer) Gate(ctx context.Context, job engine.Job, _ string) error {
	d := h.d
	if _, err := readInitJob(job); err != nil {
		return err
	}
	s, err := d.load(ctx, job)
	if err != nil {
		return err
	}
	if err := pauseGate(s); err != nil {
		return err
	}
	if err := d.checkVersionRevoked(ctx, s.ver.ID); err != nil {
		return err
	}
	if err := d.allowed(ctx, s); err != nil {
		return err
	}
	sc, err := InitializationScope(ctx, d.DB.SQL(), job)
	if err != nil {
		return err
	}
	if err := d.Approvals.Gate(ctx, job, sc); err != nil {
		return err
	}
	// An earlier attempt ended with a return the agent could not prove:
	// nothing of this job is sent again (see reconcileInitialize).
	if said, err := h.earlierReturnUnproven(ctx, s, job); err != nil {
		return err
	} else if said.Reason != "" {
		return h.parkReturnUnproven(job.Params[workerchan.InitializationBindingParam], said, nil)
	}
	if s.adapter.Manifest().Capabilities.AsyncExternalActor {
		if err := workerchan.CheckDeliveryMode(ctx, d.DB.SQL(), s.conn.ID); err != nil {
			return err
		}
		if d.Workers == nil {
			return remote.Errorf(remote.Terminal, "the asynchronous transport is not configured")
		}
		host, err := d.Workers.OutboundHost(ctx, s.conn.ID)
		var parked *engine.Parked
		if errors.As(err, &parked) {
			return parked
		}
		if err != nil {
			return err
		}
		if host.ID != sc.WorkerHost {
			return &engine.Parked{Reason: "the device is now managed by another host than the one the first setup was approved for",
				Code: causes.ApprovalMissing, Evidence: map[string]any{"approvedHost": sc.WorkerHost, "host": host.ID}}
		}
	}
	ended, err := acme.Ended(ctx, d.DB.SQL(), s.ca.ID, s.ver.NotBefore, s.ver.NotAfter, d.Clock.Now())
	if err != nil {
		return remote.New(remote.Retryable, "read the CA's time", err)
	}
	if ended {
		return causes.With(remote.Errorf(remote.Terminal, "this version expired on %s and is not set up", s.ver.NotAfter.UTC().Format(time.RFC3339)),
			causes.VersionExpired, map[string]any{"notAfter": s.ver.NotAfter.UTC().Format(time.RFC3339)})
	}
	return nil
}

// initContext is one step's view of the first setup.
type initContext struct {
	s     subject
	t     adapters.Target
	req   adapters.Request
	bi    adapters.BindingInitializer
	place adapters.Binding
	bind  store.Binding
	job   initJob
	init  adapters.Initialization
}

func (h initializer) connect(ctx context.Context, job engine.Job) (initContext, error) {
	var c initContext
	var err error
	if c.job, err = readInitJob(job); err != nil {
		return c, err
	}
	if c.s, c.t, c.req, err = h.d.connected(ctx, job); err != nil {
		return c, err
	}
	var ok bool
	if c.bi, ok = c.s.adapter.(adapters.BindingInitializer); !ok {
		return c, initRefused(causes.InitializeKindUnsupported, map[string]any{"binding": c.job.binding})
	}
	if c.bind, err = store.GetBinding(ctx, h.d.DB.SQL(), c.job.binding); err != nil {
		return c, remote.New(remote.Terminal, "load the binding", err)
	}
	if c.bind.ConsumerID != c.s.consumer.ID || c.bind.CertificateID != c.s.cert.ID {
		return c, remote.Errorf(remote.Terminal, "the binding no longer pairs this certificate with this consumer")
	}
	c.place = adapters.Binding{Kind: c.bind.Kind, Params: c.bind.Params}
	c.init = c.job.adapters()
	return c, nil
}

// placeRecord is the one place of the deployment, if the check recorded it.
func (c initContext) placeRecord() (store.DeploymentBinding, bool) {
	for _, p := range c.s.places {
		if p.BindingID == c.bind.ID {
			return p, true
		}
	}
	return store.DeploymentBinding{}, false
}

func (c initContext) preparing() bool { return c.init.Mode == adapters.InitializePinCurrent }

// A preparation has no delivery plan. Its own lease is the durable evidence
// that a selection or pending write could be ours to reconcile.
func (h initializer) read(ctx context.Context, c initContext, job engine.Job) (adapters.InitializationFacts, error) {
	f, err := c.bi.ReadInitialization(ctx, c.t, c.place, c.init)
	if err == nil && c.preparing() && (f.Done || ownPending(f, c.init)) {
		own, err := workerchan.HasPinLease(ctx, h.d.DB.SQL(), job)
		if err != nil {
			return f, err
		}
		if !own {
			// Preserve the host's failure reason in reconciliation, even
			// when an independent selection now looks like the desired pin.
			f.Done, f.PendingMode = false, ""
			if f.Reason == "" {
				f.Reason, f.Settled = causes.InitializeAlreadySelected, true
			}
		}
	}
	return f, err
}

// stateChanged is the refusal of a place that no longer shows what was
// approved. Nothing was written for it.
func stateChanged(f adapters.InitializationFacts, i adapters.Initialization, key string) error {
	evidence := maps.Clone(f.Evidence)
	if evidence == nil {
		evidence = map[string]any{}
	}
	evidence["binding"], evidence["approved"] = key, i.Mode
	if f.Mode != "" {
		evidence["observed"], evidence["observedBaseline"] = f.Mode, f.Baseline
	}
	code := causes.InitializeStateChanged
	if f.Reason != "" && f.Mode == "" {
		code = f.Reason
		evidence["reason"] = f.Reason
	}
	why := causes.Cause{Code: code, Evidence: evidence}
	if f.Reason != "" && f.Mode == "" && !f.Settled {
		// Not observed yet: the same read can pass on its own.
		return causes.With(remote.Errorf(remote.Retryable, "%s", causes.Sentence(why, false)), code, evidence)
	}
	return &engine.Parked{Code: code, Evidence: evidence, Reason: causes.Sentence(why, false)}
}

// ownPending: what the target records as unfinished is this very first setup.
func ownPending(f adapters.InitializationFacts, i adapters.Initialization) bool {
	return f.Pending && f.PendingMode == i.Mode && f.PendingPins == i.Pins()
}

// check reads the place and records it when it still shows exactly the
// approved intent. It writes nothing on the target.
func (h initializer) check(ctx context.Context, job engine.Job) error {
	d := h.d
	c, err := h.connect(ctx, job)
	if err != nil {
		return err
	}
	var name string
	if !c.preparing() {
		if err := d.update(ctx, c.s.dep.ID, func(dep *store.Deployment) { dep.State = StateRunning }); err != nil {
			return err
		}
		name, err = c.s.adapter.Stage(ctx, c.t, c.req)
		if err != nil {
			return err
		}
	}
	if err := c.bi.CheckInitialization(ctx, c.t, c.place, c.req, c.init); err != nil {
		return err
	}
	f, err := h.read(ctx, c, job)
	if err != nil {
		return err
	}
	// A retry of this job may find its own setup done or unfinished; the
	// later steps settle that without writing anything new. A place that is
	// done without this job having written is not this job's to take.
	if earlier, ok := c.placeRecord(); !c.preparing() && f.Done && (!ok || earlier.State == store.BindPlanned) {
		return stateChanged(adapters.InitializationFacts{Reason: causes.InitializeAlreadySelected, Settled: true,
			Evidence: map[string]any{"selected": c.init.Pins()}}, c.init, c.place.Key())
	}
	if !f.Done && !ownPending(f, c.init) && !f.Matches(c.init) {
		return stateChanged(f, c.init, c.place.Key())
	}
	if c.preparing() {
		return nil
	}
	endpoints := initEndpoints(c.s.adapter, c.bi, c.bind)
	if len(endpoints) == 0 {
		return initRefused(causes.BindingWithoutEndpoint, map[string]any{"binding": c.bind.ID})
	}
	record := store.DeploymentBinding{DeploymentID: c.s.dep.ID, Key: c.place.Key(), BindingID: c.bind.ID, Kind: c.bind.Kind, Params: c.bind.Params,
		Endpoints: endpoints, Replaces: c.init.Baseline, ReplacesFingerprint: c.init.Baseline}
	if c.init.Baseline != "" {
		record.Previous = []string{c.init.Baseline}
	}
	return d.DB.Tx(ctx, func(tx *sql.Tx) error {
		if err := store.CreateDeploymentBinding(ctx, tx, record); err != nil {
			return err
		}
		if err := d.updateIn(ctx, tx, c.s.dep.ID, func(dep *store.Deployment) { dep.ObjectName = name }); err != nil {
			return err
		}
		return d.reachedIn(ctx, tx, c.s.dep.ID, "staged")
	})
}

// importTarget gives the target the key of a first activation's certificate,
// and only then: an adoption pins what is served and imports nothing, and a
// target that is already the agent's own import is not imported again. The
// place is read right before the key leaves.
func (h initializer) importTarget(ctx context.Context, job engine.Job) error {
	d := h.d
	j, err := readInitJob(job)
	if err != nil || j.init.Mode != approval.InitializeFirstActivation {
		return err
	}
	c, err := h.connect(ctx, job)
	if err != nil {
		return err
	}
	if d.asksHost(c.s) {
		unknown, err := d.Workers.HasInvalidatedWrite(ctx, job.ID, workerchan.ImportPFX)
		if err != nil {
			return err
		}
		if unknown {
			// An import whose outcome is unknown is read back before anything
			// is sent again.
			if done, err := d.imported(ctx, c.s, c.t, ""); err != nil || done {
				return err
			}
		}
	}
	f, err := c.bi.ReadInitialization(ctx, c.t, c.place, c.init)
	if err != nil {
		return err
	}
	if f.Done || ownPending(f, c.init) {
		return nil
	}
	if f.Pending || !f.Matches(c.init) {
		return stateChanged(f, c.init, c.place.Key())
	}
	if !f.NeedsImport {
		return nil
	}
	if caps := c.s.adapter.Manifest().Capabilities; caps.ReceivesPrivateKey && !caps.AsyncExternalActor {
		if c.req.Key, err = d.versionKey(ctx, c.s, c.req); err != nil {
			return err
		}
	}
	var origin adapters.ImportOrigin
	if recorder, ok := c.s.adapter.(adapters.ImportRecorder); ok {
		origin, err = recorder.ImportWithOrigin(ctx, c.t, c.req, c.s.dep.ObjectName)
	} else {
		err = c.s.adapter.Import(ctx, c.t, c.req, c.s.dep.ObjectName)
	}
	if err != nil {
		return err
	}
	done, err := d.imported(ctx, c.s, c.t, origin)
	if err != nil {
		return err
	}
	if !done {
		return remote.Errorf(remote.Retryable, "the target reported the import done but the certificate is not there")
	}
	return nil
}

func (h initializer) reconcileImport(ctx context.Context, job engine.Job) (bool, error) {
	d := h.d
	c, err := h.connect(ctx, job)
	if err != nil {
		return false, err
	}
	ok, err := d.imported(ctx, c.s, c.t, "")
	if err != nil || ok {
		return ok, err
	}
	return false, d.parkWorkerWrite(ctx, c.s, job, stepInitImport, workerchan.ImportPFX, causes.WorkerImportRefused, 2)
}

// initialize sends the one initializing write while the place still shows the
// approved intent, and confirms the result by reading the place again.
func (h initializer) initialize(ctx context.Context, job engine.Job) error {
	d := h.d
	c, err := h.connect(ctx, job)
	if err != nil {
		return err
	}
	p, ok := c.placeRecord()
	if !ok && !c.preparing() {
		return remote.Errorf(remote.Terminal, "the first setup has no recorded place")
	}
	f, err := h.read(ctx, c, job)
	if err != nil {
		return err
	}
	if f.Done {
		return h.bound(ctx, c, p)
	}
	if !ownPending(f, c.init) {
		if f.Pending || !f.Matches(c.init) {
			return stateChanged(f, c.init, c.place.Key())
		}
		if f.NeedsImport {
			// The import step ran; the key is not there any more.
			return stateChanged(adapters.InitializationFacts{Reason: causes.InitializeTargetUnusable, Settled: true, Evidence: f.Evidence}, c.init, c.place.Key())
		}
	}
	if !c.preparing() {
		if err := d.mark(ctx, []store.DeploymentBinding{p}, store.BindWriting); err != nil {
			return err
		}
		if err := d.update(ctx, c.s.dep.ID, func(dep *store.Deployment) { dep.LastBind = d.Clock.Now() }); err != nil {
			return err
		}
	}
	if err := c.bi.Initialize(ctx, c.t, c.place, c.init); err != nil {
		return err
	}
	return h.confirm(ctx, c, p)
}

// confirm reads the place after a write the target reported done.
func (h initializer) confirm(ctx context.Context, c initContext, p store.DeploymentBinding) error {
	f, err := c.bi.ReadInitialization(ctx, c.t, c.place, c.init)
	if err != nil {
		return err
	}
	if !f.Done {
		why := causes.Cause{Code: causes.InitializeNotConfirmed, Evidence: map[string]any{"binding": c.place.Key()}}
		return causes.With(remote.Errorf(remote.Unknown, "%s", causes.Sentence(why, false)), why.Code, why.Evidence)
	}
	return h.bound(ctx, c, p)
}

func (h initializer) bound(ctx context.Context, c initContext, p store.DeploymentBinding) error {
	d := h.d
	if c.preparing() {
		return nil // Only Finished records the outcome of a preparation.
	}
	if err := d.mark(ctx, []store.DeploymentBinding{p}, store.BindBound); err != nil {
		return err
	}
	now := d.Clock.Now()
	if err := store.SetDeploymentBindingConfigured(ctx, d.DB.SQL(), c.s.dep.ID, p.Key, c.init.Pins(), now); err != nil {
		return err
	}
	return d.DB.Tx(ctx, func(tx *sql.Tx) error {
		if err := d.updateIn(ctx, tx, c.s.dep.ID, func(dep *store.Deployment) {
			if dep.LastBind.IsZero() {
				dep.LastBind = now
			}
		}); err != nil {
			return err
		}
		if err := d.reachedIn(ctx, tx, c.s.dep.ID, "bound"); err != nil {
			return err
		}
		return d.Audit.AppendTx(ctx, tx, audit.Event{Actor: "system", Action: initAuditAction, ObjectType: "deployment", ObjectID: c.s.dep.ID,
			Detail: map[string]any{"binding": c.bind.ID, "mode": c.init.Mode, "pinned": c.init.Pins(), "previous": c.init.Baseline}})
	})
}

// initReason is what the target reported the last time the initializing
// write failed in this attempt, "" if it reported nothing.
func (h initializer) initReason(ctx context.Context, c initContext, job engine.Job) (workerchan.FailureReason, error) {
	return h.initReasonAt(ctx, c.s, job, job.Attempt)
}

// initReasonAt is initReason for one operator attempt of the job.
func (h initializer) initReasonAt(ctx context.Context, s subject, job engine.Job, attempt int) (workerchan.FailureReason, error) {
	d := h.d
	if d.initReports != nil {
		return d.initReports.LastFailure(ctx, job.ID, attempt, stepInitialize, workerchan.InitializeBinding)
	}
	if !d.asksHost(s) {
		return workerchan.FailureReason{}, nil
	}
	return d.Workers.LastFailure(ctx, job.ID, attempt, stepInitialize, workerchan.InitializeBinding)
}

// initReportSource is the history of the target's reports on initializing
// writes; the worker channel by default.
type initReportSource interface {
	LastFailure(ctx context.Context, jobID string, attempt int, step, kind string) (workerchan.FailureReason, error)
}

// reconcileInitialize settles an initializing write whose outcome is unknown,
// by reading the place before anything is sent again:
//   - the place selects and serves the pinned certificate: done;
//   - the target records this very setup as unfinished: the same write is
//     sent again, which only resumes it there (or finishes its recovery);
//   - the place shows the approved state still: what the target reported
//     decides. It removed its own entry and showed that (reverted): the job
//     ends, nothing is repeated. It showed that nothing was added, or said
//     nothing: the write may be sent again, within the bounded attempts;
//   - anything else: the job stops with the cause, and nothing is repeated.
func (h initializer) reconcileInitialize(ctx context.Context, job engine.Job) (bool, error) {
	d := h.d
	c, err := h.connect(ctx, job)
	if err != nil {
		return false, err
	}
	p, ok := c.placeRecord()
	if !ok && !c.preparing() {
		return false, remote.Errorf(remote.Terminal, "the first setup has no recorded place")
	}
	f, err := h.read(ctx, c, job)
	if err != nil {
		return false, err
	}
	said, err := h.initReason(ctx, c, job)
	if err != nil {
		return false, remote.New(remote.Retryable, "read the target's report history", err)
	}
	evidence := map[string]any{"binding": c.place.Key()}
	if said.Reason != "" {
		evidence["hostReason"] = said.Reason
	}
	if said.Detail != "" {
		evidence["hostDetail"] = said.Detail
	}
	stop := func(code string, terminal bool) error {
		why := causes.Cause{Code: code, Evidence: evidence}
		if terminal {
			return causes.With(remote.Errorf(remote.Terminal, "%s", causes.Sentence(why, false)), code, evidence)
		}
		return &engine.Parked{Code: code, Evidence: evidence, Reason: causes.Sentence(why, false)}
	}
	// The agent removed its own entry and closed its record, but it could not
	// show the place as it was before the setup. Whatever the place reads now,
	// same or changed, nothing of this setup is shown to be undone and nothing
	// is shown to be in effect: a person looks first. The place keeps its
	// recorded state (never restored), and nothing is sent again.
	if said.Reason == causes.InitializeReturnUnproven {
		return false, h.parkReturnUnproven(c.place.Key(), said, &facts{f, c.init})
	}
	if f.Done {
		return true, h.bound(ctx, c, p)
	}
	if ownPending(f, c.init) {
		if said.Reason == causes.InitializeRecoveryUnproven {
			// The target could not show that it removed its own entry. A
			// person looks first; a retry of this job resumes that recovery.
			return false, stop(causes.InitializeRecoveryUnproven, false)
		}
		return false, nil
	}
	if f.Pending {
		return false, stateChanged(f, c.init, c.place.Key())
	}
	if !f.Matches(c.init) {
		if said.Reason == causes.InitializeRecoveryUnproven {
			return false, stop(causes.InitializeRecoveryUnproven, false)
		}
		return false, stateChanged(f, c.init, c.place.Key())
	}
	// The place shows what was approved: nothing of this setup is in effect.
	mark := func(state string) error {
		if c.preparing() {
			return nil
		}
		return d.mark(ctx, []store.DeploymentBinding{p}, state)
	}
	switch said.Reason {
	case causes.InitializeReverted:
		if err := mark(store.BindRestored); err != nil {
			return false, err
		}
		return false, stop(causes.InitializeReverted, true)
	case causes.InitializePrestateChanged, causes.InitializeTargetUnusable, causes.AgentOperationRefused:
		if err := mark(store.BindPlanned); err != nil {
			return false, err
		}
		return false, stop(said.Reason, true)
	case causes.InitializeConsentRequired:
		if err := mark(store.BindPlanned); err != nil {
			return false, err
		}
		return false, stop(said.Reason, false)
	case causes.InitializeRecoveryUnproven:
		return false, stop(causes.InitializeRecoveryUnproven, false)
	}
	// Nothing was added (write_failed), or the target said nothing at all:
	// sending the same write again is safe, and bounded by the engine.
	return false, nil
}

// earlierReturnUnproven is the target's return_unproven report for this job in
// an earlier operator attempt, the zero value if there is none. An operator
// retry does not make such a place approved again: the reviewed preflight was
// taken before a write the agent could not show undone, so a new preflight and
// a new approval are needed.
func (h initializer) earlierReturnUnproven(ctx context.Context, s subject, job engine.Job) (workerchan.FailureReason, error) {
	for attempt := job.Attempt - 1; attempt >= 0; attempt-- {
		earlier, err := h.initReasonAt(ctx, s, job, attempt)
		if err != nil {
			return workerchan.FailureReason{}, remote.New(remote.Retryable, "read the target's report history", err)
		}
		if earlier.Reason == causes.InitializeReturnUnproven {
			return earlier, nil
		}
	}
	return workerchan.FailureReason{}, nil
}

// facts is a read of the place with the approved intent, for evidence.
type facts struct {
	f    adapters.InitializationFacts
	init adapters.Initialization
}

// parkReturnUnproven stops the job for a person, with what the target said and,
// when the place was read, what it reads now. It changes no recorded state.
func (h initializer) parkReturnUnproven(binding string, said workerchan.FailureReason, read *facts) error {
	evidence := map[string]any{"binding": binding, "hostReason": said.Reason}
	if said.Detail != "" {
		evidence["hostDetail"] = said.Detail
	}
	switch {
	case read == nil:
		evidence["observed"] = "not read"
	case read.f.Done:
		evidence["observed"] = "selected"
	case read.f.Pending:
		evidence["observed"] = "pending"
	case read.f.Matches(read.init):
		evidence["observed"] = "approved"
	default:
		evidence["observed"] = "changed"
	}
	why := causes.Cause{Code: causes.InitializeReturnUnproven, Evidence: evidence}
	return &engine.Parked{Code: causes.InitializeReturnUnproven, Evidence: evidence, Reason: causes.Sentence(why, false)}
}

// verify probes the place from this server. Only that observation sets
// verified; what the target reported does not.
func (h initializer) verify(ctx context.Context, job engine.Job) error {
	d := h.d
	if err := d.verify(ctx, job, false); err != nil {
		return err
	}
	s, err := d.load(ctx, job)
	if err != nil {
		return err
	}
	return d.conclude(ctx, s)
}

func (h initializer) Rejected(ctx context.Context, job engine.Job, step string, cause *remote.Error) error {
	return h.d.Rejected(ctx, job, step, cause)
}

// Finished records the outcome. A first setup is never compensated by a
// rollback.
func (h initializer) Finished(ctx context.Context, job engine.Job, step string, cause error) error {
	d := h.d
	if job.SubjectType == "binding" {
		sc, err := workerchan.PinCurrentScope(job)
		if err != nil {
			return err
		}
		return d.DB.Tx(ctx, func(tx *sql.Tx) error {
			return d.Audit.AppendTx(ctx, tx, audit.Event{Actor: "system", Action: "binding.pin_current_finished",
				ObjectType: "binding", ObjectID: job.SubjectID, Detail: map[string]any{"job": job.ID, "state": job.State,
					"baseline": sc.Initialization.Baseline, "version": sc.Version, "approval": job.ApprovalID}})
		})
	}
	dep, err := store.GetDeployment(ctx, d.DB.SQL(), job.Params[ParamDeployment])
	if errors.Is(err, store.ErrNotFound) {
		return nil
	}
	if err != nil {
		return err
	}
	switch job.State {
	case engine.JobSucceeded:
		if err := d.completeWithReadBack(ctx, dep, func(x *store.Deployment) {
			x.State, x.LastError, x.Cause, x.FailureCode, x.FailureEvidence = StateSucceeded, "", "", "", nil
		}, ""); err != nil {
			return err
		}
		return d.settleDelivery(ctx, dep.ID, false, true)
	case engine.JobFailed, engine.JobNeedsAttention:
		state := StateFailed
		if job.State == engine.JobNeedsAttention {
			state = StateNeedsAttention
		}
		msg := ""
		if cause != nil {
			msg = cause.Error()
		}
		return d.DB.Tx(ctx, func(tx *sql.Tx) error {
			return d.recordDeliveryFailureIn(ctx, tx, dep, state, step, msg, causes.Of(cause))
		})
	}
	return nil
}

// Retrying starts nothing afresh: every unfinished step reads the place back
// before it acts again. The approval of the retry is the job's own, checked
// by the caller against InitializationScope.
func (initializer) Retrying(context.Context, *sql.Tx, engine.Job) ([]string, error) { return nil, nil }
