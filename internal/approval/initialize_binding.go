package approval

import (
	"context"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"strings"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// ActionInitializeBinding is the first setup of one service binding on one
// local host: the first time this server selects a certificate in a place it
// has never managed. It is generic: the binding kind (the first caller is
// LDAPS) never changes what it requires.
//
// It always needs a single-use approval of its own, in every environment, that
// names the certificate, the exact version, the consumer, the worker host, the
// one binding, and the preflight with what it showed. Nothing else stands in
// for it: not a standing approval, a delivery, pairing or confirm_worker
// approval, a retry approval, a portal grant, an MCP automatic approval or a
// confirmation reused from a session. An approval for it allows nothing else.
const ActionInitializeBinding = authz.InitializeBindingAction

// BindingInitializationType is the object that names the reviewed preflight
// and the intent of a first setup.
const BindingInitializationType = "binding_initialization"

// Intents of a first setup.
//
// adopt_served takes over a place that serves a certificate now and pins
// exactly that certificate, the baseline. It never replaces what is served,
// imports nothing and moves no key. Its target is the baseline itself: an
// approval that names another version is refused.
//
// pin_current prepares a later delivery of a different version. The version
// is part of the approval, but only the served baseline can be selected.
// This preparation never creates a deployment.
//
// first_activation is the deliberate setup of a place where an explicit
// preflight positively established that nothing is served and nothing could be
// selected on its own.
const (
	InitializeAdoptServed     = "adopt_served"
	InitializePinCurrent      = "pin_current"
	InitializeFirstActivation = "first_activation"
)

// InitializeObservationMaxAge is how old the preflight may be when the
// approval is given. Admission and the run-time gate check that nothing has
// changed the place since, not its age.
const InitializeObservationMaxAge = time.Hour

// InitializeConfirmationMaxAge is how old the fresh confirmation of the
// approver may be. The console makes it in the same request that gives the
// approval, so this only bounds a proof that was carried along.
const InitializeConfirmationMaxAge = 2 * time.Minute

// ErrInitializeBindingMCP refuses the first setup of a binding over MCP, and
// in a portal or MCP preview: it needs a person at the console.
var ErrInitializeBindingMCP = fmt.Errorf("the first setup of a service binding needs a person at the console: %w", authz.ErrRole)

// ErrPreflightChanged means the state an initialization approval names no
// longer holds: the preflight was superseded or predates a write, rollback or
// restore of the place, the place is managed or taken by another first setup,
// the version expired or the host is not active and delivering. It wraps
// ErrUnavailable.
var ErrPreflightChanged = fmt.Errorf("%w: the service no longer matches the reviewed preflight. Run the preflight again", ErrUnavailable)

// An unfinished job reserves the binding. Keep the same conflict classification
// without telling someone who lost the start response to run a new preflight.
type setupInProgress struct{ job, approval string }

func (e setupInProgress) Error() string {
	return fmt.Sprintf("Job %s is already setting up this binding. Open that job to follow its progress. No second setup was started. Original approval: %s.", e.job, e.approval)
}

func (e setupInProgress) Unwrap() error { return ErrPreflightChanged }

// ErrPreflightEvidenceUnavailable means this server has no source of explicit
// preflight evidence (Service.Preflights is not wired). Every first setup is
// refused then: a generic read of a binding is never taken as proof of what a
// service serves. It wraps ErrUnavailable.
var ErrPreflightEvidenceUnavailable = fmt.Errorf("%w: this server cannot read explicit preflight evidence, so it cannot approve or run the first setup of a binding", ErrUnavailable)

// ErrNoPreflight is what a PreflightSource returns for an ID that is not one
// successful, decodable explicit preflight.
var ErrNoPreflight = errors.New("no successful explicit preflight with this ID")

// PreflightEvidence is what the worker channel established from one explicit
// preflight of one binding on one host. It is an observation, not a
// verification. Every field is required; a source that cannot fill one
// returns ErrNoPreflight instead.
type PreflightEvidence struct {
	// HostID is the worker host that ran the preflight.
	HostID string
	// Kind and Params are the place the preflight read.
	Kind   string
	Params map[string]string
	// Target is the fingerprint the preflight was asked to evaluate, or "".
	Target string
	// Mode names the proposed setup only when the preflight established
	// that this intent is safe for Target. Unknown, refused, pending,
	// ordinary rotations and nothing to activate all leave Mode empty.
	Mode string
	// Baseline is the served fingerprint for adopt_served and pin_current.
	Baseline string
	// ObservedAt is not later than the observation itself, so an age measured
	// from it is never shorter than the real one.
	ObservedAt time.Time
	// Superseded: after this preflight the host was given another preflight of
	// the place or a write. Such a preflight no longer describes the host.
	Superseded bool
	// ReplacesPin names only a parked preparation without an outstanding
	// write, observed again after that job stopped.
	ReplacesPin string
}

// PreflightSource reads explicit preflight evidence by its ID, in the
// transaction it is given. The worker channel provides it: this package
// cannot read the worker protocol itself (the worker channel imports it).
type PreflightSource interface {
	Preflight(ctx context.Context, q store.Querier, id string) (PreflightEvidence, error)
}

// BindingInitialization is the reviewed preflight and intent of a first setup.
// Observation is the ID of the explicit preflight. Baseline is the fingerprint
// the preflight showed as served, empty for first_activation. Target is
// the managed version, used as context only for pin_current.
type BindingInitialization struct {
	Observation string `json:"observation"`
	Mode        string `json:"mode"`
	Baseline    string `json:"baseline"`
	Target      string `json:"target"`
}

// Ref is the object a single-use approval names for the initialization. The
// fields are fixed and never omitted, so one initialization is always the same
// text.
func (b BindingInitialization) Ref() Ref {
	raw, _ := json.Marshal(b) // a struct of strings cannot fail to encode
	return Ref{Type: BindingInitializationType, ID: string(raw)}
}

func (b BindingInitialization) valid() bool {
	if !observationID(b.Observation) || !sha256Hex(b.Target) {
		return false
	}
	switch b.Mode {
	case InitializeAdoptServed:
		return sha256Hex(b.Baseline)
	case InitializePinCurrent:
		return sha256Hex(b.Baseline) && b.Baseline != b.Target
	case InitializeFirstActivation:
		return b.Baseline == ""
	}
	return false
}

// Pins is the one certificate the first setup selects in the place: the
// served baseline for adopt_served or pin_current, the target for first_activation.
func (b BindingInitialization) Pins() string {
	if b.Mode == InitializeAdoptServed || b.Mode == InitializePinCurrent {
		return b.Baseline
	}
	return b.Target
}

// Selects reports whether this first setup's approval allows a write that
// leaves fingerprint selected in the place, replacing previous ("" for
// nothing): only the pin of Pins over the reviewed baseline. Every other
// selection, notably the target of an adoption that differs from the baseline,
// needs the approvals of ordinary delivery. Writes that select nothing (an
// import that stages the target) are not selections.
func (b BindingInitialization) Selects(fingerprint, previous string) bool {
	return b.valid() && fingerprint == b.Pins() && previous == b.Baseline
}

// ParseBindingInitialization reads the ID of a binding_initialization object,
// strictly: unknown fields, trailing data and anything not canonical are
// refused.
func ParseBindingInitialization(id string) (BindingInitialization, bool) {
	var b BindingInitialization
	if len(id) > 512 {
		return BindingInitialization{}, false
	}
	d := json.NewDecoder(strings.NewReader(id))
	d.DisallowUnknownFields()
	if d.Decode(&b) != nil || d.Decode(new(any)) != io.EOF || !b.valid() || b.Ref().ID != id {
		return BindingInitialization{}, false
	}
	return b, true
}

func sha256Hex(s string) bool {
	b, err := hex.DecodeString(s)
	return err == nil && len(b) == 32 && s == strings.ToLower(s)
}

// observationID accepts the IDs worker operations have: lower-case letters,
// digits and underscores, at most 80 characters.
func observationID(s string) bool {
	if len(s) == 0 || len(s) > 80 {
		return false
	}
	for _, c := range s {
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '_') {
			return false
		}
	}
	return true
}

// InitializeBindingScope is the scope of the first setup of one binding. The
// preview, the approval, admission and the run-time gate use the same scope.
func InitializeBindingScope(certificate, version, consumer, workerHost, binding string, init BindingInitialization) Scope {
	return Scope{Action: ActionInitializeBinding, Certificate: certificate, Version: version, Consumer: consumer,
		WorkerHost: workerHost, Bindings: []string{binding}, Initialization: init, RequireSingleUse: true}
}

// initializationComplete says whether the scope names every object a first
// setup involves, and exactly one binding.
func (s Scope) initializationComplete() bool {
	return s.Action == ActionInitializeBinding && s.Certificate != "" && s.Version != "" && s.Consumer != "" &&
		s.WorkerHost != "" && len(s.Bindings) == 1 && s.Bindings[0] != "" && s.Initialization.valid()
}

// initializationPhase selects which state checkInitialization requires.
type initializationPhase int

const (
	// initializationCreate: giving the approval. Everything, the age of the
	// preflight, and no other unspent approval for the place.
	initializationCreate initializationPhase = iota
	// initializationAdmit: previews and the transaction that records the
	// intent. Everything but the age.
	initializationAdmit
	// initializationRun: the gate before outbound work. The job's own steps
	// change the place and read it again, so the preflight may be superseded
	// by the job itself; everything another job or a restore did still
	// refuses.
	initializationRun
)

// place is one place on a device: what the bindings table keeps unique.
type place struct {
	connection string
	kind       string
	params     map[string]string
}

func (p place) same(o place) bool {
	return p.connection != "" && p.connection == o.connection && p.kind == o.kind && sameParams(p.params, o.params)
}

// checkInitialization refuses a scope that is not one consistent first setup:
// the binding of that certificate on that consumer, on the device an active,
// delivering worker host manages; a version of that certificate with the
// approved fingerprint; an explicit preflight of that place on that host that
// positively established the intent; and a place that nothing else manages,
// reserves or changed since. job is the job being gated: its own work does
// not count against it. It is "" before the job exists.
func (s *Service) checkInitialization(ctx context.Context, q store.Querier, sc Scope, phase initializationPhase, job string) error {
	if !sc.initializationComplete() {
		return invalid("the first setup of a binding names one certificate, its version, the consumer, the worker host, one binding and the preflight")
	}
	now := s.Clock.Now()
	init := sc.Initialization
	binding, err := store.GetBinding(ctx, q, sc.Bindings[0])
	if errors.Is(err, store.ErrNotFound) {
		return invalid("binding %s does not exist", sc.Bindings[0])
	}
	if err != nil {
		return err
	}
	if binding.CertificateID != sc.Certificate || binding.ConsumerID != sc.Consumer {
		return invalid("binding %s does not pair certificate %s with consumer %s", binding.ID, sc.Certificate, sc.Consumer)
	}
	consumer, err := store.GetConsumer(ctx, q, sc.Consumer)
	if err != nil {
		return err
	}
	if consumer.ConnectionProfileID != binding.ConnectionProfileID {
		return invalid("binding %s is not on the device of consumer %s", binding.ID, consumer.ID)
	}
	var hostState, hostConnection, mode, suspension string
	var unassigned bool
	var expires int64
	err = q.QueryRowContext(ctx, `SELECT state,environment_unassigned,COALESCE(connection_id,''),mode,suspension_reason,expires_ms FROM worker_hosts WHERE id=?`, sc.WorkerHost).
		Scan(&hostState, &unassigned, &hostConnection, &mode, &suspension, &expires)
	if errors.Is(err, sql.ErrNoRows) {
		return invalid("worker host %s does not exist", sc.WorkerHost)
	}
	if err != nil {
		return err
	}
	if hostConnection == "" || hostConnection != binding.ConnectionProfileID {
		return invalid("binding %s is not on worker host %s", binding.ID, sc.WorkerHost)
	}
	if hostState != "active" || unassigned || !now.Before(store.T(expires)) {
		return fmt.Errorf("%w: worker host %s is not active in a configured environment", ErrPreflightChanged, sc.WorkerHost)
	}
	// Checked before the approval is spent: the worker channel would refuse
	// the write of an inspect-only or suspended host only after that.
	if mode != "deliver" || suspension != "" {
		return fmt.Errorf("%w: worker host %s does not deliver; enable delivery first", ErrPreflightChanged, sc.WorkerHost)
	}
	if init.Mode == InitializeAdoptServed && init.Baseline != init.Target {
		// The deployment of a first setup is the delivery of its version: an
		// adoption that names another version than the one it pins would show
		// that version as delivered. Preparation is a separate intent.
		return invalid("an adoption pins exactly the served certificate and names it as its version")
	}
	version, err := store.GetVersion(ctx, q, sc.Version)
	if errors.Is(err, store.ErrNotFound) {
		return invalid("version %s does not exist", sc.Version)
	}
	if err != nil {
		return err
	}
	if version.CertificateID != sc.Certificate || version.Fingerprint != init.Target {
		return invalid("version %s is not the approved version of certificate %s", sc.Version, sc.Certificate)
	}
	if version.ImportRestriction != "" && version.ImportBindingID != binding.ID {
		return invalid("version %s may only be delivered to the binding it was imported from", sc.Version)
	}
	if !now.Before(version.NotAfter) {
		return fmt.Errorf("%w: version %s has expired", ErrPreflightChanged, sc.Version)
	}
	evidence, err := s.checkPreflight(ctx, q, sc.WorkerHost, binding, init, now, phase)
	if err != nil {
		return err
	}
	here := place{connection: binding.ConnectionProfileID, kind: binding.Kind, params: binding.Params}
	if err := checkPlaceDeliveries(ctx, q, binding.ID, here, evidence.ObservedAt, phase, job); err != nil {
		return err
	}
	if phase != initializationRun {
		// The transaction starting this reviewed setup cancels the prior
		// preparation. No running job's gate may bypass its reservation.
		job = evidence.ReplacesPin
	}
	return s.checkPlaceReservations(ctx, q, binding.ID, here, phase, job)
}

// checkPreflight reads the approved preflight through the injected source and
// requires that it positively established exactly this intent for exactly
// this place, target and host, and that it was observed after the last
// restore. Before the job runs it must also not be superseded, and when the
// approval is given it must be recent.
func (s *Service) checkPreflight(ctx context.Context, q store.Querier, host string, binding store.Binding, init BindingInitialization, now time.Time, phase initializationPhase) (PreflightEvidence, error) {
	if s.Preflights == nil {
		return PreflightEvidence{}, ErrPreflightEvidenceUnavailable
	}
	e, err := s.Preflights.Preflight(ctx, q, init.Observation)
	if errors.Is(err, ErrNoPreflight) {
		return e, invalid("preflight %s is not a successful explicit preflight", init.Observation)
	}
	if err != nil {
		return e, err
	}
	if e.HostID != host {
		return e, invalid("preflight %s did not run on worker host %s", init.Observation, host)
	}
	if e.Kind != binding.Kind || !sameParams(e.Params, binding.Params) {
		return e, invalid("preflight %s read another place than binding %s", init.Observation, binding.ID)
	}
	if e.Target != init.Target {
		return e, invalid("preflight %s did not evaluate the approved version", init.Observation)
	}
	if e.Mode != init.Mode || e.Baseline != init.Baseline {
		if init.Mode == InitializeFirstActivation {
			return e, invalid("preflight %s did not establish that nothing is served or selectable; a first activation needs that evidence", init.Observation)
		}
		return e, invalid("preflight %s did not establish that %s is served and can be adopted", init.Observation, init.Baseline)
	}
	if e.ObservedAt.IsZero() || e.ObservedAt.After(now) {
		return e, fmt.Errorf("%w: preflight %s has no time this server can trust", ErrPreflightChanged, init.Observation)
	}
	var restored int64
	if err := q.QueryRowContext(ctx, `SELECT COALESCE(MAX(ts_ms),0) FROM audit_log WHERE action='backup.restored'`).Scan(&restored); err != nil {
		return e, err
	}
	if restored != 0 && !e.ObservedAt.After(store.T(restored)) {
		return e, fmt.Errorf("%w: preflight %s predates the last restore", ErrPreflightChanged, init.Observation)
	}
	if phase == initializationCreate && now.Sub(e.ObservedAt) > InitializeObservationMaxAge {
		return e, fmt.Errorf("%w: preflight %s is older than %s", ErrPreflightChanged, init.Observation, InitializeObservationMaxAge)
	}
	// The job's own reads and writes supersede the preflight; other work on
	// the place is found in the deliveries.
	if phase != initializationRun && e.Superseded {
		return e, fmt.Errorf("%w: preflight %s of binding %s is superseded by later work on the host", ErrPreflightChanged, init.Observation, binding.ID)
	}
	return e, nil
}

// checkPlaceDeliveries refuses a place that is managed, planned by an
// unfinished job, or changed by a delivery or rollback since the preflight.
// It compares the place, not only the binding row, so a binding recreated for
// a place that was managed under another ID is found. Rows of job are the
// gated job's own.
func checkPlaceDeliveries(ctx context.Context, q store.Querier, bindingID string, here place, observed time.Time, phase initializationPhase, job string) error {
	rows, err := q.QueryContext(ctx, `SELECT db.binding_id,db.kind,db.params,db.state,cn.connection_profile_id,d.id,d.job_id,d.updated_ms,COALESCE(j.state,'')
		FROM deployment_bindings db JOIN deployments d ON d.id=db.deployment_id JOIN consumers cn ON cn.id=d.consumer_id LEFT JOIN jobs j ON j.id=d.job_id
		WHERE db.binding_id=? OR (cn.connection_profile_id=? AND db.kind=?)`, bindingID, here.connection, here.kind)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var id, kind, rawParams, state, connection, deployment, owner, jobState string
		var updated int64
		if err := rows.Scan(&id, &kind, &rawParams, &state, &connection, &deployment, &owner, &updated, &jobState); err != nil {
			return err
		}
		var params map[string]string
		if id != bindingID && (json.Unmarshal([]byte(rawParams), &params) != nil || !here.same(place{connection, kind, params})) {
			continue
		}
		if job != "" && owner == job {
			continue
		}
		switch {
		case state == store.BindWriting || state == store.BindBound || state == store.BindVerified || state == store.BindRestoring:
			if phase == initializationRun {
				return fmt.Errorf("%w: delivery %s of another job selects in binding %s", ErrPreflightChanged, deployment, bindingID)
			}
			return fmt.Errorf("%w: binding %s is already managed; it is changed by ordinary delivery", ErrPreflightChanged, bindingID)
		case state == store.BindPlanned && unfinishedJob(owner, jobState):
			return fmt.Errorf("%w: job %s is about to change binding %s", ErrPreflightChanged, owner, bindingID)
		case !store.T(updated).Before(observed):
			return fmt.Errorf("%w: delivery %s changed binding %s after the preflight", ErrPreflightChanged, deployment, bindingID)
		}
	}
	return rows.Err()
}

// unfinishedJob: a job that may still change something. A job that is named
// but cannot be found is treated as unfinished.
func unfinishedJob(id, state string) bool {
	switch state {
	case "queued", "running", "needs_attention":
		return true
	case "":
		return id != ""
	}
	return false
}

// checkPlaceReservations refuses a place another first setup holds: an
// unspent approval for it (when an approval is given) or an approval spent by
// a job that has not finished (always, other than job's own). The place of
// another approval is that of its binding, or, if that binding is gone, that
// of its preflight; one that cannot be resolved counts as this place.
func (s *Service) checkPlaceReservations(ctx context.Context, q store.Querier, bindingID string, here place, phase initializationPhase, job string) error {
	rows, err := q.QueryContext(ctx, `SELECT `+cols+` FROM approvals WHERE action=? AND kind=? AND superseded_by='' AND
		((state='active' AND `+liveExpiry+`) OR state='used')`, ActionInitializeBinding, SingleUse, store.Ms(s.Clock.Now()))
	if err != nil {
		return err
	}
	var others []Approval
	for rows.Next() {
		a, err := scan(rows)
		if err != nil {
			rows.Close()
			return err
		}
		others = append(others, a)
	}
	if err := errors.Join(rows.Err(), rows.Close()); err != nil {
		return err
	}
	for _, other := range others {
		var jobState string
		switch other.State {
		case StateActive:
			// An unspent approval is not a reservation of a running job; two of
			// them for one place are refused when the second is given.
			if phase != initializationCreate {
				continue
			}
		default:
			if job != "" && other.UsedBy == job {
				continue
			}
			err := q.QueryRowContext(ctx, `SELECT state FROM jobs WHERE id=?`, other.UsedBy).Scan(&jobState)
			if err != nil && !errors.Is(err, sql.ErrNoRows) {
				return err
			}
			if !unfinishedJob(other.UsedBy, jobState) {
				continue
			}
		}
		same, err := s.approvalPlace(ctx, q, other, bindingID, here)
		if err != nil {
			return err
		}
		if !same {
			continue
		}
		if other.State == StateActive {
			return invalid("approval %s already allows the first setup of binding %s; revoke it first", other.ID, bindingID)
		}
		return setupInProgress{job: other.UsedBy, approval: other.ID}
	}
	return nil
}

// approvalPlace says whether another first-setup approval is for this place.
func (s *Service) approvalPlace(ctx context.Context, q store.Querier, a Approval, bindingID string, here place) (bool, error) {
	var otherBinding string
	var init BindingInitialization
	parsed := false
	for _, o := range a.Objects {
		switch o.Type {
		case "binding":
			otherBinding = o.ID
		case BindingInitializationType:
			init, parsed = ParseBindingInitialization(o.ID)
		}
	}
	if otherBinding == bindingID {
		return true, nil
	}
	b, err := store.GetBinding(ctx, q, otherBinding)
	if err == nil {
		return here.same(place{b.ConnectionProfileID, b.Kind, b.Params}), nil
	}
	if !errors.Is(err, store.ErrNotFound) {
		return false, err
	}
	// The binding was removed: the preflight still says which place it was.
	if !parsed || s.Preflights == nil {
		return true, nil
	}
	e, err := s.Preflights.Preflight(ctx, q, init.Observation)
	if errors.Is(err, ErrNoPreflight) {
		return true, nil
	}
	if err != nil {
		return false, err
	}
	var connection string
	err = q.QueryRowContext(ctx, `SELECT COALESCE(connection_id,'') FROM worker_hosts WHERE id=?`, e.HostID).Scan(&connection)
	if errors.Is(err, sql.ErrNoRows) || connection == "" {
		return true, nil
	}
	if err != nil {
		return false, err
	}
	return here.same(place{connection, e.Kind, e.Params}), nil
}

func sameParams(a, b map[string]string) bool {
	if a == nil {
		a = map[string]string{}
	}
	if b == nil {
		b = map[string]string{}
	}
	return maps.Equal(a, b)
}

// CheckInitializeBinding says whether CreateInitializeBinding would refuse,
// and changes nothing: a person is not asked to confirm an approval that cannot
// be given. It does not need the confirmation itself.
func (s *Service) CheckInitializeBinding(ctx context.Context, q store.Querier, actor, reason string, ttl time.Duration, sc Scope) error {
	_, err := s.draftInitializeBinding(ctx, q, actor, reason, ttl, sc)
	return err
}

// CreateInitializeBinding gives the single-use approval for one first setup
// in a transaction of its own. The console's start does not use it: it gives
// and spends the approval in one transaction (CreateInitializeBindingTx).
func (s *Service) CreateInitializeBinding(ctx context.Context, actor, reason string, ttl time.Duration, sc Scope) (Approval, error) {
	var a Approval
	if err := s.freshInitializeConfirmation(ctx); err != nil {
		return a, err
	}
	err := s.DB.Tx(ctx, func(tx *sql.Tx) error {
		var err error
		a, err = s.CreateInitializeBindingTx(ctx, tx, actor, reason, ttl, sc)
		return err
	})
	return a, err
}

// CreateInitializeBindingTx gives the single-use approval for one first setup
// in the caller's transaction, so that the caller can spend it on the job of
// that first setup before anything is committed: if the transaction does not
// commit, no approval and none of its audit rows exist. It is the only way to
// create one: Create refuses the action. The caller authorizes the approver as
// an administrator, and the context carries a confirmation made for this
// approval just now (WithConfirmation with a proof that is not reused from the
// session, not older than InitializeConfirmationMaxAge and not in the future).
// The confirmation's own check, which binds it to the approver's session,
// runs in tx. It reads and writes only through tx.
func (s *Service) CreateInitializeBindingTx(ctx context.Context, tx *sql.Tx, actor, reason string, ttl time.Duration, sc Scope) (Approval, error) {
	var a Approval
	if tx == nil {
		return a, errors.New("approval: the first setup of a binding is approved in a transaction")
	}
	if err := s.freshInitializeConfirmation(ctx); err != nil {
		return a, err
	}
	if err := CheckConfirmation(ctx, tx); err != nil {
		return a, err
	}
	a, err := s.draftInitializeBinding(ctx, tx, actor, reason, ttl, sc)
	if err != nil {
		return a, err
	}
	return a, s.insert(ctx, tx, a)
}

// freshInitializeConfirmation requires a confirmation made just now for this
// approval, never one reused from the session.
func (s *Service) freshInitializeConfirmation(ctx context.Context) error {
	confirmed, ok := ctx.Value(confirmationKey{}).(confirmation)
	if !ok || confirmed.check == nil || confirmed.proof.Reused || confirmed.proof.At.IsZero() {
		return invalid("confirm the first setup of a binding with a fresh sign-in")
	}
	if now := s.Clock.Now(); confirmed.proof.At.After(now) || now.Sub(confirmed.proof.At) > InitializeConfirmationMaxAge {
		return invalid("the confirmation is not from just now; confirm the first setup of a binding again")
	}
	return nil
}

func (s *Service) draftInitializeBinding(ctx context.Context, q store.Querier, actor, reason string, ttl time.Duration, sc Scope) (Approval, error) {
	now := s.Clock.Now()
	a := Approval{ID: store.NewID("apv"), Kind: SingleUse, State: StateActive, Action: ActionInitializeBinding,
		Reason: strings.TrimSpace(reason), CreatedBy: actor, Created: now, Expires: now.Add(durationOr(ttl, DefaultSingleUseTTL))}
	if IsMCP(ctx) || ctx.Value(portalGrantKey{}) != nil {
		return a, ErrInitializeBindingMCP
	}
	if sc.Action != ActionInitializeBinding {
		return a, invalid("this approval is for %s only", ActionInitializeBinding)
	}
	if len(a.Reason) > 500 {
		return a, invalid("the reason is at most 500 characters")
	}
	if ttl > MaxSingleUseTTL {
		return a, invalid("a single-use approval lives at most %s", MaxSingleUseTTL)
	}
	// The effective role: an account limited to teams or requests is not an
	// administrator, whatever its stored global role says.
	user, err := store.GetUser(ctx, q, actor)
	if errors.Is(err, store.ErrNotFound) {
		return a, authz.ErrRole
	}
	if err != nil {
		return a, err
	}
	if user.Disabled {
		return a, invalid("this account is disabled")
	}
	if !authz.Allow(authz.Role(user.Role), authz.Manage) {
		return a, authz.ErrRole
	}
	// One approval per place, unspent or held by an unfinished job: two
	// reviewed intents for the same place would leave it to chance which one
	// runs.
	if err := s.checkInitialization(ctx, q, sc, initializationCreate, ""); err != nil {
		return a, err
	}
	a.Objects = sc.Named()
	if len(a.Objects) != 6 {
		return a, invalid("the first setup of a binding names exactly six objects")
	}
	return a, nil
}
