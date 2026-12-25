// Package approval is the production gate. An action is a production action when
// any object it involves is production. It then needs an approval: a standing
// one for what runs unattended, or a single-use one for everything else. An
// approval is spent in the transaction that records the intent that uses it, and
// the check is made again when the job runs.
package approval

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	causes "github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/engine"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// Kinds of approval.
const (
	Standing  = "standing"
	SingleUse = "single_use"
)

// States of an approval as the API shows them. Expiry is a time: an active
// approval past its expiry is expired.
const (
	StateActive     = "active"
	StateUsed       = "used"
	StateRevoked    = "revoked"
	StateExpired    = "expired"
	StateSuperseded = "superseded"
)

// Actions an approval can be for.
const (
	ActionIssue                   = "issue"
	ActionForceRenew              = "force_renew"
	ActionReissueDeliver          = "reissue_deliver"
	ActionRenew                   = "renew"
	ActionDeliver                 = "deliver"
	ActionRetry                   = "retry"
	ActionRollback                = "rollback"
	ActionRollbackCompensating    = "rollback_compensating"
	ActionRetireImport            = "retire_import"
	ActionImportOnly              = "import_only"
	ActionImportExisting          = "import_existing"
	ActionExportKey               = "export_key"
	ActionPair                    = "pair"
	ActionPinChange               = "pin_change"
	ActionCredentialReplace       = "credential_replace"
	ActionDeviceReplace           = "device_replace"
	ActionDNSTest                 = "dns_test"
	ActionConfirmWorker           = "confirm_worker"
	ActionEnableWorkerDelivery    = "enable_worker_delivery"
	ActionCAActivate              = "ca_activate"
	ActionCARevoke                = "ca_revoke"
	ActionCARetire                = "ca_retire"
	ActionACMERevoke              = "acme_revoke_version"
	ActionADCSResubmit            = "adcs_resubmit"
	ActionConfirmUploadNotApplied = "confirm_upload_not_applied"
	ActionACMEActivate            = "acme_profile_activate"
	ActionACMEEAB                 = "acme_eab_create"
	ActionACMERenewGrant          = "acme_grant_renew"
	ActionACMEEnroll              = "acme_enroll"
	ActionCertificateDelete       = "certificate_delete"
	ActionExpiredKeyErase         = "expired_key_erase"
	ActionRetention               = "expired_retention"
	ActionSCEPGrant               = "scep_grant_create"
	ActionSCEPEnroll              = "scep_enroll"
)

// StandingActions are the only actions a standing approval can allow. Everything
// else needs a single-use approval, however the standing one is worded.
//
// The compensating rollback of a delivery is not among them: it runs on the
// admission of the delivery it undoes, whatever has happened to the approval
// since, because every approval that allows a delivery allows undoing it. A
// standing approval that lists it is still accepted, and the entry is ignored
// (it is not stored), so clients written before keep working.
var StandingActions = []string{ActionRenew, ActionDeliver, ActionRetry}

// RetryWindow is how long after a single-use approval was spent a person may
// retry the job it was spent for. The engine's own bounded retries and the
// recovery of an interrupted step are not limited by it: they continue the work
// the approval paid for. After the window a retry needs a new approval.
const RetryWindow = 24 * time.Hour

// Limits on how long an approval lives.
const (
	DefaultSingleUseTTL = time.Hour
	MaxSingleUseTTL     = 24 * time.Hour
)

// Errors.
var (
	// ErrRequired wraps the refusal of an action that needs an approval nobody
	// has given.
	ErrRequired = errors.New("approval required")
	// ErrUnavailable is returned when an approval that was found could not be
	// spent: another request used it first, or it expired meanwhile.
	ErrUnavailable = errors.New("the approval cannot be used any more")
	ErrInvalid     = errors.New("invalid approval")
)

// Ref names one object.
type Ref struct {
	Type string `json:"type"`
	ID   string `json:"id"`
}

func (r Ref) String() string { return r.Type + " " + r.ID }

// Scope is everything an action involves. The IDs say which objects; whether any
// of them is production is read from the objects themselves, never from the
// caller.
type Scope struct {
	portalRequestID   string
	chosenAgent       string
	agents            []string
	keyComputer       string // see withTemplatePin
	Action            string
	Certificate       string
	Certificates      []string
	TemplateVersionID string
	Version           string
	RevocationReason  int
	CAProfile         string
	ACMEProfile       string
	ACMEAccount       string
	SCEPProfile       string
	SCEPSettings      string // a digest, see SCEPSettingsType
	EnrollmentDays    int    // of the grant that is asked for, see EnrollmentDaysType
	Enrollment        ADCSEnrollment
	Consumer          string
	Connection        string
	Device, DeviceKey string // the new device of a replacement
	DeviceCAs         []string
	WorkerHost        string
	WorkerHosts       []string // of a trusted root, see TrustRoot
	TrustRoot         string   // the SHA-256 of the root certificate
	TrustCAs          []string // other CAs with the same root, whose certificates are trusted with it
	AgentRelease      AgentRelease
	DNSProfiles       []string
	Bindings          []string
	SwitchedBindings  []string // single-use delivery grants must name replacement pairings
	// Consumers are further consumers the action reaches without naming them,
	// such as every consumer that uses a connection profile whose pins change.
	// They make the action a production action; a single-use approval does not
	// have to name them.
	Consumers []string
	// Job identifies a renewal, retry or upload confirmation. JobAction is the
	// action a retried job runs. JobAttempt scopes an upload confirmation.
	Job, JobAction string
	JobAttempt     int
	// ForcePair marks the pairing of a certificate with a consumer that receives
	// the private key: it needs a single-use approval in every environment.
	ForcePair bool
	// RequireSingleUse applies to actions that need approval in every environment.
	RequireSingleUse bool
	// CAProduction applies the production gate when a recorded environment
	// no longer matches its trust anchors.
	CAProduction bool
	CAActivation CAActivation
	CAPolicy     CAPolicyChange
	// PairKind and PairParams are the place a pairing creates. A single-use
	// approval for a pairing names them, so that it pays for that binding and no
	// other.
	PairKind   string
	PairParams map[string]string
	// Deployment and Places are what a rollback restores: the delivery, and every
	// place that delivery changed. A rollback is the rollback of a delivery, so a
	// single-use approval for it names all of them, and an approval that names
	// fewer does not cover it.
	Deployment string
	Places     []Place
	// MCPPreview applies the MCP requirement to a console preview. Automatic
	// admission still requires a trusted MCP transport context.
	MCPPreview     bool
	ReissueObjects []Ref
	// AdoptionEnvironment is the environment an administrator chose for a host
	// that requested adoption from a network in no configured environment. It
	// is the environment of that host for the production gate, and a
	// single-use approval for the adoption names it.
	AdoptionEnvironment string
	// NetworkEnvironment is for the preview of a confirm_worker: the
	// environment that the device addresses give WorkerHost now, while another
	// one, or a placeholder, is still recorded. The server alone sets it. The
	// confirmation records the environment before it is admitted and leaves
	// this empty.
	NetworkEnvironment string
	// WindowsRoles are the Windows service roles a host gains by the change. A
	// single-use approval names each of them, so that it allows no other
	// service and no other restart.
	WindowsRoles []string
	// FirstDelivery is the certificate, see FirstDeliveryOf, whose first delivery
	// is approved: with a pairing, or for places that exist (ActionFirstDelivery).
	FirstDelivery string
	// Untouched are those of Bindings that this delivery leaves as they are. A
	// first delivery approval does not have to reach them.
	Untouched []string
	// Initialization is the reviewed preflight and intent of the first setup of
	// one binding (ActionInitializeBinding). Its single-use approval names it.
	Initialization BindingInitialization
	// Versions are the expired versions whose private keys are erased
	// (ActionExpiredKeyErase). Its single-use approval names each of them.
	Versions []string
}

// AdoptionEnvironmentType names the environment chosen for an unassigned
// adoption request in a single-use approval for confirm_worker.
const AdoptionEnvironmentType = "adoption_environment"

// WindowsRoleType names one Windows service role that a host gains, in a
// single-use approval for enable_worker_delivery.
const WindowsRoleType = "windows_role"

var windowsRoleName = regexp.MustCompile(`^[a-z][a-z_]{0,63}$`)

// Place is one place a rollback puts back, as the preview and the approval show
// it: the binding, what kind of place it is and where, the object it selects now
// and the one that will be selected again.
type Place struct {
	BindingID      string            `json:"bindingId"`
	Kind           string            `json:"kind"`
	Params         map[string]string `json:"params"`
	ControlChannel bool              `json:"controlChannel"`
	Current        string            `json:"current"`
	Restores       string            `json:"restores"`
	// LeakedKey says that the private key of what comes back is reported as leaked.
	LeakedKey bool `json:"leakedKey,omitempty"`
}

// PairRef is the object a pairing approval names for the place being created:
// the kind and the parameters as JSON, whose keys are sorted, so the same place
// is always the same text whatever order the parameters were given in.
func PairRef(kind string, params map[string]string) Ref {
	if params == nil {
		params = map[string]string{}
	}
	raw, _ := json.Marshal(params) // a map of strings cannot fail to encode
	return Ref{Type: PlaceType, ID: kind + " " + string(raw)}
}

// PlaceType is the type of the object that names the place a pairing creates.
const PlaceType = "binding_place"

const jobAttemptType = "job_attempt"

func jobAttemptRef(job string, attempt int) Ref {
	return Ref{Type: jobAttemptType, ID: fmt.Sprintf("%s:%d", job, attempt)}
}

// Named is what a single-use approval for the scope's action has to name.
func (s Scope) Named() []Ref {
	var out []Ref
	add := func(t, id string) {
		if id != "" {
			out = append(out, Ref{t, id})
		}
	}
	switch s.Action {
	case ActionReissueDeliver:
		out = append(out, s.ReissueObjects...)
	case ActionIssue, ActionForceRenew, ActionRenew:
		add("certificate", s.Certificate)
		add(TemplateVersionType, s.TemplateVersionID)
		add(KeyComputerType, s.keyComputer)
		for _, id := range s.agents {
			add(workerHostType, id)
		}
	case ActionTemplateAssign:
		add("ca_profile", s.CAProfile)
		add(TemplateVersionType, s.TemplateVersionID)
		for _, id := range s.Certificates {
			add("certificate", id)
		}
	case ActionCATemplateLogon:
		add("ca_profile", s.CAProfile)
	case ActionTrustRoot, ActionUntrustRoot:
		add(TrustRootType, s.TrustRoot)
		add(caProfileType, s.CAProfile)
		for _, id := range s.TrustCAs {
			add(caProfileType, id)
		}
		add(workerHostType, s.WorkerHost)
		for _, id := range s.WorkerHosts {
			add(workerHostType, id)
		}
	case ActionImportExisting, ActionCertificateDelete:
		add("certificate", s.Certificate)
	case ActionExportKey:
		add("certificate", s.Certificate)
		add("version", s.Version)
	case ActionExpiredKeyErase:
		add("certificate", s.Certificate)
		for _, id := range s.Versions {
			add("version", id)
		}
	case ActionRetireImport:
		add("deployment", s.Deployment)
		add("certificate", s.Certificate)
		add("version", s.Version)
		add("consumer", s.Consumer)
		add("connection_profile", s.Connection)
	case ActionDeliver, ActionImportOnly:
		for _, id := range s.SwitchedBindings {
			add("binding", id)
		}
		add("certificate", s.Certificate)
		add("consumer", s.Consumer)
	case ActionFirstDelivery:
		add("certificate", s.Certificate)
		add("consumer", s.Consumer)
		for _, id := range s.Bindings {
			add("binding", id)
		}
		add(firstDeliveryType, s.FirstDelivery)
	case ActionConfirmWorker:
		add("worker_host", s.WorkerHost)
		if s.WorkerHost != "" {
			add(AdoptionEnvironmentType, s.AdoptionEnvironment)
		}
	case ActionEnableWorkerDelivery:
		add("worker_host", s.WorkerHost)
		for _, role := range s.WindowsRoles {
			add(WindowsRoleType, role)
		}
	case ActionInitializeBinding:
		add("certificate", s.Certificate)
		add("version", s.Version)
		add("consumer", s.Consumer)
		add("worker_host", s.WorkerHost)
		for _, id := range s.Bindings {
			add("binding", id)
		}
		if s.Initialization.valid() {
			r := s.Initialization.Ref()
			add(r.Type, r.ID)
		}
	case ActionAgentUpdate:
		add("worker_host", s.WorkerHost)
		if s.AgentRelease.valid() {
			r := s.AgentRelease.Ref()
			add(r.Type, r.ID)
		}
	case ActionPair:
		if s.Version != "" {
			add("version", s.Version)
			add("connection_profile", s.Connection)
			for _, id := range s.Certificates {
				add("certificate", id)
			}
			for _, id := range s.Bindings {
				add("binding", id)
			}
		}
		add("certificate", s.Certificate)
		add("consumer", s.Consumer)
		add("worker_host", s.WorkerHost)
		if s.PairKind != "" {
			r := PairRef(s.PairKind, s.PairParams)
			add(r.Type, r.ID)
		}
		add(KeyComputerType, s.keyComputer)
		add(firstDeliveryType, s.FirstDelivery)
	case ActionRollback, ActionRollbackCompensating:
		add("deployment", s.Deployment)
		for _, p := range s.Places {
			add("binding", p.BindingID)
		}
	case ActionConfirmUploadNotApplied:
		add("consumer", s.Consumer)
		for _, id := range s.Bindings {
			add("binding", id)
		}
		add("job", s.Job)
		if s.Job != "" {
			out = append(out, jobAttemptRef(s.Job, s.JobAttempt))
		}
	case ActionRetry:
		add("job", s.Job)
		for _, id := range s.agents {
			add(workerHostType, id)
		}
	case ActionADCSResubmit:
		add("job", s.Job)
		add("certificate", s.Certificate)
		add("ca_profile", s.CAProfile)
		add("worker_host", s.WorkerHost)
	case ActionPinChange, ActionCredentialReplace:
		add("connection_profile", s.Connection)
	case ActionDeviceReplace:
		add("connection_profile", s.Connection)
		add(DeviceType, s.Device)
		add(DeviceKeyType, s.DeviceKey)
		for _, digest := range s.DeviceCAs {
			add(DeviceCAType, digest)
		}
		for _, id := range s.Bindings {
			add("binding", id)
		}
	case ActionDNSTest:
		for _, d := range s.DNSProfiles {
			add("dns_profile", d)
		}
	case ActionCAActivate:
		add("ca_profile", s.CAProfile)
		if s.CAActivation.Fingerprint != "" {
			r := s.CAActivation.ref()
			add(r.Type, r.ID)
		}
	case ActionACMERevoke:
		add("certificate", s.Certificate)
		add("version", s.Version)
		add("ca_profile", s.CAProfile)
		add("revocation_reason", fmt.Sprint(s.RevocationReason))
	case ActionCARevoke:
		add("version", s.Version)
	case ActionCARetire:
		add("ca_profile", s.CAProfile)
	case ActionCAPolicyChange:
		add(caProfileType, s.CAProfile)
		if s.CAPolicy.valid() {
			out = append(out, s.CAPolicy.ref())
		}
	case ActionACMEActivate, ActionACMEEAB, ActionACMEEnroll:
		add("acme_profile", s.ACMEProfile)
	case ActionACMERenewGrant:
		add("acme_profile", s.ACMEProfile)
		add("acme_account", s.ACMEAccount)
	case ActionSCEPGrant, ActionSCEPEnroll:
		add("scep_profile", s.SCEPProfile)
		if s.Action == ActionSCEPGrant {
			add(SCEPSettingsType, s.SCEPSettings)
		}
		out = append(out, s.Enrollment.refs()...)
	}
	if slices.Contains(enrollmentGrants, s.Action) {
		add(EnrollmentDaysType, enrollmentDaysRef(s.EnrollmentDays))
	}
	add(portalRequestType, s.portalRequestID)
	slices.SortFunc(out, func(a, b Ref) int { return strings.Compare(a.String(), b.String()) })
	return out
}

// Approval is a stored approval.
type Approval struct {
	ID, Kind, State string
	Action          string
	Objects         []Ref
	CertificateID   string
	CAProfileID     string
	BindingIDs      []string
	Actions         []string
	Reason          string
	CreatedBy       string
	Created         time.Time
	Expires         time.Time
	Used            time.Time
	UsedBy          string
	Revoked         time.Time
	RevokedBy       string
	SupersededBy    string
	Auto            bool
	Via             string
	// CAPolicy is the version of the CA's policy that it was given under. No
	// certificate goes beyond it, whatever the CA may issue by then.
	CAPolicy string

	standing         standingRecord
	scopeChanged     bool
	otherLimits      bool // see OtherLimits; StandingForAll sets it
	ApproverDisabled bool
}

// Status is the state the API shows: expiry is applied.
func (a Approval) Status(now time.Time) string {
	if a.State == StateActive {
		if a.SupersededBy != "" {
			return StateSuperseded
		}
		if !a.liveAt(now) {
			return StateExpired
		}
		if a.scopeChanged {
			return StateScopeChanged
		}
	}
	return a.State
}

const cols = `id,kind,state,action,objects,certificate_id,ca_profile_id,binding_ids,actions,reason,created_by,created_ms,expires_ms,used_ms,used_by,revoked_ms,revoked_by,superseded_by,auto,via,ca_policy`

func scan(r interface{ Scan(...any) error }) (Approval, error) {
	var a Approval
	var objects, bindings, actions string
	var created, expires int64
	var used, revoked sql.NullInt64
	err := r.Scan(&a.ID, &a.Kind, &a.State, &a.Action, &objects, &a.CertificateID, &a.CAProfileID, &bindings, &actions, &a.Reason, &a.CreatedBy,
		&created, &expires, &used, &a.UsedBy, &revoked, &a.RevokedBy, &a.SupersededBy, &a.Auto, &a.Via, &a.CAPolicy)
	if errors.Is(err, sql.ErrNoRows) {
		return a, store.ErrNotFound
	}
	if err != nil {
		return a, err
	}
	if a.renewalStanding() && strings.HasPrefix(objects, "{") {
		if err := json.Unmarshal([]byte(objects), &a.standing); err != nil {
			return a, err
		}
	} else {
		store.DecodeJSON(objects, &a.Objects)
	}
	store.DecodeJSON(bindings, &a.BindingIDs)
	store.DecodeJSON(actions, &a.Actions)
	a.Created, a.Used, a.Revoked = store.T(created), store.FromNullMs(used), store.FromNullMs(revoked)
	if !a.canHaveNoEnd() || expires != noStandingEnd {
		a.Expires = store.T(expires)
	}
	return a, nil
}

// Service gives, spends and checks approvals.
type Service struct {
	DB              *store.DB
	Clock           clock.Clock
	Audit           *audit.Writer
	Environments    authz.Environments
	CurrentIssueJob func(context.Context, store.Querier, string) (engine.Job, error)
	// DeviceOrder checks the order of a device at an AD CS CA against its
	// profile as it is now. Without it every such order is refused.
	DeviceOrder func(context.Context, store.Querier, engine.Job) (DeviceOrder, error)
	// Preflights reads explicit preflight evidence for the first setup of a
	// binding. Without it every first setup is refused.
	Preflights PreflightSource
	// PolicyAllows says whether the CA of c would sign it now under an approval
	// that was given under this version of its policy. See allowsOrder.
	PolicyAllows func(ctx context.Context, q store.Querier, version string, c store.Certificate) (bool, error)
}

// Get returns one approval.
func (s *Service) Get(ctx context.Context, q store.Querier, id string) (Approval, error) {
	return scan(q.QueryRowContext(ctx, `SELECT `+cols+` FROM approvals WHERE id=?`, id))
}

// Recent returns at most limit approvals, the most recently stored first, in
// one statement. Each is read as Get reads it: without List's standing display.
// It only reads, and needs nothing of a Service.
func Recent(ctx context.Context, q store.Querier, limit int) ([]Approval, error) {
	rows, err := q.QueryContext(ctx, `SELECT `+cols+` FROM approvals ORDER BY rowid DESC LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	return collect(rows)
}

// List returns every approval, newest first.
func (s *Service) List(ctx context.Context) ([]Approval, error) {
	rows, err := s.DB.SQL().QueryContext(ctx, `SELECT `+cols+` FROM approvals ORDER BY created_ms DESC, id`)
	if err != nil {
		return nil, err
	}
	out, err := collect(rows)
	if err != nil {
		return nil, err
	}
	for i := range out {
		if err := s.standingDisplay(ctx, s.DB.SQL(), &out[i]); err != nil {
			return nil, err
		}
	}
	return out, nil
}

// Need is what an action requires and what covers it now.
type Need struct {
	Production bool
	// ProductionObjects name the objects that make it a production action.
	ProductionObjects []string
	// Required is "none", "standing_or_single_use" or "single_use".
	Required string
	// Covering is the approval that covers the action, if any. A retry
	// preview can also name the single-use grant already spent by that job.
	Covering *Approval
	// OtherAgentRelease is an active approval for different bytes on the same host.
	OtherAgentRelease AgentRelease
	// firsts are the first delivery approvals that cover the action together.
	firsts []Approval
	// otherLimits says that an approval names the action, but not what the CA
	// issues now.
	otherLimits bool
	// Named are the objects a single-use approval has to name.
	Named []Ref
	// Places are what a rollback restores, when the action is one.
	Places []Place
	// Message says it in words.
	Message string
}

func (n Need) Covered() bool { return n.Required == "none" || n.Covering != nil }

// environment reads the environment of one object.
func environment(ctx context.Context, q store.Querier, table, id string) (string, error) {
	var env string
	err := q.QueryRowContext(ctx, `SELECT environment FROM `+table+` WHERE id=?`, id).Scan(&env)
	if errors.Is(err, sql.ErrNoRows) {
		return "", store.ErrNotFound
	}
	return env, err
}

// ProductionObjects returns the objects of the scope that are production.
func ProductionObjects(ctx context.Context, q store.Querier, sc Scope) ([]string, error) {
	var computers keyComputers
	if certificates := sc.certificates(); len(certificates) != 0 {
		var err error
		if computers, err = readKeyComputers(ctx, q, certificates); err != nil {
			return nil, err
		}
	}
	return productionObjects(ctx, q, sc, computers, func(table, id string) (string, error) { return environment(ctx, q, table, id) })
}

func productionObjects(ctx context.Context, q store.Querier, sc Scope, computers keyComputers, environment func(table, id string) (string, error)) ([]string, error) {
	var out []string
	check := func(table, label, id string) error {
		if id == "" {
			return nil
		}
		env, err := environment(table, id)
		if errors.Is(err, store.ErrNotFound) {
			return nil
		}
		if err != nil {
			return err
		}
		if env == store.EnvProduction {
			out = append(out, label+" "+id)
		}
		return nil
	}
	if err := check("certificates", "certificate", sc.Certificate); err != nil {
		return nil, err
	}
	for _, id := range sc.Certificates {
		if err := check("certificates", "certificate", id); err != nil {
			return nil, err
		}
	}
	for _, id := range sc.certificates() {
		for _, object := range computers[id] {
			if !slices.Contains(out, object) {
				out = append(out, object)
			}
		}
	}
	if err := check("acmes_profiles", "ACME profile", sc.ACMEProfile); err != nil {
		return nil, err
	}
	if err := check("scep_profiles", "SCEP or EST profile", sc.SCEPProfile); err != nil {
		return nil, err
	}
	if sc.CAProduction && sc.CAProfile != "" {
		out = append(out, "CA profile "+sc.CAProfile)
	} else if err := check("ca_profiles", "CA profile", sc.CAProfile); err != nil {
		return nil, err
	}
	if err := check("consumers", "consumer", sc.Consumer); err != nil {
		return nil, err
	}
	if !slices.Contains(out, "connection profile "+sc.Connection) {
		if err := check("connection_profiles", "connection profile", sc.Connection); err != nil {
			return nil, err
		}
	}
	if sc.AdoptionEnvironment != "" {
		// The stored environment of a host still requesting adoption from no
		// configured environment is a placeholder, and only there does the
		// chosen environment stand in for it. A host that has an environment
		// keeps it, whatever a caller passes: a choice that differs from it is
		// refused.
		if err := adoptionOverride(ctx, q, sc); err != nil {
			return nil, err
		}
		if sc.AdoptionEnvironment == store.EnvProduction {
			out = append(out, "worker host "+sc.WorkerHost)
		}
	} else if sc.Action == ActionConfirmWorker && sc.NetworkEnvironment != "" {
		if sc.NetworkEnvironment == store.EnvProduction {
			out = append(out, "worker host "+sc.WorkerHost)
		}
	} else if !slices.Contains(out, "worker host "+sc.WorkerHost) {
		if err := check("worker_hosts", "worker host", sc.WorkerHost); err != nil {
			return nil, err
		}
	}
	for _, id := range sc.WorkerHosts {
		if err := check("worker_hosts", "worker host", id); err != nil {
			return nil, err
		}
	}
	for _, id := range sc.TrustCAs {
		if err := check("ca_profiles", "CA profile", id); err != nil {
			return nil, err
		}
	}
	if sc.Action == ActionInitializeBinding {
		// The device of the binding is involved in its first setup.
		for _, id := range sc.Bindings {
			b, err := store.GetBinding(ctx, q, id)
			if errors.Is(err, store.ErrNotFound) {
				continue
			}
			if err != nil {
				return nil, err
			}
			if b.ConnectionProfileID != sc.Connection {
				if err := check("connection_profiles", "connection profile", b.ConnectionProfileID); err != nil {
					return nil, err
				}
			}
		}
	}
	for _, c := range sc.Consumers {
		if c == sc.Consumer {
			continue
		}
		if err := check("consumers", "consumer", c); err != nil {
			return nil, err
		}
	}
	for _, d := range sc.DNSProfiles {
		if err := check("dns_profiles", "DNS profile", d); err != nil {
			return nil, err
		}
	}
	return out, nil
}

// adoptionOverride refuses an adoption environment anywhere but on a
// confirm_worker scope for a host that is still unassigned, or that the
// confirmation being admitted has just assigned to exactly that environment
// (workerchan.Confirm stores the choice before it admits, in one transaction).
func adoptionOverride(ctx context.Context, q store.Querier, sc Scope) error {
	if sc.Action != ActionConfirmWorker || sc.WorkerHost == "" {
		return invalid("an adoption environment is only chosen when a host is adopted")
	}
	switch sc.AdoptionEnvironment {
	case store.EnvLab, store.EnvStaging, store.EnvProduction:
	default:
		return invalid("an adoption environment is lab, staging or production")
	}
	var unassigned bool
	var stored string
	err := q.QueryRowContext(ctx, `SELECT environment_unassigned,environment FROM worker_hosts WHERE id=?`, sc.WorkerHost).Scan(&unassigned, &stored)
	if errors.Is(err, sql.ErrNoRows) {
		return invalid("worker host %s does not exist", sc.WorkerHost)
	}
	if err != nil {
		return err
	}
	if !unassigned && stored != sc.AdoptionEnvironment {
		return invalid("worker host %s already has an environment; only a host requesting adoption from an unassigned network takes one", sc.WorkerHost)
	}
	return nil
}

// covers says whether a standing approval allows the scope.
func (a Approval) covers(sc Scope) bool {
	if a.Kind != Standing || !slices.Contains(a.Actions, sc.Action) || !slices.Contains(StandingActions, sc.Action) || sc.ForcePair || sc.RequireSingleUse {
		return false
	}
	if sc.Certificate != a.CertificateID || a.otherLimits && sc.signs() {
		return false
	}
	// Retrying a job is allowed only for an action the approval allows too.
	if sc.Action == ActionRetry && sc.JobAction != "" && !slices.Contains(a.Actions, sc.JobAction) {
		return false
	}
	if sc.CAProfile != "" && sc.CAProfile != a.CAProfileID {
		return false
	}
	for _, b := range sc.Bindings {
		if !slices.Contains(a.BindingIDs, b) {
			return false
		}
	}
	// What a standing approval does not name cannot be part of the action: a
	// consumer or device is reached only through the bindings it lists.
	if (sc.Consumer != "" || sc.Connection != "") && len(sc.Bindings) == 0 {
		return false
	}
	return a.coversAgents(sc)
}

// names says whether a single-use approval is for exactly this action on
// exactly these objects.
func (a Approval) names(sc Scope) bool {
	if a.Kind != SingleUse || a.Action != sc.Action {
		return false
	}
	if sc.Action == ActionAgentUpdate && !sc.AgentRelease.valid() {
		return false
	}
	// A first setup is named in full or not at all, and it is retried only
	// under its own approval, never under a retry approval for its job.
	if (sc.Action == ActionInitializeBinding && !sc.initializationComplete()) ||
		(sc.Action == ActionRetry && sc.JobAction == ActionInitializeBinding) {
		return false
	}
	want := sc.Named()
	// Existing renew grants may name only the certificate and template.
	// A grant for a parked job can be used only by that job.
	if sc.Action == ActionRenew && sc.Job != "" && len(a.Objects) == len(want)+1 {
		want = append(want, Ref{Type: renewalJobType, ID: sc.Job})
	}
	if len(want) == 0 || len(want) != len(a.Objects) {
		return false
	}
	have := slices.Clone(a.Objects)
	slices.SortFunc(have, func(x, y Ref) int { return strings.Compare(x.String(), y.String()) })
	return slices.Equal(want, have)
}

func (s *Service) active(ctx context.Context, q store.Querier) ([]Approval, error) {
	rows, err := q.QueryContext(ctx, `SELECT `+cols+` FROM approvals WHERE state='active' AND superseded_by='' AND `+liveExpiry+` ORDER BY created_ms, id`, store.Ms(s.Clock.Now()))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Approval
	for rows.Next() {
		a, err := scan(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

// Need says what the scope requires and what covers it. It reads only.
func (s *Service) Need(ctx context.Context, q store.Querier, sc Scope) (Need, error) {
	sc, err := sc.withTemplatePin(ctx, q, "")
	if err != nil {
		return Need{}, err
	}
	if sc, err = sc.WithEnrollmentAgents(ctx, q, ""); err != nil {
		return Need{}, err
	}
	if sc.Action == ActionExportKey && (IsMCP(ctx) || sc.MCPPreview) {
		return Need{}, ErrExportKeyMCP
	}
	if sc.Action == ActionInitializeBinding {
		if IsMCP(ctx) || sc.MCPPreview || ctx.Value(portalGrantKey{}) != nil {
			return Need{}, ErrInitializeBindingMCP
		}
		// Read in the transaction that records the intent when Admit calls it.
		if err := s.checkInitialization(ctx, q, sc, initializationAdmit, ""); err != nil {
			return Need{}, err
		}
		sc.RequireSingleUse = true
	}
	portal, scoped := ctx.Value(portalGrantKey{}).(portalGrant)
	if scoped {
		sc.portalRequestID, sc.RequireSingleUse = portal.requestID, true
	}
	n := Need{Required: "none", Named: sc.Named(), Places: sc.Places}
	if sc.Action == ActionAgentUpdate {
		if err := checkAgentUpdatesEnabled(ctx, q, sc.WorkerHost); err != nil {
			return n, err
		}
		sc.RequireSingleUse = true
	}
	if trustAction(sc.Action) && requiresConsole(ctx, sc) {
		return Need{}, invalid("change the trusted roots of a computer in the console")
	}
	sc.RequireSingleUse = sc.RequireSingleUse || sc.Action == ActionADCSResubmit || sc.Action == ActionTrustRoot
	if sc.Action == ActionRollbackCompensating {
		n.Message = "the compensating rollback of a delivery runs on the approval the delivery ran under; it needs none of its own"
		return n, nil
	}
	prod, err := ProductionObjects(ctx, q, sc)
	if err != nil {
		return n, err
	}
	n.Production, n.ProductionObjects = len(prod) > 0, prod
	requiresMCP := sc.MCPPreview || IsMCP(ctx)
	if !n.Production && !sc.ForcePair && !sc.RequireSingleUse && !requiresMCP {
		n.Message = "this is not a production action; no approval is needed"
		return n, nil
	}
	n.Required = "single_use"
	if slices.Contains(StandingActions, sc.Action) && !sc.ForcePair && !sc.RequireSingleUse && !requiresMCP {
		n.Required = "standing_or_single_use"
	}
	why := "it involves production " + strings.Join(prod, ", ")
	if sc.ForcePair && !n.Production {
		why = "a consumer that receives the private key is paired in every environment only with an approval"
	} else if requiresMCP && !n.Production {
		why = "MCP requires an approval for this lab or staging action"
	}
	if sc.RequireSingleUse && !n.Production {
		if sc.Action == ActionAgentUpdate {
			why = "manual agent updates require approval in every environment"
		} else if sc.Action == ActionADCSResubmit {
			why = "resubmitting an ambiguous AD CS request requires approval in every environment"
		} else if sc.Action == ActionConfirmWorker {
			why = "adopting a host from a network in no configured environment requires approval in every environment"
		} else if sc.Action == ActionDeviceReplace {
			why = "the new device can receive the certificates and private keys of the recorded one, so it is named in an approval in every environment"
		} else if sc.Action == ActionTrustRoot {
			why = "a computer that trusts a root accepts every certificate of its CA, so it is named in an approval in every environment"
		} else if sc.Action == ActionInitializeBinding {
			why = "the first setup of a service binding requires its own approval in every environment"
		} else if sc.Action == ActionCAActivate {
			why = "activating a subordinate CA requires an approval in every environment"
		} else {
			why = "this action requires its own approval in every environment"
		}
	}
	list, err := s.active(ctx, q)
	if err != nil {
		return n, err
	}
	if !requiresMCP && !scoped {
		for i := range list {
			covers, err := s.coversOrder(ctx, q, list[i], sc, sc.Job, &n.otherLimits)
			if err != nil {
				return n, err
			}
			if covers {
				n.Covering = &list[i]
				break
			}
		}
	}
	if n.Covering == nil {
		for i := range list {
			if (!scoped || list[i].ID == portal.approvalID) && list[i].names(sc) {
				allows, err := s.allowsOrder(ctx, q, list[i], sc, sc.Job, &n.otherLimits)
				if err != nil {
					return n, err
				}
				if allows {
					n.Covering = &list[i]
					break
				}
			}
			if sc.Action == ActionAgentUpdate {
				if target := list[i].agentReleaseFor(sc.WorkerHost); target.valid() {
					n.OtherAgentRelease = target
				}
			}
		}
	}
	if n.Covering == nil && !requiresMCP && !scoped {
		if n.firsts, err = s.firstDeliveries(ctx, q, list, sc); err != nil {
			return n, err
		}
		if len(n.firsts) != 0 {
			n.Covering = &n.firsts[0]
		}
	}
	names := make([]string, len(n.Named))
	for i, r := range n.Named {
		names[i] = r.String()
	}
	if sc.Action == ActionRollback && len(sc.Places) > 0 {
		names = append(names, "(the rollback of delivery "+sc.Deployment+" restores "+describePlaces(sc.Places)+")")
	}
	description := "a production action"
	if !n.Production && requiresMCP {
		description = "an MCP action"
	} else if !n.Production && sc.Action == ActionAgentUpdate {
		description = "a manual agent update"
	} else if !n.Production && sc.Action == ActionConfirmWorker {
		description = "the adoption of a host from an unassigned network"
	} else if !n.Production && sc.Action == ActionTrustRoot {
		description = "a change of what computers trust"
	} else if !n.Production && sc.Action == ActionInitializeBinding {
		description = "the first setup of a service binding"
	}
	switch {
	case n.Covering == nil && n.otherLimits:
		n.Message = OtherLimits
	case n.Covering != nil && n.Covering.Kind == Standing && n.Covering.Expires.IsZero():
		n.Message = fmt.Sprintf("%s is %s (%s); standing approval %s covers it and has no end date", sc.Action, description, why, n.Covering.ID)
	case n.Covering != nil && n.Covering.Kind == Standing:
		n.Message = fmt.Sprintf("%s is %s (%s); standing approval %s covers it until %s", sc.Action, description, why, n.Covering.ID, n.Covering.Expires.UTC().Format(time.RFC3339))
	case n.Covering != nil && n.Covering.Expires.IsZero():
		n.Message = fmt.Sprintf("%s is %s (%s); approval %s covers it once", sc.Action, description, why, n.Covering.ID)
	case n.Covering != nil:
		n.Message = fmt.Sprintf("%s is %s (%s); single-use approval %s covers it once, until %s", sc.Action, description, why, n.Covering.ID, n.Covering.Expires.UTC().Format(time.RFC3339))
	case n.Required == "standing_or_single_use":
		n.Message = fmt.Sprintf("%s is %s (%s) and no approval covers it: it needs a standing approval for certificate %s allowing %q, or a single-use approval for %s on %s",
			sc.Action, description, why, sc.Certificate, sc.Action, sc.Action, strings.Join(names, ", "))
	default:
		n.Message = fmt.Sprintf("%s needs a single-use approval (%s) and none exists: it has to name the action %q on %s", sc.Action, why, sc.Action, strings.Join(names, ", "))
	}
	return n, nil
}

// describePlaces says in words what a rollback puts back, the management
// binding called out.
func describePlaces(places []Place) string {
	parts := make([]string, len(places))
	for i, p := range places {
		what := p.Kind
		if len(p.Params) > 0 {
			keys := make([]string, 0, len(p.Params))
			for k := range p.Params {
				keys = append(keys, k)
			}
			slices.Sort(keys)
			for j, k := range keys {
				keys[j] = k + "=" + p.Params[k]
			}
			what += " " + strings.Join(keys, ",")
		}
		to := p.Restores
		if to == "" {
			to = "what was selected before"
		}
		parts[i] = fmt.Sprintf("binding %s (%s) from %q back to %q", p.BindingID, what, p.Current, to)
		if p.ControlChannel {
			parts[i] += " [the management binding: it changes the connection this server manages the device through]"
		}
	}
	return strings.Join(parts, "; ")
}

// RequiredError is the refusal of an action no approval covers.
type RequiredError struct {
	Scope Scope
	Need  Need
}

func (e *RequiredError) Error() string { return e.Need.Message }
func (e *RequiredError) Unwrap() error { return ErrRequired }

// Admit runs in the transaction that records the action's intent. If approval
// is required, it finds a covering grant or applies the MCP automatic policy.
// A single-use grant is spent in the same transaction so the action can resume
// after a crash without spending another grant. usedBy names the job or object.
func (s *Service) Admit(ctx context.Context, tx *sql.Tx, sc Scope, actor, usedBy string) (string, error) {
	if sc.Action == ActionRenew {
		sc.Job = usedBy
	}
	current, err := sc.withTemplatePin(ctx, tx, usedBy)
	if err != nil {
		return "", err
	}
	// The caller uses the same pin for the issuance job and its approval.
	if templateBoundAction(sc.Action) && sc.TemplateVersionID != current.TemplateVersionID {
		return "", ErrTemplateVersionChanged
	}
	sc = current
	if portal, scoped := ctx.Value(portalGrantKey{}).(portalGrant); scoped {
		if err := portal.validate(ctx, tx, actor); err != nil {
			return "", err
		}
	}
	n, err := s.Need(ctx, tx, sc)
	if err != nil {
		return "", err
	}
	if n.Required == "none" {
		return "", nil
	}
	req := requestMCP(ctx)
	if req != nil {
		n.Covering, err = s.mcpCovering(ctx, tx, req, actor, n, sc)
		if err != nil {
			return "", err
		}
	}
	if n.Covering == nil {
		return "", &RequiredError{Scope: sc, Need: n}
	}
	if len(n.firsts) == 0 {
		return s.spend(ctx, tx, *n.Covering, n, sc, actor, usedBy, req)
	}
	for _, a := range n.firsts {
		n.Named = a.Objects
		if _, err := s.spend(ctx, tx, a, n, sc, actor, usedBy, req); err != nil {
			return "", err
		}
	}
	return n.firsts[0].ID, nil
}

// spend records that the action uses the approval, and uses up a single-use one.
func (s *Service) spend(ctx context.Context, tx *sql.Tx, a Approval, n Need, sc Scope, actor, usedBy string, req *mcpRequest) (string, error) {
	if a.Kind == SingleUse {
		if sc.Action == ActionRenew {
			n.Named = a.Objects
		}
		res, err := tx.ExecContext(ctx, `UPDATE approvals SET state='used',used_ms=?,used_by=? WHERE id=? AND state='active' AND `+liveExpiry,
			store.Ms(s.Clock.Now()), usedBy, a.ID, store.Ms(s.Clock.Now()))
		if err != nil {
			return "", err
		}
		if c, _ := res.RowsAffected(); c != 1 {
			return "", fmt.Errorf("%w: %s", ErrUnavailable, a.ID)
		}
	}
	detail := map[string]any{"kind": a.Kind, "action": sc.Action, "used_by": usedBy, "named": n.Named}
	audit.MCPDetail(ctx, detail)
	if a.Auto {
		detail["auto"] = true
	}
	if len(sc.Places) > 0 {
		// What a rollback restores, in the row that spends the approval for it.
		detail["deployment"], detail["places"] = sc.Deployment, sc.Places
	}
	if err := s.Audit.AppendTx(ctx, tx, audit.Event{Actor: actor, Action: "approval.used", ObjectType: "approval", ObjectID: a.ID, Detail: detail}); err != nil {
		return "", err
	}
	if req != nil {
		req.approval = a
	}
	return a.ID, nil
}

// Gate is the check made when a job runs, before anything outbound. A job
// admitted under a single-use approval keeps it for good: the approval was spent
// for this job. A job under a standing approval needs one that still covers it,
// the same one or a newer one that replaced it; when none does the job is parked
// with a message that says which approval is missing, and nothing is called.
func (s *Service) Gate(ctx context.Context, job engine.Job, sc Scope) error {
	id, err := s.Check(ctx, s.DB.SQL(), job, sc)
	if err != nil {
		return err
	}
	if id != "" && id != job.ApprovalID {
		_, err = s.DB.SQL().ExecContext(ctx, `UPDATE jobs SET approval_id=? WHERE id=?`, id, job.ID)
	}
	return err
}

// Check is Gate without writing. It returns the approval the job runs under:
// the one it has, or a newer standing one that replaced it; empty when the job
// is not a production action. A *engine.Parked error says which approval is
// missing.
func (s *Service) Check(ctx context.Context, q store.Querier, job engine.Job, sc Scope) (string, error) {
	return s.check(ctx, q, job, sc, false)
}

// CheckRetry is Check for a retry a person asked for: a job admitted by a
// single-use approval can be retried under it for RetryWindow after the approval
// was spent, and after that only under a new one.
func (s *Service) CheckRetry(ctx context.Context, q store.Querier, job engine.Job, sc Scope) (string, error) {
	return s.check(ctx, q, job, sc, true)
}

func (s *Service) check(ctx context.Context, q store.Querier, job engine.Job, sc Scope, byPerson bool) (string, error) {
	sc.Action = job.Params["action"]
	sc.RequireSingleUse = sc.RequireSingleUse || sc.Action == ActionADCSResubmit || sc.Action == ActionInitializeBinding || sc.Action == ActionTrustRoot
	// The compensating rollback of a delivery runs on that delivery's admission,
	// whatever has happened to the approval since: revoked, expired or worded
	// without it. Leaving a failed production change in place because an approval
	// ended would be the worse outcome, and every approval that allows a delivery
	// allows undoing it.
	if sc.Action == ActionRollbackCompensating && job.Params["covers_job"] != "" {
		return job.ApprovalID, nil
	}
	if job.SubjectType == "deployment" && (sc.Action == ActionDeliver || sc.Action == ActionImportOnly) {
		dep, err := store.GetDeployment(ctx, q, job.SubjectID)
		if err != nil {
			return "", err
		}
		sc, err = s.ManualDeliveryScope(ctx, q, sc, dep.VersionID)
		if err != nil {
			return "", err
		}
	}
	sc, err := sc.withTemplatePin(ctx, q, job.ID)
	if err != nil {
		return "", err
	}
	if sc, err = sc.WithEnrollmentAgents(ctx, q, job.ID); err != nil {
		return "", err
	}
	prod, err := ProductionObjects(ctx, q, sc)
	if err != nil {
		return "", err
	}
	otherLimits := false
	missing := func(why string) error {
		if otherLimits {
			return &engine.Parked{Reason: OtherLimits, Code: causes.ApprovalMissing, Evidence: map[string]any{"action": sc.Action, "objects": prod, "why": OtherLimits}}
		}
		if sc.Action == ActionADCSResubmit {
			return &engine.Parked{Reason: "A single-use approval is needed to resubmit the existing AD CS request.", Code: causes.ApprovalMissing}
		}
		reason := "needs approval: " + why
		if len(prod) != 0 {
			reason = fmt.Sprintf("needs approval: %s is a production action (%s) and %s", sc.Action, strings.Join(prod, ", "), why)
		}
		return &engine.Parked{Reason: reason,
			Code: causes.ApprovalMissing, Evidence: map[string]any{"action": sc.Action, "objects": prod, "why": why}}
	}
	if sc.Action == ActionInitializeBinding {
		if err := s.checkInitialization(ctx, q, sc, initializationRun, job.ID); errors.Is(err, ErrInvalid) || errors.Is(err, ErrUnavailable) {
			return "", missing("the first setup no longer matches its approval: " + err.Error())
		} else if err != nil {
			return "", err
		}
	}
	if job.Params[ReissueDeliveryParam] == ReissueAfter {
		switch sc.Action {
		case ActionForceRenew:
			valid, err := s.checkReissueIssue(ctx, q, job, sc)
			if err != nil {
				return "", err
			}
			if !valid {
				return "", missing("the certificate no longer matches the reissue approval")
			}
		case ActionDeliver:
			r, err := s.checkReissueDelivery(ctx, q, job, sc)
			if err != nil {
				return "", err
			}
			mode, _, _ := r.Approval.reissueScope()
			if job.ApprovalID == r.Approval.ID && !r.Changed && mode == ReissueAfter {
				return job.ApprovalID, nil
			}
			if r.Changed {
				// A changed scope requires separate authorization for this retry.
				a, err := s.Get(ctx, q, job.ApprovalID)
				if err != nil && !errors.Is(err, store.ErrNotFound) {
					return "", err
				}
				if a.Action == ActionRetry && a.Kind == SingleUse && a.State == StateUsed && a.UsedBy == job.ID &&
					(!byPerson || s.Clock.Now().Before(a.Used.Add(RetryWindow))) {
					return a.ID, nil
				}
				if a.Kind == Standing && a.Status(s.Clock.Now()) == StateActive {
					retryScope := sc
					retryScope.Action, retryScope.JobAction = ActionRetry, sc.Action
					covers, err := a.coversCurrent(ctx, q, retryScope)
					if err != nil {
						return "", err
					}
					if covers {
						return a.ID, nil
					}
				}
				return "", missing("the confirmed binding scope changed")
			}
		}
	}
	device := IsDeviceOrder(job)
	if len(prod) == 0 && !sc.ForcePair && !sc.RequireSingleUse && sc.Action != ActionAgentUpdate && !device {
		return "", nil
	}
	if job.Params[SCEPProfileParam] != "" {
		// No other approval stands in for the grant.
		check := s.checkSCEPOrder
		if device {
			check = func(ctx context.Context, q store.Querier, job engine.Job, sc Scope) (string, error) {
				return s.checkDeviceOrder(ctx, q, job, sc, len(prod) != 0)
			}
		}
		id, err := check(ctx, q, job, sc)
		if errors.Is(err, ErrUnavailable) {
			return "", missing("the enrollment profile is off, has no enrollment grant or no longer allows this certificate")
		}
		return id, err
	}
	root, err := separatedRoot(ctx, q, job)
	if err != nil {
		return "", err
	}
	replaced := ""
	if job.ApprovalID != "" {
		a, err := s.Get(ctx, q, job.ApprovalID)
		if err != nil && !errors.Is(err, store.ErrNotFound) {
			return "", err
		}
		if err == nil {
			switch {
			// An approval for a first setup runs that first setup and nothing
			// else, and only such an approval runs one.
			case (a.Action == ActionInitializeBinding) != (sc.Action == ActionInitializeBinding):
			case a.Action == ActionFirstDelivery && a.State == StateUsed && a.UsedBy == job.ID:
				if byPerson && !s.Clock.Now().Before(a.Used.Add(RetryWindow)) {
					break
				}
				places := strings.Split(job.Params["delivery_targets"], ",")
				if covered, err := s.spentFirstDelivery(ctx, q, job.ID, places, sc); err != nil || covered {
					return a.ID, err
				}
			case a.Kind == SingleUse && a.State == "used" && (a.UsedBy == job.ID || a.UsedBy == job.Params["covers_job"] || root.ID != "" && a.UsedBy == root.ID) &&
				(!templateBoundAction(a.Action) || a.templateVersion() == sc.TemplateVersionID) && a.coversAgents(sc) &&
				(!trustAction(sc.Action) || a.spentOnRoot(sc)) &&
				((sc.Action != ActionAgentUpdate && sc.Action != ActionADCSResubmit && sc.Action != ActionRetireImport && sc.Action != ActionInitializeBinding) ||
					(a.UsedBy == job.ID && a.names(sc))):
				if ok, err := s.allowsOrder(ctx, q, a, sc, job.ID, &otherLimits); err != nil {
					return "", err
				} else if !ok {
					break
				}
				if !byPerson || s.Clock.Now().Before(a.Used.Add(RetryWindow)) {
					return a.ID, nil
				}
				why := fmt.Sprintf("single-use approval %s was spent on %s, more than %s ago", a.ID, a.Used.UTC().Format(time.RFC3339), RetryWindow)
				return "", missing(why + "; a single-use approval to retry the job is needed")
			case a.Kind == Standing && a.State == StateActive && a.liveAt(s.Clock.Now()) && (a.SupersededBy == "" || !byPerson):
				covers, err := s.coversOrder(ctx, q, a, sc, job.ID, &otherLimits)
				if err != nil {
					return "", err
				}
				if covers && (a.SupersededBy == "" || len(sc.agents) == 0) {
					return a.ID, nil
				}
				if covers {
					// The newer approval may name agents that this one does not.
					// Until the request was sent, it decides if it covers the job.
					replaced = a.ID
				}
			}
		}
	}
	// A standing approval that was replaced by a newer one still covers the job.
	if slices.Contains(StandingActions, sc.Action) && !sc.RequireSingleUse {
		list, err := s.active(ctx, q)
		if err != nil {
			return "", err
		}
		for _, a := range list {
			covers, err := s.coversOrder(ctx, q, a, sc, job.ID, &otherLimits)
			if err != nil {
				return "", err
			}
			if covers {
				return a.ID, nil
			}
		}
	}
	if replaced != "" {
		return replaced, nil
	}
	why := "no approval covers it"
	if job.ApprovalID != "" {
		if a, err := s.Get(ctx, q, job.ApprovalID); err == nil {
			status := a.Status(s.Clock.Now())
			why = fmt.Sprintf("%s approval %s is %s", strings.ReplaceAll(a.Kind, "_", "-"), a.ID, status)
			if !a.coversAgents(sc) {
				why = fmt.Sprintf("%s approval %s names none of the Windows agents that this CA uses now", strings.ReplaceAll(a.Kind, "_", "-"), a.ID)
			} else if status == StateExpired {
				why += " since " + a.Expires.UTC().Format(time.RFC3339)
			} else if a.Kind == Standing && status == StateActive {
				why = fmt.Sprintf("standing approval %s no longer covers the scope", a.ID)
			}
		}
	}
	if slices.Contains(StandingActions, sc.Action) && !sc.RequireSingleUse {
		return "", missing(why + "; a standing approval for certificate " + sc.Certificate + " allowing " + sc.Action + " has to be given, then the job retried")
	}
	return "", missing(why + "; a single-use approval is needed")
}

// CreateInput is a new approval.
type CreateInput struct {
	Kind   string
	Reason string
	// TTL is how long it lives; zero takes the default of its kind.
	TTL time.Duration
	// End is an optional absolute end time for standing approvals.
	End time.Time
	// Single-use: the action and the objects it names.
	Action  string
	Objects []Ref
	// RenewalJobID limits a one-time renewal to an existing parked order.
	RenewalJobID string
	// Standing: the certificate, its CA profile, the bindings and the actions.
	CertificateID string
	ScopeHash     string
	// PolicyVersion is the version of the CA's policy that the person reviewed.
	PolicyVersion string
	BindingIDs    []string
	Actions       []string
	// keepAgents repeats the agents of an approval that is given again.
	keepAgents bool
	agents     []string
}

func invalid(format string, args ...any) error {
	return fmt.Errorf("%w: %s", ErrInvalid, fmt.Sprintf(format, args...))
}

var objectTables = map[string]string{
	"certificate": "certificates", "consumer": "active_consumers", "connection_profile": "connection_profiles",
	"dns_profile": "dns_profiles", "ca_profile": "ca_profiles", "binding": "bindings", "job": "jobs", "deployment": "deployments",
	"worker_host": "worker_hosts", "version": "versions", "acme_profile": "acmes_profiles", "acme_account": "acmes_accounts",
	"scep_profile":      "scep_profiles",
	TemplateVersionType: "certificate_template_versions",
	KeyComputerType:     "connection_profiles",
}

var allActions = []string{ActionIssue, ActionForceRenew, ActionReissueDeliver, ActionRenew, ActionDeliver, ActionRetry, ActionRollback, ActionRollbackCompensating,
	ActionImportExisting, ActionExportKey,
	ActionRetireImport, ActionImportOnly, ActionPair, ActionFirstDelivery, ActionPinChange, ActionCredentialReplace, ActionDeviceReplace, ActionDNSTest, ActionConfirmWorker, ActionEnableWorkerDelivery,
	ActionAgentUpdate, ActionCAActivate, ActionCAPolicyChange, ActionCARevoke, ActionCARetire, ActionACMERevoke, ActionADCSResubmit, ActionConfirmUploadNotApplied,
	ActionACMEActivate, ActionACMEEAB, ActionACMERenewGrant, ActionTemplateAssign, ActionCATemplateLogon, ActionCertificateDelete, ActionExpiredKeyErase, ActionSCEPGrant,
	ActionTrustRoot, ActionUntrustRoot}

func ADCSResubmitScope(job, certificate, ca, host string) Scope {
	return Scope{Action: ActionADCSResubmit, Job: job, Certificate: certificate, CAProfile: ca, WorkerHost: host, RequireSingleUse: true}
}

// Create stores a new approval. The caller authorizes the approver and
// selects the confirmation method allowed for this action.
func (s *Service) Create(ctx context.Context, actor string, in CreateInput) (Approval, error) {
	var a Approval
	err := s.DB.Tx(ctx, func(tx *sql.Tx) error {
		var err error
		a, err = s.create(ctx, tx, actor, in, asReviewed(in.PolicyVersion))
		return err
	})
	return a, err
}

// create is Create within the caller's transaction.
func (s *Service) create(ctx context.Context, tx *sql.Tx, actor string, in CreateInput, under givenUnder) (Approval, error) {
	if err := CheckConfirmation(ctx, tx); err != nil {
		return Approval{}, err
	}
	// The session was checked before; this is checked with the write, so
	// that nothing is approved in the name of an account disabled meanwhile.
	a, err := s.draft(ctx, tx, actor, in)
	if err != nil {
		return a, err
	}
	if a.Kind == Standing {
		res, err := tx.ExecContext(ctx, `UPDATE approvals SET superseded_by=? WHERE kind='standing' AND certificate_id=?
			AND state='active' AND superseded_by='' AND `+liveExpiry, a.ID, a.CertificateID, store.Ms(a.Created))
		if err != nil {
			return a, err
		}
		if n, _ := res.RowsAffected(); n > 0 {
			if err := s.Audit.AppendTx(ctx, tx, audit.Event{Actor: actor, Action: "approval.superseded", ObjectType: "certificate", ObjectID: a.CertificateID,
				Detail: map[string]any{"replacement": a.ID, "count": n}}); err != nil {
				return a, err
			}
		}
	}
	return a, s.insert(ctx, tx, a, under)
}

// insert records a validated grant within the caller's transaction.
func (s *Service) insert(ctx context.Context, tx *sql.Tx, a Approval, under givenUnder) error {
	how := map[string]any{}
	ConfirmationDetail(ctx, how)
	return s.insertConfirmed(ctx, tx, a, under, how)
}

// insertConfirmed is insert for a grant whose confirmation is not the one of
// this request. how is what the audit log says about it.
func (s *Service) insertConfirmed(ctx context.Context, tx *sql.Tx, a Approval, under givenUnder, how map[string]any) error {
	var err error
	if a.CAPolicy, err = under(ctx, tx, a); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO approvals(`+cols+`) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,NULL,'',NULL,'','',?,?,?)`,
		a.ID, a.Kind, a.State, a.Action, a.encodedObjects(), a.CertificateID, a.CAProfileID, store.JSONString(a.BindingIDs), store.JSONString(a.Actions),
		a.Reason, a.CreatedBy, store.Ms(a.Created), a.expiryMS(), a.Auto, a.Via, a.CAPolicy); err != nil {
		return err
	}
	if err := s.checkApprovers(ctx, tx); err != nil {
		return err
	}
	detail := map[string]any{"kind": a.Kind, "action": a.Action, "objects": a.Objects, "certificate": a.CertificateID, "bindings": a.BindingIDs,
		"actions": a.Actions, "expires_ms": a.auditExpiry(), "reason": a.Reason}
	maps.Copy(detail, how)
	if a.Auto {
		detail["auto"] = true
		audit.MCPDetail(ctx, detail)
	}
	return s.Audit.AppendTx(ctx, tx, audit.Event{Actor: a.CreatedBy, Action: "approval.created", ObjectType: "approval", ObjectID: a.ID, Detail: detail})
}

// CheckCreate says whether Create would refuse this approval, and changes
// nothing: a person is not asked to confirm an approval that cannot be given.
func (s *Service) CheckCreate(ctx context.Context, q store.Querier, actor string, in CreateInput) error {
	_, err := s.draft(ctx, q, actor, in)
	return err
}

// draft is the approval Create would store, or why it would refuse.
func (s *Service) draft(ctx context.Context, q store.Querier, actor string, in CreateInput) (Approval, error) {
	now := s.Clock.Now()
	a := Approval{ID: store.NewID("apv"), Kind: in.Kind, State: "active", Reason: strings.TrimSpace(in.Reason), CreatedBy: actor, Created: now}
	if in.RenewalJobID != "" && (in.Kind != SingleUse || in.Action != ActionRenew || IsMCP(ctx)) {
		return a, invalid("renewalJobId requires a single-use scheduled renewal approval from the console")
	}
	if IsMCP(ctx) && (in.Action == ActionACMEEAB || in.Action == ActionACMEActivate) {
		return a, invalid("approve enrollment credentials and profile activation from a console session")
	}
	if IsMCP(ctx) && in.Action == ActionSCEPGrant {
		return a, invalid("approve a SCEP or EST enrollment grant from a console session")
	}
	if len(a.Reason) > 500 {
		return a, invalid("the reason is at most 500 characters")
	}
	err := func() error {
		var disabled int
		if err := q.QueryRowContext(ctx, `SELECT disabled FROM users WHERE id=?`, actor).Scan(&disabled); err != nil && !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		if disabled != 0 {
			return invalid("this account is disabled")
		}
		if in.Action == ActionExportKey {
			if IsMCP(ctx) {
				return ErrExportKeyMCP
			}
			if in.Kind != SingleUse {
				return invalid("key export requires a single-use approval")
			}
		}
		switch in.Kind {
		case SingleUse:
			a.Expires = now.Add(durationOr(in.TTL, DefaultSingleUseTTL))
			if in.TTL > MaxSingleUseTTL {
				return invalid("a single-use approval lives at most %s", MaxSingleUseTTL)
			}
			if !slices.Contains(allActions, in.Action) {
				return invalid("action must be one of %s", strings.Join(allActions, ", "))
			}
			if in.Action == ActionACMERevoke {
				if IsMCP(ctx) || len(in.Objects) != 4 {
					return invalid("approve the ACME revocation in the console with the exact certificate, version, CA and reason")
				}
				for _, kind := range []string{"certificate", "version", "ca_profile", "revocation_reason"} {
					if !slices.ContainsFunc(in.Objects, func(ref Ref) bool { return ref.Type == kind }) {
						return invalid("missing ACME revocation object %s", kind)
					}
				}
			}
			if in.Action == ActionCertificateDelete && (IsMCP(ctx) || len(in.Objects) != 1 || in.Objects[0].Type != "certificate") {
				return invalid("approve the permanent deletion of one certificate in the console")
			}
			if in.Action == ActionExpiredKeyErase && IsMCP(ctx) {
				return invalid("approve the erasure of expired private keys in the console")
			}
			if in.Action == ActionReissueDeliver {
				return s.draftReissue(ctx, q, &a, in.Objects)
			}
			limit := 20
			if in.Action == ActionDeviceReplace {
				if err := checkDeviceObjects(ctx, in.Objects); err != nil {
					return err
				}
				limit = 503 + MaxDeviceCAs
			}
			if in.Action == ActionTemplateAssign {
				limit = 102
			}
			if trustAction(in.Action) {
				if err := checkTrustObjects(ctx, in.Objects); err != nil {
					return err
				}
				limit = 1 + MaxTrustHosts + maxTrustCAs
			}
			if len(in.Objects) == 0 || len(in.Objects) > limit {
				return invalid("name the objects the action is for")
			}
			a.Action = in.Action
			for _, o := range in.Objects {
				if o.Type == "revocation_reason" && in.Action == ActionACMERevoke {
					if !slices.Contains([]string{"0", "1", "3", "4", "5"}, o.ID) {
						return invalid("invalid ACME revocation reason")
					}
					a.Objects = append(a.Objects, o)
					continue
				}
				if in.Action == ActionDeviceReplace && slices.Contains([]string{DeviceType, DeviceKeyType, DeviceCAType}, o.Type) {
					a.Objects = append(a.Objects, o)
					continue
				}
				// The CA that a root was recorded for can be deleted. A removal names it all the same.
				if trustAction(in.Action) && (o.Type == TrustRootType || o.Type == caProfileType && in.Action == ActionUntrustRoot) {
					a.Objects = append(a.Objects, o)
					continue
				}
				if o.Type == jobAttemptType {
					jobID, _, ok := strings.Cut(o.ID, ":")
					if !ok || in.Action != ActionConfirmUploadNotApplied || !slices.Contains(in.Objects, Ref{Type: "job", ID: jobID}) {
						return invalid("include the job and exact attempt from the upload confirmation preview")
					}
					job, err := engine.JobIn(ctx, q, jobID)
					if err != nil {
						return err
					}
					if o != jobAttemptRef(job.ID, job.Attempt) {
						return fmt.Errorf("%w: the upload attempt changed. Check the upload again", ErrUnavailable)
					}
					a.Objects = append(a.Objects, o)
					continue
				}
				if o.Type == AdoptionEnvironmentType {
					if in.Action != ActionConfirmWorker || (o.ID != store.EnvLab && o.ID != store.EnvStaging && o.ID != store.EnvProduction) {
						return invalid("an adoption environment is lab, staging or production, and only for confirm_worker")
					}
					a.Objects = append(a.Objects, o)
					continue
				}
				if o.Type == WindowsRoleType {
					if in.Action != ActionEnableWorkerDelivery || !windowsRoleName.MatchString(o.ID) {
						return invalid("a Windows service role comes from the preview of a role change, and only for enable_worker_delivery")
					}
					a.Objects = append(a.Objects, o)
					continue
				}
				if o.Type == AgentReleaseType {
					if in.Action != ActionAgentUpdate || !parseAgentRelease(o.ID).valid() {
						return invalid("an agent update approval needs the version and SHA-256 from its preview")
					}
					a.Objects = append(a.Objects, o)
					continue
				}
				if o.Type == SCEPSettingsType {
					if in.Action != ActionSCEPGrant || !validSCEPSettings(o.ID) {
						return invalid("the settings of the profile are written as in the preview of the enrollment grant")
					}
					a.Objects = append(a.Objects, o)
					continue
				}
				if o.Type == EnrollmentDaysType {
					if !slices.Contains(enrollmentGrants, in.Action) || !validEnrollmentDays(o.ID) {
						return invalid("the length of an enrollment grant is written as in its preview")
					}
					a.Objects = append(a.Objects, o)
					continue
				}
				if o.Type == ADCSTemplateType {
					if in.Action != ActionSCEPGrant || !validADCSTemplate(o.ID) {
						return invalid("the AD CS template is written as in the preview of the enrollment grant")
					}
					a.Objects = append(a.Objects, o)
					continue
				}
				if o.Type == CACertificateType {
					var target CAActivation
					if in.Action != ActionCAActivate || len(o.ID) > 5000 ||
						json.Unmarshal([]byte(o.ID), &target) != nil || !target.valid() {
						return invalid("a CA activation approval needs the certificate details returned by its preview")
					}
					a.Objects = append(a.Objects, target.ref())
					continue
				}
				if o.Type == CAPolicyType {
					ref, err := policyChangeRef(ctx, in.Action, o)
					if err != nil {
						return err
					}
					a.Objects = append(a.Objects, ref)
					continue
				}
				if o.Type == PlaceType {
					kind, params, ok := strings.Cut(o.ID, " ")
					var parsed map[string]string
					if !ok || kind == "" || json.Unmarshal([]byte(params), &parsed) != nil {
						return invalid("a binding_place is written as the binding kind, a space and its parameters as JSON, for example %q", `admin-server-cert {}`)
					}
					a.Objects = append(a.Objects, PairRef(kind, parsed))
					continue
				}
				if o.Type == firstDeliveryType {
					if in.Action != ActionPair && in.Action != ActionFirstDelivery || !handoffHash.MatchString(o.ID) {
						return invalid("the first delivery is written as in its preview")
					}
					a.Objects = append(a.Objects, o)
					continue
				}
				table := objectTables[o.Type]
				if table == "" {
					return invalid("unknown object type %q", o.Type)
				}
				var n int
				if err := q.QueryRowContext(ctx, `SELECT COUNT(*) FROM `+table+` WHERE id=?`, o.ID).Scan(&n); err != nil {
					return err
				}
				if n == 0 {
					return invalid("%s %s does not exist", o.Type, o.ID)
				}
				// What is left of a deleted certificate is history. Nothing can
				// be approved for it.
				if o.Type == "certificate" {
					if cert, err := store.GetCertificate(ctx, q, o.ID); err != nil {
						return err
					} else if cert.Deleted {
						return invalid("certificate %s was deleted permanently", o.ID)
					}
				}
				a.Objects = append(a.Objects, o)
			}
			if in.Action == ActionFirstDelivery {
				a.Expires = time.Time{}
				return draftFirstDelivery(ctx, q, &a)
			}
			if in.RenewalJobID != "" {
				return s.bindRenewal(ctx, q, &a, in.RenewalJobID)
			}
			if in.Action == ActionExportKey {
				if err := checkExportObjects(ctx, q, a.Objects); err != nil {
					return err
				}
			}
			if in.Action == ActionCAActivate && (len(a.Objects) != 2 ||
				!slices.ContainsFunc(a.Objects, func(r Ref) bool { return r.Type == CACertificateType }) ||
				!slices.ContainsFunc(a.Objects, func(r Ref) bool { return r.Type == "ca_profile" })) {
				return invalid("a CA activation approval must name the profile and the certificate from its preview")
			}
			if in.Action == ActionCAPolicyChange && !namesPolicyChange(a.Objects) {
				return invalid("name the CA and the exact change from its review")
			}
			if in.Action == ActionCARetire && (len(a.Objects) != 1 || a.Objects[0].Type != "ca_profile" || IsMCP(ctx)) {
				return invalid("name the one CA to retire in a console approval")
			}
			if (in.Action == ActionACMEActivate || in.Action == ActionACMEEAB) &&
				!namesOneACMEProfile(a.Objects) {
				return invalid("this ACME approval must name one enrollment profile")
			}
			if in.Action == ActionSCEPGrant && !namesSCEPProfile(a.Objects) {
				return invalid("this approval must name one SCEP or EST profile with its settings and, for AD CS, the template and the agent from its preview")
			}
			if in.Action == ActionACMERenewGrant {
				var profile, account string
				objects := withoutEnrollmentDays(a.Objects)
				for _, obj := range objects {
					switch obj.Type {
					case "acme_profile":
						profile = obj.ID
					case "acme_account":
						account = obj.ID
					}
				}
				if len(objects) != 2 || profile == "" || account == "" || IsMCP(ctx) {
					return invalid("name the enrollment profile and account in a console approval")
				}
				var belongs bool
				if err := q.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM acmes_accounts WHERE id=? AND profile_id=?)", account, profile).Scan(&belongs); err != nil {
					return err
				}
				if !belongs {
					return invalid("the account belongs to another enrollment profile")
				}
			}
			if in.Action == ActionAgentUpdate && (len(a.Objects) != 2 ||
				!slices.ContainsFunc(a.Objects, func(r Ref) bool { return r.Type == AgentReleaseType }) ||
				!slices.ContainsFunc(a.Objects, func(r Ref) bool { return r.Type == "worker_host" })) {
				return invalid("an agent update approval must name one host and the exact version and SHA-256 from its preview")
			}
			if in.Action == ActionAgentUpdate {
				for _, object := range a.Objects {
					if object.Type == "worker_host" {
						if err := checkAgentUpdatesEnabled(ctx, q, object.ID); err != nil {
							return err
						}
					}
				}
			}
		case Standing:
			if in.Action == ActionAgentUpdate {
				return invalid("agent updates require a single-use approval naming the host, version, and SHA-256")
			}
			if !in.End.IsZero() {
				a.Expires = store.T(store.Ms(in.End))
			} else if in.TTL > 0 {
				a.Expires = store.T(store.Ms(now.Add(in.TTL)))
			}
			if !a.Expires.IsZero() && (!a.Expires.After(now) || store.Ms(a.Expires) == noStandingEnd || a.Expires.Year() > 9999) {
				return invalid("the standing approval end date must be in the future")
			}
			cert, err := store.GetCertificate(ctx, q, in.CertificateID)
			if err != nil || cert.Deleted {
				return invalid("unknown certificate")
			}
			a.standing.Scope, err = standingScope(ctx, q, cert)
			if err != nil {
				return err
			}
			// Without a new proof the person must have seen what is replaced.
			confirmed, _ := ctx.Value(confirmationKey{}).(confirmation)
			if in.ScopeHash != "" || confirmed.proof.Reused {
				hash, _, err := replacementHash(ctx, q, cert, a.standing.Scope, now)
				if err != nil {
					return err
				}
				if in.ScopeHash != hash {
					return fmt.Errorf("%w: the standing approval scope changed. Review it again", ErrUnavailable)
				}
			}
			if len(in.Actions) == 0 {
				return invalid("name the actions it allows: %s", strings.Join(StandingActions, ", "))
			}
			var allowed []string
			for _, act := range in.Actions {
				switch {
				case act == ActionRollbackCompensating:
					// Accepted and ignored: undoing a delivery needs no entry of its own.
				case !slices.Contains(StandingActions, act):
					return invalid("a standing approval cannot allow %q; only %s", act, strings.Join(StandingActions, ", "))
				default:
					allowed = append(allowed, act)
				}
			}
			if len(allowed) == 0 {
				return invalid("name the actions it allows: %s", strings.Join(StandingActions, ", "))
			}
			in.Actions = allowed
			if slices.Contains(allowed, ActionDeliver) && len(in.BindingIDs) == 0 && !in.keepAgents {
				return invalid("choose at least one destination, or leave delivery out: without a destination nothing would be delivered")
			}
			for _, b := range in.BindingIDs {
				var cert2 string
				if err := q.QueryRowContext(ctx, `SELECT certificate_id FROM bindings WHERE id=?`, b).Scan(&cert2); err != nil {
					return invalid("unknown binding %s", b)
				}
				if cert2 != cert.ID {
					return invalid("binding %s belongs to another certificate", b)
				}
			}
			if in.keepAgents {
				a.standing.Agents = in.agents
			} else if err := a.NameAgents(ctx, q, cert.CAProfileID); err != nil {
				return err
			}
			a.CertificateID, a.CAProfileID, a.BindingIDs = cert.ID, cert.CAProfileID, slices.Clone(in.BindingIDs)
			a.Actions = slices.Clone(in.Actions)
			slices.Sort(a.Actions)
			return nil
		default:
			return invalid("kind must be standing or single_use")
		}
		return nil
	}()
	return a, err
}

func durationOr(d, def time.Duration) time.Duration {
	if d <= 0 {
		return def
	}
	return d
}

// Revoke ends an approval that has not been spent. A spent or already revoked
// one is left as it is.
func (s *Service) Revoke(ctx context.Context, actor, id string) error {
	return s.DB.Tx(ctx, func(tx *sql.Tx) error {
		return s.revoke(ctx, tx, actor, id, false)
	})
}

func (s *Service) revoke(ctx context.Context, tx *sql.Tx, actor, id string, enrollment bool) error {
	a, err := s.Get(ctx, tx, id)
	if err != nil {
		return err
	}
	granted := a.Kind == Standing && (a.Action == ActionACMEEnroll || a.Action == ActionSCEPEnroll)
	if enrollment && granted && a.State == StateRevoked {
		return nil
	}
	if enrollment && !granted {
		return invalid("this approval is not an enrollment grant")
	}
	if a.State != StateActive {
		return fmt.Errorf("%w: it is already %s", ErrInvalid, a.Status(s.Clock.Now()))
	}
	if _, err := tx.ExecContext(ctx, `UPDATE approvals SET state='revoked',revoked_ms=?,revoked_by=? WHERE id=?`, store.Ms(s.Clock.Now()), actor, id); err != nil {
		return err
	}
	if err := s.checkApprovers(ctx, tx); err != nil {
		return err
	}
	detail := map[string]any{"kind": a.Kind, "action": a.Action}
	if a.SupersededBy != "" {
		detail["replacement"] = a.SupersededBy
	}
	return s.Audit.AppendTx(ctx, tx, audit.Event{Actor: actor, Action: "approval.revoked", ObjectType: "approval", ObjectID: id, Detail: detail})
}

// Sweep writes the audit row of every approval that expired without being used.
// It runs with every pass of the scheduler and takes the write lock only when
// there is something to write, which it then finds out anew.
func (s *Service) Sweep(ctx context.Context) error {
	var idle bool
	if err := s.DB.Read(ctx, func(tx *sql.Tx) error {
		expired, err := s.expiredUnnoted(ctx, tx)
		if err != nil {
			return err
		}
		missing, over, err := s.approverAlerts(ctx, tx)
		idle = len(expired)+len(missing)+len(over) == 0
		return err
	}); err != nil || idle {
		return err
	}
	return s.DB.Tx(ctx, func(tx *sql.Tx) error {
		expired, err := s.expiredUnnoted(ctx, tx)
		if err != nil {
			return err
		}
		for _, a := range expired {
			if _, err := tx.ExecContext(ctx, `UPDATE approvals SET expiry_noted=1 WHERE id=?`, a.ID); err != nil {
				return err
			}
			if err := s.Audit.AppendTx(ctx, tx, audit.Event{Actor: "system", Action: "approval.expired", ObjectType: "approval", ObjectID: a.ID,
				Detail: map[string]any{"kind": a.Kind, "action": a.Action, "expired_ms": store.Ms(a.Expires)}}); err != nil {
				return err
			}
		}
		return s.checkApprovers(ctx, tx)
	})
}

func (s *Service) expiredUnnoted(ctx context.Context, tx *sql.Tx) ([]Approval, error) {
	rows, err := tx.QueryContext(ctx, `SELECT `+cols+` FROM approvals WHERE state='active' AND expires_ms<=? AND expires_ms<>0 AND expiry_noted=0`, store.Ms(s.Clock.Now()))
	if err != nil {
		return nil, err
	}
	return collect(rows)
}

// Refused records the refusal of an action for want of an approval. Refusals
// can be caused by anyone with a session, so they are recorded in aggregate.
func (s *Service) Refused(ctx context.Context, actor string, e *RequiredError) error {
	scope := e.Scope
	source := scope.Action + ":" + scope.Certificate + scope.Consumer + scope.Connection
	detail := audit.MCPDetail(ctx, map[string]any{"source": source, "action": scope.Action, "required": e.Need.Required})
	if id, ok := detail["token_id"].(string); ok {
		detail["source"] = source + ":" + scope.Job + ":" + id
	}
	return s.Audit.Aggregate(ctx, audit.Event{Actor: actor, Action: "approval.refused", Outcome: audit.OutcomeDenied, Detail: detail})
}
