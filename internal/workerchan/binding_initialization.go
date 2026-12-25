package workerchan

import (
	"context"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/approval"
	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/engine"
	"github.com/Rismondo-NET/VERNIMP/internal/remote"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/updates"
)

// The first setup of one service binding on a host, for LDAPS only so far.
//
// preflight_binding is read-only. It reports what the agent observed of the
// binding: the local port 636 handshake, the NTDS service store, the machine
// store certificates Windows could select on its own, the certificate served
// and, if named, the target leaf. It never concludes anything the agent could
// not see: a timeout, a refused connection or any other failure of the
// handshake is "unknown", and a handshake the server closed without
// presenting a certificate is only one fact among the others. Assess derives
// the state from those facts. The agent checks the first-setup conditions
// again against fresh facts before it writes.
//
// initialize_binding is a write that no other operation can become. It names
// its choice explicitly (Operation.Initialize):
//   - adopt_served: the NTDS store is empty and the domain controller serves a
//     certificate it selected from LocalMachine\My on its own. The agent pins
//     exactly that certificate (fingerprint == previous == the served leaf)
//     into the NTDS store, so that a later import cannot change what is served.
//     No new key and no PFX are involved. The served leaf is also the target:
//     moving to another certificate afterwards is an ordinary rotation.
//   - first_activation: the NTDS store is empty, the handshake was closed
//     without a certificate and no certificate Windows could select is in the
//     machine store except the target. The agent pins the target (previous ==
//     ""), a leaf it imported itself (managed), with a usable key.
//
// Older agents do not know either kind; Assert-WorkerLease refuses them before
// anything runs. The server offers them only to an agent whose payload is
// bindingInitializationPayload or newer (Host.SupportsBindingInitialization),
// and only with BindingInitializationFeature on that poll's response; the agent
// refuses both kinds without it.

// BindingInitializationFeature is added to Vernimp-Worker-Features only on the
// poll response that leases a preflight_binding or initialize_binding.
const BindingInitializationFeature = "binding-initialization"

// Only an explicit preflight may report bounded display names for the served
// leaf. Older agents omit them. They are never inputs to an assessment.
const LDAPSNamesFeature = "ldaps-served-names"

// LDAPSSelectServedFeature negotiates use of the LDAPS role for a current
// certificate on this lease. Older servers require the legacy result shape.
const LDAPSSelectServedFeature = "ldaps-select-served"

type LDAPSNames struct {
	WindowsThumbprint string   `json:"windows_thumbprint,omitempty"`
	FriendlyName      string   `json:"friendly_name,omitempty"`
	CommonName        string   `json:"common_name,omitempty"`
	Issuer            string   `json:"issuer,omitempty"`
	DNSNames          []string `json:"dns_names,omitempty"`
	MoreDNSNames      bool     `json:"more_dns_names,omitempty"`
}

func (n LDAPSNames) valid() bool {
	if n.WindowsThumbprint != "" {
		if len(n.WindowsThumbprint) != 40 {
			return false
		}
		if _, err := hex.DecodeString(n.WindowsThumbprint); err != nil {
			return false
		}
	}
	d := CertificateDetails{Name: n.CommonName, Issuer: n.Issuer, DNSNames: n.DNSNames, MoreDNSNames: n.MoreDNSNames}
	return validDisplayName(n.FriendlyName) && d.valid()
}

// bindingInitializationPayload is the first Windows payload with both kinds.
const bindingInitializationPayload = "1.1.31"

// The two explicit choices on the wire. A pin_current preparation sends only
// adopt_served for the current fingerprint. Never expose a third worker mode.
const (
	InitializeAdoptServed     = approval.InitializeAdoptServed
	InitializeFirstActivation = approval.InitializeFirstActivation
)

func validInitialization(mode, pinned, previous string) bool {
	switch mode {
	case InitializeAdoptServed:
		return previous == pinned
	case InitializeFirstActivation:
		return previous == ""
	}
	return false
}

// initializationKind reports whether an operation kind belongs to the first
// setup of a binding.
func initializationKind(kind string) bool {
	return kind == PreflightBinding || kind == InitializeBinding
}

// SupportsBindingInitialization reports whether the last authenticated poll
// came from a Windows agent whose payload runs preflight_binding and
// initialize_binding. A version that cannot be read is not supported.
func (h Host) SupportsBindingInitialization() bool {
	if h.Linux != nil {
		return false
	}
	version := h.WindowsPayloadVersion
	if version == "" && !h.AgentUpdateSupported {
		version, _, _ = strings.Cut(h.AgentVersion, "+")
	}
	return updates.ValidVersion(version) && (version == bindingInitializationPayload || updates.Newer(version, bindingInitializationPayload))
}

// Preflight report. Every field is an observation of the agent; none of them
// says that anything is verified.

// Probe outcomes of the local port 636 handshake.
const (
	ProbeCertificate = "certificate"
	// ProbeClosedWithoutCertificate: the connection was made and the server
	// ended the handshake before it presented a certificate. On its own it does
	// not prove that no certificate is configured.
	ProbeClosedWithoutCertificate = "closed_without_certificate"
	// ProbeUnknown: a timeout, a refused connection or any other failure.
	ProbeUnknown = "unknown"
)

// Store states. "absent": the store does not exist, which Windows reports as
// such; "unavailable": it could not be read, so nothing is known about it.
const (
	StoreRead        = "read"
	StoreAbsent      = "absent"
	StoreUnavailable = "unavailable"
)

// Key usages of a leaf: the server authentication EKU, no EKU extension at
// all (any purpose) or only other usages.
const (
	UsageServerAuth = "server_auth"
	UsageAny        = "any"
	UsageOther      = "other"
)

// Phases of an unfinished initialization on the host.
const (
	PendingIntent     = "intent"     // recorded, the NTDS store not yet changed
	PendingWritten    = "written"    // the entry is in NTDS, the service not yet shown to serve it
	PendingRecovering = "recovering" // removing the agent's own entry again
)

const (
	MaxPreflightNTDSEntries = 8
	MaxPreflightCandidates  = 16
	maxPreflightCount       = 4096
)

type PreflightResult struct {
	Probe   LDAPSProbe        `json:"probe"`
	NTDS    NTDSStoreFacts    `json:"ntds"`
	Machine MachineStoreFacts `json:"machine"`
	// Served: the served leaf as found in LocalMachine\My. Present exactly
	// when the probe saw a certificate and the machine store was read: a store
	// that could not be read says nothing about what is in it.
	Served      *LeafFacts  `json:"served,omitempty"`
	ServedNames *LDAPSNames `json:"served_names,omitempty"`
	// Target: the leaf the operation named. Present exactly when it named one
	// and the machine store was read.
	Target *LeafFacts `json:"target,omitempty"`
	// Pending: an initialization the agent recorded and has not finished.
	Pending *PendingInitialization `json:"pending,omitempty"`
	// Consent: the host administrator's local consent to initialization is in
	// place and current. The agent checks it again before it writes.
	Consent bool `json:"consent"`
	// CanSelectServed reports the host's LDAPS delivery permission for an
	// existing leaf. Absent on older agents. Never authorizes an activation.
	CanSelectServed *bool `json:"can_select_served,omitempty"`
}

// SetupAllowed applies only after assessment of the exact operation. It
// grants no authority to import a key or select a different certificate.
func (p PreflightResult) SetupAllowed(state string) bool {
	switch state {
	case PreflightPinCurrent, PreflightAdoptServed:
		if p.CanSelectServed != nil {
			return *p.CanSelectServed && p.Probe.Outcome == ProbeCertificate
		}
		return p.Consent
	case PreflightFirstActivation:
		return p.Consent
	}
	return false
}

type LDAPSProbe struct {
	Outcome     string `json:"outcome"`
	Fingerprint string `json:"fingerprint,omitempty"`
}

type NTDSStoreFacts struct {
	State   string      `json:"state"`
	Count   int         `json:"count"`
	Entries []NTDSEntry `json:"entries,omitempty"`
}

type NTDSEntry struct {
	Fingerprint string `json:"fingerprint"`
	HasKey      bool   `json:"has_key"`
}

// MachineStoreFacts lists the certificates in LocalMachine\My that Windows
// could select for LDAPS on its own: a private key, the domain controller's
// DNS name, server authentication or no EKU, and valid now.
type MachineStoreFacts struct {
	State      string      `json:"state"`
	Count      int         `json:"count"`
	Candidates []LeafFacts `json:"candidates,omitempty"`
}

type LeafFacts struct {
	Fingerprint string `json:"fingerprint"`
	Present     bool   `json:"present"`
	HasKey      bool   `json:"has_key"`
	// KeyUsable: the private key signed a challenge that the public key
	// verified, just now.
	KeyUsable bool `json:"key_usable"`
	// NamesDC: a DNS name of the leaf is the domain controller's, by the
	// strict rule the agent also applies before it pins a leaf.
	NamesDC bool `json:"names_dc"`
	// CNNamesDC: only the subject common name is the controller's name (the
	// DNS names say otherwise, or there are none). Windows can still select
	// such a leaf for LDAPS on its own, so it counts as a candidate; it is
	// never pinned. The agent sends it only where NamesDC is false.
	CNNamesDC bool   `json:"cn_names_dc,omitempty"`
	ValidNow  bool   `json:"valid_now"`
	Usage     string `json:"usage"`
	// Managed: this agent imported the leaf with a key it created.
	Managed bool `json:"managed"`
}

type PendingInitialization struct {
	Mode        string `json:"mode"`
	Fingerprint string `json:"fingerprint"`
	Phase       string `json:"phase"`
}

func (l *LeafFacts) valid() bool {
	if l == nil || !fingerprint(l.Fingerprint) || (l.KeyUsable && !l.HasKey) || (l.Managed && !l.HasKey) || (l.CNNamesDC && l.NamesDC) {
		return false
	}
	if !l.Present {
		return !l.HasKey && !l.NamesDC && !l.CNNamesDC && !l.ValidNow && !l.Managed && l.Usage == ""
	}
	switch l.Usage {
	case UsageServerAuth, UsageAny, UsageOther:
		return true
	}
	return false
}

// candidate: what Windows could select for LDAPS on its own, named by a DNS
// name or only by the subject common name.
func (l LeafFacts) candidate() bool {
	return l.Present && l.HasKey && (l.NamesDC || l.CNNamesDC) && l.ValidNow && (l.Usage == UsageServerAuth || l.Usage == UsageAny)
}

// pinnable: what the agent pins into the NTDS store. The usage must be
// explicit, as for an ordinary LDAPS rotation, and the name strict: a leaf
// named only by its common name is never pinned.
func (l LeafFacts) pinnable() bool {
	return l.Present && l.HasKey && l.KeyUsable && l.NamesDC && l.ValidNow && l.Usage == UsageServerAuth
}

func (p *PreflightResult) valid(o Operation) bool {
	if p.CanSelectServed != nil && p.Probe.Outcome != ProbeCertificate {
		return false
	}
	if n := p.ServedNames; n != nil && (o.Kind != PreflightBinding || p.Served == nil || !p.Served.Present || !n.valid()) {
		return false
	}
	machineRead := p.Machine.State == StoreRead
	switch p.Probe.Outcome {
	case ProbeCertificate:
		if !fingerprint(p.Probe.Fingerprint) || machineRead != (p.Served != nil) ||
			(p.Served != nil && (!p.Served.valid() || p.Served.Fingerprint != p.Probe.Fingerprint)) {
			return false
		}
	case ProbeClosedWithoutCertificate, ProbeUnknown:
		if p.Probe.Fingerprint != "" || p.Served != nil {
			return false
		}
	default:
		return false
	}
	if (o.Fingerprint != "" && machineRead) != (p.Target != nil) || (p.Target != nil && (!p.Target.valid() || p.Target.Fingerprint != o.Fingerprint)) {
		return false
	}
	if p.NTDS.Count < 0 || p.NTDS.Count > maxPreflightCount || p.Machine.Count < 0 || p.Machine.Count > maxPreflightCount {
		return false
	}
	switch p.NTDS.State {
	case StoreRead:
		if len(p.NTDS.Entries) != min(p.NTDS.Count, MaxPreflightNTDSEntries) {
			return false
		}
		seen := map[string]bool{}
		for _, e := range p.NTDS.Entries {
			if !fingerprint(e.Fingerprint) || seen[e.Fingerprint] {
				return false
			}
			seen[e.Fingerprint] = true
		}
	case StoreAbsent, StoreUnavailable:
		if p.NTDS.Count != 0 || len(p.NTDS.Entries) != 0 {
			return false
		}
	default:
		return false
	}
	switch p.Machine.State {
	case StoreRead:
		if len(p.Machine.Candidates) != min(p.Machine.Count, MaxPreflightCandidates) {
			return false
		}
		seen := map[string]bool{}
		for _, c := range p.Machine.Candidates {
			if !c.valid() || !c.candidate() || seen[c.Fingerprint] {
				return false
			}
			seen[c.Fingerprint] = true
		}
	case StoreUnavailable:
		if p.Machine.Count != 0 || len(p.Machine.Candidates) != 0 {
			return false
		}
	default:
		return false
	}
	if p.Pending != nil {
		switch p.Pending.Phase {
		case PendingIntent, PendingWritten, PendingRecovering:
		default:
			return false
		}
		if !fingerprint(p.Pending.Fingerprint) || (p.Pending.Mode != InitializeAdoptServed && p.Pending.Mode != InitializeFirstActivation) {
			return false
		}
	}
	return true
}

// Assessment states.
const (
	PreflightUnknown = "unknown" // a fact needed to decide was not observed
	PreflightRefused = "refused" // observed, and no change is safe
	PreflightPending = "pending" // an initialization on the host is unfinished
	// PreflightRotation: one NTDS entry with a key association, and it is
	// what port 636 serves. Nothing is initialized or verified by this read.
	PreflightRotation        = "rotation"
	PreflightAdoptServed     = InitializeAdoptServed
	PreflightPinCurrent      = approval.InitializePinCurrent
	PreflightFirstActivation = InitializeFirstActivation
	// PreflightNoCertificate: nothing served and nothing Windows could select,
	// but no target was named to activate.
	PreflightNoCertificate = "no_certificate"
)

// Reasons of an assessment that is not adopt_served, first_activation or
// rotation. Codes that are also agent failure reasons keep their meaning.
const (
	ReasonInitializePending       = "binding_ldaps_initialize_pending"
	ReasonStoreUnavailable        = "binding_ldaps_store_unavailable"
	ReasonStoreAmbiguous          = "binding_ldaps_store_ambiguous"
	ReasonProbeUnavailable        = "binding_ldaps_probe_unavailable"
	ReasonSelectionUncertain      = "binding_ldaps_selection_uncertain"
	ReasonNTDSKeyMissing          = cause.PreflightNTDSKeyMissing
	ReasonMachineStoreUnavailable = "binding_ldaps_machine_store_unavailable"
	ReasonServedNotLocal          = "binding_ldaps_served_not_local"
	ReasonServedKeyUnusable       = "binding_ldaps_served_key_unusable"
	ReasonServedNotEligible       = "binding_ldaps_served_not_eligible"
	ReasonCandidatesPresent       = "binding_ldaps_candidates_present"
	ReasonTargetUnusable          = "binding_initialize_target_unusable"
	// ReasonServedNotTarget: the controller serves a leaf other than the
	// target. Only what is served can be adopted; preflight that leaf.
	ReasonServedNotTarget = "binding_ldaps_served_not_target"
)

// Assessment is what a preflight allows. Baseline is the served fingerprint
// for adopt_served, pin_current and rotation, and empty otherwise.
type Assessment struct {
	State    string
	Reason   string
	Baseline string
	// NeedsImport: first_activation of a target that is not in
	// LocalMachine\My yet; the first setup imports it before it pins it.
	NeedsImport bool
	// LocalConsent: the agent reported the administrator's local consent.
	LocalConsent bool
}

// Initialization returns the approval's intent for this assessment: the mode
// and the baseline. ok is false for every other state.
func (a Assessment) Initialization() (mode, baseline string, ok bool) {
	switch a.State {
	case PreflightAdoptServed:
		return InitializeAdoptServed, a.Baseline, true
	case PreflightPinCurrent:
		return approval.InitializePinCurrent, a.Baseline, true
	case PreflightFirstActivation:
		return InitializeFirstActivation, "", true
	}
	return "", "", false
}

// AssessSetup adds the console's preparation option to the worker rule.
// A worker may still only adopt the fingerprint it actually serves.
func AssessSetup(p PreflightResult, target string) Assessment {
	return assess(p, target, true)
}

// Assess applies the worker rule to the facts of one preflight. target is the
// fingerprint the preflight named, or "" for none. The agent checks the
// target again before it writes. For an existing selection the server also
// requires a key association on the NTDS entry before reporting rotation.
func Assess(p PreflightResult, target string) Assessment {
	return assess(p, target, false)
}

func assess(p PreflightResult, target string, allowPreparation bool) Assessment {
	a := Assessment{LocalConsent: p.Consent}
	refuse := func(state, reason string) Assessment { a.State, a.Reason = state, reason; return a }
	if p.Pending != nil {
		return refuse(PreflightPending, ReasonInitializePending)
	}
	if p.NTDS.State == StoreUnavailable {
		return refuse(PreflightUnknown, ReasonStoreUnavailable)
	}
	if p.NTDS.Count > 1 {
		return refuse(PreflightRefused, ReasonStoreAmbiguous)
	}
	if p.NTDS.Count == 1 {
		switch {
		case p.Probe.Outcome == ProbeUnknown:
			return refuse(PreflightUnknown, ReasonProbeUnavailable)
		case p.Probe.Outcome == ProbeCertificate && len(p.NTDS.Entries) == 1 && p.NTDS.Entries[0].Fingerprint == p.Probe.Fingerprint:
			// A handshake can still use the machine-store key. It says
			// nothing about the key association of the NTDS copy.
			if !p.NTDS.Entries[0].HasKey {
				return refuse(PreflightRefused, ReasonNTDSKeyMissing)
			}
			a.State, a.Baseline = PreflightRotation, p.Probe.Fingerprint
			return a
		}
		return refuse(PreflightRefused, ReasonSelectionUncertain)
	}
	// The NTDS store is empty or absent: Windows selects from LocalMachine\My.
	if p.Probe.Outcome == ProbeUnknown {
		return refuse(PreflightUnknown, ReasonProbeUnavailable)
	}
	if p.Machine.State != StoreRead {
		return refuse(PreflightUnknown, ReasonMachineStoreUnavailable)
	}
	var t LeafFacts
	if p.Target != nil {
		t = *p.Target
	}
	if t.Present && (target == "" || t.Fingerprint != target || !t.Managed || !t.pinnable()) {
		if p.Probe.Outcome != ProbeCertificate || p.Probe.Fingerprint != t.Fingerprint {
			return refuse(PreflightRefused, ReasonTargetUnusable)
		}
	}
	if p.Probe.Outcome == ProbeCertificate {
		s := *p.Served
		switch {
		case !s.Present:
			return refuse(PreflightRefused, ReasonServedNotLocal)
		case !s.HasKey || !s.KeyUsable:
			return refuse(PreflightRefused, ReasonServedKeyUnusable)
		case !s.pinnable():
			return refuse(PreflightRefused, ReasonServedNotEligible)
		case target != "" && target != s.Fingerprint:
			// A fully observed, pinnable local leaf and a different named
			// version. A separate delivery must select that version later.
			if allowPreparation {
				a.State, a.Baseline = PreflightPinCurrent, s.Fingerprint
				return a
			}
			return refuse(PreflightRefused, ReasonServedNotTarget)
		}
		a.State, a.Baseline = PreflightAdoptServed, s.Fingerprint
		return a
	}
	// Closed without a certificate. Only if nothing in the machine store could
	// be selected (other than the managed target) is that "none observed".
	if p.Machine.Count > len(p.Machine.Candidates) {
		return refuse(PreflightRefused, ReasonCandidatesPresent)
	}
	for _, c := range p.Machine.Candidates {
		if !(t.Present && c.Fingerprint == target) {
			return refuse(PreflightRefused, ReasonCandidatesPresent)
		}
	}
	if target == "" {
		a.State = PreflightNoCertificate
		return a
	}
	a.State, a.NeedsImport = PreflightFirstActivation, !t.Present
	return a
}

// ParsePreflightResult decodes a stored preflight result strictly.
func ParsePreflightResult(raw string, o Operation) (PreflightResult, error) {
	var p PreflightResult
	if o.Kind != PreflightBinding || o.Validate() != nil {
		return p, ErrInvalid
	}
	// Admission has already checked the lease. A stored standalone report
	// may include names, which must still pass the same strict validation.
	normalized, err := resultForLease(o, Report{Status: "ok", Result: json.RawMessage(raw)}, true)
	if err != nil {
		return p, err
	}
	err = json.Unmarshal([]byte(normalized), &p)
	return p, err
}

// settledReads are failure reasons of a read of a binding that the same read
// gives again until a person changes the host, or an unfinished
// initialization is resumed. Every other read failure can pass on its own: a
// server of a farm that does not answer, or one that still has another
// certificate while somebody changes the farm.
//
// binding_ldaps_dc_unavailable is not one of them: the agent gives it for a
// stopped or starting NTDS service as well as for a name that is not this
// controller. The server compares the name with the enrolled host before it
// asks (and refuses a wrong one at once, without asking), so what the agent
// reports is most likely a service that is not running for now: it keeps the
// bounded retry and parks with its cause only when that is spent.
var settledReads = map[string]bool{
	"binding_ldaps_store_empty":         true,
	"binding_ldaps_store_ambiguous":     true,
	"binding_ldaps_selection_uncertain": true,
	ReasonInitializePending:             true,
	"binding_adfs_not_primary":          true,
	"binding_adfs_farm_differs":         true,
	"binding_adfs_mode_unclear":         true,
	"binding_adfs_record_missing":       true,
	"binding_nps_record_missing":        true,
	"binding_exchange_record_missing":   true,
}

// SettledReadReason reports whether a failed read_binding, inventory or
// preflight_binding with this reason is deterministic: asking again cannot
// change it. It says nothing about failed writes, whose outcome is unknown
// until they are read back.
func SettledReadReason(code string) bool { return settledReads[code] }

// Preflight jobs.

// PreflightJobKind is the job of one explicit preflight. Its subject is the
// worker host, like an inspection, and it takes the same lock.
const PreflightJobKind = "preflight_binding"

// Job parameters of an initialize_binding job (a deployment job whose action
// is approval.ActionInitializeBinding). Initialization holds the canonical
// approval.BindingInitialization.Ref().ID; InitializationBinding the ID of the
// one binding it sets up.
const (
	InitializationParam        = "initialization"
	InitializationBindingParam = "initialization_binding"
)

// ErrInitializationUnsupported: the host's agent does not run the first setup
// of a binding.
var ErrInitializationUnsupported = errors.New("the agent on this host does not support the first setup of a binding; update it first")

// SubmitPreflight queues one preflight of a binding paired on the host. target
// is the fingerprint of the version a first setup would activate, or "" to
// only look. It writes nothing on the host.
func (c *Channel) SubmitPreflight(ctx context.Context, eng *engine.Engine, hostID string, b Binding, target, actor, requestKey string) (engine.Job, bool, error) {
	var j engine.Job
	var created bool
	if b.Kind != LDAPSBinding || b.Validate() != nil || !optionalFingerprint(target) {
		return j, false, ErrInvalid
	}
	err := c.DB.Tx(ctx, func(tx *sql.Tx) error {
		if err := ready(ctx, tx); err != nil {
			return err
		}
		h, err := get(ctx, tx, hostID)
		if err != nil {
			return err
		}
		if !h.active(c.Clock.Now()) || h.ConnectionID == "" {
			return ErrConflict
		}
		if !h.Host.SupportsBindingInitialization() {
			return ErrInitializationUnsupported
		}
		paired, err := pairedOn(ctx, tx, h.ConnectionID, b)
		if err != nil {
			return err
		}
		if !paired {
			return ErrInvalid
		}
		key := PreflightJobKind + ":" + hostID + ":" + requestKey
		if requestKey == "" {
			key += store.NewID("req")
		}
		j, created, err = eng.SubmitTx(ctx, tx, engine.JobSpec{Kind: PreflightJobKind, SubjectType: inspectionSubject, SubjectID: hostID, Actor: actor,
			IdempotencyKey: key, LockKey: inspectionSubject + ":" + hostID,
			Params: map[string]string{"connection": h.ConnectionID, "binding": bindingKey(b), "target": target}})
		return err
	})
	return j, created, err
}

// pairedOn reports whether a binding with exactly this selector is paired on a
// consumer of the connection.
func pairedOn(ctx context.Context, q store.Querier, connectionID string, b Binding) (bool, error) {
	rows, err := q.QueryContext(ctx, `SELECT b.kind,b.params FROM bindings b JOIN consumers cn ON cn.id=b.consumer_id
		WHERE cn.connection_profile_id=? AND b.kind=?`, connectionID, b.Kind)
	if err != nil {
		return false, err
	}
	defer rows.Close()
	for rows.Next() {
		var other Binding
		var raw string
		if err := rows.Scan(&other.Kind, &raw); err != nil {
			return false, err
		}
		if json.Unmarshal([]byte(raw), &other.Params) == nil && bindingKey(other) == bindingKey(b) {
			return true, nil
		}
	}
	return false, rows.Err()
}

func preflightOperation(j engine.Job, h identity, o Operation) bool {
	return j.Kind == PreflightJobKind && j.SubjectType == inspectionSubject && j.SubjectID == h.ID && j.Params["connection"] == h.ConnectionID &&
		o.Kind == PreflightBinding && o.Binding != nil && bindingKey(*o.Binding) == j.Params["binding"] && o.Fingerprint == j.Params["target"]
}

func (c *Channel) PreflightHandler() engine.Handler { return preflight{c} }

type preflight struct{ c *Channel }

func (p preflight) Steps(j engine.Job) []engine.Step {
	var b Binding
	if json.Unmarshal([]byte(j.Params["binding"]), &b) != nil || b.Validate() != nil || bindingKey(b) != j.Params["binding"] {
		return []engine.Step{{Name: "preflight", Do: func(context.Context, engine.Job) error {
			return remote.Errorf(remote.Terminal, "invalid preflight job")
		}}}
	}
	op := Operation{Kind: PreflightBinding, Binding: &b, Fingerprint: j.Params["target"]}
	return []engine.Step{{Name: "preflight", Do: func(ctx context.Context, j engine.Job) error {
		_, err := p.c.Call(ctx, j.Params["connection"], op)
		return err
	}}}
}

func (p preflight) Gate(ctx context.Context, j engine.Job, _ string) error {
	h, err := get(ctx, p.c.DB.SQL(), j.SubjectID)
	if err != nil {
		return err
	}
	if h.ConnectionID != j.Params["connection"] || !p.c.addressAllowed(h.Host) {
		return remote.Errorf(remote.Terminal, "the enrolled host no longer matches this preflight")
	}
	if !h.Host.SupportsBindingInitialization() {
		return remote.Errorf(remote.Terminal, "%s", ErrInitializationUnsupported.Error())
	}
	return h.deliveryStatus(p.c.Clock.Now())
}

func (preflight) Rejected(context.Context, engine.Job, string, *remote.Error) error { return nil }
func (preflight) Finished(context.Context, engine.Job, string, error) error         { return nil }
func (preflight) Retrying(context.Context, *sql.Tx, engine.Job) ([]string, error)   { return nil, nil }

// PreflightRecord is one reported preflight, read back from the operation
// journal. It is an observation of the host, never a verification.
type PreflightRecord struct {
	ReplacesPin string
	OperationID string
	HostID      string
	JobID       string
	Binding     Binding
	Target      string
	Result      PreflightResult
	Assessment  Assessment
	// OfferedAt is not later than the observation: an age measured from it is
	// never shorter than the real one.
	OfferedAt time.Time
	// Superseded: after this preflight the host was leased another preflight
	// of the same binding, or a write (import_pfx, bind, initialize_binding).
	// A superseded preflight does not describe the host any more.
	Superseded bool
}

// ErrPreflightNotFound: no successful preflight has this operation ID.
var ErrPreflightNotFound = errors.New("no successful preflight with this ID")

// ReadPreflight reads one successful preflight by its operation ID.
func ReadPreflight(ctx context.Context, q store.Querier, operationID string) (PreflightRecord, error) {
	var rec PreflightRecord
	if !validID(operationID) {
		return rec, ErrPreflightNotFound
	}
	var raw, result, status, state, jobKind string
	var offered, rowid int64
	err := q.QueryRowContext(ctx, `SELECT o.host_id,o.job_id,o.operation,o.result,o.reported_status,o.state,o.offered_ms,o.rowid,COALESCE(j.kind,'')
		FROM worker_operations o LEFT JOIN jobs j ON j.id=o.job_id WHERE o.id=? AND o.delivery_id IS NULL`, operationID).
		Scan(&rec.HostID, &rec.JobID, &raw, &result, &status, &state, &offered, &rowid, &jobKind)
	if errors.Is(err, sql.ErrNoRows) {
		return rec, ErrPreflightNotFound
	}
	if err != nil {
		return rec, err
	}
	var o Operation
	if json.Unmarshal([]byte(raw), &o) != nil || o.Kind != PreflightBinding || state != "reported" || status != "ok" || jobKind != PreflightJobKind {
		return rec, ErrPreflightNotFound
	}
	rec.Result, err = ParsePreflightResult(result, o)
	if err != nil {
		return rec, ErrUnavailable
	}
	rec.OperationID, rec.Binding, rec.Target, rec.OfferedAt = operationID, *o.Binding, o.Fingerprint, store.T(offered)
	rec.Assessment = AssessSetup(rec.Result, o.Fingerprint)
	rows, err := q.QueryContext(ctx, `SELECT operation FROM worker_operations WHERE host_id=? AND rowid>? AND lease<>''
		AND json_extract(operation,'$.kind') IN (?,?,?,?)`, rec.HostID, rowid, PreflightBinding, ImportPFX, Bind, InitializeBinding)
	if err != nil {
		return rec, err
	}
	defer rows.Close()
	for rows.Next() {
		var later string
		if err := rows.Scan(&later); err != nil {
			return rec, err
		}
		var lo Operation
		if json.Unmarshal([]byte(later), &lo) != nil {
			rec.Superseded = true // unreadable: not shown to leave the binding alone
			continue
		}
		if lo.Kind != PreflightBinding || (lo.Binding != nil && bindingKey(*lo.Binding) == bindingKey(rec.Binding)) {
			rec.Superseded = true
		}
	}
	if err := errors.Join(rows.Err(), rows.Close()); err != nil {
		return rec, err
	}
	if _, _, ok := rec.Assessment.Initialization(); ok && !rec.Superseded && rec.Target != "" {
		rec.ReplacesPin, err = replaceablePin(ctx, q, rec)
	}
	return rec, err
}

// Preflight is the approval.PreflightSource of the worker channel: the
// evidence of one explicit preflight. Mode is set only when the preflight
// established that intent for exactly its target. A preparation also needs
// the host permission for this selection, even for callers outside the console.
func (c *Channel) Preflight(ctx context.Context, q store.Querier, id string) (approval.PreflightEvidence, error) {
	rec, err := ReadPreflight(ctx, q, id)
	if errors.Is(err, ErrPreflightNotFound) || errors.Is(err, ErrUnavailable) {
		return approval.PreflightEvidence{}, approval.ErrNoPreflight
	}
	if err != nil {
		return approval.PreflightEvidence{}, err
	}
	e := approval.PreflightEvidence{HostID: rec.HostID, Kind: rec.Binding.Kind, Params: rec.Binding.Params, Target: rec.Target,
		ObservedAt: rec.OfferedAt, Superseded: rec.Superseded, ReplacesPin: rec.ReplacesPin}
	if mode, baseline, ok := rec.Assessment.Initialization(); ok && rec.Target != "" &&
		(mode != InitializeAdoptServed || baseline == rec.Target) && (mode != approval.InitializePinCurrent || rec.Result.SetupAllowed(mode)) {
		e.Mode, e.Baseline = mode, baseline
	}
	return e, nil
}

var _ approval.PreflightSource = (*Channel)(nil)

// initializationScope checks an operation of an initialize_binding job against
// the job's reviewed intent and returns the approval scope that admits it. The
// intent admits exactly these, all for the job's one place:
//   - initialize_binding of the approved mode, pin and baseline;
//   - preflight_binding of the place for the approved target; it is the
//     job's read of the place and what admits the import of a first
//     activation;
//   - for a first activation only: import_pfx of the approved target, then
//     also gated by the import gate (import_gate.go), and the inventory that
//     reads back exactly that import (the target's fingerprint, no selection).
//
// Nothing else: no ordinary bind (the pin is carried by initialize_binding
// only, even when it names the same leaf), no removal, no read_binding, no
// other inventory, no other place, and under an adoption nothing that moves
// a key. The channel checks this when a step asks for an operation (nothing
// is journaled otherwise) and again at every lease.
func initializationScope(j engine.Job, h identity, o Operation, certificate, version, consumer string, bindings []store.Binding) (approval.Scope, error) {
	init, ok := approval.ParseBindingInitialization(j.Params[InitializationParam])
	if !ok || !h.Host.SupportsBindingInitialization() {
		return approval.Scope{}, ErrConflict
	}
	// A deployment can only select the approved version. A preparation
	// has a binding subject and a different, narrower lease check.
	if init.Mode == approval.InitializePinCurrent || init.Mode == InitializeAdoptServed && init.Baseline != init.Target {
		return approval.Scope{}, ErrConflict
	}
	i := slices.IndexFunc(bindings, func(b store.Binding) bool { return b.ID == j.Params[InitializationBindingParam] })
	if i < 0 || bindings[i].Kind != LDAPSBinding {
		return approval.Scope{}, ErrConflict
	}
	place := Binding{Kind: bindings[i].Kind, Params: bindings[i].Params}
	atPlace := func(b *Binding) bool { return b != nil && bindingKey(*b) == bindingKey(place) }
	switch o.Kind {
	case InitializeBinding:
		if !atPlace(o.Binding) || o.Initialize != init.Mode || o.Previous == nil ||
			*o.Previous != init.Baseline || o.Fingerprint != init.Pins() {
			return approval.Scope{}, ErrConflict
		}
	case PreflightBinding:
		if !atPlace(o.Binding) || o.Fingerprint != init.Target {
			return approval.Scope{}, ErrConflict
		}
	case Inventory:
		if init.Mode != InitializeFirstActivation || o.Fingerprint != init.Target || len(o.Bindings) != 0 {
			return approval.Scope{}, ErrConflict
		}
	case ImportPFX:
		if init.Mode != InitializeFirstActivation || o.Fingerprint != init.Target {
			return approval.Scope{}, ErrConflict
		}
	default:
		return approval.Scope{}, ErrConflict
	}
	return approval.InitializeBindingScope(certificate, version, consumer, h.ID, bindings[i].ID, init), nil
}

// closedSetupReasons are the reasons of a failed initialize_binding after
// which the agent has no first setup open any more: it refused after it found
// none open, or it closed the one it recorded (nothing was added, or its own
// entry was removed again).
var closedSetupReasons = map[string]bool{
	"binding_initialize_prestate_changed":      true,
	"binding_initialize_target_unusable":       true,
	"worker_initialize_consent_required":       true,
	"binding_ldaps_initialize_reverted":        true,
	"binding_ldaps_initialize_return_unproven": true,
	"binding_ldaps_initialize_write_failed":    true,
}

// silentSetupReasons are refusals the agent gives before it looks at its
// record of a first setup: they say nothing about whether one is open.
var silentSetupReasons = map[string]bool{
	"operation_refused":            true,
	"worker_read_only":             true,
	"worker_role_consent_required": true,
	"binding_ldaps_dc_unavailable": true,
}

// ldapsSetupMayBeOpen reports whether the host may hold an unfinished first
// LDAPS setup, from its own reports: the latest conclusive one of its
// preflight_binding and initialize_binding operations. A preflight that
// reported a pending setup, or an initialize_binding that was not reported done
// or closed, may leave one open until a later preflight shows none. The agent
// refuses to fetch an agent while one is open (Test-WorkerAgentUpdateBlocked),
// so the server does not offer one either: an offer would only be refused, and
// it would keep coming back.
func ldapsSetupMayBeOpen(ctx context.Context, q store.Querier, hostID string) (bool, error) {
	// Stop at the first conclusive result. A fixed row limit would let enough
	// failed checks or early refusals hide an older, still open setup.
	rows, err := q.QueryContext(ctx, `SELECT json_extract(operation,'$.kind'),state,reported_status,result FROM worker_operations
		WHERE host_id=? AND lease<>'' AND (json_extract(operation,'$.kind')=?
		OR (json_extract(operation,'$.kind')=? AND state='reported' AND reported_status='ok'))
		ORDER BY rowid DESC`, hostID, InitializeBinding, PreflightBinding)
	if err != nil {
		return false, err
	}
	defer rows.Close()
	for rows.Next() {
		var kind, state, status, result string
		if err := rows.Scan(&kind, &state, &status, &result); err != nil {
			return false, err
		}
		reported := state == "reported"
		if kind == PreflightBinding {
			var p struct {
				Pending json.RawMessage `json:"pending"`
			}
			if json.Unmarshal([]byte(result), &p) != nil {
				return true, nil
			}
			return len(p.Pending) > 0 && string(p.Pending) != "null", nil
		}
		if !reported {
			return true, nil // offered, leased or unknown: what happened is not known
		}
		if status == "ok" {
			return false, nil
		}
		var f FailureReason
		if json.Unmarshal([]byte(result), &f) != nil {
			return true, nil
		}
		if silentSetupReasons[f.Reason] {
			continue
		}
		return !closedSetupReasons[f.Reason], nil
	}
	return false, rows.Err()
}

// AddressAllowed is the reviewed source address predicate the worker channel
// applies to a host (see addressAllowed), for a caller outside this package
// that must apply the same rule. It reads; it changes nothing.
func (c *Channel) AddressAllowed(h Host) bool { return c.addressAllowed(h) }
