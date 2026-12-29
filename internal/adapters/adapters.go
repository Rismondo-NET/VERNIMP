// Package adapters defines the one interface every target type implements, the
// manifest it registers, and the registry. Everything that differs between
// targets is manifest data or sits behind the interface.
package adapters

import (
	"cmp"
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/pki"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
	"golang.org/x/net/publicsuffix"
)

// Capabilities are the differences between targets the core reacts to.
type Capabilities struct {
	// ApplyObserveOnly means apply only observes activation. The core reads the
	// apply evidence as a JSON-encoded activation deadline.
	ApplyObserveOnly             bool          `json:"apply_observe_only,omitempty"`
	ApplyObserveNote             string        `json:"apply_observe_note,omitempty"`
	ReceivesPrivateKey           bool          `json:"receives_private_key"`
	AsyncExternalActor           bool          `json:"async_external_actor"`
	BindingAffectsControlChannel bool          `json:"binding_affects_control_channel"`
	RequiresMaintenanceWindow    bool          `json:"requires_maintenance_window"`
	VerificationPropagationDelay time.Duration `json:"verification_propagation_delay_ns"`
	BindingScopeShared           bool          `json:"binding_scope_shared"`
	CanRollback                  bool          `json:"can_rollback"`
	SupportsDryRun               bool          `json:"supports_dry_run"`
	// InProcess: the target is this server. Its connection profile has no
	// address, no credential and no pins; the delivery gives the adapter the
	// server's own handle (Target.External) instead of a network client.
	InProcess bool `json:"in_process"`
	// CompensateOnProbeMismatch uses ordinary delivery failure and the rollback
	// policy after the verification grace period. Otherwise an atomic binding
	// remains bound and reports propagation failure.
	CompensateOnProbeMismatch bool `json:"compensate_on_probe_mismatch,omitempty"`
	// LossyRollbackNotice describes recovery when the selected certificate's
	// private key is unavailable. The operator must acknowledge the live plan.
	LossyRollbackNotice string `json:"lossy_rollback_notice,omitempty"`
	// EventuallyConsistentReadBack means a negative read cannot rule out a
	// committed atomic upload. Once the write is ambiguous, only read back.
	EventuallyConsistentReadBack bool `json:"eventually_consistent_read_back,omitempty"`
	// CanConfirmUploadNotApplied permits an administrator to settle an unknown
	// upload after a fresh read still shows the recorded previous selection.
	CanConfirmUploadNotApplied bool `json:"can_confirm_upload_not_applied,omitempty"`
	// ReportsCredentialExpiry: the inventory says when the target stops
	// accepting the credential of the connection (Inventory.CredentialExpires).
	ReportsCredentialExpiry bool `json:"reports_credential_expiry,omitempty"`
	// RequiresTrustedCA: a new connection is verified by the CA certificate
	// entered for it. The target replaces its own server certificate and key,
	// so a pinned key alone would break the connection with every renewal.
	RequiresTrustedCA bool `json:"requires_trusted_ca,omitempty"`
	// RetirementNotChecked tells people which uses of a certificate
	// ImportRetirer cannot see on this kind of target. The retention page and
	// the approval of a removal show it.
	RetirementNotChecked string `json:"-"`
	// ChangesPlatform (changes_platform): delivering here changes the
	// installation itself, such as the console's own certificate. Such a
	// target belongs to the default tenant only. Not published in the API yet.
	ChangesPlatform bool `json:"-"`
	// RequiresPlatformIdentity (requires_platform_identity): the adapter acts
	// with the server's own cloud or host identity instead of a credential of
	// the profile. Default tenant only. Not published in the API yet.
	RequiresPlatformIdentity bool `json:"-"`
	// ClaimNamespace, when set, says that Identity reports what the device is,
	// not where or how it is reached (a serial number, a hardware or
	// installation UUID), stable across addresses, credentials and
	// reinstallation of VERNIMP, so it can be claimed for one tenant
	// (store.ClaimDevice). Adapter types that reach the same devices with
	// the same identity share a namespace, so a second type cannot bypass a
	// claim. Empty: the identity is not claimed.
	ClaimNamespace string `json:"-"`
}

// PlatformOnly reports whether a target of this manifest may exist only in
// the default tenant.
func (c Capabilities) PlatformOnly() bool { return c.ChangesPlatform || c.RequiresPlatformIdentity }

// BindingKind is one selectable place for a certificate.
type BindingKind struct {
	AgentPlatform string `json:"agent_platform,omitempty"`
	Kind          string `json:"kind"`
	Description   string `json:"description"`
	// AffectsControlChannel: changing this binding changes the certificate of
	// the connection used to manage the target.
	AffectsControlChannel bool `json:"affects_control_channel"`
	// Params names the parameters that, with the kind, identify one place.
	Params []string `json:"params"`
	// OptionalParams lists selector fields that may be left blank in the form.
	OptionalParams []string `json:"optional_params,omitempty"`
	// OneOf: exactly one of Params names the place, each for another case.
	OneOf []ParamChoice `json:"one_of,omitempty"`
	// PEMTemplates guides setup only. The resulting binding uses the existing
	// kind, file selectors and mandatory live endpoints.
	PEMTemplates []PEMTemplate `json:"pem_templates,omitempty"`
	// Options are saved with the parameters and affect delivery without
	// identifying a different place.
	Options []BindingOption `json:"options,omitempty"`
	// EndpointOptional: nothing is known to serve what is selected here. A
	// binding may then name no endpoint; it ends at "bound", never "verified".
	EndpointOptional   bool `json:"endpoint_optional"`
	EndpointFromTarget bool `json:"endpoint_from_target,omitempty"`
	// DefaultPort is the usual TLS port of the service. The console suggests it.
	DefaultPort    int  `json:"default_port,omitempty"`
	PublicEndpoint bool `json:"public_endpoint,omitempty"` // public DNS view and public addresses only
	// ReadBackOnly places cannot be observed by a TLS probe.
	ReadBackOnly bool `json:"read_back_only,omitempty"`
	// AddressParam names the parameter with the address a place listens on. A
	// place on a loopback address answers only the computer itself, so it is
	// ReadBackOnly although the others of its kind are not (KindAt).
	AddressParam string `json:"address_param,omitempty"`
	// CertificateStore: the place is a certificate store on the target, and
	// the import with its read-back is the whole delivery. Nothing is selected
	// or replaced there and the other certificates stay, so several
	// certificates can be paired with the same store. A rollback has nothing
	// to restore at such a place: like every imported object, the certificate
	// stays where it is.
	CertificateStore bool `json:"certificate_store,omitempty"`
	// Initialization: the place has a first setup of its own (see
	// BindingInitializer), started only under that setup's single-use
	// approval. Ordinary delivery never sets a place up for the first time.
	Initialization bool `json:"initialization,omitempty"`
	// Listed is what one place of this kind is called, in the singular, if the
	// inventory of the connection lists them to choose from.
	Listed string `json:"listed,omitempty"`
	// Snippets give VERNIMP the access it needs at one place of this kind.
	Snippets []Snippet `json:"snippets,omitempty"`
	// OwnConsumer: a delivery reads and writes the bindings of one consumer
	// together, so one that cannot be read stops the others. This place can be
	// held on the target for longer. Its consumer has no other binding.
	OwnConsumer bool `json:"own_consumer,omitempty"`
	// WrittenOnce: a delivery or rollback writes the place once until a person
	// starts it again, whatever the target reported about the write, and stops
	// at the first answer after it that only a person can settle. It is the
	// cause when the target reported it done and the place shows another
	// certificate afterwards. Empty: only a refused write is not repeated.
	WrittenOnce string `json:"-"`
	// Effect says in one sentence what a delivery does to the users of the
	// service, for a review before anything is created. Empty: the adapter
	// changes the selection and asks for no restart or reload.
	Effect string `json:"effect,omitempty"`
	// KeepsKey: a certificate here is replaced only by one with a key of the
	// same type and size. It says so to a person, with the way around it.
	KeepsKey string `json:"keeps_key,omitempty"`
}

// Snippet is text the operator applies on the target. In a binding kind,
// {name} stands for the parameter of that name.
type Snippet struct {
	Title string `json:"title"`
	Hint  string `json:"hint,omitempty"`
	Text  string `json:"text"`
	// When names the binding options and values this text is for.
	When map[string]string `json:"when,omitempty"`
}

// PEMTemplate describes a service with separate full chain and key files.
// Only the host controls the configuration test, permissions and activation.
type PEMTemplate struct {
	ProbeProtocol string `json:"probe_protocol,omitempty"` // omitted for direct TLS
	ProxyListener bool   `json:"proxy_listener,omitempty"` // port suggests the client-facing listener
	Label         string `json:"label"`
	Unit          string `json:"unit"`
	Port          int    `json:"port"`
	KeyOwner      string `json:"key_owner"` // root or service
	Guidance      string `json:"guidance"`
}

// BindingOption is a named choice stored in binding params. Its name must
// begin with BindingOptionPrefix.
type BindingOption struct {
	Name    string   `json:"name"`
	Label   string   `json:"label"`
	Default string   `json:"default"`
	Values  []string `json:"values"`
	// Words say in the console what a value means.
	Words map[string]string `json:"words,omitempty"`
	// Unlisted: the question has an answer already if the inventory lists the
	// place, so it is asked only for a place somebody typed.
	Unlisted bool `json:"unlisted,omitempty"`
	// Certificate: the value is the SHA-256 fingerprint of a certificate that
	// the place uses now, and Values is empty. The console offers those that the
	// last inspection found there.
	Certificate bool `json:"certificate,omitempty"`
}

// ParamChoice is one of several ways to name a place, each with one parameter.
type ParamChoice struct {
	Param string `json:"param"`
	// Label is the case, Field the name of what is entered for it.
	Label string `json:"label"`
	Field string `json:"field"`
	Hint  string `json:"hint,omitempty"`
}

// Say returns the words for a value of the option.
func (o BindingOption) Say(value string) string { return cmp.Or(o.Words[value], value) }

const BindingOptionPrefix = "option."

// Field is one entry of a consumer's configuration schema.
type Field struct {
	Name        string `json:"name"`
	Type        string `json:"type"`
	Required    bool   `json:"required"`
	Description string `json:"description"` // the label, a noun
	Hint        string `json:"hint,omitempty"`
	Placeholder string `json:"placeholder,omitempty"`
}

// Manifest describes an adapter.
type Manifest struct {
	// Setup is at most three short steps to the credential on the target.
	Setup        []string      `json:"setup,omitempty"`
	SignIn       *SignIn       `json:"sign_in,omitempty"`
	Snippets     []Snippet     `json:"snippets,omitempty"`
	Type         string        `json:"type"`
	DisplayName  string        `json:"display_name"`
	BindingKinds []BindingKind `json:"binding_kinds"`
	ConfigSchema []Field       `json:"config_schema"`
	Capabilities Capabilities  `json:"capabilities"`
	Connection   *Connection   `json:"connection,omitempty"`
}

// SignIn says how a target is reached and what it accepts as a credential.
type SignIn struct {
	Port       int    `json:"port,omitempty"` // zero if the kind has no usual one
	Credential string `json:"credential"`     // what the target calls it
	Format     string `json:"format,omitempty"`
}

// Connection describes a connection with manifest-controlled hosts. A nil
// declaration preserves the pinned address used by existing device adapters.
type Connection struct {
	CredentialKind string   `json:"credential_kind"`
	Environment    string   `json:"environment"`
	OutboundHosts  []string `json:"outbound_hosts"`

	AlternativeCredentialKinds []string       `json:"alternative_credential_kinds,omitempty"`
	OutboundHostTemplates      []HostTemplate `json:"outbound_host_templates,omitempty"`
	RejectedCredentialCause    string         `json:"rejected_credential_cause,omitempty"`
}

// CertificateAssertion credentials are locally generated RSA signing keys.
const CertificateAssertion = "certificate_assertion"

// SuppliedSecret credentials are sealed from the profile's write-only token.
const SuppliedSecret = "supplied_secret"

// Credential selects the scheme declared for a validated profile.
func (c Connection) Credential(config map[string]string) (string, error) {
	kind := config["credential_kind"]
	if kind == "" {
		kind = c.CredentialKind
	}
	if (kind != CertificateAssertion && kind != SuppliedSecret) ||
		(kind != c.CredentialKind && !slices.Contains(c.AlternativeCredentialKinds, kind)) {
		return "", fmt.Errorf("the profile credential kind is not supported by this adapter")
	}
	return kind, nil
}

// HostTemplate places one profile-supplied DNS label inside an adapter-owned
// hostname pattern. Operators cannot supply a full hostname or URL.
type HostTemplate struct {
	Prefix    string `json:"prefix,omitempty"`
	ConfigKey string `json:"config_key"`
	Suffix    string `json:"suffix"`
}

var hostLabel = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$`)

func (h HostTemplate) valid() bool {
	suffix, dotted := strings.CutPrefix(h.Suffix, ".")
	lastDot := strings.LastIndexByte(suffix, '.')
	if !dotted || lastDot < 0 || lastDot+1 >= len(suffix) || h.ConfigKey == "" ||
		(h.Prefix != "" && !strings.HasSuffix(h.Prefix, ".")) || len(h.Prefix)+63+len(h.Suffix) > 253 {
		return false
	}
	if first := suffix[lastDot+1]; first < 'a' || first > 'z' {
		return false
	}
	for _, label := range strings.Split(h.Prefix+"label"+h.Suffix, ".") {
		if !hostLabel.MatchString(label) {
			return false
		}
	}
	// A public suffix alone would let the profile choose another registrant.
	_, err := publicsuffix.EffectiveTLDPlusOne(suffix)
	return err == nil
}

// Hosts returns the exact allowlist to use for this particular connection.
func (c Connection) Hosts(config map[string]string) ([]string, error) {
	hosts := slices.Clone(c.OutboundHosts)
	for _, h := range c.OutboundHostTemplates {
		label := config[h.ConfigKey]
		if !hostLabel.MatchString(label) {
			return nil, fmt.Errorf("connection field %s must be one DNS label", h.ConfigKey)
		}
		hosts = append(hosts, h.Prefix+label+h.Suffix)
	}
	if len(hosts) == 0 {
		return nil, fmt.Errorf("the connection declares no outbound hosts")
	}
	return hosts, nil
}

// ConnectionSecretValidator checks the format of a write-only credential.
// Errors must describe the expected format without echoing any credential.
type ConnectionSecretValidator interface {
	CheckConnectionSecret(config map[string]string, secret vault.Secret) error
}

// ConnectionValidator normalizes and validates non-secret connection options.
type ConnectionValidator interface {
	CheckConnection(map[string]string) (map[string]string, error)
}

// AtomicBindingAdapter delivers directly to a binding, with no independent
// remote certificate object, import or chain steps. ReadBack returns native
// selection names; a selection name need not be the system's SHA-256 identity.
type AtomicBindingAdapter interface {
	Adapter
	Upload(context.Context, Target, Binding, Change, Request) error
}

// ChangeCheck is implemented when a target can say more about a changed place
// than that its selection differs. CheckChange reads the place and says why the
// change is no longer allowed there. It writes nothing. The core asks before
// its own comparison, so that the operator reads the exact reason; Upload has
// to refuse the same changes by itself.
type ChangeCheck interface {
	AtomicBindingAdapter
	CheckChange(context.Context, Target, Binding, Change) error
}

// WriteCheck is implemented when a target can refuse or postpone one change
// before it is written. The core asks before it records that the write begins,
// so a refusal leaves the place as it was and is never undone. CheckWrite writes
// nothing. Bind and Rollback refuse by themselves what must never be written.
type WriteCheck interface {
	Adapter
	CheckWrite(context.Context, Target, Binding, Change) error
}

// UploadOutcomeAdapter is implemented when the target keeps every upload
// under an ID chosen by the caller (Change.OperationID) and accepts a repeat
// with the same ID without installing twice. The core records the ID before
// the first call. After a lost answer it asks for the outcome before it reads
// back the selection or uploads again.
type UploadOutcomeAdapter interface {
	AtomicBindingAdapter
	// UploadOutcome reports what became of the upload c describes. Read only.
	// A target still working on it is a retryable error; the zero value means
	// that the upload never arrived.
	UploadOutcome(context.Context, Target, Binding, Change) (UploadOutcome, error)
}

// VersionedUploadAdapter selects an immutable version as well as a certificate.
// Its selections are [fingerprint, version ID], or empty before the first upload.
// The ID is deterministic, so the intent can pin it before the first call.
type VersionedUploadAdapter interface {
	UploadOutcomeAdapter
	UploadVersion(Binding, string) string
}

// UploadOutcome is the end of one recorded upload.
type UploadOutcome struct {
	// Ended: the target will not change anything more under this ID.
	Ended bool
	// Undone: the target put the previous certificate back by itself.
	Undone bool
	// Failure says why the certificate was not installed; nil if it was.
	Failure error
}

// AtomicApplyAdapter separates selecting a certificate from loading it into
// service. Applied observes the active state without writing. Both methods
// must restrict their work to the named place and expected selection.
type AtomicApplyAdapter interface {
	AtomicBindingAdapter
	BindingApplyAdapter
}

// BindingApplyAdapter loads an already selected certificate into service.
// Apply returning nil confirms completion. After an interrupted Apply,
// Applied may establish the result from a new read using Change.ApplyEvidence.
type BindingApplyAdapter interface {
	Adapter
	Applied(context.Context, Target, Binding, Change) (bool, error)
	Apply(context.Context, Target, Binding, Change) error
}

// BindingApplyMode supplies the apply capability for an adapter with multiple
// binding profiles. It takes precedence over the adapter-wide default.
type BindingApplyMode interface {
	ApplyObserveOnly(Binding) bool
}

// RollbackEvidenceAdapter describes changes to public certificate properties
// when an atomic rollback reinstalls its previous version.
type RollbackEvidenceAdapter interface {
	RollbackEvidence(current, previous pki.Bundle) map[string]any
}

// ApplyEvidenceAdapter captures public runtime evidence before a reload, for
// example process IDs. The engine stores it privately with the apply intent.
// For an observe-only binding, CaptureApply returns a JSON-encoded time.Time
// giving the activation deadline.
type ApplyEvidenceAdapter interface {
	BindingApplyAdapter
	CaptureApply(context.Context, Target, Binding, Change) (json.RawMessage, error)
}

// FactoryCertificate identifies a fallback by its native selection and public
// certificate DER. The core derives the fingerprint, SPKI pin and expiry from
// DER. Adapters may supply digest claims for the core to check against it.
type FactoryCertificate struct {
	Selection   string
	Fingerprint string
	SPKI        string
	NotAfter    time.Time
	DER         []byte `json:"-"`
}

// FactoryRollbackAdapter can restore a known built-in certificate after an
// acknowledged lossy deployment. It must compare the expected current and
// factory selections before making the change.
type FactoryRollbackAdapter interface {
	AtomicBindingAdapter
	RestoreFactory(context.Context, Target, Binding, Change, FactoryCertificate) error
}

// Endpoint is the address and TLS identity of a binding, not of management.
type Endpoint struct {
	Host string
	Port int
	SNI  string
}

// BindingKind looks up one kind.
func (m Manifest) BindingKind(kind string) (BindingKind, bool) {
	for _, k := range m.BindingKinds {
		if k.Kind == kind {
			return k, true
		}
	}
	return BindingKind{}, false
}

// KindAt is BindingKind for one place: what holds for it because of what its
// parameters select.
func (m Manifest) KindAt(kind string, params map[string]string) (BindingKind, bool) {
	k, ok := m.BindingKind(kind)
	k.ReadBackOnly = k.ReadBackOnly || k.AddressParam != "" && loopback(params[k.AddressParam])
	return k, ok
}

func loopback(address string) bool {
	ip, err := netip.ParseAddr(strings.Trim(address, "[]"))
	return err == nil && ip.Unmap().IsLoopback()
}

// Target is a connected management endpoint. HTTP is already guarded and
// verifies the device against its pinned key or supplied chain.
type Target struct {
	BaseURL string // https://host:port
	HTTP    *http.Client
	Token   vault.Secret
	Now     func() time.Time
	// External is the transport for a pull adapter. It is never a network
	// client; the delivery supplies it instead of constructing an HTTP target.
	External             any
	ConnectionID         string
	Sleep                func(context.Context, time.Duration) error
	ProfileID            string
	Config               map[string]string
	PublicCertificatePEM string
	AssertionKey         vault.Secret
	// FixedBaseURLs is populated only by loopback test wiring. Normal calls
	// construct an HTTPS origin from the manifest's fixed host.
	FixedBaseURLs map[string]string
}

// Request is the certificate being delivered. Key is empty except for Import.
type Request struct {
	Fingerprint string // lower-case hex SHA-256 of the leaf
	Bundle      pki.Bundle
	Key         vault.Secret // PKCS#8 PEM, for a write that needs the key
	LocalKey    bool         // the computer made the key and has it
	Endpoint    *Endpoint    // planned external endpoint for an atomic binding write
	// Supersedes are the leaf fingerprints of earlier versions of the same
	// certificate, which this one may take the place of.
	Supersedes []string
	// AlsoHere are the kinds of the other places of this certificate on the
	// same target. A place there can already manage what this one changes.
	AlsoHere []string
	// Roots are the public root certificates recorded for the issuing CA. They
	// are not part of Bundle, which ends below the root.
	Roots []*x509.Certificate
}

// Binding selects one place on the target.
type Binding struct {
	Kind   string
	Params map[string]string
	// CurrentKey is local evidence for PlaceKeyCheck only. It never forms
	// part of the selection. Empty when the selected certificate is unknown.
	CurrentKey pki.KeyPolicy `json:"-"`
}

// PlaceNamer names one place the way its administrator knows it.
type PlaceNamer interface {
	PlaceName(Binding) string
}

// BindingOverlap describes a shared resource that two pairings on the same
// connection cannot both manage. An empty result allows the pairings.
type BindingOverlap interface {
	BindingOverlap(Binding, Binding) string
}

// TargetBindingCheck validates whether the configured target supports a pairing.
type TargetBindingCheck interface {
	CheckTargetBinding(context.Context, Target, Binding) error
}

// PublishedApplicationBinding identifies a public HTTPS application by its
// stable directory object. The display URL can change independently of the ID.
type PublishedApplicationBinding interface {
	PublishedApplicationID(Binding) string
}

// ConsoleBinding identifies a binding of this server's own HTTPS listener.
// Only an in-process adapter can opt into the direct listener self-check.
type ConsoleBinding interface {
	ConsoleName(Binding) (string, error)
}

// BindingProbe selects a TLS preface for an existing endpoint. An adapter
// cannot change the destination, server name or address policy.
type BindingProbe interface {
	ProbeProtocol(Binding, int) (string, error)
}

// Key identifies the place: the kind plus its selection parameters.
func (b Binding) Key() string {
	v := url.Values{}
	for name, value := range b.Params {
		if !strings.HasPrefix(name, BindingOptionPrefix) {
			v.Set(name, value)
		}
	}
	if len(v) == 0 {
		return b.Kind
	}
	return b.Kind + "?" + v.Encode()
}

// Object is a certificate object found on a target.
type Object struct {
	Name        string   `json:"name"`
	Fingerprint string   `json:"fingerprint"`
	DNSNames    []string `json:"dns_names,omitempty"`
	KeyStatus   string   `json:"key_status,omitempty"`
	// Source describes the slot's origin when the vendor reports it.
	Source string `json:"source,omitempty"`
	// NotAfter is zero when the target did not say.
	NotAfter time.Time `json:"not_after,omitzero"`
}

// Reference is a use of a certificate object that no binding kind covers. It is
// reported, never changed.
type Reference struct {
	Object string `json:"object"`
	Path   string `json:"path"`
	Entry  string `json:"entry"`
	Field  string `json:"field"`
}

// Inventory is what a target holds and where certificates are selected.
type Inventory struct {
	Objects []Object `json:"objects"`
	// Bindings maps a binding key to the object names selected there.
	Bindings  map[string][]string `json:"bindings"`
	Unmanaged []Reference         `json:"unmanaged_references"`
	Places    []InventoryPlace    `json:"places,omitempty"`
	// CredentialExpires is when the target stops accepting the connection's
	// credential, for a target that says so.
	CredentialExpires time.Time `json:"credential_expires_at,omitzero"`
	// Notice says why Places is empty or incomplete.
	Notice *InventoryIssue `json:"notice,omitempty"`
	// Review is advisory metadata for delivery preview only. Never use it
	// to authorize a binding change or to prove an object can be retired.
	Review *ReferenceReview `json:"-"`
	// Held maps the key of a binding that the target could not read, because it
	// holds a change there or cannot reach the service, to the reason. Only kinds
	// with OwnConsumer appear here. Such a binding has no entry in Bindings.
	Held map[string]error `json:"-"`
}

// ReferenceReview is supplied by adapters whose inventory includes both
// binding selections and a bounded report of other uses of the same objects.
type ReferenceReview struct {
	Limit            int
	Reports          map[string]ReportStatus
	PartialSelectors bool
	UnsupportedKeys  map[string]bool
}

type ReportStatus string

const (
	ReportRead        ReportStatus = "read"
	ReportLimited     ReportStatus = "limited"
	ReportIncomplete  ReportStatus = "incomplete"
	ReportUnavailable ReportStatus = "unavailable"
)

// InventoryPlace describes a discovered binding, even if it could not be read.
type InventoryPlace struct {
	Binding     string          `json:"binding"`
	Name        string          `json:"name"`
	ExternalURL string          `json:"external_url,omitempty"`
	Thumbprint  string          `json:"thumbprint,omitempty"`
	Subject     string          `json:"subject,omitempty"`
	DNSNames    []string        `json:"dns_names,omitempty"` // if Objects does not hold them
	NotAfter    time.Time       `json:"not_after,omitzero"`
	Managed     bool            `json:"managed"`
	Cause       *InventoryIssue `json:"cause,omitempty"`
}

type InventoryIssue struct {
	Code     string         `json:"code"`
	Summary  string         `json:"summary"`
	Severity string         `json:"severity"`
	Evidence map[string]any `json:"evidence"`
}

// Change is one selection at a binding.
type Change struct {
	// From is the object the new one takes the place of, where a binding holds
	// a list; other elements are left as they are.
	From string
	To   string
	// ApplyEvidence is the adapter's pre-restart observation, if available.
	ApplyEvidence json.RawMessage
	// FromFingerprint, when supplied, must still match during the final
	// pre-write read. A native selection name can outlive its certificate.
	FromFingerprint string
	// ToFingerprint is what the object to select must hold, as far as the engine
	// knows it. It accompanies FromFingerprint.
	ToFingerprint string
	// Restoring is set by the rollback handler for a retained version.
	Restoring bool
	// Planned are the selections the plan recorded at this binding, as in
	// Place.Current. Only atomic bindings carry them, also when restoring.
	Planned []string
	// RepairChain asks an atomic adapter to write although the certificate is
	// selected already (From equals To), because the target reported that it
	// does not hold the whole chain (State.StoredChains).
	RepairChain bool
	// OperationID identifies one recorded upload for UploadOutcomeAdapter. It
	// stays the same for every repeat until the outcome is known.
	OperationID string
	// DeliveredVersion pins the source of a versioned rollback.
	DeliveredVersion string
}

// Place is what a plan says about one binding.
type Place struct {
	Key     string   `json:"binding"`
	Current []string `json:"current"`
	// Replaces is the object that would give way, "" when nothing changes.
	Replaces            string    `json:"replaces"`
	ReplacesFingerprint string    `json:"replaces_fingerprint"`
	ReplacesNotAfter    time.Time `json:"replaces_not_after,omitzero"`
	Endpoint            *Endpoint `json:"endpoint,omitempty"`
	// Factory is a known fallback when the previous key cannot be recovered.
	Factory *FactoryCertificate `json:"factory,omitempty"`
	// LossyBaseline is set by the planner when recovery would lose the
	// observed selection. A non-nil empty value represents an unknown hash.
	LossyBaseline *string `json:"-"`
}

// Plan describes what a deployment would change, without changing anything.
type Plan struct {
	ObjectName   string   `json:"object_name"`
	ObjectExists bool     `json:"object_exists"`
	Changes      []string `json:"changes"`
	Places       []Place  `json:"places"`
	// Held are the requested bindings without a place, see Inventory.Held. The
	// others are planned without them. For a single binding Plan returns the
	// reason as its error instead.
	Held map[string]error `json:"-"`
}

// ErrPreviewNeedsInspection means the preview requires a complete host inspection.
var ErrPreviewNeedsInspection = errors.New("inspect the host on its page under Agents, then preview again")

// InspectionPreviewer plans from recorded observations without contacting the target.
type InspectionPreviewer interface {
	PreviewFromInspection(context.Context, Target, Request, []Binding) (Plan, Inventory, time.Time, error)
}

// PlaceError marks a refusal that concerns one place alone: the target answered,
// and the other places are not affected. Only kinds with OwnConsumer return it.
type PlaceError struct{ Err error }

func (e *PlaceError) Error() string { return e.Err.Error() }
func (e *PlaceError) Unwrap() error { return e.Err }

// State is the result of reading back.
type State struct {
	ObjectExists      bool
	ObjectFingerprint string
	// ObjectKeyMissing: the target holds the object without its private key, so
	// it cannot be selected. False if the target does not say.
	ObjectKeyMissing bool `json:"-"`
	// Bindings maps a binding key to the object names selected there.
	Bindings map[string][]string
	// Fingerprints maps a binding key to the fingerprint of the certificate the
	// target shows as selected there: the delivered one when it is among them,
	// otherwise the only one. A place where the target cannot say has no entry.
	Fingerprints map[string]string
	// Leaves maps a binding key to the certificate that Fingerprints names. A
	// target with a LossyRollbackNotice fills it, so that a person can be told
	// which certificate is replaced for good.
	Leaves map[string]*x509.Certificate `json:"-"`
	// Refused maps a binding key to the reason why VERNIMP may not write there.
	// It does not matter while nothing has to change.
	Refused map[string]error `json:"-"`
	// StoredChains maps a binding key to the certificates the target says it
	// keeps behind the selected leaf. A target that does not say has no entry;
	// an entry without certificates means it keeps none. This is a fact of its
	// own and never part of Selects.
	StoredChains map[string][]*x509.Certificate `json:"-"`
	// EmptySelections marks bindings the target confirmed have no selection.
	// An absent or blank fingerprint alone is insufficient to confirm that.
	EmptySelections map[string]bool
	// SettledSelections marks observations that also rule out any pending
	// change from the earlier write. Eventually consistent selection metadata
	// alone cannot establish this, even if it still shows the previous value.
	SettledSelections map[string]bool `json:"-"`
	// ServedFingerprints records the leaf on the guarded HTTPS connection.
	ServedFingerprints map[string]string
	Endpoints          map[string]Endpoint
	// KeyStatus reports what the adapter knows about the key at each binding.
	KeyStatus map[string]string
	// MatchSelection optionally compares opaque selection identifiers whose
	// stored form carries metadata. Exact matches always work.
	MatchSelection func(observed, expected string) bool `json:"-"`
}

// BindingEvidence observes other places after a confirmed atomic write. It is
// informational: a failure to observe a sibling is never another write intent.
type BindingEvidence interface {
	CaptureBindingEvidence(context.Context, Target) BindingEvidenceSnapshot
	ObserveRelatedBindings(context.Context, Target, Request, Binding, BindingEvidenceSnapshot) map[string]any
}

// BindingEvidenceSnapshot records a bounded pre-write sample once per delivery.
type BindingEvidenceSnapshot struct {
	Places []InventoryPlace
	Cause  string
}

// Selects reports whether the binding selects the object.
func (s State) Selects(key, object string) bool {
	for _, observed := range s.Bindings[key] {
		if observed == object || s.MatchSelection != nil && s.MatchSelection(observed, object) {
			return true
		}
	}
	return false
}

// MissingChain lists the delivered intermediates that the target reports not to
// hold at the binding. A target that does not say what it holds is neither
// complete nor incomplete: reported is false then, and nothing is listed.
func (s State) MissingChain(key string, delivered pki.Bundle) (missing []*x509.Certificate, reported bool) {
	stored, reported := s.StoredChains[key]
	if !reported {
		return nil, false
	}
	return MissingIntermediates(delivered, stored), true
}

// MissingIntermediates compares what clients need. A target may order the chain
// differently, keep more certificates, or leave out a root: clients bring that.
func MissingIntermediates(delivered pki.Bundle, stored []*x509.Certificate) []*x509.Certificate {
	return slices.DeleteFunc(slices.Clone(delivered.Chain), func(c *x509.Certificate) bool {
		return c.CheckSignatureFrom(c) == nil || slices.ContainsFunc(stored, c.Equal)
	})
}

// ChainRepairNote is the plan entry for a selected certificate whose chain is
// incomplete on the target.
func ChainRepairNote(missing []*x509.Certificate) string {
	names := make([]string, len(missing))
	for i, c := range missing {
		names[i] = c.Subject.CommonName
		if names[i] == "" {
			names[i] = c.Subject.String()
		}
	}
	return "The certificate is already selected, but the target does not have its intermediate certificate " + strings.Join(names, ", ") +
		". The delivery writes the same certificate again with its complete chain."
}

// Adapter is implemented by every target type. Errors are classified with
// package remote. Every write is safe to repeat after reading back.
type Adapter interface {
	Manifest() Manifest
	// CheckBinding refuses an unknown kind or parameters that do not fit it.
	CheckBinding(b Binding) error
	// Identity reads what the device says it is: a value that stays the same for
	// one device across address, name and key changes (a serial number) and
	// differs between devices. Read only. A device that does not say is an error:
	// "cannot tell" must not be taken for "the same device".
	Identity(ctx context.Context, t Target) (string, error)
	// Inventory lists certificate objects and binding values. Read only.
	Inventory(ctx context.Context, t Target) (Inventory, error)
	// Plan says what delivering r to bindings would change. Read only.
	Plan(ctx context.Context, t Target, r Request, bindings []Binding) (Plan, error)
	// Stage prepares delivery and returns the object name. Read only: it
	// changes nothing on the target, so it is safe to repeat after a crash
	// without a read-back. Every change belongs to Import. It must refuse a
	// name that exists with a different certificate.
	Stage(ctx context.Context, t Target, r Request) (string, error)
	// Import creates the certificate object.
	Import(ctx context.Context, t Target, r Request, objectName string) error
	// ChainPresent reports whether the target holds the issuing intermediates
	// it needs to serve the chain. Read only.
	ChainPresent(ctx context.Context, t Target, r Request) (bool, error)
	// ImportChain adds the missing intermediates; present ones are a success.
	ImportChain(ctx context.Context, t Target, r Request) error
	// Bind selects c.To at one binding.
	Bind(ctx context.Context, t Target, b Binding, c Change) error
	// ReadBack reports the object (if named) and the current binding values.
	ReadBack(ctx context.Context, t Target, objectName string, bindings []Binding) (State, error)
	// Rollback restores previously selected objects. previous is keyed by
	// binding key: From is the object to take out, To the one to put back.
	Rollback(ctx context.Context, t Target, bindings []Binding, previous map[string]Change) error
}

// Registry holds the adapters by type.
type Registry struct {
	byType       map[string]Adapter
	readBackOnly map[[2]string]bool
	addressParam map[[2]string]string
	readBackJSON string
}

// NewRegistry builds a registry.
func NewRegistry(list ...Adapter) *Registry {
	return (*Registry)(nil).With(list...)
}

// With creates a registry with additional adapters without modifying the
// caller's registry.
func (r *Registry) With(list ...Adapter) *Registry {
	out := &Registry{byType: map[string]Adapter{}, readBackOnly: map[[2]string]bool{}, addressParam: map[[2]string]string{}}
	if r != nil {
		for kind, a := range r.byType {
			out.byType[kind] = a
		}
	}
	for _, a := range list {
		out.register(a)
	}
	// Build once per registry. Reports and alert reconciliation can process
	// many plans and must use the final adapter for each registered type.
	kinds := [][2]string{}
	for _, m := range out.Manifests() {
		for _, k := range m.BindingKinds {
			key := [2]string{m.Type, k.Kind}
			out.addressParam[key] = k.AddressParam
			if k.ReadBackOnly {
				out.readBackOnly[key] = true
				kinds = append(kinds, key)
			}
		}
	}
	data, _ := json.Marshal(kinds)
	out.readBackJSON = string(data)
	return out
}

func (r *Registry) register(a Adapter) {
	m := a.Manifest()
	if m.Connection != nil {
		for _, h := range m.Connection.OutboundHostTemplates {
			if !h.valid() {
				panic(fmt.Sprintf("adapters: %s declares an invalid outbound host template for %s", m.Type, h.ConfigKey))
			}
		}
	}
	r.byType[m.Type] = a
}

// ForTenant returns the adapters a tenant's cell may use. The default tenant
// (and the combined installation) gets r itself; every other tenant gets a
// copy without the adapters whose manifest declares a platform capability, so
// such a target cannot be created, delivered to or probed there.
func (r *Registry) ForTenant(defaultTenant bool) *Registry {
	if defaultTenant || r == nil {
		return r
	}
	var keep []Adapter
	for _, a := range r.byType {
		if !a.Manifest().Capabilities.PlatformOnly() {
			keep = append(keep, a)
		}
	}
	return NewRegistry(keep...)
}

// ClaimNamespace returns the namespace a device identity of this adapter is
// claimed in, and false when the adapter's identity is not claimable.
func (r *Registry) ClaimNamespace(adapter string) (string, bool) {
	a, err := r.Get(adapter)
	if err != nil {
		return "", false
	}
	ns := a.Manifest().Capabilities.ClaimNamespace
	return ns, ns != ""
}

// Get returns the adapter of a type.
func (r *Registry) Get(t string) (Adapter, error) {
	a, ok := r.byType[t]
	if !ok {
		return nil, fmt.Errorf("adapters: unknown adapter type %q", t)
	}
	return a, nil
}

// ReadBackOnly reports whether a saved listener is ineligible as proof.
func (r *Registry) ReadBackOnly(adapter, kind string, params map[string]string) bool {
	if r == nil {
		return false
	}
	key := [2]string{adapter, kind}
	return r.readBackOnly[key] || r.addressParam[key] != "" && loopback(params[r.addressParam[key]])
}

// PlaceName is how a sentence names one place of an adapter: its own words when
// it has some, otherwise what the manifest calls the kind.
func (r *Registry) PlaceName(adapter string, b Binding) string {
	a, err := r.Get(adapter)
	if err != nil {
		return b.Kind
	}
	if n, ok := a.(PlaceNamer); ok {
		return n.PlaceName(b)
	}
	return KindName(a.Manifest(), b.Kind)
}

// KindName is the manifest's description of a kind without its requirements.
func KindName(m Manifest, kind string) string {
	k, ok := m.BindingKind(kind)
	if !ok || k.Description == "" {
		return kind
	}
	name, _, _ := strings.Cut(k.Description, " (")
	return name
}

// ReadBackOnlyKinds returns JSON pairs of adapter and kind for SQL queries.
func (r *Registry) ReadBackOnlyKinds() string {
	if r == nil || r.readBackJSON == "" {
		return "[]"
	}
	return r.readBackJSON
}

// Manifests lists all manifests by type.
func (r *Registry) Manifests() []Manifest {
	out := make([]Manifest, 0, len(r.byType))
	for _, a := range r.byType {
		out = append(out, a.Manifest())
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Type < out[j].Type })
	return out
}
