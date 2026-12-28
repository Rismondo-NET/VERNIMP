package httpapi

import (
	"context"
	"crypto/x509"
	"net"
	"strconv"
	"strings"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/acmeserver"
	"github.com/Rismondo-NET/VERNIMP/internal/adapters"
	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/deploy"
	"github.com/Rismondo-NET/VERNIMP/internal/leafnames"
	"github.com/Rismondo-NET/VERNIMP/internal/lifecycle"
	"github.com/Rismondo-NET/VERNIMP/internal/pki"
	"github.com/Rismondo-NET/VERNIMP/internal/reports"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/templates"
	"github.com/Rismondo-NET/VERNIMP/internal/workerchan"
)

// The views are the JSON the console reads. They are built field by field from
// stored objects, so nothing is exposed by accident: no secret ids, no key
// material, no password hashes.

func stamp(t time.Time) *string {
	if t.IsZero() {
		return nil
	}
	s := t.UTC().Format(time.RFC3339Nano)
	return &s
}

func list[T any](in []T) []T {
	if in == nil {
		return []T{}
	}
	return in
}

type allowedView struct {
	Allowed bool   `json:"allowed"`
	Reason  string `json:"reason,omitempty"`
}

func allowed(ok bool, reason string) allowedView {
	if ok {
		return allowedView{Allowed: true}
	}
	return allowedView{Reason: reason}
}

type versionView struct {
	ID          string           `json:"id"`
	Number      int              `json:"number"`
	IssuedAt    *string          `json:"issuedAt"`
	NotBefore   *string          `json:"notBefore"`
	NotAfter    *string          `json:"notAfter"`
	Fingerprint string           `json:"fingerprint"`
	LeafNames   *leafnames.Names `json:"leafNames,omitempty"`
	Serial      string           `json:"serial"`
	// KeyFingerprint is the SHA-256 of the public key, on the certificate page.
	KeyFingerprint    string `json:"keyFingerprint,omitempty"`
	ImportRestriction string `json:"importRestriction,omitempty"`
	ImportBindingID   string `json:"importBindingId,omitempty"`
	// CAProfileID issued this version. Set only if the certificate has moved to
	// another CA since.
	CAProfileID string `json:"caProfileId,omitempty"`
	CAProfile   string `json:"caProfile,omitempty"`

	OwnedACME   bool   `json:"ownedAcme,omitempty"`
	DeviceCheck string `json:"deviceCheck,omitempty"`
	// KeyLeaked is set on the certificate page if somebody reported that the
	// private key of this version is compromised.
	KeyLeaked      *keyLeakedView        `json:"keyLeaked,omitempty"`
	ACMERevocation *store.ACMERevocation `json:"acmeRevocation,omitempty"`
	// ADCSDevice is set on the certificate page if AD CS issued this version to
	// a SCEP or EST device.
	ADCSDevice *store.ADCSDeviceVersion `json:"adcsDevice,omitempty"`
	// Use is set on the certificate page for a version that is somewhere.
	Use *versionUse `json:"use,omitempty"`
}

type keyLeakedView struct {
	At *string `json:"at"`
	By string  `json:"by,omitempty"` // empty when the account is gone
}

type endpointView struct {
	BindingID             string           `json:"bindingId"`
	Host                  string           `json:"host"`
	Port                  int              `json:"port"`
	SNI                   string           `json:"sni"`
	ConfiguredFingerprint *string          `json:"configuredFingerprint"`
	ConfiguredReadAt      *string          `json:"configuredReadAt"`
	ServedFingerprint     *string          `json:"servedFingerprint"`
	ServedNames           *leafnames.Names `json:"servedNames,omitempty"`
	ServedIssuer          string           `json:"servedIssuer,omitempty"`
	ServedNotAfter        *string          `json:"servedNotAfter,omitempty"`
	CheckedAt             *string          `json:"checkedAt"`
	FingerprintMatch      *bool            `json:"fingerprintMatch"`
	ChainResult           *string          `json:"chainResult"`
	NameMatch             *bool            `json:"nameMatch"`
	Error                 string           `json:"error,omitempty"`
}

type deploymentView struct {
	Retired            bool   `json:"retired,omitempty"`
	ConsumerRemoved    bool   `json:"consumerRemoved,omitempty"`
	ID                 string `json:"id"`
	CertificateID      string `json:"certificateId"`
	CertificateName    string `json:"certificateName"`
	ConsumerID         string `json:"consumerId"`
	ConsumerName       string `json:"consumerName"`
	VersionID          string `json:"versionId"`
	VersionNumber      int    `json:"versionNumber"`
	VersionFingerprint string `json:"versionFingerprint"`
	JobID              string `json:"jobId"`
	Stage              string `json:"stage"`
	State              string `json:"state"`
	SupersededBy       string `json:"supersededBy,omitempty"`
	// SeparatedFrom is the delivery this service left because its host held it,
	// Service that service. Separated are the services that left this delivery.
	SeparatedFrom string          `json:"separatedFrom,omitempty"`
	Service       *separatedView  `json:"separatedService,omitempty"`
	Separated     []separatedView `json:"separated,omitempty"`

	Error           string            `json:"error,omitempty"`
	ObjectName      string            `json:"objectName"`
	Mode            string            `json:"mode"`
	Cause           string            `json:"cause,omitempty"`
	RollbackJobID   string            `json:"rollbackJobId,omitempty"`
	PreviousBinding map[string]string `json:"previousBinding"`
	Bindings        []placeView       `json:"bindings"`
	IssuedAt        *string           `json:"issuedAt"`
	StagedAt        *string           `json:"stagedAt"`
	ImportedAt      *string           `json:"importedAt"`
	BoundAt         *string           `json:"boundAt"`
	VerifiedAt      *string           `json:"verifiedAt"`
	UpdatedAt       *string           `json:"updatedAt"`
	Endpoints       []endpointView    `json:"endpoints"`
	// RollbackEndpoints are what the probes after a rollback saw.
	RollbackEndpoints []endpointView `json:"rollbackEndpoints"`
	// Failure says why the delivery went wrong, in words and evidence; Error and
	// Cause above stay as they were. Null while nothing has.
	Failure *causeView `json:"failure"`
}

type separatedView struct {
	DeliveryID   string            `json:"deliveryId"`
	State        string            `json:"state"`
	SupersededBy string            `json:"supersededBy,omitempty"`
	BindingID    string            `json:"bindingId"`
	Kind         string            `json:"kind"`
	Params       map[string]string `json:"params"`
}

// placeView is one place a delivery changes. A place without an endpoint can
// never be verified; it ends at "bound".
type placeView struct {
	BindingID             string            `json:"bindingId"`
	Binding               string            `json:"binding"`
	Kind                  string            `json:"kind"`
	Label                 string            `json:"label"`
	Params                map[string]string `json:"params"`
	ControlChannel        bool              `json:"controlChannel"`
	State                 string            `json:"state"`
	SupersededBy          string            `json:"supersededBy,omitempty"`
	Verifiable            bool              `json:"verifiable"`
	ReadBackOnly          bool              `json:"readBackOnly,omitempty"`
	ConfiguredFingerprint *string           `json:"configuredFingerprint,omitempty"`
	ConfiguredReadAt      *string           `json:"configuredReadAt,omitempty"`
	Previous              []string          `json:"previous"`
	Replaces              string            `json:"replaces"`
	RollbackNote          string            `json:"rollbackNote,omitempty"`
	// RestoredUnverified: a rollback wrote the place back but nothing could be
	// probed to prove it.
	RestoredUnverified bool `json:"restoredUnverified"`
}

type certificateView struct {
	OwnerRevision      string                        `json:"ownerRevision"`
	RenewalTimingRange *lifecycle.RenewalTimingRange `json:"renewalTimingRange,omitempty"`

	ACMEPreauthorizedOnly bool `json:"acmePreauthorizedOnly,omitempty"`
	acmeserver.InventorySource
	KeyDeliveryRestricted     bool               `json:"keyDeliveryRestricted,omitempty"`
	KeyComputer               *nameRef           `json:"keyComputer,omitempty"`     // makes every private key and keeps it
	RegistrationFor           []registrationView `json:"registrationFor,omitempty"` // devices of these profiles enroll with it
	RegistrationOnly          bool               `json:"registrationOnly,omitempty"`
	RemovableAfter            *string            `json:"removableAfter,omitempty"` // while a certificate for an outside key is valid
	ID                        string             `json:"id"`
	OwnerTeamID               string             `json:"ownerTeamId,omitempty"`
	OwnerTeamName             string             `json:"ownerTeamName,omitempty"` // list only
	Serial                    string             `json:"serial,omitempty"`        // list only, of the current version
	Name                      string             `json:"name"`
	Names                     []string           `json:"names"`
	TemplateID                string             `json:"templateId"`
	TemplateName              string             `json:"templateName,omitempty"`
	TemplateVersion           int                `json:"templateVersion,omitempty"`
	TemplateVersionID         string             `json:"templateVersionId,omitempty"`
	CommonName                *string            `json:"commonName,omitempty"`
	Subject                   *pki.Subject       `json:"subject,omitempty"`
	SANs                      []pki.SAN          `json:"sans,omitempty"`
	Environment               string             `json:"environment"`
	CAProfile                 string             `json:"caProfile"`
	CAProfileID               string             `json:"caProfileId"`
	DNSProfile                string             `json:"dnsProfile"`
	DNSProfiles               []nameRef          `json:"dnsProfiles"`
	KeyPolicy                 string             `json:"keyPolicy"`
	RenewBeforeDays           int                `json:"renewBeforeDays"`
	Paused                    bool               `json:"paused"`
	State                     string             `json:"state"`
	NotAfter                  *string            `json:"notAfter"`
	RenewAfter                *string            `json:"renewAfter"`
	RenewalStartsAt           *string            `json:"renewalStartsAt"`
	RenewalAfterRestore       string             `json:"renewalAfterRestore,omitempty"`
	RenewalSource             string             `json:"renewalSource"`
	Renewal                   string             `json:"renewal"` // see renewalRule
	RenewalSharePercent       int                `json:"renewalSharePercent,omitempty"`
	RenewalOverrideDoesNotFit bool               `json:"renewalOverrideDoesNotFit"`
	RenewalProblem            string             `json:"renewalProblem"`
	RenewalWindow             *renewalWindowView `json:"renewalWindow"`
	ApprovalNeededBy          *string            `json:"approvalNeededBy"`
	ApprovalGap               string             `json:"approvalGap,omitempty"`
	Archived                  bool               `json:"archived,omitempty"`
	Deleted                   bool               `json:"deleted,omitempty"`
	CreatedAt                 *string            `json:"createdAt"`
	CurrentVersion            int                `json:"currentVersion"`
	IssuedAt                  *string            `json:"issuedAt"` // of the current version
	// LeakedKeyValid: the private key of a version leaked, and that version is
	// neither revoked nor expired.
	LeakedKeyValid   bool `json:"leakedKeyValid,omitempty"`
	VerifiedBindings int  `json:"verifiedBindings"`
	// UnprobedBindings are bound by a delivery of the newest version that
	// succeeded, and name no endpoint: nothing was seen being served.
	UnprobedBindings    int       `json:"unprobedBindings"`
	TotalBindings       int       `json:"totalBindings"`
	PausedBindings      int       `json:"pausedBindings"`
	BindingIDs          *[]string `json:"bindingIds,omitempty"`
	FailedBindings      int       `json:"failedBindings"`
	InProgressBindings  int       `json:"inProgressBindings"`
	NotVerifiedBindings int       `json:"notVerifiedBindings"`

	// NotAfter is the end of the newest version. ServedNotAfter is the earliest
	// end that a place was last seen to serve, null while none is known.
	ServedNotAfter *string      `json:"servedNotAfter"`
	LastCheckedAt  *string      `json:"lastCheckedAt"`
	Seen           string       `json:"seen,omitempty"` // the worst of its places
	Systems        []nameRef    `json:"systems"`
	Status         *statusView  `json:"status,omitempty"`
	Next           *nextView    `json:"next,omitempty"`
	Trouble        *troubleView `json:"trouble,omitempty"`

	// Category is decided by store.Categories and by nothing else.
	Category store.Category `json:"category"`
	// CategoryReason says why one that a device got is with the servers and services.
	CategoryReason     string   `json:"categoryReason,omitempty"`
	EnrollmentProfile  *nameRef `json:"enrollmentProfile,omitempty"` // not for a reader of single teams
	EnrollmentProtocol string   `json:"enrollmentProtocol,omitempty"`
	IntuneReport       string   `json:"intuneReport,omitempty"` // pending, sent or failed
	DeviceState        string   `json:"deviceState,omitempty"`  // see fleet.deviceState
	DeviceReason       string   `json:"deviceReason,omitempty"`
}

type renewalWindowView struct {
	StartAt *string `json:"startAt"`
	EndAt   *string `json:"endAt"`
	ReadAt  *string `json:"readAt"`
}

type certificateDetail struct {
	RevisionLinks  []store.CertificateRevisionLink `json:"revisionLinks,omitempty"`
	Destinations   *[]consumerDetail               `json:"destinations,omitempty"`
	LatestIssueJob *jobView                        `json:"latestIssueJob,omitempty"`
	certificateView
	ADCSRequest     *store.ADCSStatus      `json:"adcsRequest,omitempty"`
	Approval        *struct{}              `json:"approval"`
	Versions        []versionView          `json:"versions"`
	Deployments     []deploymentView       `json:"deployments"`
	Actions         map[string]allowedView `json:"actions"`
	ReissueDelivery string                 `json:"reissueDelivery,omitempty"`
	ReissueJobID    string                 `json:"reissueJobId,omitempty"`
	// PendingChange is a change of the certificate that was ordered and is not done.
	PendingChange *lifecycle.PendingChange `json:"pendingChange,omitempty"`
	// RequesterKey says that the person who sent the CSR holds the private key.
	RequesterKey bool `json:"requesterKey,omitempty"`
	// See Server.platformAdminNeeded.
	PlatformAdminNeeded bool        `json:"platformAdminNeeded,omitempty"`
	Places              []usedPlace `json:"places"`
}

type consumerView struct {
	OwnerRevision       string                          `json:"ownerRevision"`
	DeliveryWindow      *lifecycle.DeliveryWindowStatus `json:"deliveryWindow,omitempty"`
	Blackouts           []blackoutBrief                 `json:"blackouts,omitempty"`
	DeliveriesHeld      *deliveryHoldView               `json:"deliveriesHeld,omitempty"`
	SystemManaged       bool                            `json:"systemManaged,omitempty"`
	AgentPlatform       string                          `json:"agentPlatform,omitempty"`
	ConnectionProfileID string                          `json:"connectionProfileId,omitempty"`
	ID                  string                          `json:"id"`
	OwnerTeamID         string                          `json:"ownerTeamId,omitempty"`
	OwnerTeamName       string                          `json:"ownerTeamName,omitempty"`  // list only
	LastDeliveryAt      *string                         `json:"lastDeliveryAt,omitempty"` // list only
	Name                string                          `json:"name"`
	Adapter             string                          `json:"adapter"`
	AdapterType         string                          `json:"adapterType"`
	Environment         string                          `json:"environment"`
	Connection          string                          `json:"connection"`
	Paused              bool                            `json:"paused"`
	Attention           *string                         `json:"attention"`
	// AttentionCause is Attention in words and evidence.
	AttentionCause   *causeView `json:"attentionCause"`
	Capabilities     []string   `json:"capabilities"`
	VerificationNote string     `json:"verificationNote"`
}

type bindingView struct {
	// DeliveryWindow is the own window of the place, absent when it follows its
	// system. DeliveriesHeld is then what holds deliveries there now, in place
	// of the system's.
	DeliveryWindow *lifecycle.DeliveryWindowStatus `json:"deliveryWindow,omitempty"`
	DeliveriesHeld *deliveryHoldView               `json:"deliveriesHeld,omitempty"`
	// DeliveryWindowReview identifies the window, the certificate and its places
	// here for a change of the window.
	DeliveryWindowReview string            `json:"deliveryWindowReview"`
	KeyRefusals          map[string]string `json:"keyRefusals,omitempty"`
	SwitchPending        bool              `json:"switchPending,omitempty"`
	FirstDelivery        string            `json:"firstDelivery,omitempty"`
	NotOnNewDevice       bool              `json:"notOnNewDevice,omitempty"`
	// Waiting says what a requested first delivery waits for.
	Waiting           *lifecycle.SetupStep `json:"waiting,omitempty"`
	ReviewToken       string               `json:"reviewToken"`
	ID                string               `json:"id"`
	Label             string               `json:"label"`
	Kind              string               `json:"kind"`
	Params            map[string]string    `json:"params"`
	CertificateID     string               `json:"certificateId"`
	CertificateName   string               `json:"certificateName"`
	Endpoints         []endpointView       `json:"endpoints"`
	InactiveEndpoints []store.Endpoint     `json:"inactiveEndpoints,omitempty"`
	Delivered         bool                 `json:"delivered"`          // a delivery ended here
	Imported          bool                 `json:"imported,omitempty"` // its certificate was taken over from here
	// Verification is "probe" when this server checks the binding on the wire,
	// and "none" for read-back only or when no endpoint was named.
	Verification     string          `json:"verification"`
	Deployment       *deploymentView `json:"deployment"`
	UnresolvedImport *causeView      `json:"unresolvedImport,omitempty"`
	// RevokedInUse are the revoked versions this binding still uses. With several
	// endpoints it can be more than one.
	RevokedInUse []revokedUse `json:"revokedInUse,omitempty"`
	// ApprovalNeeded: the requested first delivery, or that of a newer version,
	// waits for an approval.
	ApprovalNeeded bool `json:"approvalNeeded,omitempty"`
	// StartedByPerson: a newer version than the one delivered last does not go
	// to this place by itself.
	StartedByPerson bool `json:"startedByPerson,omitempty"`
	// Redelivery follows a delivery of the newest version that was rolled back
	// or met no answer.
	Redelivery *redeliveryView `json:"redelivery,omitempty"`
	// PlaceProblem says why the adapter would refuse to deliver to this
	// pairing as it stands, for example an LDAPS binding that names another
	// domain controller. Nothing is changed for it: the operator decides.
	PlaceProblem *causeView    `json:"placeProblem,omitempty"`
	ForceRenew   allowedView   `json:"forceRenew"`
	Rollback     allowedView   `json:"rollback"`
	Versions     []versionView `json:"versions"`
}

type consumerDetail struct {
	RetireDeliveryID string `json:"retireDeliveryId,omitempty"`
	// DiscoveryDrafts plan a delivery here and keep the consumer.
	DiscoveryDrafts []store.ConsumerDraft `json:"discoveryDrafts,omitempty"`
	consumerView
	Bindings []bindingView          `json:"bindings"`
	Actions  map[string]allowedView `json:"actions"`
	// Set for one consumer only, see Server.platformAdminNeeded.
	PlatformAdminNeeded bool `json:"platformAdminNeeded,omitempty"`
}

// snapshot loads what the list and detail views join over.
type snapshot struct {
	now           time.Time
	certificates  map[string]store.Certificate
	consumers     map[string]store.Consumer
	versions      map[string][]store.Version // per certificate, newest first
	heads         map[string]store.VersionHead
	bindingCounts map[string]reports.CertificateBindings // list only
	facts         certificateFacts
	cas           map[string]store.CAProfile
	dnsNames      map[string]string
	issuers       map[issuerKey]string
	acmeHolds     map[string]store.ACMERevocation
	keyless       map[string]store.KeylessValidity // read once, when a certificate needs it
	revoked       map[string]bool                  // by leaf fingerprint
	leaked        map[string][]string              // see leakedVersions, read by certificateView
	alerts        map[string]store.Alert           // newest open alert per consumer
	// Unplanned attempts share the configured endpoints of their pairing.
	configured map[deliveryPair][]store.Binding
	// separate is read once, when the first delivery is shown.
	separate   []store.SeparateDelivery
	asked      bool
	scheduleOf lifecycle.ScheduleReader
}

func (sn *snapshot) separated(ctx context.Context, q store.Querier, v *deploymentView) error {
	if !sn.asked {
		var err error
		if sn.separate, err = store.SeparateDeliveries(ctx, q); err != nil {
			return err
		}
		sn.asked = true
	}
	for _, x := range sn.separate {
		part := separatedView{DeliveryID: x.ID, State: x.State, SupersededBy: x.SupersededBy, BindingID: x.BindingID, Kind: x.Kind, Params: x.Params}
		if x.Root == v.ID {
			v.Separated = append(v.Separated, part)
		} else if x.ID == v.ID {
			v.SeparatedFrom, v.Service = x.Root, &part
		}
	}
	return nil
}

// Only decode the public leaf on this version. Never infer its subject
// from the request or join to a certificate outside the caller's scope.
func versionLeaf(v store.Version) *x509.Certificate {
	leaves, err := pki.ParseCertificatesPEM([]byte(v.LeafPEM))
	if err != nil || len(leaves) != 1 || pki.Fingerprint(leaves[0]) != v.Fingerprint {
		return nil
	}
	return leaves[0]
}

func versionNames(v store.Version) *leafnames.Names {
	if leaf := versionLeaf(v); leaf != nil {
		return leafnames.FromCertificate(leaf)
	}
	return nil
}

type issuerKey struct {
	certificateID, fingerprint string
}

// Delivery probes store a fingerprint, not a chain. Resolve only exact leaf
// identities within this certificate. A different served version may be known.
func (sn *snapshot) servedIssuers(certificateID string, endpoints []endpointView) {
	for i := range endpoints {
		e := &endpoints[i]
		if e.CheckedAt == nil || e.Error != "" || e.ServedFingerprint == nil || *e.ServedFingerprint == "" {
			continue
		}
		if sn.issuers == nil {
			sn.issuers = make(map[issuerKey]string)
		}
		key := issuerKey{certificateID, *e.ServedFingerprint}
		if issuer, known := sn.issuers[key]; known {
			e.ServedIssuer = issuer
			continue
		}
		for _, v := range sn.versions[certificateID] {
			if v.Fingerprint != key.fingerprint {
				continue
			}
			if leaf := versionLeaf(v); leaf != nil {
				e.ServedIssuer = leaf.Issuer.String()
			}
			break
		}
		sn.issuers[key] = e.ServedIssuer
	}
}

func (sn *snapshot) versionViews(certificateID string) []versionView {
	all := sn.versions[certificateID]
	out := make([]versionView, 0, len(all))
	for i, v := range all {
		out = append(out, versionView{ID: v.ID, Number: v.Number, IssuedAt: stamp(v.IssuedAt(sn.now)), NotBefore: stamp(v.NotBefore),
			NotAfter: stamp(v.NotAfter), Fingerprint: v.Fingerprint, Serial: v.Serial, LeafNames: versionNames(v),
			ImportRestriction: v.ImportRestriction, ImportBindingID: v.ImportBindingID, DeviceCheck: v.DeviceCheck})
		if r, ok := sn.acmeHolds[v.Fingerprint]; ok {
			out[i].ACMERevocation = &r
		}
	}
	return out
}

// endpoints joins configured endpoints with the latest observation of each, of
// the given purpose. An endpoint never observed has null results, not false ones.
func endpoints(bindingID string, configured []store.Endpoint, observations []store.Observation, purpose string, read *store.DeploymentBinding) []endpointView {
	out := make([]endpointView, 0, len(configured))
	for _, e := range configured {
		sni := e.SNI
		if sni == "" {
			sni = e.Host
		}
		v := endpointView{BindingID: bindingID, Host: e.Host, Port: e.Port, SNI: sni}
		// The configured fingerprint comes from the API read-back, sometimes
		// inferred from the native selection. A separate probe observes TLS.
		if read != nil && (read.ConfiguredFP != "" || !read.ConfiguredRead.IsZero()) {
			v.ConfiguredFingerprint, v.ConfiguredReadAt = &read.ConfiguredFP, stamp(read.ConfiguredRead)
		}
		// History is oldest first. Stop at the latest matching probe, even
		// when it failed and has no leaf to compare.
		for i := len(observations) - 1; i >= 0; i-- {
			o := observations[i]
			if o.Purpose != purpose || o.BindingID != bindingID || o.Host != e.Host || o.Port != e.Port || (o.SNI != e.SNI && o.SNI != sni) {
				continue
			}
			v.CheckedAt, v.ChainResult, v.Error = stamp(o.Checked), &o.ChainResult, o.Error
			if o.ServedLeafFP != "" {
				v.ServedNotAfter = stamp(o.ServedNotAfter)
				v.ServedNames = o.ServedNames
				v.ServedFingerprint, v.FingerprintMatch, v.NameMatch = &o.ServedLeafFP, &o.FingerprintMatch, &o.NameMatch
			}
			break
		}
		out = append(out, v)
	}
	return out
}

func (s *Server) deploymentView(ctx context.Context, sn *snapshot, d store.Deployment, places []store.DeploymentBinding, observations []store.Observation) (deploymentView, error) {
	q := s.Service.DB.SQL()
	v := deploymentView{
		Retired: d.Retired, ConsumerRemoved: sn.consumers[d.ConsumerID].Removed,
		ID: d.ID, CertificateID: d.CertificateID, CertificateName: sn.certificates[d.CertificateID].Name,
		ConsumerID: d.ConsumerID, ConsumerName: sn.consumers[d.ConsumerID].Name, VersionID: d.VersionID,
		JobID: d.JobID, Stage: d.Stage, State: d.State, SupersededBy: d.SupersededBy, Error: d.LastError, ObjectName: d.ObjectName, Mode: d.Mode,
		Cause: d.Cause, RollbackJobID: d.RollbackJobID, PreviousBinding: map[string]string{}, Bindings: []placeView{},
		StagedAt: stamp(d.Staged), ImportedAt: stamp(d.Imported), BoundAt: stamp(d.Bound), VerifiedAt: stamp(d.Verified), UpdatedAt: stamp(d.Updated),
		Endpoints: []endpointView{}, RollbackEndpoints: []endpointView{},
	}
	if err := sn.separated(ctx, q, &v); err != nil {
		return v, err
	}
	deploy.ApplyProbePolicy(s.Service.Adapters, sn.consumers[d.ConsumerID].Adapter, places)
	v.Failure = deliveryCause(d, places)
	s.connectionGuidance(ctx, d.ID, v.Failure)
	if err := s.windowGuidance(ctx, sn, d, v.Failure); err != nil {
		return v, err
	}
	for _, ver := range sn.versions[d.CertificateID] {
		if ver.ID == d.VersionID {
			v.VersionNumber, v.VersionFingerprint, v.IssuedAt = ver.Number, ver.Fingerprint, stamp(ver.IssuedAt(sn.now))
			break
		}
	}
	a, _ := s.Service.Adapters.Get(sn.consumers[d.ConsumerID].Adapter)
	_, atomic := a.(adapters.AtomicBindingAdapter)
	var manifest adapters.Manifest
	if a != nil {
		manifest = a.Manifest()
	}
	for _, p := range places {
		v.PreviousBinding[p.Key] = strings.Join(p.Previous, ", ")
		kind, _ := manifest.KindAt(p.Kind, p.Params)
		// An old delivery may have reached "verified" on unrelated listeners.
		if kind.ReadBackOnly && v.Stage == "verified" {
			v.Stage, v.VerifiedAt = "bound", nil
		}
		place := placeView{BindingID: p.BindingID, Binding: p.Key, Kind: p.Kind, Label: adapters.KindName(manifest, p.Kind), Params: p.Params, ControlChannel: p.ControlChannel,
			State: p.State, SupersededBy: p.SupersededBy, Verifiable: !kind.ReadBackOnly && len(p.Endpoints) > 0, ReadBackOnly: kind.ReadBackOnly,
			Previous: list(p.Previous), Replaces: p.Replaces,
			RestoredUnverified: p.RestoredUnverified()}
		if atomic {
			place.RollbackNote = deploy.AtomicRollbackNote(p, d.ObjectName)
		}
		emptySelection := p.ConfiguredFP == "" && !p.ConfiguredRead.IsZero()
		if emptySelection || (kind.ReadBackOnly && p.ConfiguredFP != "") {
			place.ConfiguredFingerprint, place.ConfiguredReadAt = &p.ConfiguredFP, stamp(p.ConfiguredRead)
		}
		v.Bindings = append(v.Bindings, place)
		v.Endpoints = append(v.Endpoints, endpoints(p.BindingID, p.Endpoints, observations, "deploy", &p)...)
		v.RollbackEndpoints = append(v.RollbackEndpoints, rolledBack(endpoints(p.BindingID, p.Endpoints, observations, "rollback", &p))...)
	}
	sn.servedIssuers(d.CertificateID, v.Endpoints)
	sn.servedIssuers(d.CertificateID, v.RollbackEndpoints)
	if len(places) == 0 && !d.Retired {
		// Not planned yet: show what is configured.
		key := deliveryPair{d.ConsumerID, d.CertificateID}
		bindings, ok := sn.configured[key]
		if !ok {
			var err error
			bindings, err = store.ListBindings(ctx, q, d.ConsumerID, d.CertificateID)
			if err != nil {
				return v, err
			}
			sn.configured[key] = bindings
		}
		own := v.Service
		for _, b := range bindings {
			if b.FirstDelivery != "" || own != nil && own.BindingID != b.ID {
				continue
			}
			if k, _ := manifest.KindAt(b.Kind, b.Params); !k.ReadBackOnly {
				v.Endpoints = append(v.Endpoints, endpoints(b.ID, b.Endpoints, nil, "deploy", nil)...)
			}
		}
	}
	return v, nil
}

// rolledBack keeps the endpoints that were probed after a rollback.
func rolledBack(all []endpointView) []endpointView {
	out := []endpointView{}
	for _, e := range all {
		if e.CheckedAt != nil {
			out = append(out, e)
		}
	}
	return out
}

// certificateView needs the certificate in loadCertificateFacts first.
func (s *Server) certificateView(ctx context.Context, sn *snapshot, c store.Certificate, includeBindingIDs bool) (certificateView, error) {
	q := s.Service.DB.SQL()
	v := certificateView{ID: c.ID, OwnerTeamID: c.OwnerTeamID, OwnerRevision: store.EditRevision(c.ID, c.OwnerTeamID), Name: c.Name, Names: list(c.Names), Environment: c.Environment, KeyPolicy: c.KeyPolicy,
		ACMEPreauthorizedOnly: c.ACMEPreauthorizedOnly,
		RenewBeforeDays:       c.RenewBeforeDays, Paused: c.Paused, Archived: c.Archived, Deleted: c.Deleted, CreatedAt: stamp(c.Created)}
	var err error
	source := sn.facts.sources[c.ID]
	v.InventorySource = source
	ca, cached := sn.cas[c.CAProfileID]
	if !cached {
		ca, err = store.GetCAProfile(ctx, q, c.CAProfileID)
		if err != nil {
			return v, err
		}
		sn.cas[ca.ID] = ca
	}
	v.CAProfile, v.CAProfileID = ca.Name, ca.ID
	if ca.Source == store.CASourceManual && source.Source == "" {
		v.RenewalSource = ca.Source
	}
	v.TemplateVersionID = c.TemplateVersionID
	v.TemplateID = c.TemplateID
	if v.TemplateID == "" {
		v.TemplateID = templates.DefaultID
	} else {
		pin, ok := sn.facts.pins[c.ID]
		if !ok {
			return v, store.ErrNotFound
		}
		v.TemplateName, v.TemplateVersion = pin.Name, pin.Version
	}
	if c.Identity != nil {
		v.CommonName, v.Subject, v.SANs = &c.Identity.CommonName, &c.Identity.Subject, c.Identity.SANs
	}
	v.DNSProfiles = []nameRef{}
	var dnsNames []string
	for _, id := range c.DNSProfileIDs {
		name, cached := sn.dnsNames[id]
		if !cached {
			dns, err := store.GetDNSProfile(ctx, q, id)
			if err != nil {
				return v, err
			}
			name = dns.Name
			sn.dnsNames[id] = name
		}
		v.DNSProfiles = append(v.DNSProfiles, nameRef{ID: id, Name: name})
		dnsNames = append(dnsNames, name)
	}
	// dnsProfile is kept for readers of the first version of the API: the names
	// of the profiles, comma-separated.
	v.DNSProfile = strings.Join(dnsNames, ", ")
	if sn.leaked == nil {
		if sn.leaked, err = leakedVersions(ctx, q, sn.now); err != nil {
			return v, err
		}
	}
	_, v.LeakedKeyValid = sn.leaked[c.ID]
	if computer, ok := sn.facts.keyComputers[c.ID]; ok {
		v.KeyComputer = &computer
	}
	head := sn.heads[c.ID]
	var expiry, renewal *time.Time
	var revoked bool
	if head.Number > 0 {
		version := head.Version
		revoked = sn.revoked[version.Fingerprint]
		expiry = &version.NotAfter
		v.CurrentVersion = head.Number
		v.IssuedAt = stamp(version.IssuedAt(sn.now))
		v.NotAfter = stamp(version.NotAfter)
		v.KeyDeliveryRestricted = version.KeySecretID == "" || version.ImportRestriction != "" || source.Source != ""
	} else {
		v.KeyDeliveryRestricted = source.Source != "" || sn.facts.requested[c.ID] || v.KeyComputer != nil
	}
	v.RegistrationOnly = store.RegistrationOnly(c.ID)
	if v.RegistrationFor = sn.facts.registrations[c.ID]; v.RegistrationOnly || len(v.RegistrationFor) > 0 {
		v.KeyDeliveryRestricted = true
	}
	if head.Number > 0 && head.Version.KeySecretID == "" && !c.Archived {
		if sn.keyless == nil {
			if sn.keyless, err = store.KeylessCertificatesValid(ctx, q, sn.now); err != nil {
				return v, err
			}
		}
		if valid, ok := sn.keyless[c.ID]; ok && (valid.CSR || source.Source != "") {
			v.RemovableAfter = stamp(valid.Until)
		}
	}
	if head.Number > 0 && source.Source == "" {
		plan := sn.facts.plans[c.ID]
		v.RenewalTimingRange = &plan.TimingRange
		start := plan.OrderAt()
		if !start.IsZero() {
			renewal = &start
		}
		v.RenewalStartsAt, v.RenewalSource, v.RenewalSharePercent = stamp(start), plan.Source, plan.Share
		v.RenewalAfterRestore = plan.RestoreNote
		v.RenewAfter = v.RenewalStartsAt // compatibility with older console builds
		v.RenewalOverrideDoesNotFit, v.RenewalProblem = plan.OverrideDoesNotFit, plan.ARI.Problem
		if plan.Source == "ari" {
			v.RenewalWindow = &renewalWindowView{stamp(plan.ARI.Start), stamp(plan.ARI.End), stamp(plan.ARI.Read)}
		}
		if need := sn.facts.needs[c.ID]; need != nil {
			v.ApprovalNeededBy = stamp(need.NeededBy)
			// Only disclose which action is missing, never a hidden team's bindings.
			v.ApprovalGap = need.ActionGap()
		}
	} else if source.Source == "" {
		r := lifecycle.UnissuedRenewalRange()
		v.RenewalTimingRange = &r
	}
	v.State = reports.CertificateState(sn.now, expiry, renewal, c.Paused, source.Source != "", revoked)
	bindings := sn.bindingCounts[c.ID]
	counts := bindings.BindingCounts
	if sn.bindingCounts == nil {
		counts, err = reports.CountBindings(ctx, q, c.ID, head.Version.ID, nil, s.Service.Adapters)
		if err != nil {
			return v, err
		}
	}
	if includeBindingIDs {
		ids := list(bindings.IDs)
		v.BindingIDs = &ids
	}
	v.TotalBindings, v.VerifiedBindings, v.UnprobedBindings = counts.Total, counts.Verified, counts.Unprobed
	v.PausedBindings = counts.Paused
	v.FailedBindings, v.InProgressBindings, v.NotVerifiedBindings = counts.Failed, counts.InProgress, counts.NotVerified
	return v, nil
}

func (s *Server) consumerView(ctx context.Context, sn *snapshot, c store.Consumer) (consumerView, error) {
	v := consumerView{DeliveryWindow: lifecycle.ConsumerDeliveryWindow(c, sn.now), ID: c.ID, OwnerTeamID: c.OwnerTeamID, OwnerRevision: store.EditRevision(c.ID, c.OwnerTeamID), Name: c.Name, AdapterType: c.Adapter, Adapter: c.Adapter, Environment: c.Environment, Paused: c.Paused,
		Capabilities:     []string{},
		VerificationNote: "Only the check made by this server sets Verified. It proves which certificate the listener serves, not that a sign-in over it works."}
	v.Blackouts, v.DeliveriesHeld = deliveryRules(lifecycle.SystemSchedule(c), sn.now)
	conn, err := store.GetConnectionProfile(ctx, s.Service.DB.SQL(), c.ConnectionProfileID)
	if err != nil {
		return v, err
	}
	v.Connection = net.JoinHostPort(conn.Host, strconv.Itoa(conn.Port))
	scoped := !authz.VisibleOwner(ctx, "")
	if !scoped {
		v.ConnectionProfileID = conn.ID
	}
	if scoped {
		v.Connection = ""
		if err := authz.CheckTeamConnection(ctx, s.Service.DB.SQL(), c.OwnerTeamID, c.ConnectionProfileID); err == nil {
			v.Connection = conn.Name
		} else if err != authz.ErrRole {
			return v, err
		}
	}
	if a, err := s.Service.Adapters.Get(c.Adapter); err == nil {
		m := a.Manifest()
		v.SystemManaged = m.Capabilities.InProcess
		if m.Capabilities.InProcess && !scoped {
			v.Connection = "this server"
		}
		if m.Capabilities.AsyncExternalActor && v.Connection != "" {
			v.AgentPlatform, err = workerchan.ConnectionPlatform(ctx, s.Service.DB.SQL(), conn.ID)
			if err != nil {
				return v, err
			}
		}
		v.Adapter = m.DisplayName
		if m.Capabilities.ReceivesPrivateKey {
			v.Capabilities = append(v.Capabilities, "Receives the private key.")
		}
		if m.Capabilities.BindingAffectsControlChannel {
			v.Capabilities = append(v.Capabilities, "Some bindings change the certificate of the connection VERNIMP uses to manage it.")
		}
	}
	if v.Connection != "" && conn.Status != store.StatusOK {
		ev := map[string]any{"consumerName": c.Name}
		if !scoped {
			ev["connectionProfileId"], ev["connectionProfile"] = conn.ID, conn.Name
		}
		v.AttentionCause = newCause(cause.Cause{Code: cause.CredentialRejected, Evidence: ev}, false, "error")
		v.Attention = &v.AttentionCause.Summary
	}
	if a, ok := sn.alerts[c.ID]; ok && v.Attention == nil {
		v.Attention = &a.Message
		v.AttentionCause, _, _, err = s.describeAlert(ctx, a, sn.scheduleOf)
		if err != nil {
			return v, err
		}
	}
	return v, nil
}

// nameRef is an object with the name an operator knows it by.
type nameRef struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}
