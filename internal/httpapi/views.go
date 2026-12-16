package httpapi

import (
	"context"
	"crypto/x509"
	"net"
	"slices"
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
	ID                string           `json:"id"`
	Number            int              `json:"number"`
	IssuedAt          *string          `json:"issuedAt"`
	NotBefore         *string          `json:"notBefore"`
	NotAfter          *string          `json:"notAfter"`
	Fingerprint       string           `json:"fingerprint"`
	LeafNames         *leafnames.Names `json:"leafNames,omitempty"`
	Serial            string           `json:"serial"`
	ImportRestriction string           `json:"importRestriction,omitempty"`
	ImportBindingID   string           `json:"importBindingId,omitempty"`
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
	Retired            bool              `json:"retired,omitempty"`
	ConsumerRemoved    bool              `json:"consumerRemoved,omitempty"`
	ID                 string            `json:"id"`
	CertificateID      string            `json:"certificateId"`
	CertificateName    string            `json:"certificateName"`
	ConsumerID         string            `json:"consumerId"`
	ConsumerName       string            `json:"consumerName"`
	VersionID          string            `json:"versionId"`
	VersionNumber      int               `json:"versionNumber"`
	VersionFingerprint string            `json:"versionFingerprint"`
	JobID              string            `json:"jobId"`
	Stage              string            `json:"stage"`
	State              string            `json:"state"`
	SupersededBy       string            `json:"supersededBy,omitempty"`
	Error              string            `json:"error,omitempty"`
	ObjectName         string            `json:"objectName"`
	Mode               string            `json:"mode"`
	Cause              string            `json:"cause,omitempty"`
	RollbackJobID      string            `json:"rollbackJobId,omitempty"`
	PreviousBinding    map[string]string `json:"previousBinding"`
	Bindings           []placeView       `json:"bindings"`
	IssuedAt           *string           `json:"issuedAt"`
	StagedAt           *string           `json:"stagedAt"`
	ImportedAt         *string           `json:"importedAt"`
	BoundAt            *string           `json:"boundAt"`
	VerifiedAt         *string           `json:"verifiedAt"`
	UpdatedAt          *string           `json:"updatedAt"`
	Endpoints          []endpointView    `json:"endpoints"`
	// RollbackEndpoints are what the probes after a rollback saw.
	RollbackEndpoints []endpointView `json:"rollbackEndpoints"`
	// Failure says why the delivery went wrong, in words and evidence; Error and
	// Cause above stay as they were. Null while nothing has.
	Failure *causeView `json:"failure"`
}

// placeView is one place a delivery changes. A place without an endpoint can
// never be verified; it ends at "bound".
type placeView struct {
	BindingID             string            `json:"bindingId"`
	Binding               string            `json:"binding"`
	Kind                  string            `json:"kind"`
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
	ACMEPreauthorizedOnly bool `json:"acmePreauthorizedOnly,omitempty"`
	acmeserver.InventorySource
	KeyDeliveryRestricted     bool               `json:"keyDeliveryRestricted,omitempty"`
	ID                        string             `json:"id"`
	OwnerTeamID               string             `json:"ownerTeamId,omitempty"`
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
	RenewalSource             string             `json:"renewalSource"`
	RenewalOverrideDoesNotFit bool               `json:"renewalOverrideDoesNotFit"`
	RenewalProblem            string             `json:"renewalProblem"`
	RenewalWindow             *renewalWindowView `json:"renewalWindow"`
	ApprovalNeededBy          *string            `json:"approvalNeededBy"`
	ApprovalGap               string             `json:"approvalGap,omitempty"`
	Archived                  bool               `json:"archived,omitempty"`
	CurrentVersion            int                `json:"currentVersion"`
	VerifiedBindings          int                `json:"verifiedBindings"`
	// UnprobedBindings are bound by a delivery of the newest version that
	// succeeded, and name no endpoint: nothing was seen being served.
	UnprobedBindings    int       `json:"unprobedBindings"`
	TotalBindings       int       `json:"totalBindings"`
	PausedBindings      int       `json:"pausedBindings"`
	BindingIDs          *[]string `json:"bindingIds,omitempty"`
	FailedBindings      int       `json:"failedBindings"`
	InProgressBindings  int       `json:"inProgressBindings"`
	NotVerifiedBindings int       `json:"notVerifiedBindings"`
}

type renewalWindowView struct {
	StartAt *string `json:"startAt"`
	EndAt   *string `json:"endAt"`
	ReadAt  *string `json:"readAt"`
}

type certificateDetail struct {
	Destinations   *[]consumerDetail `json:"destinations,omitempty"`
	LatestIssueJob *jobView          `json:"latestIssueJob,omitempty"`
	certificateView
	ADCSRequest     *store.ADCSStatus      `json:"adcsRequest,omitempty"`
	Approval        *struct{}              `json:"approval"`
	Versions        []versionView          `json:"versions"`
	Deployments     []deploymentView       `json:"deployments"`
	Actions         map[string]allowedView `json:"actions"`
	ReissueDelivery string                 `json:"reissueDelivery,omitempty"`
}

type consumerView struct {
	DeliveryWindow      *lifecycle.DeliveryWindowStatus `json:"deliveryWindow,omitempty"`
	SystemManaged       bool                            `json:"systemManaged,omitempty"`
	AgentPlatform       string                          `json:"agentPlatform,omitempty"`
	ConnectionProfileID string                          `json:"connectionProfileId,omitempty"`
	ID                  string                          `json:"id"`
	OwnerTeamID         string                          `json:"ownerTeamId,omitempty"`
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
	ReviewToken     string            `json:"reviewToken"`
	ID              string            `json:"id"`
	Label           string            `json:"label"`
	Kind            string            `json:"kind"`
	Params          map[string]string `json:"params"`
	CertificateID   string            `json:"certificateId"`
	CertificateName string            `json:"certificateName"`
	Endpoints       []endpointView    `json:"endpoints"`
	// Verification is "probe" when this server checks the binding on the wire,
	// and "none" when the operator named no endpoint: it ends at "bound".
	Verification     string          `json:"verification"`
	Deployment       *deploymentView `json:"deployment"`
	UnresolvedImport *causeView      `json:"unresolvedImport,omitempty"`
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
	consumerView
	Bindings []bindingView          `json:"bindings"`
	Actions  map[string]allowedView `json:"actions"`
}

// snapshot loads what the list and detail views join over.
type snapshot struct {
	now          time.Time
	certificates map[string]store.Certificate
	consumers    map[string]store.Consumer
	versions     map[string][]store.Version // per certificate, newest first
	issuers      map[issuerKey]string
	revoked      map[string]bool    // by leaf fingerprint
	deployments  []store.Deployment // newest first
	places       map[string][]store.DeploymentBinding
	alerts       []store.Alert
}

// certificateSnapshot keeps the visible certificates in name order. The
// certificate list gets binding counts from reports.CountBindings and
// doesn't need to load the full delivery history.
func (s *Server) certificateSnapshot(ctx context.Context, q store.Querier) (*snapshot, []store.Certificate, error) {
	out := &snapshot{now: s.Service.Clock.Now(), certificates: map[string]store.Certificate{}, versions: map[string][]store.Version{}}
	certs, err := store.ListCertificates(ctx, q)
	if err != nil {
		return nil, nil, err
	}
	certs = slices.DeleteFunc(certs, func(c store.Certificate) bool {
		return !authz.VisibleOwner(ctx, c.OwnerTeamID)
	})
	for _, c := range certs {
		out.certificates[c.ID] = c
		if out.versions[c.ID], err = store.ListVersions(ctx, q, c.ID); err != nil {
			return nil, nil, err
		}
	}
	if out.revoked, err = reports.RevokedFingerprints(ctx, q); err != nil {
		return nil, nil, err
	}
	return out, certs, nil
}

func (s *Server) snapshot(ctx context.Context) (*snapshot, error) {
	return s.snapshotFrom(ctx, s.db())
}

func (s *Server) snapshotFrom(ctx context.Context, q store.Querier) (*snapshot, error) {
	out, _, err := s.certificateSnapshot(ctx, q)
	if err != nil {
		return nil, err
	}
	out.consumers = map[string]store.Consumer{}
	consumers, err := store.ListDeliveryConsumers(ctx, q)
	if err != nil {
		return nil, err
	}
	for _, c := range consumers {
		if authz.VisibleOwner(ctx, c.OwnerTeamID) {
			out.consumers[c.ID] = c
		}
	}
	if out.deployments, err = store.ListDeployments(ctx, q, ""); err != nil {
		return nil, err
	}
	out.places = map[string][]store.DeploymentBinding{}
	if !authz.VisibleOwner(ctx, "") {
		out.deployments = slices.DeleteFunc(out.deployments, func(d store.Deployment) bool {
			_, cert := out.certificates[d.CertificateID]
			_, consumer := out.consumers[d.ConsumerID]
			return !cert || !consumer
		})
	}
	for _, d := range out.deployments {
		if out.places[d.ID], err = store.ListDeploymentBindings(ctx, q, d.ID); err != nil {
			return nil, err
		}
	}
	out.alerts, err = store.ListAlerts(ctx, q)
	return out, err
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
		out = append(out, versionView{ID: v.ID, Number: len(all) - i, IssuedAt: stamp(v.IssuedAt(sn.now)), NotBefore: stamp(v.NotBefore),
			NotAfter: stamp(v.NotAfter), Fingerprint: v.Fingerprint, Serial: v.Serial, LeafNames: versionNames(v),
			ImportRestriction: v.ImportRestriction, ImportBindingID: v.ImportBindingID})
	}
	return out
}

// latest returns the newest deployment of a certificate to a consumer.
func (sn *snapshot) latest(consumerID, certificateID string) (store.Deployment, bool) {
	var best store.Deployment
	found := false
	for _, d := range sn.deployments {
		if !d.Retired && d.ConsumerID == consumerID && d.CertificateID == certificateID && (!found || d.Created.After(best.Created)) {
			best, found = d, true
		}
	}
	return best, found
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

func (s *Server) deploymentView(ctx context.Context, sn *snapshot, d store.Deployment) (deploymentView, error) {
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
	v.Failure = deliveryCause(d, sn.places[d.ID])
	for i, ver := range sn.versions[d.CertificateID] {
		if ver.ID == d.VersionID {
			v.VersionNumber, v.VersionFingerprint, v.IssuedAt = len(sn.versions[d.CertificateID])-i, ver.Fingerprint, stamp(ver.IssuedAt(sn.now))
			break
		}
	}
	observations, err := store.ListObservations(ctx, q, d.ID)
	if err != nil {
		return v, err
	}
	places := sn.places[d.ID]
	a, _ := s.Service.Adapters.Get(sn.consumers[d.ConsumerID].Adapter)
	_, atomic := a.(adapters.AtomicBindingAdapter)
	var manifest adapters.Manifest
	if a != nil {
		manifest = a.Manifest()
	}
	for _, p := range places {
		v.PreviousBinding[p.Key] = strings.Join(p.Previous, ", ")
		kind, _ := manifest.BindingKind(p.Kind)
		place := placeView{BindingID: p.BindingID, Binding: p.Key, Kind: p.Kind, Params: p.Params, ControlChannel: p.ControlChannel,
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
		bindings, err := store.ListBindings(ctx, q, d.ConsumerID, d.CertificateID)
		if err != nil {
			return v, err
		}
		for _, b := range bindings {
			v.Endpoints = append(v.Endpoints, endpoints(b.ID, b.Endpoints, nil, "deploy", nil)...)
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

func (s *Server) certificateView(ctx context.Context, sn *snapshot, c store.Certificate, includeBindingIDs bool) (certificateView, error) {
	q := s.Service.DB.SQL()
	v := certificateView{ID: c.ID, OwnerTeamID: c.OwnerTeamID, Name: c.Name, Names: list(c.Names), Environment: c.Environment, KeyPolicy: c.KeyPolicy,
		ACMEPreauthorizedOnly: c.ACMEPreauthorizedOnly,
		RenewBeforeDays:       c.RenewBeforeDays, Paused: c.Paused, Archived: c.Archived}
	source, err := acmeserver.CertificateSource(ctx, q, c.ID)
	if err != nil {
		return v, err
	}
	v.InventorySource = source
	ca, err := store.GetCAProfile(ctx, q, c.CAProfileID)
	if err != nil {
		return v, err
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
		v.TemplateName, v.TemplateVersion, err = store.CertificateTemplatePinLabel(ctx, q, c)
		if err != nil {
			return v, err
		}
	}
	if c.Identity != nil {
		v.CommonName, v.Subject, v.SANs = &c.Identity.CommonName, &c.Identity.Subject, c.Identity.SANs
	}
	v.DNSProfiles = []nameRef{}
	var dnsNames []string
	for _, id := range c.DNSProfileIDs {
		dns, err := store.GetDNSProfile(ctx, q, id)
		if err != nil {
			return v, err
		}
		v.DNSProfiles = append(v.DNSProfiles, nameRef{ID: dns.ID, Name: dns.Name})
		dnsNames = append(dnsNames, dns.Name)
	}
	// dnsProfile is kept for readers of the first version of the API: the names
	// of the profiles, comma-separated.
	v.DNSProfile = strings.Join(dnsNames, ", ")
	versions := sn.versions[c.ID]
	var expiry, renewal *time.Time
	var versionID string
	var revoked bool
	if len(versions) > 0 {
		version := versions[0]
		revoked = sn.revoked[version.Fingerprint]
		expiry, versionID = &version.NotAfter, version.ID
		v.CurrentVersion = len(versions)
		v.NotAfter = stamp(versions[0].NotAfter)
		v.KeyDeliveryRestricted = version.KeySecretID == "" || version.ImportRestriction != "" || source.Source != ""
	} else if source.Source != "" {
		v.KeyDeliveryRestricted = true
	} else if v.KeyDeliveryRestricted, err = store.HasCertificatePublicCSR(ctx, q, c.ID); err != nil {
		return v, err
	}
	if len(versions) > 0 && source.Source == "" {
		plan, err := s.Service.RenewalPlanForReport(ctx, c, versions[0], sn.now)
		if err != nil {
			return v, err
		}
		start := plan.OrderAt()
		if !start.IsZero() {
			renewal = &start
		}
		v.RenewalStartsAt, v.RenewalSource = stamp(start), plan.Source
		v.RenewAfter = v.RenewalStartsAt // compatibility with older console builds
		v.RenewalOverrideDoesNotFit, v.RenewalProblem = plan.OverrideDoesNotFit, plan.ARI.Problem
		if plan.Source == "ari" {
			v.RenewalWindow = &renewalWindowView{stamp(plan.ARI.Start), stamp(plan.ARI.End), stamp(plan.ARI.Read)}
		}
		need, err := s.Service.RenewalApproval(ctx, c, plan)
		if err != nil {
			return v, err
		}
		if need != nil {
			v.ApprovalNeededBy = stamp(need.NeededBy)
			// Only disclose which action is missing, never a hidden team's bindings.
			v.ApprovalGap = need.ActionGap()
		}
	}
	v.State = reports.CertificateState(sn.now, expiry, renewal, c.Paused, source.Source != "", revoked)
	if includeBindingIDs {
		v.BindingIDs = &[]string{}
	}
	counts, err := reports.CountBindings(ctx, q, c.ID, versionID, v.BindingIDs)
	if err != nil {
		return v, err
	}
	v.TotalBindings, v.VerifiedBindings, v.UnprobedBindings = counts.Total, counts.Verified, counts.Unprobed
	v.PausedBindings = counts.Paused
	v.FailedBindings, v.InProgressBindings, v.NotVerifiedBindings = counts.Failed, counts.InProgress, counts.NotVerified
	return v, nil
}

func (s *Server) consumerView(ctx context.Context, sn *snapshot, c store.Consumer) (consumerView, error) {
	v := consumerView{DeliveryWindow: lifecycle.ConsumerDeliveryWindow(c, sn.now), ID: c.ID, OwnerTeamID: c.OwnerTeamID, Name: c.Name, AdapterType: c.Adapter, Adapter: c.Adapter, Environment: c.Environment, Paused: c.Paused,
		Capabilities:     []string{},
		VerificationNote: "Only the check made by this server sets Verified. It proves which certificate the listener serves, not that a sign-in over it works."}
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
		msg := "The system rejected the credential. Nothing calls it until it is replaced."
		v.Attention = &msg
		v.AttentionCause = newCause(cause.Cause{Code: cause.CredentialRejected}, false, "error")
	}
	for _, a := range sn.alerts {
		if v.Attention == nil && a.State == "open" && a.ObjectType == "consumer" && a.ObjectID == c.ID {
			msg := a.Message
			v.Attention = &msg
			v.AttentionCause, _, _ = s.alertCause(ctx, sn, a)
		}
	}
	return v, nil
}

// nameRef is an object with the name an operator knows it by.
type nameRef struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}
