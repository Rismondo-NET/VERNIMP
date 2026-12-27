package acme

import (
	"cmp"
	"context"
	"crypto"
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"encoding/json"
	"errors"
	"log/slog"
	"maps"
	"math/rand/v2"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	legoacme "github.com/go-acme/lego/v4/acme"

	"github.com/Rismondo-NET/VERNIMP/internal/approval"
	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/cacatalogue"
	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/dnscheck"
	"github.com/Rismondo-NET/VERNIMP/internal/dnsplan"
	"github.com/Rismondo-NET/VERNIMP/internal/dnsprovider"
	"github.com/Rismondo-NET/VERNIMP/internal/engine"
	"github.com/Rismondo-NET/VERNIMP/internal/keystore"
	"github.com/Rismondo-NET/VERNIMP/internal/keyuse"
	"github.com/Rismondo-NET/VERNIMP/internal/netguard"
	"github.com/Rismondo-NET/VERNIMP/internal/pki"
	"github.com/Rismondo-NET/VERNIMP/internal/remote"
	"github.com/Rismondo-NET/VERNIMP/internal/secretstore"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/templates"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

// Kind is the job kind of an issuance.
const Kind = "issue"

// ParamCertificate names the certificate in the job parameters.
const ParamCertificate = "certificate_id"

// ConditionIssuance is the alert condition of a certificate that cannot be issued.
const ConditionIssuance = "issuance_failed"

// approvalMissing is the cause code of a job parked for an approval. It has a
// name of its own because some functions here have a parameter called cause.
const approvalMissing = cause.ApprovalMissing

// Order states.
const (
	orderCreating   = "creating"
	orderOpen       = "open"
	orderFinalizing = "finalizing"
	orderValid      = "valid"
	orderAbandoned  = "abandoned"
	orderFailed     = "failed"
)

const (
	stepAccount   = "account"
	stepOrder     = "order"
	stepAuthorize = "authorize"
	stepValidate  = "validate"
	stepFinalize  = "finalize"
	stepDownload  = "download"
	stepCleanup   = "cleanup"
)

// Issuer is the engine handler for issue jobs. One issue job is one issue
// intent: it owns at most one live order and sends at most one finalise that
// the CA accepts.
type Issuer struct {
	changingTXT  sync.Map      // transient reservations belong to this cell
	credentials  sync.Map      // DNS credential secret id to whether its provider has accepted it, see tryCredential
	dnsLimit     time.Duration // dnsCallLimit, unless a test is shorter
	DB           *store.DB
	Clock        clock.Clock
	Keys         *keystore.Keystore
	Guard        *netguard.Guard
	DNS          *dnsprovider.Registry
	Audit        *audit.Writer
	Log          *slog.Logger
	Environments authz.Environments
	// Approvals is the production gate, checked again before every step.
	Approvals *approval.Service
	// Resolver follows CNAMEs at challenge names and finds the authoritative
	// servers a record is looked for at. Nil or unconfigured: CNAMEs are not
	// followed, and a record is looked for only where the provider says.
	Resolver *dnscheck.Resolver
	// Catalogue is the table of known CAs. Nil means the built-in one.
	Catalogue cacatalogue.Catalogue

	registering sync.Map // CA profile id to the *sync.Mutex of its registration
	delegated   sync.Map // DNS owners currently being used for delegated challenges

	probeMu sync.Mutex
	probed  map[string]time.Time // when each CA profile was last asked its time

	// Jitter returns a number in [0,1) that spreads the waits between checks of
	// propagation. Nil means a random one.
	Jitter func() float64
}

// propagationLimit is how long a record may stay unseen at the authoritative
// servers before the step fails instead of waiting on.
const propagationLimit = 10 * time.Minute

type subject struct {
	cert     store.Certificate
	ca       store.CAProfile
	profiles map[string]store.DNSProfile // the DNS profiles the certificate may use
}

// load reads the certificate as job orders it, or as it is without a job.
func (s *Issuer) load(ctx context.Context, certificateID, job string) (subject, error) {
	var out subject
	var err error
	if out.cert, err = store.CertificateForJob(ctx, s.DB.SQL(), certificateID, job); err != nil {
		return out, remote.New(remote.Retryable, "load certificate", err)
	}
	if out.ca, err = store.GetCAProfile(ctx, s.DB.SQL(), out.cert.CAProfileID); err != nil {
		return out, remote.New(remote.Retryable, "load CA profile", err)
	}
	out.profiles = map[string]store.DNSProfile{}
	for _, id := range out.cert.DNSProfileIDs {
		p, err := store.GetDNSProfile(ctx, s.DB.SQL(), id)
		if err != nil {
			return out, remote.New(remote.Retryable, "load DNS profile", err)
		}
		out.profiles[id] = p
	}
	return out, nil
}

// plan decides which DNS profile answers each domain of the certificate now.
func (s *Issuer) plan(ctx context.Context, sub subject) ([]dnsplan.Assignment, error) {
	if sub.cert.ACMEPreauthorizedOnly {
		return nil, nil
	}
	var ps []dnsplan.Profile
	for _, id := range sub.cert.DNSProfileIDs {
		ps = append(ps, s.DNSPlanProfile(ctx, sub.profiles[id]))
	}
	var cn dnsplan.CNAMEs
	if s.Resolver.Configured() {
		cn = s.Resolver
	}
	plan, err := dnsplan.Resolve(ctx, sub.cert.Names, ps, cn)
	var refusal *dnsplan.Error
	if errors.As(err, &refusal) {
		kind := remote.Terminal
		if refusal.Lookup {
			kind = remote.Retryable
		}
		err = remote.Errorf(kind, "%s", refusal.Msg)
		if d := refusal.Delegation; d != nil {
			return nil, cause.With(err, cause.DNSDelegationNeeded, map[string]any{"name": d.Name, "target": d.Target, "found": d.Found})
		}
		return nil, err
	}
	return plan, err
}

// providerFailure records a refusal where both the profile and the exact
// credential used for this call are known. Only the profile ID goes back
// to the engine. A later lookup could find a different credential.
func (s *Issuer) providerFailure(ctx context.Context, profile store.DNSProfile, err error) error {
	if e, ok := remote.As(err); ok && (e.Subject == "" || e.Kind == remote.Unauthorized) {
		c := *e
		if c.Kind == remote.Terminal && errors.Is(err, netguard.ErrRefused) {
			c.Subject = profile.ID
			return addressRefusal(&c, "dnsProfileId", profile.ID)
		}
		// What the provider said the cause is stays with the copy.
		got := cause.Of(err)
		if c.Kind == remote.Unauthorized {
			if err := s.RejectDNSCredential(ctx, profile, &c); err != nil {
				return err
			}
		}
		c.Subject = profile.ID
		if c.Kind == remote.Unauthorized || got.Code == cause.DNSProviderAuth || got.Code == cause.DNSKeyRejected {
			evidence := map[string]any{}
			maps.Copy(evidence, got.Evidence)
			evidence["dnsProfileId"], evidence["dnsProfile"] = profile.ID, profile.Name
			return cause.With(&c, got.Code, evidence)
		}
		var causer cause.Causer
		code, coded := got.Code, errors.As(err, &causer)
		if !coded && (c.Kind == remote.Retryable || c.Kind == remote.Unknown) {
			// The call ended without an answer of the provider that says more.
			code = cause.DNSProviderUnreachable
		}
		if code == cause.DNSProviderUnreachable || code == cause.DNSProviderUnavailable {
			evidence := map[string]any{}
			maps.Copy(evidence, got.Evidence)
			evidence["dnsProfileId"], evidence["dnsProfile"] = profile.ID, profile.Name
			return cause.With(&c, code, evidence)
		}
		if got.Code != "" && coded {
			return cause.With(&c, got.Code, got.Evidence)
		}
		// Not every provider reports an address, and the CA answers in the same
		// step: the order has to say whose call this was.
		evidence := map[string]any{}
		maps.Copy(evidence, got.Evidence)
		evidence["dnsProfileId"], evidence["dnsProfile"] = profile.ID, profile.Name
		return cause.With(&c, got.Code, evidence)
	}
	return err
}

// job is load for the steps of an order. A retired CA or DNS profile ends it.
func (s *Issuer) job(ctx context.Context, job engine.Job) (subject, error) {
	sub, err := s.load(ctx, job.Params[ParamCertificate], job.ID)
	if err != nil {
		return sub, err
	}
	err = sub.ca.ForWork()
	for _, p := range sub.profiles {
		err = cmp.Or(err, p.ForWork())
	}
	if err != nil {
		return sub, remote.New(remote.Terminal, "refused", err)
	}
	return sub, nil
}

// allowed refuses mislabelled objects.
func (s *Issuer) allowed(sub subject) error {
	if sub.cert.ACMEPreauthorizedOnly && (sub.ca.Source != store.CASourceACME || len(sub.profiles) != 0) {
		return remote.Errorf(remote.Terminal, "existing authorizations require an ACME CA and no DNS profiles")
	}
	if err := s.Environments.CheckStaging(sub.ca.Environment, sub.ca.DirectoryURL); err != nil {
		return remote.New(remote.Terminal, "refused", err)
	}
	for _, p := range sub.profiles {
		def, err := s.DNS.Lookup(p.Provider)
		if err != nil {
			return remote.New(remote.Terminal, "DNS provider", err)
		}
		if def.LabOnly && p.Environment != store.EnvLab {
			return remote.Errorf(remote.Terminal, "DNS provider %s is for lab profiles only", def.ID)
		}
		// The environment of a profile is derived from its provider and zones; a
		// profile that no longer derives to what it says (a zone left staging_zones)
		// is not used until it is made again.
		if err := s.Environments.CheckDNS(p.Environment, def.LabOnly, p.Zones); err != nil {
			return remote.New(remote.Terminal, "refused", err)
		}
	}
	return nil
}

func usesCA(step string) bool  { return step != stepCleanup }
func usesDNS(step string) bool { return step == stepAuthorize || step == stepCleanup }

// Gate implements engine.Handler.
func (s *Issuer) Gate(ctx context.Context, job engine.Job, step string) error {
	sub, err := s.job(ctx, job)
	if err != nil {
		return err
	}
	if job.Params[templates.JobVersionParam] != sub.cert.TemplateVersionID {
		return remote.Errorf(remote.Terminal, "the certificate template changed after this job was submitted")
	}
	if err := s.allowed(sub); err != nil {
		return err
	}
	// Before any outbound call: a production job runs only under an approval
	// that still covers it.
	if err := s.Approvals.Gate(ctx, job, approval.Scope{Certificate: sub.cert.ID, CAProfile: sub.ca.ID, DNSProfiles: sub.cert.DNSProfileIDs}); err != nil {
		return err
	}
	if usesCA(step) && sub.ca.Status == store.StatusCredentialRejected {
		return rejectedCA(sub.ca)
	}
	if step == stepAccount {
		_, err := checkTemplate(ctx, s.DB.SQL(), sub.cert)
		return err
	}
	return nil
}

func checkTemplate(ctx context.Context, q store.Querier, cert store.Certificate) (templates.Policy, error) {
	p, err := store.CheckCertificateTemplate(ctx, q, cert)
	var refusal *templates.Refusal
	if errors.As(err, &refusal) {
		return p, remote.New(remote.Terminal, "certificate template refused issuance", err)
	}
	return p, err
}

// rejectedCA is why nothing is sent to the CA of a rejected profile.
func rejectedCA(ca store.CAProfile) error {
	err := remote.Errorf(remote.Terminal, "CA profile %s: credential was rejected; the endpoint is not called until an operator acts", ca.Name)
	if EABRejected(ca) {
		return cause.With(err, cause.CAEABRejected, eabEvidence(ca))
	}
	return cause.With(err, cause.CredentialRejected, map[string]any{"caProfileId": ca.ID, "caProfile": ca.Name})
}

// usable refuses a profile whose credential was rejected: it is not called
// until an operator replaces the credential.
func usable(p store.DNSProfile) error {
	if p.Status == store.StatusCredentialRejected {
		return cause.With(remote.Errorf(remote.Terminal, "DNS profile %s: credential was rejected and needs operator attention", p.Name),
			cause.CredentialRejected, map[string]any{"dnsProfileId": p.ID, "dnsProfile": p.Name})
	}
	return nil
}

// Steps implements engine.Handler.
func (s *Issuer) Steps(engine.Job) []engine.Step {
	return []engine.Step{
		{Name: stepAccount, Do: s.account, Hosts: s.hosts(true, noDNS)},
		{Name: stepOrder, Do: s.order, Reconcile: s.reconcileOrder, Hosts: s.hosts(true, noDNS)},
		{Name: stepAuthorize, Do: s.authorize, Hosts: s.hosts(true, planDNS)},
		{Name: stepValidate, Do: s.validate, Hosts: s.hosts(true, noDNS)},
		{Name: stepFinalize, Do: s.finalize, Reconcile: s.reconcileFinalize, Hosts: s.hosts(true, noDNS)},
		{Name: stepDownload, Do: s.download, Hosts: s.hosts(true, noDNS)},
		{Name: stepCleanup, Do: s.cleanup, Hosts: s.hosts(false, recordDNS)},
	}
}

// dnsHosts says where a step finds the DNS profiles it calls.
type dnsHosts int

const (
	noDNS     dnsHosts = iota // the step calls no DNS provider
	planDNS                   // the profiles the plan assigns to the names
	recordDNS                 // the profiles that hold records of the order
)

func (s *Issuer) hosts(ca bool, dns dnsHosts) func(context.Context, engine.Job) ([]string, error) {
	return func(ctx context.Context, job engine.Job) ([]string, error) {
		sub, err := s.job(ctx, job)
		if err != nil {
			return nil, err
		}
		var out []string
		if ca {
			if _, err := url.Parse(sub.ca.DirectoryURL); err != nil {
				return nil, remote.New(remote.Terminal, "CA directory URL", err)
			}
			out = append(out, DirectoryPauseKeys(sub.ca.DirectoryURL)...)
		}
		var used []string
		switch dns {
		case planDNS:
			plan, err := s.plan(ctx, sub)
			if err != nil {
				return nil, err
			}
			for _, a := range plan {
				used = append(used, a.Profile.ID)
			}
		case recordDNS:
			o, ok, err := s.orderOf(ctx, job.ID)
			if err != nil || !ok {
				return out, err
			}
			if used, err = s.recordProfiles(ctx, o.ID); err != nil {
				return nil, err
			}
		}
		slices.Sort(used)
		for _, id := range slices.Compact(used) {
			p, err := s.provider(ctx, sub.profiles[id])
			if err != nil {
				return nil, err
			}
			out = append(out, p.Hosts()...)
		}
		return out, nil
	}
}

// recordProfiles lists the profiles that hold unremoved records of an order.
func (s *Issuer) recordProfiles(ctx context.Context, orderID string) ([]string, error) {
	rows, err := s.DB.SQL().QueryContext(ctx, `SELECT DISTINCT dns_profile_id FROM dns_records WHERE order_id=? AND state<>'removed'`, orderID)
	if err != nil {
		return nil, remote.New(remote.Retryable, "load DNS records", err)
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		out = append(out, id)
	}
	return out, rows.Err()
}

func (s *Issuer) endpointPolicy(environment string, loopback bool) netguard.Policy {
	if environment == store.EnvLab {
		return netguard.Policy{Within: s.Environments.InstalledDevices(environment), AllowLoopback: loopback, PrivateOnly: true,
			Tenant: s.Environments.TenantNetworks, Purpose: netguard.PurposeDevice, Environment: environment}
	}
	return netguard.Policy{PublicOnly: true}
}

func (s *Issuer) provider(ctx context.Context, p store.DNSProfile) (dnsprovider.Provider, error) {
	if err := usable(p); err != nil {
		return nil, err
	}
	return s.buildProvider(ctx, p, s.Keys.Credential)
}

// LocalProvider describes the provider of a DNS profile without calling a secret
// store its credential may be in. Nothing may be sent with it.
func (s *Issuer) LocalProvider(ctx context.Context, p store.DNSProfile) (dnsprovider.Provider, error) {
	if err := usable(p); err != nil {
		return nil, err
	}
	return s.buildProvider(ctx, p, s.Keys.Local)
}

// DNSPlanProfile describes local provider configuration, including its delegation
// even when the credential cannot be used to call the provider.
func (s *Issuer) DNSPlanProfile(ctx context.Context, p store.DNSProfile) dnsplan.Profile {
	out := dnsplan.Profile{ID: p.ID, Name: p.Name, Status: p.Status, Zones: p.Zones}
	if def, err := s.DNS.Lookup(p.Provider); err == nil {
		out.CheckRecord, out.Method = def.CheckRecord, def.Challenge
	}
	if prov, err := s.buildProvider(ctx, p, s.Keys.Local); err == nil {
		out.Delegation = dnsprovider.DelegationOf(prov)
	}
	return out
}

func (s *Issuer) buildProvider(ctx context.Context, p store.DNSProfile, open func(context.Context, store.Querier, string, string, string) (vault.Secret, error)) (dnsprovider.Provider, error) {
	def, err := s.DNS.Lookup(p.Provider)
	if err != nil {
		return nil, remote.New(remote.Terminal, "DNS provider", err)
	}
	// Whatever uses a profile, the environment it says is the one it derives to.
	if err := s.Environments.CheckDNS(p.Environment, def.LabOnly, p.Zones); err != nil {
		return nil, remote.New(remote.Terminal, "refused", err)
	}
	cred, err := open(ctx, s.DB.SQL(), p.CredentialSecretID, p.ID, keystore.PurposeDNSCredential)
	if _, ok := remote.As(err); ok {
		return nil, err // a secret store says itself what is wrong
	}
	if err != nil {
		return nil, remote.New(remote.Terminal, "open DNS credential", err)
	}
	policy := s.endpointPolicy(p.Environment, p.AllowLoopback)
	if def.Challenge != "" {
		policy = s.namePolicy(p.Environment)
	}
	prov, err := def.New(cred, dnsprovider.Env{
		Zones:  p.Zones,
		Guard:  s.Guard,
		Policy: policy,
		Now:    s.Clock.Now,
		Sleep:  s.Clock.Sleep,
	})
	if err != nil {
		return nil, remote.New(remote.Terminal, "DNS provider configuration", err)
	}
	return prov, nil
}

// Private directories must prove the issued chain before a version can be
// saved or handed to a consumer. The ACME server's TLS roots are separate.
func verifyPrivateLeaf(b pki.Bundle, rootsPEM string, now time.Time) error {
	leaf := b.Leaf
	if leaf.IsCA || len(leaf.IPAddresses)+len(leaf.URIs)+len(leaf.EmailAddresses) != 0 {
		return errors.New("expected a DNS-only TLS server leaf")
	}
	return verifyPrivateChain(b, rootsPEM, now)
}

func verifyPrivateChain(b pki.Bundle, rootsPEM string, now time.Time) error {
	certs, err := pki.ParseCertificatesPEM([]byte(rootsPEM))
	if err != nil {
		return err
	}
	roots, intermediates := x509.NewCertPool(), x509.NewCertPool()
	for _, root := range certs {
		if !root.IsCA {
			return errors.New("private issuer roots must be CA certificates")
		}
		roots.AddCert(root)
	}
	for _, issuer := range b.Chain {
		intermediates.AddCert(issuer)
	}
	_, err = b.Leaf.Verify(x509.VerifyOptions{Roots: roots, Intermediates: intermediates,
		CurrentTime: now, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}})
	return err
}

// Also confine the URLs published by the CA (orders, challenges, chain,
// renewal information and redirects) to the approved HTTPS origin.
type privateCAOrigin struct {
	host string
	base http.RoundTripper
}

func (o privateCAOrigin) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.URL.Scheme != "https" || !strings.EqualFold(req.URL.Host, o.host) || req.URL.User != nil ||
		(req.Host != "" && !strings.EqualFold(req.Host, o.host)) {
		return nil, netguard.ErrRefused
	}
	return o.base.RoundTrip(req)
}

func (s *Issuer) caHTTPClient(ca store.CAProfile) (*http.Client, error) {
	u, err := url.Parse(ca.DirectoryURL)
	if err != nil {
		return nil, remote.New(remote.Terminal, "CA directory URL", err)
	}
	cfg := &tls.Config{MinVersion: tls.VersionTLS12, Time: s.Clock.Now}
	if ca.TLSRootsPEM != "" {
		certs, err := pki.ParseCertificatesPEM([]byte(ca.TLSRootsPEM))
		if err != nil {
			return nil, remote.New(remote.Terminal, "CA TLS roots", err)
		}
		cfg.RootCAs = x509.NewCertPool()
		for _, c := range certs {
			cfg.RootCAs.AddCert(c)
		}
	}
	policy, private := s.Environments.PrivateACMEPolicy(ca.DirectoryURL)
	if private != ca.PrivateDirectory || private && (ca.Environment != store.EnvProduction || ca.AllowLoopback || cfg.RootCAs == nil || ca.IssuerRootsPEM == "") {
		err := remote.New(remote.Terminal, "private ACME directory configuration does not match the saved profile", authz.ErrEnvironment)
		return nil, cause.With(err, cause.IssuanceAddressRefused, map[string]any{"caProfileId": ca.ID, "reason": "private_configuration"})
	}
	if !private {
		policy = s.endpointPolicy(ca.Environment, ca.AllowLoopback)
		policy.Hosts = []string{u.Hostname()}
	}
	hc := s.Guard.Client(policy, netguard.Options{TLS: cfg, DisableKeepAlives: true})
	if private {
		hc.Transport = privateCAOrigin{host: u.Host, base: hc.Transport}
	}
	return hc, nil
}

func (s *Issuer) connect(ctx context.Context, ca store.CAProfile, accountURL string, key crypto.Signer) (*client, error) {
	hc, err := s.caHTTPClient(ca)
	if err != nil {
		return nil, err
	}
	return dial(ctx, hc, ca.ID, ca.DirectoryURL, accountURL, key, s.Clock.Now, func(sent, received time.Time, h http.Header) {
		s.observeDate(ctx, ca.ID, sent, received, h)
	})
}

// accountKey loads the account key, creating and sealing it first if needed.
func (s *Issuer) accountKey(ctx context.Context, caID string) (crypto.Signer, error) {
	ca, err := store.GetCAProfile(ctx, s.DB.SQL(), caID)
	if err != nil {
		return nil, remote.New(remote.Retryable, "load CA profile", err)
	}
	if ca.AccountKeySecretID == "" {
		key, err := pki.GenerateKey(pki.ECDSAP256)
		if err != nil {
			return nil, err
		}
		sec, err := pki.MarshalPKCS8(key)
		if err != nil {
			return nil, err
		}
		errTaken := errors.New("taken")
		err = s.DB.Tx(ctx, func(tx *sql.Tx) error {
			id, err := s.Keys.Put(ctx, tx, ca.ID, keystore.PurposeAccountKey, sec)
			if err != nil {
				return err
			}
			ok, err := store.SetCAAccountKey(ctx, tx, ca.ID, id)
			if err != nil {
				return err
			}
			if !ok {
				return errTaken
			}
			return nil
		})
		if err != nil && !errors.Is(err, errTaken) {
			return nil, remote.New(remote.Retryable, "store account key", err)
		}
		if ca, err = store.GetCAProfile(ctx, s.DB.SQL(), caID); err != nil {
			return nil, remote.New(remote.Retryable, "load CA profile", err)
		}
	}
	sec, err := s.Keys.Get(ctx, s.DB.SQL(), ca.AccountKeySecretID, ca.ID, keystore.PurposeAccountKey)
	if err != nil {
		return nil, remote.New(remote.Terminal, "open account key", err)
	}
	return pki.ParsePKCS8(sec)
}

func (s *Issuer) session(ctx context.Context, ca store.CAProfile) (*client, error) {
	if ca.Status == store.StatusCredentialRejected {
		return nil, rejectedCA(ca)
	}
	if ca.AccountURL == "" {
		return nil, remote.Errorf(remote.Retryable, "no ACME account yet")
	}
	key, err := s.accountKey(ctx, ca.ID)
	if err != nil {
		return nil, err
	}
	return s.connect(ctx, ca, ca.AccountURL, key)
}

func (s *Issuer) account(ctx context.Context, job engine.Job) error {
	sub, err := s.job(ctx, job)
	if err != nil {
		return err
	}
	if sub.ca.AccountURL != "" {
		return nil
	}
	// One registration of a CA profile at a time: certificates issued together
	// share it, and an EAB credential may work only once.
	lock, _ := s.registering.LoadOrStore(sub.ca.ID, &sync.Mutex{})
	mu := lock.(*sync.Mutex)
	mu.Lock()
	defer mu.Unlock()
	ca, err := store.GetCAProfile(ctx, s.DB.SQL(), sub.ca.ID)
	if err != nil {
		return remote.New(remote.Retryable, "load CA profile", err)
	}
	if ca.AccountURL != "" {
		return nil
	}
	if ca.Status == store.StatusCredentialRejected {
		return rejectedCA(ca)
	}
	if err := s.eabMissing(ca); err != nil {
		return err
	}
	if err := s.preflightCAA(ctx, job, sub, false); err != nil {
		return err
	}
	eab, err := s.externalAccountOf(ctx, ca)
	if err != nil {
		return err
	}
	// A key left by an earlier attempt may have an account already: the answer to
	// that registration was lost, or storing it failed.
	earlier := ca.AccountKeySecretID != ""
	key, err := s.accountKey(ctx, ca.ID)
	if err != nil {
		return err
	}
	cl, err := s.connect(ctx, ca, "", key)
	if err != nil {
		return err
	}
	// Ask before repeating registration, with or without a binding.
	if earlier {
		accountURL, found, err := cl.existingAccount(eab != nil)
		if err != nil {
			return err
		}
		if found {
			return s.saveAccount(ctx, ca.ID, accountURL)
		}
	}
	accountURL, err := cl.register(ca.ContactEmail, eab)
	if err != nil {
		return err
	}
	return s.saveAccount(ctx, ca.ID, accountURL)
}

// saveAccount records the account the CA has for a profile. A failure is tried
// again: the account is then read back from the CA, not registered twice.
func (s *Issuer) saveAccount(ctx context.Context, caID, accountURL string) error {
	err := s.DB.Tx(ctx, func(tx *sql.Tx) error {
		if err := store.SetCAAccountURL(ctx, tx, caID, accountURL); err != nil {
			return err
		}
		return s.Audit.AppendTx(ctx, tx, audit.Event{Actor: "system", Action: "acme.account.registered", ObjectType: "ca_profile", ObjectID: caID})
	})
	if err != nil {
		return remote.New(remote.Retryable, "store the CA account", err)
	}
	return nil
}

// ---- order rows ----

type orderRow struct {
	ID, State, OrderURL, FinalizeURL, KeySecretID string
	AuthzURLs                                     []string
	FinalizeSent                                  bool
	// FinalizeSentAt is on this server's clock; zero if nothing was sent.
	FinalizeSentAt time.Time
}

func (s *Issuer) orderOf(ctx context.Context, jobID string) (orderRow, bool, error) {
	return s.orderOfIn(ctx, s.DB.SQL(), jobID)
}

func (s *Issuer) orderOfIn(ctx context.Context, q store.Querier, jobID string) (orderRow, bool, error) {
	var o orderRow
	var authz string
	var sent sql.NullInt64
	err := q.QueryRowContext(ctx, `SELECT id,state,order_url,finalize_url,key_secret_id,authz_urls,finalize_sent_ms FROM acme_orders WHERE job_id=? ORDER BY rowid DESC LIMIT 1`, jobID).
		Scan(&o.ID, &o.State, &o.OrderURL, &o.FinalizeURL, &o.KeySecretID, &authz, &sent)
	if errors.Is(err, sql.ErrNoRows) {
		return o, false, nil
	}
	if err != nil {
		return o, false, remote.New(remote.Retryable, "load order", err)
	}
	if err := json.Unmarshal([]byte(authz), &o.AuthzURLs); err != nil {
		return o, false, remote.New(remote.Terminal, "stored authorization list", err)
	}
	o.FinalizeSent, o.FinalizeSentAt = sent.Valid, store.FromNullMs(sent)
	return o, true, nil
}

func (s *Issuer) liveOrder(ctx context.Context, job engine.Job) (orderRow, error) {
	o, ok, err := s.orderOf(ctx, job.ID)
	if err != nil {
		return o, err
	}
	if !ok || o.OrderURL == "" || o.State == orderAbandoned || o.State == orderFailed {
		return o, remote.Errorf(remote.Terminal, "this job has no usable order")
	}
	return o, nil
}

func (s *Issuer) setOrderState(ctx context.Context, q store.Querier, orderID, state string) error {
	_, err := q.ExecContext(ctx, `UPDATE acme_orders SET state=?,updated_ms=? WHERE id=?`, state, store.Ms(s.Clock.Now()), orderID)
	return err
}

// order creates the ACME order. The certificate key is sealed and the order row
// written before the CA is called.
func (s *Issuer) order(ctx context.Context, job engine.Job) error {
	sub, err := s.job(ctx, job)
	if err != nil {
		return err
	}
	if o, ok, err := s.orderOf(ctx, job.ID); err != nil {
		return err
	} else if ok && (o.State == orderOpen || o.State == orderFinalizing || o.State == orderValid) {
		return nil
	} else if ok && o.State == orderCreating {
		// This job's own newOrder was never answered. It cannot be found again
		// and must not block the next one.
		if err := s.abandonUnanswered(ctx, o.ID, sub); err != nil {
			return err
		}
	}
	policy, err := checkTemplate(ctx, s.DB.SQL(), sub.cert)
	if err != nil {
		return err
	}
	if err := s.readyNames(ctx, sub); err != nil {
		return err
	}
	if err := s.preflightCAA(ctx, job, sub, true); err != nil {
		return err
	}
	if err := s.reachNames(ctx, sub); err != nil {
		return err
	}
	cl, err := s.session(ctx, sub.ca)
	if err != nil {
		return err
	}
	if err := cl.checkOrderProfile(policy.ACMEProfile); err != nil {
		return err
	}
	var replaces string
	if cl.core.GetDirectory().RenewalInfo != "" && job.Params["action"] != approval.ActionIssue {
		previous, err := store.LatestVersion(ctx, s.DB.SQL(), sub.cert.ID)
		if err != nil && !errors.Is(err, store.ErrNotFound) {
			return err
		}
		if err == nil {
			replaces, err = s.replacementID(ctx, sub.ca, sub.cert.Names, previous)
			if err != nil {
				return err
			}
		}
	}
	var sec vault.Secret
	_, err = store.CertificateRequestForOrder(ctx, s.DB.SQL(), sub.cert.ID, job.ID)
	if errors.Is(err, store.ErrNotFound) {
		key, err := pki.GenerateKey(pki.KeyPolicy(sub.cert.KeyPolicy))
		if err != nil {
			return remote.New(remote.Terminal, "generate key", err)
		}
		sec, err = pki.MarshalPKCS8(key)
		if err != nil {
			return remote.New(remote.Terminal, "encode key", err)
		}
		defer sec.Zero()
	} else if err != nil {
		return err
	}
	orderID := store.NewID("ord")
	now := store.Ms(s.Clock.Now())
	detail := map[string]any{"order": orderID, "job": job.ID, "ca": sub.ca.ID}
	if policy.ACMEProfile != "" {
		detail["profile"] = policy.ACMEProfile
		detail["template"] = sub.cert.TemplateID
		detail["template_version"] = sub.cert.TemplateVersionID
	}
	err = s.DB.Tx(ctx, func(tx *sql.Tx) error {
		current, err := checkTemplate(ctx, tx, sub.cert)
		if err != nil {
			return err
		}
		if current.ACMEProfile != policy.ACMEProfile {
			return remote.Errorf(remote.Retryable, "the certificate template changed while preparing the ACME order")
		}
		if err := checkOtherSubmissions(ctx, tx, sub.cert.ID, orderID, job.ID); err != nil {
			return err
		}
		secretID := ""
		if !sec.IsZero() {
			secretID, err = s.Keys.Put(ctx, tx, orderID, keystore.PurposeCertificateKey, sec)
			if err != nil {
				return err
			}
		}
		if _, err = tx.ExecContext(ctx, `INSERT INTO acme_orders
			(id,certificate_id,job_id,ca_profile_id,state,key_secret_id,created_ms,updated_ms,directory_url,account_url)
			VALUES(?,?,?,?,?,?,?,?,?,?)`, orderID, sub.cert.ID, job.ID, sub.ca.ID, orderCreating, secretID,
			now, now, sub.ca.DirectoryURL, sub.ca.AccountURL); err != nil {
			return err
		}
		return s.Audit.AppendTx(ctx, tx, audit.Event{Actor: "system", Action: "acme.order.intended", ObjectType: "certificate", ObjectID: sub.cert.ID,
			Detail: detail})
	})
	if store.IsUnique(err) {
		return remote.Errorf(remote.Terminal, "another order for this certificate is still open")
	}
	if err != nil {
		if _, classified := remote.As(err); classified {
			return err
		}
		return remote.New(remote.Retryable, "record order intent", err)
	}
	o, err := cl.newOrder(sub.cert.Names, replaces, policy.ACMEProfile)
	if err != nil {
		if remote.KindOf(err) != remote.Unknown {
			// The CA did not create an order, so the row must not block the next one.
			if uerr := s.setOrderState(ctx, s.DB.SQL(), orderID, orderFailed); uerr != nil {
				return uerr
			}
		}
		return err
	}
	authz, err := json.Marshal(o.Authorizations)
	if err != nil {
		return err
	}
	_, err = s.DB.SQL().ExecContext(ctx, `UPDATE acme_orders SET state=?,order_url=?,finalize_url=?,authz_urls=?,updated_ms=? WHERE id=?`,
		orderOpen, o.Location, o.Finalize, string(authz), store.Ms(s.Clock.Now()), orderID)
	return err
}

// reconcileOrder resolves an unknown newOrder. Without an order URL the order
// cannot be found again, so it is abandoned (it expires unused) and counted
// against the CA's rate-limit budget.
func (s *Issuer) reconcileOrder(ctx context.Context, job engine.Job) (bool, error) {
	o, ok, err := s.orderOf(ctx, job.ID)
	if err != nil || !ok {
		return false, err
	}
	switch o.State {
	case orderOpen, orderFinalizing, orderValid:
		return true, nil
	case orderCreating:
		sub, err := s.job(ctx, job)
		if err != nil {
			return false, err
		}
		return false, s.abandonUnanswered(ctx, o.ID, sub)
	}
	return false, nil
}

// abandonUnanswered gives up an order whose creation was never answered and
// counts it against the CA's rate-limit budget.
func (s *Issuer) abandonUnanswered(ctx context.Context, orderID string, sub subject) error {
	return s.DB.Tx(ctx, func(tx *sql.Tx) error {
		if err := s.setOrderState(ctx, tx, orderID, orderAbandoned); err != nil {
			return err
		}
		if err := store.CountAbandonedOrder(ctx, tx, sub.ca.ID); err != nil {
			return err
		}
		return s.Audit.AppendTx(ctx, tx, audit.Event{Actor: "system", Action: "acme.order.abandoned", ObjectType: "certificate", ObjectID: sub.cert.ID,
			Detail: map[string]any{"order": orderID, "reason": "newOrder outcome unknown"}})
	})
}

// offered returns the challenge of an authorization for a method; "" is dns-01.
func offered(a legoacme.Authorization, method string) (legoacme.Challenge, bool) {
	for _, c := range a.Challenges {
		if c.Type == cmp.Or(method, "dns-01") {
			return c, true
		}
	}
	return legoacme.Challenge{}, false
}

// delegatedTo says whether the record of the assignment is the name the provider
// itself says the challenge name is to be delegated to.
func delegatedTo(prov dnsprovider.Provider, a dnsplan.Assignment) bool {
	delegation := dnsprovider.DelegationOf(prov)
	if delegation == nil || a.Profile.Delegation == nil || !InZones(a.Challenge, a.Profile.Zones) {
		return false
	}
	target, ok := delegation(a.Challenge)
	return ok && dnsprovider.EqualDNSName(strings.TrimSuffix(target, "."), strings.TrimSuffix(a.Record, "."))
}

// InZones reports whether name lies in one of zones.
func InZones(name string, zones []string) bool {
	return dnsplan.ZoneOf(name, zones) != ""
}

func problemText(p *legoacme.ProblemDetails) string {
	if p == nil {
		return "no reason given"
	}
	d := p.Detail
	if len(d) > 300 {
		d = d[:300]
	}
	return p.Type + " " + d
}

// Only an invalid order read back from the CA settles a submitted request
// without a certificate. Keep the submission timestamp for the journal.
func (s *Issuer) orderRefusal(ctx context.Context, cl *client, o orderRow, so legoacme.ExtendedOrder) error {
	if o.FinalizeSent && so.Status == legoacme.StatusInvalid {
		if err := s.setOrderState(ctx, s.DB.SQL(), o.ID, orderAbandoned); err != nil {
			return remote.New(remote.Retryable, "record invalid order", err)
		}
	}
	return cl.orderProblem(so)
}

func (c *client) orderProblem(so legoacme.ExtendedOrder) error {
	err := remote.Errorf(remote.Terminal, "the CA marked the order %s: %s", so.Status, problemText(so.Error))
	return c.withIssuanceProblem(err, so.Error)
}

// A CA may ask for fresh proof on any order, even after a successful renewal.
// Never publish a record or acknowledge a challenge in this mode.
func authorizationRequired(sub subject) error {
	return cause.With(remote.Errorf(remote.Terminal, "the CA requires fresh validation for a certificate limited to existing authorizations"),
		cause.CAAuthorizationRequired, map[string]any{"caProfileId": sub.ca.ID})
}

// authorize publishes the TXT records and the answers of the validation
// listeners, journalling each before creating it.
func (s *Issuer) authorize(ctx context.Context, job engine.Job) error {
	sub, err := s.job(ctx, job)
	if err != nil {
		return err
	}
	o, err := s.liveOrder(ctx, job)
	if err != nil {
		return err
	}
	cl, err := s.session(ctx, sub.ca)
	if err != nil {
		return err
	}
	so, err := cl.order(o.OrderURL)
	if err != nil {
		return err
	}
	switch so.Status {
	case legoacme.StatusInvalid:
		return cl.orderProblem(so)
	case legoacme.StatusReady, legoacme.StatusProcessing, legoacme.StatusValid:
		return nil
	}
	plan, err := s.plan(ctx, sub)
	if err != nil {
		return err
	}
	if sub.cert.ACMEPreauthorizedOnly && len(o.AuthzURLs) == 0 {
		return authorizationRequired(sub)
	}
	// Reserve the entire set before publishing any value. Two orders that
	// need the same accounts in reverse order must not each claim half.
	var names []string
	for _, target := range plan {
		if lookup := target.Profile.Delegation; lookup != nil {
			if owner, ok := lookup(target.Challenge); ok {
				names = append(names, owner, target.Challenge)
			}
		}
	}
	release, err := s.ReserveDelegatedDNS(ctx, o.ID, names...)
	if err != nil {
		return err
	}
	defer release()
	local := map[string]dnsprovider.Provider{} // to plan with, nothing is sent
	type answer struct {
		target  dnsplan.Assignment
		value   string
		profile store.DNSProfile
	}
	var answers []answer
	listening := listeningAnswers{}
	for _, au := range o.AuthzURLs {
		a, err := cl.authorization(au)
		if err != nil {
			return err
		}
		if a.Status == legoacme.StatusValid {
			continue
		}
		target, planned := dnsplan.For(plan, a.Identifier.Value, a.Wildcard)
		ch, ok := offered(a, target.Method)
		if a.Status != legoacme.StatusPending {
			err := remote.Errorf(remote.Terminal, "authorization for %s is %s", a.Identifier.Value, a.Status)
			return cl.withIssuanceProblem(err, ch.Error)
		}
		if sub.cert.ACMEPreauthorizedOnly {
			return authorizationRequired(sub)
		}
		if !planned {
			return remote.Errorf(remote.Terminal, "the CA asks for %s, which is none of the names of the certificate", a.Identifier.Value)
		}
		if !ok {
			return remote.Errorf(remote.Terminal, "the CA offers no %s challenge for %s", cmp.Or(target.Method, "dns-01"), a.Identifier.Value)
		}
		value, err := cl.answer(target.Method, ch.Token)
		if err != nil {
			return err
		}
		profile := sub.profiles[target.Profile.ID]
		if err := usable(profile); err != nil {
			return err
		}
		fqdn := target.Record
		prov, ok := local[profile.ID]
		if !ok {
			if prov, err = s.LocalProvider(ctx, profile); err != nil {
				return err
			}
			local[profile.ID] = prov
		}
		// A record lies in a zone of the profile, or is where the CNAME of a provider
		// that answers through one of its own leads.
		if !InZones(fqdn, profile.Zones) && !delegatedTo(prov, target) {
			return remote.Errorf(remote.Terminal, "%s is outside the zones this DNS profile may write", fqdn)
		}
		answers = append(answers, answer{target, value, profile})
		listening.add(target.Method, prov, fqdn, value)
	}
	// The names on a listener are taken together as well, and before anything
	// is published: an order that waits for them holds nothing.
	if err := listening.hold(ctx, sub.cert.ID); err != nil {
		return err
	}
	providers := typedProviders{}
	for _, a := range answers {
		if err := s.presentRecord(ctx, o.ID, a.target, a.value, a.profile, providers); err != nil {
			return err
		}
	}
	return nil
}

// Engine workers and the sweep run concurrently in this process. Serialize
// just the matching TXT value, without holding a DB transaction over DNS I/O.
// A busy worker journals a wait and a busy sweep tries again on its next pass.
func (s *Issuer) reserveTXT(profile, name, value string) (func(), error) {
	key := struct{ profile, name, value string }{profile, name, value}
	if _, busy := s.changingTXT.LoadOrStore(key, struct{}{}); busy {
		return nil, &engine.Wait{After: s.spread(), Reason: "another DNS challenge update is in progress"}
	}
	return func() { s.changingTXT.Delete(key) }, nil
}

// tryCredential makes a call with the DNS credential of p. A credential that its
// provider has not accepted since this process started is used by one order at a
// time: many can wait for the same new one, and when it is wrong, the first
// refusal marks the profile and the others stop at that mark. So call has to
// read the profile again before it contacts the provider, and to contact it
// through callDNS, which ends.
func (s *Issuer) tryCredential(p store.DNSProfile, call func() error) error {
	id, accepted := p.CredentialSecretID, false
	if id == "" {
		return call()
	}
	before, known := s.credentials.LoadOrStore(id, false)
	if known && before == false {
		return &engine.Wait{After: s.spread(), Reason: "another order is trying the DNS credential first", Free: true}
	}
	defer func() {
		if accepted {
			s.credentials.Store(id, true)
		} else if !known {
			s.credentials.Delete(id)
		}
	}()
	err := call()
	if known && remote.KindOf(err) == remote.Unauthorized {
		s.credentials.Delete(id)
	}
	accepted = err == nil
	return err
}

// dnsCallLimit is how long one change of a record may take, whatever the
// provider does. One request to it is limited to less, but a change can take
// several. Without an end a call that hangs would keep the credential busy.
const dnsCallLimit = 2 * time.Minute

// callDNS runs one change of a record within the limit. What the call did when
// the time ran out is not known.
func (s *Issuer) callDNS(ctx context.Context, change func(ctx context.Context, name, value string) error, name, value string) error {
	limited, cancel := clock.WithTimeout(ctx, cmp.Or(s.dnsLimit, dnsCallLimit))
	defer cancel()
	err := change(limited, name, value)
	if _, classed := remote.As(err); err != nil && !classed && limited.Err() != nil && ctx.Err() == nil {
		return remote.New(remote.Unknown, "the DNS provider did not finish in time", err)
	}
	return err
}

func (s *Issuer) presentRecord(ctx context.Context, orderID string, target dnsplan.Assignment, value string, profile store.DNSProfile, providers typedProviders) error {
	ctx = remote.TrackCredentials(ctx)
	fqdn := target.Record
	release, err := s.reserveTXT(profile.ID, fqdn, value)
	if err != nil {
		return err
	}
	defer release()
	changed := &engine.Wait{After: s.spread(), Reason: "DNS settings changed before publication"}
	prov, err := s.recordProvider(ctx, profile, providers)
	if err != nil {
		// The credential it was planned with can be gone by now.
		if current, readErr := store.GetDNSProfile(ctx, s.DB.SQL(), profile.ID); readErr == nil && current.CredentialSecretID != profile.CredentialSecretID {
			return changed
		}
		return err
	}
	// Credential changes and DNS intent both take the same writer lock. If
	// the profile changed since planning, let authorize rebuild its provider.
	// In particular, never journal a challenge against a replaced DNS agent.
	err = s.tryCredential(profile, func() error {
		err := s.DB.Tx(ctx, func(tx *sql.Tx) error {
			current, err := store.GetDNSProfile(ctx, tx, profile.ID)
			if err != nil {
				return remote.New(remote.Retryable, "read DNS profile before publication", err)
			}
			if current.CredentialSecretID != profile.CredentialSecretID {
				return changed
			}
			if err := usable(current); err != nil {
				return err
			}
			now := store.Ms(s.Clock.Now())
			if _, err := tx.ExecContext(ctx, `INSERT INTO dns_records(id,order_id,dns_profile_id,name,value,state,created_ms,updated_ms) VALUES(?,?,?,?,?,'planned',?,?)
				ON CONFLICT(order_id,name,value) DO NOTHING`, store.NewID("rec"), orderID, profile.ID, fqdn, value, now, now); err != nil {
				return remote.New(remote.Retryable, "journal DNS record", err)
			}
			return nil
		})
		if err != nil {
			return err
		}
		if err := s.callDNS(ctx, prov.Present, fqdn, value); err != nil {
			return s.providerFailure(ctx, profile, err)
		}
		return nil
	})
	if err != nil {
		return err
	}
	// A slow provider call cannot count towards the propagation delay.
	published := store.Ms(s.Clock.Now())
	return s.DB.Tx(ctx, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx, `UPDATE dns_records SET state='created',updated_ms=? WHERE order_id=? AND name=? AND value=? AND state='planned'`,
			published, orderID, fqdn, value)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			// A repeated Present can restore a missing record. Restart the
			// wait without emitting another creation event for the same intent.
			_, err := tx.ExecContext(ctx, `UPDATE dns_records SET updated_ms=? WHERE order_id=? AND name=? AND value=? AND state='created'`,
				published, orderID, fqdn, value)
			return err
		}
		action, detail := "dns.record.created", map[string]any{"name": fqdn, "order": orderID, "domain": target.Domain, "via_cname": target.ViaCNAME}
		if target.Method != "" {
			action, detail = "acme.answer.published", map[string]any{"name": target.Domain, "order": orderID, "method": target.Method}
		}
		return s.Audit.AppendTx(ctx, tx, audit.Event{Actor: "system", Action: action, ObjectType: "dns_profile", ObjectID: profile.ID, Detail: detail})
	})
}

func validationChallenge(a legoacme.Authorization, methods map[string]string) (legoacme.Challenge, bool) {
	method := ""
	if !a.Wildcard {
		method = methods[strings.ToLower(a.Identifier.Value)]
	}
	return offered(a, method)
}

// validate asks the CA to check the records and waits for the result.
func (s *Issuer) validate(ctx context.Context, job engine.Job) error {
	sub, err := s.job(ctx, job)
	if err != nil {
		return err
	}
	o, err := s.liveOrder(ctx, job)
	if err != nil {
		return err
	}
	cl, err := s.session(ctx, sub.ca)
	if err != nil {
		return err
	}
	so, err := cl.order(o.OrderURL)
	if err != nil {
		return err
	}
	switch so.Status {
	case legoacme.StatusInvalid:
		return s.refusedOrder(ctx, cl, o, so)
	case legoacme.StatusReady, legoacme.StatusProcessing, legoacme.StatusValid:
		return nil
	}
	if err := s.propagated(ctx, sub, o.ID); err != nil {
		return err
	}
	methods, err := s.answeredBy(ctx, o.ID)
	if err != nil {
		return err
	}
	pending := false
	for _, au := range o.AuthzURLs {
		a, err := cl.authorization(au)
		if err != nil {
			return err
		}
		ch, ok := validationChallenge(a, methods)
		switch a.Status {
		case legoacme.StatusValid:
		case legoacme.StatusPending:
			if sub.cert.ACMEPreauthorizedOnly {
				return authorizationRequired(sub)
			}
			pending = true
			if ok && ch.Status == legoacme.StatusPending {
				if err := cl.accept(ch.URL); err != nil {
					return err
				}
			}
		default:
			err := remote.Errorf(remote.Terminal, "validation of %s failed: %s", a.Identifier.Value, problemText(ch.Error))
			return cl.refusedChallenge(err, ch)
		}
	}
	if pending {
		return &engine.Wait{Reason: "the CA is validating the challenges"}
	}
	so, err = cl.order(o.OrderURL)
	if err != nil {
		return err
	}
	switch so.Status {
	case legoacme.StatusPending:
		return &engine.Wait{Reason: "the order is not ready yet"}
	case legoacme.StatusInvalid:
		return s.refusedOrder(ctx, cl, o, so)
	}
	return nil
}

// finalize sends the CSR, but only while the CA reports the order as ready,
// which means it has not accepted a finalise for it before.
func (s *Issuer) finalize(ctx context.Context, job engine.Job) error {
	sub, err := s.job(ctx, job)
	if err != nil {
		return err
	}
	o, err := s.liveOrder(ctx, job)
	if err != nil {
		return err
	}
	cl, err := s.session(ctx, sub.ca)
	if err != nil {
		return err
	}
	so, err := cl.order(o.OrderURL)
	if err != nil {
		return err
	}
	switch so.Status {
	case legoacme.StatusPending:
		return &engine.Wait{Reason: "the order is not ready yet"}
	case legoacme.StatusProcessing, legoacme.StatusValid:
		return s.setOrderState(ctx, s.DB.SQL(), o.ID, orderFinalizing)
	case legoacme.StatusReady:
	default:
		return s.orderRefusal(ctx, cl, o, so)
	}
	csr, err := s.finalizeCSR(ctx, job.ID, o, sub.cert)
	if err != nil {
		return err
	}
	now := store.Ms(s.Clock.Now())
	err = s.DB.Tx(ctx, func(tx *sql.Tx) error {
		if _, err := checkTemplate(ctx, tx, sub.cert); err != nil {
			return err
		}
		if err := checkOtherSubmissions(ctx, tx, sub.cert.ID, o.ID, job.ID); err != nil {
			return err
		}
		// Until here the CA has the names but not the key, so an order that
		// waited while the key was reported ends without a certificate.
		if o.KeySecretID == "" {
			if leaked, err := store.LeakedRequest(ctx, tx, sub.cert.ID); err != nil {
				return err
			} else if leaked {
				return cause.With(remote.Errorf(remote.Terminal, "%s", cause.KeyLeakedReason()), cause.KeyLeaked, nil)
			}
		}
		if _, err := tx.ExecContext(ctx, `UPDATE acme_orders SET state=?,finalize_sent_ms=?,updated_ms=? WHERE id=?`, orderFinalizing, now, now, o.ID); err != nil {
			return err
		}
		return s.Audit.AppendTx(ctx, tx, audit.Event{Actor: "system", Action: "acme.finalize.intended", ObjectType: "certificate", ObjectID: sub.cert.ID,
			Detail: map[string]any{"order": o.ID, "job": job.ID}})
	})
	if err != nil {
		if _, classified := remote.As(err); classified {
			return err
		}
		return remote.New(remote.Retryable, "record finalise intent", err)
	}
	return cl.finalize(o.FinalizeURL, csr)
}

func (s *Issuer) finalizeCSR(ctx context.Context, jobID string, o orderRow, cert store.Certificate) ([]byte, error) {
	if o.KeySecretID == "" {
		custody, err := store.CertificateKeyCustody(ctx, s.DB.SQL(), cert.ID)
		if err != nil {
			return nil, err
		}
		if cert.TemplateID != "" && custody.ConnectionID == "" {
			return nil, remote.Errorf(remote.Terminal, "a named certificate template requires managed issuance")
		}
		return store.CertificateRequestForOrder(ctx, s.DB.SQL(), cert.ID, jobID)
	}
	key, err := s.orderKey(ctx, o)
	if err != nil {
		return nil, err
	}
	var csr []byte
	if cert.Identity != nil {
		csr, err = pki.NewIdentityCSR(key, *cert.Identity)
	} else {
		csr, err = pki.NewCSR(key, cert.Names)
	}
	if err != nil {
		return nil, remote.New(remote.Terminal, "build CSR", err)
	}
	return csr, nil
}

func (s *Issuer) checkIssuedKey(ctx context.Context, jobID string, o orderRow, certID string, leaf *x509.Certificate) error {
	if o.KeySecretID == "" {
		custody, err := store.CertificateKeyCustody(ctx, s.DB.SQL(), certID)
		if err != nil {
			return err
		}
		if custody.ConnectionID == "" && (leaf.IsCA || len(leaf.IPAddresses)+len(leaf.EmailAddresses)+len(leaf.URIs) != 0) {
			return remote.Errorf(remote.Terminal, "the CA returned a certificate outside the request's TLS leaf policy")
		}
		der, err := store.CertificateRequestForOrder(ctx, s.DB.SQL(), certID, jobID)
		if err != nil {
			return err
		}
		key, err := pki.RequestedKey(der)
		if err != nil {
			return err
		}
		if err := pki.PublicKeyMatchesCertificate(key, leaf); err != nil {
			return remote.New(remote.Terminal, "issued certificate", err)
		}
		return nil
	}
	key, err := s.orderKey(ctx, o)
	if err != nil {
		return err
	}
	if err := pki.KeyMatchesCertificate(key, leaf); err != nil {
		return remote.New(remote.Terminal, "issued certificate", err)
	}
	return nil
}

func (s *Issuer) reconcileFinalize(ctx context.Context, job engine.Job) (bool, error) {
	sub, err := s.job(ctx, job)
	if err != nil {
		return false, err
	}
	o, err := s.liveOrder(ctx, job)
	if err != nil {
		return false, err
	}
	cl, err := s.session(ctx, sub.ca)
	if err != nil {
		return false, err
	}
	so, err := cl.order(o.OrderURL)
	if err != nil {
		return false, err
	}
	switch so.Status {
	case legoacme.StatusProcessing, legoacme.StatusValid:
		return true, s.setOrderState(ctx, s.DB.SQL(), o.ID, orderFinalizing)
	case legoacme.StatusReady, legoacme.StatusPending:
		return false, nil
	}
	return false, s.orderRefusal(ctx, cl, o, so)
}

func (s *Issuer) orderKey(ctx context.Context, o orderRow) (crypto.Signer, error) {
	sec, err := s.Keys.Get(keyuse.Here(ctx), s.DB.SQL(), o.KeySecretID, o.ID, keystore.PurposeCertificateKey)
	if err != nil {
		return nil, remote.New(remote.Terminal, "open certificate key", err)
	}
	return pki.ParsePKCS8(sec)
}

func sameNames(a, b []string) bool {
	norm := func(in []string) []string {
		out := make([]string, len(in))
		for i, n := range in {
			out[i] = strings.ToLower(n)
		}
		slices.Sort(out)
		return slices.Compact(out)
	}
	return slices.Equal(norm(a), norm(b))
}

// download fetches the certificate and records the immutable Version.
func (s *Issuer) download(ctx context.Context, job engine.Job) error {
	sub, err := s.job(ctx, job)
	if err != nil {
		return err
	}
	o, err := s.liveOrder(ctx, job)
	if err != nil {
		return err
	}
	if _, err := store.GetVersionByOrder(ctx, s.DB.SQL(), o.ID); err == nil {
		return s.setOrderState(ctx, s.DB.SQL(), o.ID, orderValid)
	} else if !errors.Is(err, store.ErrNotFound) {
		return remote.New(remote.Retryable, "load version", err)
	}
	// A legacy job may already be queued at download when a later
	// certificate has been recovered. Do not promote the earlier leaf.
	if err := checkCurrentOrder(ctx, s.DB.SQL(), job.ID); err != nil {
		return err
	}
	cl, err := s.session(ctx, sub.ca)
	if err != nil {
		return err
	}
	so, err := cl.order(o.OrderURL)
	if err != nil {
		return err
	}
	switch so.Status {
	case legoacme.StatusValid:
	case legoacme.StatusPending, legoacme.StatusReady, legoacme.StatusProcessing:
		return &engine.Wait{Reason: "the CA is issuing the certificate"}
	default:
		return s.orderRefusal(ctx, cl, o, so)
	}
	data, err := cl.certificate(so.Certificate)
	if err != nil {
		return err
	}
	b, err := pki.ParseBundle(data)
	if err != nil {
		return remote.New(remote.Retryable, "read the issued certificate", err)
	}
	// Only the pending enrollment below has a separate, mandatory check of
	// the signed key, names and uses before any credential can be released.
	profile := job.Params[approval.SCEPProfileParam]
	device := profile != "" && o.KeySecretID == ""
	verify := verifyPrivateLeaf
	if device {
		verify = verifyPrivateChain
	} else if err := s.checkIssuedKey(ctx, job.ID, o, sub.cert.ID, b.Leaf); err != nil {
		return err
	}
	if sub.ca.PrivateDirectory {
		if err := verify(b, sub.ca.IssuerRootsPEM, s.Clock.Now()); err != nil {
			return remote.New(remote.Terminal, "verify private ACME issuer and TLS certificate", err)
		}
	}
	v := store.Version{
		ID: store.NewID("ver"), CertificateID: sub.cert.ID, OrderID: o.ID,
		LeafPEM: string(pki.EncodeCertificatesPEM(b.Leaf)), ChainPEM: string(pki.EncodeCertificatesPEM(b.Chain...)),
		KeySecretID: o.KeySecretID, Fingerprint: pki.Fingerprint(b.Leaf),
		NotBefore: b.Leaf.NotBefore, NotAfter: b.Leaf.NotAfter, Serial: b.Leaf.SerialNumber.Text(16), Created: s.Clock.Now(),
	}
	return s.DB.Tx(ctx, func(tx *sql.Tx) error {
		if device {
			// Retain even a nonconforming result for revocation. Prove the
			// handoff here even for jobs that did not need a production grant.
			var enrollment bool
			err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM scep_requests r JOIN certificates c ON c.id=r.certificate_id
				WHERE r.profile_id=? AND r.job_id=? AND c.id=? AND r.state='issuing' AND c.paused=1)`, profile, job.ID, sub.cert.ID).Scan(&enrollment)
			if err != nil {
				return remote.New(remote.Retryable, "check the pending enrollment", err)
			}
			if !enrollment {
				return remote.Errorf(remote.Terminal, "the device enrollment is no longer pending")
			}
		} else if !sameNames(b.Leaf.DNSNames, sub.cert.Names) {
			return remote.Errorf(remote.Terminal, "issued certificate names %v differ from the requested %v", b.Leaf.DNSNames, sub.cert.Names)
		}
		if err := store.CreateVersion(ctx, tx, v); err != nil {
			return err
		}
		if err := s.recordIssueDate(ctx, tx, sub.ca.ID, v.ID, o.FinalizeSentAt); err != nil {
			return err
		}
		if job.Params[ParamEarlyReplacement] == "true" {
			if _, err := tx.ExecContext(ctx, `UPDATE versions SET early_replacement=1 WHERE id=?`, v.ID); err != nil {
				return err
			}
		}
		if err := s.setOrderState(ctx, tx, o.ID, orderValid); err != nil {
			return err
		}
		return s.Audit.AppendTx(ctx, tx, audit.Event{Actor: "system", Action: "version.issued", ObjectType: "certificate", ObjectID: sub.cert.ID,
			Detail: map[string]any{"version": v.ID, "fingerprint": v.Fingerprint, "not_after": v.NotAfter.UTC().Format(time.RFC3339)}})
	})
}

type record struct{ id, profile, name, value string }

type providerKey struct{ profile, credential string }

// typedProviders are the providers that are reused for several records. One whose
// credential is in a secret store is never among them.
type typedProviders map[providerKey]dnsprovider.Provider

// recordProvider is the provider for the change of one record. Credentials can be
// replaced between two records of the same profile, and one in a secret store is
// read again for each.
func (s *Issuer) recordProvider(ctx context.Context, p store.DNSProfile, known typedProviders) (dnsprovider.Provider, error) {
	key := providerKey{p.ID, p.CredentialSecretID}
	if prov, ok := known[key]; ok {
		return prov, nil
	}
	prov, err := s.provider(ctx, p)
	if err != nil {
		return nil, err
	}
	switch _, err := store.GetStoreCredential(ctx, s.DB.SQL(), p.CredentialSecretID); {
	case errors.Is(err, store.ErrNotFound):
		known[key] = prov
	case err != nil:
		return nil, remote.New(remote.Retryable, "load DNS credential", err)
	}
	return prov, nil
}

// removeRecords deletes the unremoved records of an order, through the profile
// each was written with; only is a profile id to limit it to ("" for all). A
// profile that fails does not stop the others from being cleaned.
func (s *Issuer) removeRecords(ctx context.Context, orderID, only string) error {
	rows, err := s.DB.SQL().QueryContext(ctx, `SELECT r.id,r.dns_profile_id,r.name,r.value FROM dns_records r
		WHERE r.order_id=? AND r.state<>'removed' ORDER BY r.rowid`, orderID)
	if err != nil {
		return remote.New(remote.Retryable, "load DNS records", err)
	}
	var recs []record
	for rows.Next() {
		var r record
		if err := rows.Scan(&r.id, &r.profile, &r.name, &r.value); err != nil {
			rows.Close()
			return err
		}
		if only == "" || r.profile == only {
			recs = append(recs, r)
		}
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	var first error
	failed := map[string]bool{}
	providers := typedProviders{}
	for _, r := range recs {
		if failed[r.profile] {
			continue
		}
		err := s.removeRecord(ctx, r, orderID, providers)
		if err != nil {
			// A missing witness or ambiguous ownership is local to this
			// value. Other challenges can share its profile and owner.
			if !errors.Is(err, dnsprovider.ErrCleanupUnconfirmed) && cause.Of(err).Code != cause.DNSOwnershipConflict {
				failed[r.profile] = true
			}
			// Every refusal was recorded at the call. Prefer the first
			// refusal when reporting the one error the engine can receive.
			if first == nil || (remote.KindOf(err) == remote.Unauthorized && remote.KindOf(first) != remote.Unauthorized) {
				first = err
			}
		}
	}
	return first
}

func (s *Issuer) removeRecord(ctx context.Context, r record, orderID string, providers typedProviders) error {
	ctx = remote.TrackCredentials(ctx)
	release, err := s.reserveTXT(r.profile, r.name, r.value)
	if err != nil {
		return err
	}
	defer release()
	// Since the candidate list was read, another cleanup may have finished
	// or a replacement may have claimed this value, even just as planned.
	// A write can arrive after the order is abandoned, even when the
	// provider accepted it. Only a completed order and a recorded creation
	// let a marked provider rely on an already empty record set.
	var needsWitness bool
	err = s.DB.SQL().QueryRowContext(ctx, `SELECT r.state='planned' OR ended.state<>'valid'
		FROM dns_records r JOIN acme_orders ended ON ended.id=r.order_id
		WHERE r.id=? AND r.order_id=? AND r.state<>'removed' AND ended.state IN ('failed','abandoned','valid')
		AND NOT EXISTS (
			SELECT 1 FROM dns_records other JOIN acme_orders o ON o.id=other.order_id
			WHERE other.order_id<>r.order_id AND other.state<>'removed' AND o.state IN ('creating','open','finalizing')
			AND other.dns_profile_id=r.dns_profile_id AND other.name=r.name AND other.value=r.value)`,
		r.id, orderID).Scan(&needsWitness)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return remote.New(remote.Retryable, "check DNS record references", err)
	}
	profile, err := store.GetDNSProfile(ctx, s.DB.SQL(), r.profile)
	if err != nil {
		return remote.New(remote.Retryable, "load DNS profile", err)
	}
	if err := usable(profile); err != nil {
		return err
	}
	prov, err := s.recordProvider(ctx, profile, providers)
	if err != nil {
		return err
	}
	if until, err := s.DNSPausedUntil(ctx, prov); err != nil {
		return err
	} else if !until.IsZero() {
		return &engine.Wait{After: until.Sub(s.Clock.Now()), Reason: "DNS provider is paused after a rate limit"}
	}
	remove := prov.CleanUp
	if marked, ok := prov.(dnsprovider.MarkedTest); ok && needsWitness {
		remove = marked.CleanUpUnconfirmed
	}
	err = s.tryCredential(profile, func() error {
		current, err := store.GetDNSProfile(ctx, s.DB.SQL(), profile.ID)
		if err != nil {
			return remote.New(remote.Retryable, "load DNS profile", err)
		}
		if err := usable(current); err != nil {
			return err
		}
		if err := s.callDNS(ctx, remove, r.name, r.value); err != nil {
			if _, pauseErr := s.PauseDNS(ctx, err); pauseErr != nil {
				return pauseErr
			}
			return s.providerFailure(ctx, profile, err)
		}
		return nil
	})
	if err != nil {
		return err
	}
	return s.DB.Tx(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `UPDATE dns_records SET state='removed',updated_ms=? WHERE id=?`, store.Ms(s.Clock.Now()), r.id); err != nil {
			return err
		}
		action := "dns.record.removed"
		if _, ok := prov.(dnsprovider.Listening); ok {
			action = "acme.answer.withdrawn"
		}
		return s.Audit.AppendTx(ctx, tx, audit.Event{Actor: "system", Action: action, ObjectType: "dns_profile", ObjectID: profile.ID,
			Detail: map[string]any{"name": r.name, "order": orderID}})
	})
}

func (s *Issuer) cleanup(ctx context.Context, job engine.Job) error {
	o, ok, err := s.orderOf(ctx, job.ID)
	if err != nil || !ok {
		return err
	}
	// A retry may finish cleanup before the sweep sees this job again.
	if err := s.Audit.CloseAlert(ctx, s.DB.SQL(), "job", job.ID, approvalMissing); err != nil {
		return err
	}
	return s.removeRecords(ctx, o.ID, "")
}

// Sweep removes challenge records left behind by ended orders. It runs
// outside the engine, so it must check the original job's permission too.
func (s *Issuer) Sweep(ctx context.Context) error {
	return s.SweepWithEngine(ctx, nil)
}

// SweepWithEngine reserves the issue job's lock before rechecking its state.
// Dispatch may otherwise start a retry while cleanup is talking to DNS.
func (s *Issuer) SweepWithEngine(ctx context.Context, eng *engine.Engine) error {
	return s.SweepJob(ctx, eng, "")
}

// SweepJob is SweepWithEngine for the orders of one job, or of all for "".
func (s *Issuer) SweepJob(ctx context.Context, eng *engine.Engine, jobID string) error {
	rows, err := s.DB.SQL().QueryContext(ctx, `SELECT DISTINCT r.order_id,o.job_id,o.certificate_id,o.ca_profile_id,j.lock_key FROM dns_records r
		JOIN acme_orders o ON o.id=r.order_id JOIN jobs j ON j.id=o.job_id
		WHERE r.state<>'removed' AND o.state IN ('failed','abandoned','valid') AND j.state NOT IN ('queued','running')
		AND j.kind='issue' AND j.subject_type='certificate' AND j.subject_id=o.certificate_id AND (?1='' OR j.id=?1)`, jobID)
	if err != nil {
		return err
	}
	type left struct{ order, job, certificate, ca, lock string }
	var all []left
	for rows.Next() {
		var l left
		if err := rows.Scan(&l.order, &l.job, &l.certificate, &l.ca, &l.lock); err != nil {
			rows.Close()
			return err
		}
		all = append(all, l)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	clean := func(l left) error {
		if eng != nil && l.lock != "" {
			release, ok := eng.TryReadLock(l.lock)
			if !ok {
				return nil // still owned by an engine pass, revisit next sweep
			}
			defer release()
		}
		job, err := engine.JobIn(ctx, s.DB.SQL(), l.job)
		if err != nil {
			return err
		}
		if job.State == engine.JobQueued || job.State == engine.JobRunning {
			return nil
		}
		cert, err := store.CertificateForJob(ctx, s.DB.SQL(), l.certificate, l.job)
		if err != nil {
			return err
		}
		// Include the journaled writers even if the allowed profiles changed.
		profiles, err := s.recordProfiles(ctx, l.order)
		if err != nil {
			return err
		}
		// Answers of this server's own listeners change nothing outside it, so
		// they do not wait for an approval.
		if profiles, err = s.withdrawAnswers(ctx, l.order, profiles); err != nil || len(profiles) == 0 {
			return err
		}
		scope := approval.Scope{Certificate: l.certificate, CAProfile: l.ca, DNSProfiles: cert.DNSProfileIDs}
		for _, id := range profiles {
			if !slices.Contains(scope.DNSProfiles, id) {
				scope.DNSProfiles = append(scope.DNSProfiles, id)
			}
		}
		if _, err := s.Approvals.Check(ctx, s.DB.SQL(), job, scope); err != nil {
			var parked *engine.Parked
			if !errors.As(err, &parked) {
				return err
			}
			if err := s.Audit.RaiseAlertEpisode(ctx, s.DB.SQL(), "job", job.ID, approvalMissing,
				"DNS challenge cleanup is waiting for approval. "+parked.Reason, parked.Evidence); err != nil {
				return err
			}
			return nil
		}
		if err := s.Audit.CloseAlert(ctx, s.DB.SQL(), "job", job.ID, approvalMissing); err != nil {
			return err
		}
		for _, id := range profiles {
			p, err := store.GetDNSProfile(ctx, s.DB.SQL(), id)
			if err != nil {
				return err
			}
			if p.Status != store.StatusOK {
				continue
			}
			if err := s.removeRecords(ctx, l.order, p.ID); err != nil {
				var wait *engine.Wait
				if errors.As(err, &wait) {
					continue
				}
				s.Log.Warn("challenge record cleanup failed", "order", l.order, "error", err.Error())
			}
		}
		return nil
	}
	for _, l := range all {
		if err := clean(l); err != nil {
			return err
		}
	}
	return nil
}

func (s *Issuer) reject(ctx context.Context, objectType, id string, cause *remote.Error) error {
	return s.DB.Tx(ctx, func(tx *sql.Tx) error {
		set := store.SetCAStatus
		if objectType == "dns_profile" {
			p, err := store.GetDNSProfile(ctx, tx, id)
			if err != nil || p.Status == store.StatusCredentialRejected || cause.Subject != p.CredentialSecretID {
				return err
			}
			if sent, err := secretstore.Refused(ctx, tx, p.CredentialSecretID); err != nil || !sent {
				return err
			}
			set = store.SetDNSStatus
		} else {
			p, err := store.GetCAProfile(ctx, tx, id)
			if err != nil || p.Status == store.StatusCredentialRejected {
				return err
			}
			// A refused binding may have been replaced, or one supplied
			// since a registration without it was sent.
			var problem *legoacme.ProblemDetails
			if cause.Subject != "" || (errors.As(cause, &problem) && problem.Type == errNS+"externalAccountRequired") {
				if p.EABSecretID != cause.Subject || p.AccountURL != "" {
					return nil
				}
			}
		}
		if err := set(ctx, tx, id, store.StatusCredentialRejected, cause.Error()); err != nil {
			return err
		}
		// Only a refused EAB credential names one on a refusal by a CA.
		if objectType == "ca_profile" && cause.Subject != "" {
			if err := store.SetCAEABRefused(ctx, tx, id); err != nil {
				return err
			}
		}
		if err := s.Audit.RaiseAlert(ctx, tx, objectType, id, store.StatusCredentialRejected, cause.Error()); err != nil {
			return err
		}
		return s.Audit.AppendTx(ctx, tx, audit.Event{Actor: "system", Action: "credential.rejected", ObjectType: objectType, ObjectID: id, Outcome: audit.OutcomeFailed})
	})
}

// Rejected implements engine.Handler.
func (s *Issuer) Rejected(ctx context.Context, job engine.Job, step string, cause *remote.Error) error {
	if step == stepCleanup || (step == stepAuthorize && cause.Subject != "") {
		// providerFailure already handled this DNS refusal. In particular,
		// do not blame a CA on the same host or a replacement credential.
		return nil
	}
	sub, err := s.job(ctx, job)
	if err != nil {
		return err
	}
	// The refusal says which host refused. With no host there is nothing to
	// say which credential was wrong, and neither profile is marked.
	if cause.Host == "" {
		s.Log.Warn("a credential was refused by an unnamed host; no profile was marked", "job", job.ID)
		return nil
	}
	if u, err := url.Parse(sub.ca.DirectoryURL); err == nil && cause.Host == u.Host {
		return s.reject(ctx, "ca_profile", sub.ca.ID, cause)
	}
	s.Log.Warn("a DNS credential was refused and the profile is not known; no profile was marked", "job", job.ID, "host", cause.Host)
	return nil
}

// Finished implements engine.Handler.
func (s *Issuer) Finished(ctx context.Context, job engine.Job, step string, cause error) error {
	certID := job.Params[ParamCertificate]
	if job.State == engine.JobSucceeded {
		return s.Audit.CloseAlert(ctx, s.DB.SQL(), "certificate", certID, ConditionIssuance)
	}
	if job.CauseCode == approvalMissing && job.Params["action"] == approval.ActionRenew {
		return nil // the scheduler reports the approval gap, not an issuance failure
	}
	o, ok, err := s.orderOf(ctx, job.ID)
	if err != nil {
		return err
	}
	// A parked job keeps its order and resumes it on retry; a terminal failure
	// releases it.
	if ok && job.State == engine.JobFailed && (o.State == orderCreating || o.State == orderOpen || o.State == orderFinalizing) {
		if err := s.setOrderState(ctx, s.DB.SQL(), o.ID, orderFailed); err != nil {
			return err
		}
	}
	return s.raiseIssuanceAlert(ctx, certID, job, step, cause)
}

var ErrOrderClosed = errors.New("this order was invalidated by the CA or superseded by a later issuance")

// RecoveryStates reads the same retry decision for a batch of visible ACME
// jobs as Retrying uses inside admission. Never infer this from an error string.
func RecoveryStates(ctx context.Context, q store.Querier, ids []string) (map[string]string, error) {
	if len(ids) == 0 {
		return nil, nil
	}
	data, err := json.Marshal(ids)
	if err != nil {
		return nil, err
	}
	rows, err := q.QueryContext(ctx, `WITH requested AS (SELECT value FROM json_each(?)),
		orders AS (SELECT job_id,MAX(rowid) AS last FROM acme_orders WHERE job_id IN requested GROUP BY job_id)
		SELECT j.id,CASE
			WHEN o.state='abandoned' AND (o.finalize_sent_ms IS NOT NULL OR o.order_url<>'') THEN 'closed'
			WHEN o.state<>'valid' AND `+newerCollected+` THEN 'closed'
			WHEN `+uncollectedOrder+` THEN 'collect'
			WHEN o.finalize_sent_ms IS NULL AND o.state IS NOT 'valid' AND (
				(instr(j.idempotency_key,'issue:'||j.subject_id||':after:')=1 AND
				 instr(j.idempotency_key,'issue:'||j.subject_id||':after:'||COALESCE(v.id,'none')||':')<>1)
				OR json_extract(j.params,'$.after_version')<>COALESCE(v.id,'')
				OR (j.idempotency_key LIKE 'force:%' AND json_extract(j.params,'$.after_version') IS NULL AND v.received_ms>j.created_ms)
				OR EXISTS (
				SELECT 1 FROM jobs newer WHERE newer.kind=j.kind AND newer.subject_id=j.subject_id
				AND newer.rowid>j.rowid AND newer.state='succeeded')) THEN 'closed'
			ELSE '' END
		FROM jobs j LEFT JOIN orders ON orders.job_id=j.id LEFT JOIN acme_orders o ON o.rowid=orders.last
		LEFT JOIN versions v ON v.id=(SELECT id FROM versions WHERE certificate_id=j.subject_id ORDER BY created_ms DESC,rowid DESC LIMIT 1)
		WHERE j.id IN requested`, string(data))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make(map[string]string)
	for rows.Next() {
		var id, state string
		if err := rows.Scan(&id, &state); err != nil {
			return nil, err
		}
		out[id] = state
	}
	return out, rows.Err()
}

// Retrying resumes the submitted order unless the CA has ruled it invalid.
func (s *Issuer) Retrying(ctx context.Context, tx *sql.Tx, job engine.Job) ([]string, error) {
	states, err := RecoveryStates(ctx, tx, []string{job.ID})
	if err != nil {
		return nil, err
	}
	if states[job.ID] == "closed" {
		return nil, ErrOrderClosed
	}
	o, ok, err := s.orderOfIn(ctx, tx, job.ID)
	if err != nil || !ok {
		return nil, err
	}
	if o.State != orderFailed && o.State != orderAbandoned {
		return nil, nil
	}
	if o.FinalizeSent {
		// An older installation can have another parked order in the only
		// open slot. Defer a submitted one without clearing its journal.
		// An unsubmitted order can be abandoned. Admission and the audit
		// entry commit together, so a denied retry releases nothing.
		var stale, state string
		err := tx.QueryRowContext(ctx, `UPDATE acme_orders SET state=CASE WHEN finalize_sent_ms IS NULL THEN 'abandoned' ELSE 'failed' END,updated_ms=?
			WHERE certificate_id=? AND id<>? AND state IN ('creating','open','finalizing')
			AND job_id IN (
				SELECT id FROM jobs WHERE subject_id=? AND kind=? AND state IN ('failed','needs_attention'))
			RETURNING id,state`, store.Ms(s.Clock.Now()), job.SubjectID, o.ID, job.SubjectID, Kind).Scan(&stale, &state)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return nil, err
		}
		if err == nil {
			action := "acme.order.abandoned"
			if state == orderFailed {
				action = "acme.order.deferred"
			}
			if err := s.Audit.AppendTx(ctx, tx, audit.Event{Actor: "system", Action: action, ObjectType: "certificate", ObjectID: job.SubjectID,
				Detail: map[string]any{"order": stale, "reason": "collecting a previously submitted order", "collecting": o.ID}}); err != nil {
				return nil, err
			}
		}
		if err := s.setOrderState(ctx, tx, o.ID, orderFinalizing); err != nil {
			if store.IsUnique(err) {
				return nil, errors.New("a newer order for this certificate is open; this job is superseded")
			}
			return nil, err
		}
		return nil, nil
	}
	return []string{stepOrder, stepAuthorize, stepValidate, stepFinalize, stepDownload, stepCleanup}, nil
}

// ErrFinalised is returned when an order that is to be released had its
// finalise sent: the CA may have issued the certificate, so the order is read
// back and collected, never replaced.
var ErrFinalised = errors.New("the order was finalised at the CA; its certificate has to be collected first")

// Finalised reports whether a finalise was ever sent for the job's order.
func (s *Issuer) Finalised(ctx context.Context, jobID string) (bool, error) {
	o, ok, err := s.orderOf(ctx, jobID)
	if err != nil || !ok {
		return false, err
	}
	return o.FinalizeSent, nil
}

// A terminal download failure releases the open-order lock but does not tell
// us that the CA failed to issue. A valid order stays collected after pruning.
// A submitted order can be abandoned only after an explicit invalid read-back.
const newerCollected = `EXISTS (SELECT 1 FROM acme_orders n WHERE n.certificate_id=o.certificate_id
	AND n.rowid>o.rowid AND n.state='valid')`

const uncollectedOrder = `o.finalize_sent_ms IS NOT NULL AND o.state NOT IN ('valid','abandoned')
	AND NOT EXISTS (SELECT 1 FROM versions v WHERE v.order_id=o.id AND v.certificate_id=o.certificate_id)
	AND NOT ` + newerCollected

// CollectionJob returns the oldest outstanding submission. Legacy databases
// may contain more than one. Downloading them out of order would make an
// earlier leaf the latest version and could trigger automatic delivery of it.
func CollectionJob(ctx context.Context, q store.Querier, certificateID string) (string, error) {
	var id string
	err := q.QueryRowContext(ctx, `SELECT o.job_id FROM acme_orders o JOIN jobs j ON j.id=o.job_id
		WHERE o.certificate_id=? AND j.subject_id=o.certificate_id AND j.kind=? AND j.state IN ('failed','needs_attention')
		AND `+uncollectedOrder+` ORDER BY o.rowid LIMIT 1`, certificateID, Kind).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	return id, err
}

// ProfileHasPendingOrders includes failed downloads where the CA may have
// issued already. Keep the trust settings for reconciling those submissions.
func ProfileHasPendingOrders(ctx context.Context, q store.Querier, id string) (bool, error) {
	var pending bool
	err := q.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM acme_orders o WHERE o.ca_profile_id=?
		AND (o.state IN ('creating','open','finalizing') OR (`+uncollectedOrder+`)))`, id).Scan(&pending)
	return pending, err
}

// UncollectedIn reports whether replacing this job could duplicate an issuance.
func (*Issuer) UncollectedIn(ctx context.Context, q store.Querier, jobID string) (bool, error) {
	var pending bool
	err := q.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM acme_orders o WHERE o.job_id=? AND `+uncollectedOrder+`)`, jobID).Scan(&pending)
	return pending, err
}

func checkCurrentOrder(ctx context.Context, q store.Querier, jobID string) error {
	states, err := RecoveryStates(ctx, q, []string{jobID})
	if err != nil {
		return err
	}
	if states[jobID] == "closed" {
		return remote.Errorf(remote.Terminal, "%s", ErrOrderClosed)
	}
	return nil
}

// A job queued before the admission check was introduced may already have
// an open order. Recheck at both write intents, allowing the order's own retry.
func checkOtherSubmissions(ctx context.Context, tx *sql.Tx, certificateID, orderID, jobID string) error {
	if err := checkCurrentOrder(ctx, tx, jobID); err != nil {
		return err
	}
	var job string
	err := tx.QueryRowContext(ctx, `SELECT o.job_id FROM acme_orders o WHERE o.certificate_id=? AND o.id<>? AND `+uncollectedOrder+` LIMIT 1`,
		certificateID, orderID).Scan(&job)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	return remote.Errorf(remote.Terminal, "retry issue job %s to collect its certificate before ordering another", job)
}

// Abandon releases the open order of a job that is being replaced. An order
// whose finalise was sent is not released: the CA may have issued a certificate
// for it, and ordering again would issue a second one.
func (s *Issuer) Abandon(ctx context.Context, jobID string) error {
	return s.AbandonIn(ctx, s.DB.SQL(), jobID)
}

// AbandonIn uses the same transaction as the job that replaces this order.
func (s *Issuer) AbandonIn(ctx context.Context, q store.Querier, jobID string) error {
	_, err := q.ExecContext(ctx, `UPDATE acme_orders SET state='abandoned',updated_ms=? WHERE job_id=? AND state IN ('creating','open','finalizing') AND finalize_sent_ms IS NULL`,
		store.Ms(s.Clock.Now()), jobID)
	if err != nil {
		return err
	}
	pending, err := s.UncollectedIn(ctx, q, jobID)
	if err != nil {
		return err
	}
	if pending {
		return ErrFinalised
	}
	return nil
}

// fallbackFixedDelay is the wait for a record that cannot be looked for when
// the policy cannot be read.
const fallbackFixedDelay = 60 * time.Second

// propagated waits, before the CA is asked, until the records of the order are
// served: first the provider's own delay, then the record is looked for at the
// authoritative servers of its zone. Where that cannot be done (no resolver, or
// none of the name servers could be asked) the fixed delay of the policy is
// waited from the moment the record was created. The waits are bounded and
// jittered, and run on the injected clock.
func (s *Issuer) propagated(ctx context.Context, sub subject, orderID string) error {
	rows, err := s.DB.SQL().QueryContext(ctx, `SELECT dns_profile_id,name,value,updated_ms FROM dns_records WHERE order_id=? AND state='created'`, orderID)
	if err != nil {
		return remote.New(remote.Retryable, "load DNS records", err)
	}
	type row struct {
		profile, name, value string
		at                   time.Time
	}
	var recs []row
	for rows.Next() {
		var r row
		var ms int64
		if err := rows.Scan(&r.profile, &r.name, &r.value, &ms); err != nil {
			rows.Close()
			return err
		}
		r.at = store.T(ms)
		recs = append(recs, r)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	fixed := fallbackFixedDelay
	if pol, err := store.GetPolicy(ctx, s.DB.SQL()); err == nil && pol.DNSFixedDelay > 0 {
		fixed = pol.DNSFixedDelay
	}
	// A restart took the names from the listeners, and another order may have
	// some of them by now.
	listening := listeningAnswers{}
	for _, r := range recs {
		p, ok := sub.profiles[r.profile]
		if def, err := s.DNS.Lookup(p.Provider); !ok || err != nil || def.Challenge == "" {
			continue
		} else if prov, err := s.provider(ctx, p); err != nil {
			return err
		} else {
			listening.add(def.Challenge, prov, r.name, r.value)
		}
	}
	if err := listening.hold(ctx, sub.cert.ID); err != nil {
		return err
	}
	now := s.Clock.Now()
	for _, r := range recs {
		p, ok := sub.profiles[r.profile]
		if !ok {
			continue
		}
		prov, err := s.provider(ctx, p)
		if err != nil {
			return err
		}
		if l, ok := prov.(dnsprovider.Listening); ok {
			if err := s.answered(ctx, l, r.name, r.value, now.Sub(r.at) > propagationLimit); err != nil {
				return err
			}
			continue
		}
		if d := prov.PropagationDelay(); d > 0 && r.at.Add(d).After(now) {
			return &engine.Wait{After: r.at.Add(d).Sub(now), Reason: "DNS propagation"}
		}
		// Older journals without a configured resolver used the challenge
		// alias. A matching value must be served at the actual account.
		if lookup := dnsprovider.DelegationOf(prov); lookup != nil {
			if owner, ok := lookup(r.name); ok {
				r.name = owner
			}
		}
		mode, servers, note := s.authoritative(ctx, prov, p, r.name)
		if mode != dnscheck.ModeDelay {
			res := s.Resolver.Visible(ctx, servers, r.name, r.value)
			if res.Served {
				continue
			}
			if !res.CouldNotCheck {
				if now.Sub(r.at) > propagationLimit {
					return remote.Errorf(remote.Retryable, "the record %s is still not served by the authoritative servers after %s: %s", r.name, propagationLimit, strings.Join(res.Detail, "; "))
				}
				return &engine.Wait{After: s.spread(), Reason: "DNS propagation: " + strings.Join(res.Detail, "; ")}
			}
			note = "none of the name servers could be asked: " + strings.Join(res.Detail, "; ")
		}
		if due := r.at.Add(fixed); due.After(now) {
			return &engine.Wait{After: due.Sub(now), Reason: "DNS propagation: the record cannot be looked for (" + note + "), so the fixed delay of " + fixed.String() + " is waited"}
		}
	}
	return nil
}

// spread is the wait between two looks at the authoritative servers: five to
// ten seconds.
func (s *Issuer) spread() time.Duration {
	j := rand.Float64
	if s.Jitter != nil {
		j = s.Jitter
	}
	return 5*time.Second + time.Duration(j()*float64(5*time.Second))
}

// Mode says how a record in the zone of the profile is waited for, without
// asking DNS: authoritative servers known up front, name servers to be found
// through resolvers, or the fixed delay. prov may be nil when the provider could
// not be built.
func (s *Issuer) Mode(prov dnsprovider.Provider, zone string) string {
	if a, ok := prov.(dnsprovider.Authoritative); ok && prov != nil && len(a.Nameservers()) > 0 {
		return dnscheck.ModeAuthoritative
	}
	if zone == "" || s.Resolver == nil {
		return dnscheck.ModeDelay
	}
	if s.Resolver.Pinned(zone) {
		return dnscheck.ModeAuthoritative
	}
	if s.Resolver.Configured() {
		return dnscheck.ModeResolvers
	}
	return dnscheck.ModeDelay
}

// authoritative finds the servers a record of the profile is looked for at, and
// how. When nothing can be looked for the mode is the fixed delay, and note says
// why.
func (s *Issuer) authoritative(ctx context.Context, prov dnsprovider.Provider, p store.DNSProfile, name string) (mode string, servers []dnscheck.Server, note string) {
	zone := dnsplan.ZoneOf(name, p.Zones)
	mode = s.Mode(prov, zone)
	switch mode {
	case dnscheck.ModeAuthoritative:
		if a, ok := prov.(dnsprovider.Authoritative); ok {
			if servers = a.Nameservers(); len(servers) > 0 {
				return mode, s.withZoneServers(ctx, servers, zone), ""
			}
		}
		fallthrough
	case dnscheck.ModeResolvers:
		var err error
		servers, err = s.Resolver.Nameservers(ctx, zone)
		if err != nil {
			return dnscheck.ModeDelay, nil, "the name servers of " + zone + " could not be found: " + err.Error()
		}
		return mode, servers, ""
	}
	return dnscheck.ModeDelay, nil, "no DNS resolver is available and no name server is named for the zone"
}

// withZoneServers adds the name servers the zone itself names (its NS records,
// found through the resolvers, or the ones the operator pinned) to the servers a
// provider knows: a record written to one server is waited for at every server
// that serves the zone. When they cannot be found the provider's own stay.
func (s *Issuer) withZoneServers(ctx context.Context, known []dnscheck.Server, zone string) []dnscheck.Server {
	if s.Resolver == nil || zone == "" {
		return known
	}
	found, err := s.Resolver.Nameservers(ctx, zone)
	if err != nil {
		return known
	}
	out := slices.Clone(known)
	for _, f := range found {
		if !slices.ContainsFunc(out, func(k dnscheck.Server) bool { return k.Address == f.Address }) {
			out = append(out, f)
		}
	}
	return out
}

// Provider builds the provider of a DNS profile from its stored credential.
func (s *Issuer) Provider(ctx context.Context, p store.DNSProfile) (dnsprovider.Provider, error) {
	return s.provider(ctx, p)
}

// RejectDNSCredential records a refusal only if the credential used by the
// caller is still current. Keep the internal reference off the returned error.
func (s *Issuer) RejectDNSCredential(ctx context.Context, profile store.DNSProfile, cause *remote.Error) error {
	refusal := *cause
	refusal.Subject = profile.CredentialSecretID
	return s.reject(ctx, "dns_profile", profile.ID, &refusal)
}

// Authoritative finds the servers a record of the profile is looked for at, and
// how; the mode is dnscheck.ModeDelay when nothing can be looked for.
func (s *Issuer) Authoritative(ctx context.Context, prov dnsprovider.Provider, p store.DNSProfile, name string) (mode string, servers []dnscheck.Server, note string) {
	return s.authoritative(ctx, prov, p, name)
}
