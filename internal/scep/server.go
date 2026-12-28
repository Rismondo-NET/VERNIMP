package scep

import (
	"context"
	"crypto/rsa"
	"crypto/sha1" // names a certificate as Windows does, proves nothing
	"crypto/sha256"
	"crypto/subtle"
	"crypto/x509"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"log/slog"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/approval"
	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/backup"
	"github.com/Rismondo-NET/VERNIMP/internal/issuingca"
	"github.com/Rismondo-NET/VERNIMP/internal/pki"
	"github.com/Rismondo-NET/VERNIMP/internal/ratelimit"
	"github.com/Rismondo-NET/VERNIMP/internal/scep/intune"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

// Purposes of the secrets a profile keeps in the vault.
const (
	purposeRA        = "scep-ra-key"
	purposeChallenge = "scep-challenge"
	purposeIntune    = "scep-intune-key"
)

const (
	issuerVernimp = "vernimp"
	issuerACME    = "acme"
	issuerADCS    = "adcs"
)

var (
	ErrInput          = errors.New("invalid SCEP configuration")
	ErrConflict       = errors.New("SCEP conflict")
	ErrProfileChanged = errors.New("Someone else changed this profile. Review the latest settings before saving again.")
	errMissing        = errors.New("no such enrollment service")
	errHeld           = errors.New("enrollment is paused")
	errLater          = errors.New("the request has to be repeated")
	errBusy           = errors.New("too many requests wait for an answer")
	errGone           = errors.New("the client has closed the connection")
	errValidate       = errors.New("Intune has to validate the challenge first")
)

type inputError struct{ detail string }

func (e *inputError) Error() string { return e.detail }
func (e *inputError) Unwrap() error { return ErrInput }

func input(detail string) error { return &inputError{detail} }

type conflictError struct{ detail string }

func (e *conflictError) Error() string { return e.detail }
func (e *conflictError) Unwrap() error { return ErrConflict }

func conflict(detail string) error { return &conflictError{detail} }

// Options are set at wiring time.
type Options struct {
	// Origin is the public HTTPS address of the console, HTTPOrigin the same
	// address for profiles that allow plain HTTP. ESTOrigin is the address of the
	// EST listener, empty when it is off.
	Origin, HTTPOrigin, ESTOrigin string
	WorkHeld                      func() (bool, error)
	Log                           *slog.Logger
	GrantWarningDays              func() int
	// Publish and Withdraw maintain the platform route to this cell. They are
	// nil on an installation without tenants.
	Publish, Withdraw func(ctx context.Context, profile string) error
	// Orders reaches public CAs and AD CS CAs. Without it only VERNIMP CAs can
	// issue.
	Orders Orders
	// Intune validates the challenges of devices Intune manages.
	Intune *intune.Client
	// IntuneNames lets a new profile leave names to Intune, see managedKinds.
	IntuneNames bool
	// AnswerWait is how long the first answer waits for an AD CS CA, see the
	// constant AnswerWait. Zero, as in tests with a clock that stands still,
	// answers at once.
	AnswerWait time.Duration
}

// Server answers the devices of one installation or tenant that enroll through
// SCEP and EST profiles.
type Server struct {
	Attempts Attempts // early failures for this tenant's known profiles only
	ca       *issuingca.Authority
	opts     Options
	sources  *ratelimit.Limiter
	profiles *ratelimit.Limiter
	busy     chan struct{}
	held     chan struct{} // devices that wait for their first answer, see awaitOrder

	mu     sync.Mutex
	intune map[string]*intuneLane // by profile
	// readings has one place for each Entra tenant, see readTenant.
	readings map[string]*tenantReading

	leafCheck func(*x509.Certificate, string, []byte) string // tests only, see deviceLeafCheck
}

func New(ca *issuingca.Authority, opt Options) (*Server, error) {
	if err := configure(); err != nil {
		return nil, err
	}
	if opt.Log == nil {
		opt.Log = slog.Default()
	}
	opt.Origin, opt.HTTPOrigin, opt.ESTOrigin = origin(opt.Origin, "https"), origin(opt.HTTPOrigin, "http"), origin(opt.ESTOrigin, "https")
	return &Server{ca: ca, opts: opt,
		sources:  &ratelimit.Limiter{Clock: ca.Clock, Burst: 60, Every: 500 * time.Millisecond, MaxKeys: 4096},
		profiles: &ratelimit.Limiter{Clock: ca.Clock, Burst: 600, Every: 100 * time.Millisecond, MaxKeys: 4096},
		busy:     make(chan struct{}, 8), held: make(chan struct{}, maxWaiting), intune: map[string]*intuneLane{}, readings: map[string]*tenantReading{}}, nil
}

func origin(raw, scheme string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != scheme || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || (u.Path != "" && u.Path != "/") {
		return ""
	}
	return strings.TrimRight(raw, "/")
}

func (s *Server) now() time.Time { return s.ca.Clock.Now() }
func (s *Server) db() *sql.DB    { return s.ca.DB.SQL() }

func (s *Server) event(ctx context.Context, tx *sql.Tx, actor, action, profile string, detail map[string]any) error {
	return s.ca.Audit.AppendTx(ctx, tx, audit.Event{Actor: actor, Action: action, ObjectType: "scep_profile", ObjectID: profile, Detail: detail})
}

// requireWork stops everything that would issue while a restored database is in
// quarantine or an update holds work back.
func (s *Server) requireWork(ctx context.Context, q store.Querier) error {
	held, err := backup.Quarantined(ctx, q)
	if err == nil && !held && s.opts.WorkHeld != nil {
		held, err = s.opts.WorkHeld()
	}
	if err != nil {
		return err
	}
	if held {
		return errHeld
	}
	return nil
}

type GrantView struct {
	GrantID        string     `json:"grantId,omitempty"`
	GrantState     string     `json:"grantState,omitempty"`
	GrantExpiresAt *time.Time `json:"grantExpiresAt,omitempty"`
	// UnapprovedAgents are agents of the AD CS CA that the grant does not name.
	UnapprovedAgents []string `json:"unapprovedAgents,omitempty"`
}

const profileColumns = `p.id,p.name,p.ca_id,p.environment,p.policy,p.enabled,ca.source,
	COALESCE(g.id,''),COALESCE(g.state,''),COALESCE(g.expires_ms,0),COALESCE(g.superseded_by,''),
	COALESCE((SELECT not_after_ms FROM scep_credentials WHERE profile_id=p.id AND kind='ra' AND retired_ms IS NULL),0),
	EXISTS(SELECT 1 FROM scep_credentials WHERE profile_id=p.id AND kind='challenge' AND retired_ms IS NULL),
	COALESCE((SELECT not_after_ms FROM scep_credentials WHERE profile_id=p.id AND kind='intune' AND retired_ms IS NULL),0),
	(SELECT count(*) FROM scep_requests WHERE profile_id=p.id AND state='pending'),COALESCE(p.stopped_ms,` + withheldNow + `,0),p.without_label,
	COALESCE((SELECT json_object('id',w.id,'name',w.name,'enabled',json(iif(w.enabled,'true','false'))) FROM scep_profiles w WHERE w.without_label=1),''),p.updated_ms`

const profileFrom = ` FROM scep_profiles p JOIN ca_profiles ca ON ca.id=p.ca_id LEFT JOIN approvals g ON g.id=p.grant_id`

const namesClosed = "this release cannot leave names to Intune. Remove names.intune and list the names this profile allows"

func closedProfile() error {
	return input("this release cannot leave names to Intune, so this profile stays off. Create a new profile with a list of names")
}

// stays refuses settings that put the profile into another environment.
func (p Profile) stays(environment string) error {
	if environment != p.Environment {
		return input("this change moves the profile to the " + environment + " environment. Create another profile")
	}
	return nil
}

func (s *Server) closedNames(p Settings) bool {
	return len(p.managed()) != 0 && !s.opts.IntuneNames
}

func (s *Server) scanProfile(row interface{ Scan(...any) error }) (Profile, error) {
	var p Profile
	var policy, source string
	var grant approval.Approval
	var expires, ra int64
	err := row.Scan(&p.ID, &p.Name, &p.CAID, &p.Environment, &policy, &p.Enabled, &source,
		&grant.ID, &grant.State, &expires, &grant.SupersededBy, &ra, &p.ChallengeSet, &p.intuneEnd, &p.Pending, &p.stopped, &p.WithoutLabel, &p.withoutLabelNow, &p.changed)
	if errors.Is(err, sql.ErrNoRows) {
		return p, store.ErrNotFound
	}
	if err != nil {
		return p, err
	}
	// Hash stored values before applying defaults or hiding disabled features.
	digest := sha256.Sum256([]byte(store.JSONString([]any{p.Name, policy, p.Enabled})))
	p.Revision = hex.EncodeToString(digest[:])
	if err := json.Unmarshal([]byte(policy), &p.Settings); err != nil {
		return p, err
	}
	if p.Protocol == "" { // stored before EST existed
		p.Protocol = ProtocolSCEP
	}
	// Made by a build between two releases: it stays readable, and off.
	p.Enabled = p.Enabled && !s.closedNames(p.Settings)
	switch source {
	case store.CASourceVernimp:
		p.Issuer = issuerVernimp
	case store.CASourceADCS:
		p.Issuer = issuerADCS
	default:
		p.Issuer = issuerACME
	}
	if grant.ID != "" {
		grant.Expires = store.T(expires)
		p.GrantView = GrantView{GrantID: grant.ID, GrantState: grant.Status(s.now()), GrantExpiresAt: &grant.Expires}
	}
	if ra != 0 {
		at := store.T(ra)
		p.RAExpiresAt = &at
	}
	switch {
	case !p.Enabled:
		p.Status = "disabled"
	case p.stopped != 0:
		p.Status = "stopped"
	case p.Authorization == AuthIntune && !s.now().Before(store.T(p.intuneEnd)):
		p.Status = "credential_needed"
	case p.unconnected(): // before the grant, which connecting would end
		p.Status = "connect_needed"
	case p.Environment == store.EnvProduction && p.GrantState != approval.StateActive:
		p.Status = "grant_needed"
	case p.Authorization == AuthStatic && !p.ChallengeSet:
		p.Status = "challenge_needed"
	case p.Protocol == ProtocolEST && s.opts.ESTOrigin == "":
		p.Status = "listener_needed"
	case p.Protocol == ProtocolSCEP && p.RegistrationCertificateID == "" && (p.RAExpiresAt == nil || !s.now().Before(*p.RAExpiresAt)):
		p.Status = "unavailable"
	default:
		p.Status = "active"
	}
	switch {
	case p.Protocol == ProtocolEST:
		p.URL = s.ESTAddress(p.ID)
	case s.opts.Origin != "":
		p.URL = s.opts.Origin + prefix + p.ID
	}
	if p.AllowHTTP && s.opts.HTTPOrigin != "" {
		p.HTTPURL = s.opts.HTTPOrigin + prefix + p.ID
	}
	return p, nil
}

// actor is the name of the profile in the audit log.
func (p Profile) actor() string { return p.Protocol + ":" + p.ID }

func (s *Server) profile(ctx context.Context, q store.Querier, id string) (Profile, error) {
	p, err := s.scanProfile(q.QueryRowContext(ctx, "SELECT "+profileColumns+profileFrom+" WHERE p.id=?", id))
	if err != nil {
		return p, err
	}
	return p, errors.Join(s.complete(ctx, q, &p), s.proof(ctx, q, &p))
}

// Profile returns one profile with the fingerprint a device operator compares.
func (s *Server) Profile(ctx context.Context, id string) (Profile, error) {
	p, err := s.profile(ctx, s.db(), id)
	if err != nil {
		return p, err
	}
	return p, errors.Join(s.fingerprint(ctx, &p), s.intuneCertificate(ctx, &p), s.withheld(ctx, &p))
}

// fingerprint adds what a device operator compares: the CA that signed the
// registration authority, or the registration authority when it signed itself.
func (s *Server) fingerprint(ctx context.Context, p *Profile) error {
	if p.Issuer == issuerVernimp || p.RegistrationCertificateID != "" {
		var chain []*x509.Certificate
		var err error
		if p.Issuer == issuerVernimp {
			chain, err = s.ca.Chain(ctx, s.db(), p.CAID)
		} else {
			chain, err = s.registrationChain(ctx, *p)
		}
		if errors.Is(err, store.ErrNotFound) || errors.Is(err, errMissing) {
			return nil
		}
		if err != nil {
			return err
		}
		thumbprint := sha1.Sum(chain[0].Raw)
		p.Fingerprint, p.FingerprintOf, p.Thumbprint = pki.Fingerprint(chain[0]), "issuing_ca", hex.EncodeToString(thumbprint[:])
		return nil
	}
	if p.Protocol == ProtocolEST { // the public CA has its own certificates, and there is no registration authority
		return nil
	}
	var der []byte
	err := s.db().QueryRowContext(ctx, `SELECT cert_der FROM scep_credentials WHERE profile_id=? AND kind='ra' AND retired_ms IS NULL`, p.ID).Scan(&der)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return err
	}
	p.Fingerprint, p.FingerprintOf = pki.Fingerprint(cert), "registration_authority"
	return nil
}

func (s *Server) Profiles(ctx context.Context) ([]Profile, error) {
	rows, err := s.db().QueryContext(ctx, "SELECT "+profileColumns+profileFrom+" ORDER BY p.name")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Profile{}
	for rows.Next() {
		p, err := s.scanProfile(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	if err := errors.Join(rows.Err(), rows.Close()); err != nil {
		return nil, err
	}
	for i := range out {
		if err := errors.Join(s.complete(ctx, s.db(), &out[i]), s.proof(ctx, s.db(), &out[i]), s.fingerprint(ctx, &out[i])); err != nil {
			return nil, err
		}
	}
	return out, nil
}

// ProfileInput is what an administrator submits. The CA of a profile is fixed:
// its certificates and its registration authority belong to it.
type ProfileInput struct {
	Revision *string `json:"revision,omitempty"`
	Name     string  `json:"name"`
	CAID     string  `json:"caId"`
	Enabled  *bool   `json:"enabled,omitempty"`
	Settings
}

func (s *Server) check(ctx context.Context, q store.Querier, in *ProfileInput) (store.CAProfile, error) {
	in.Name = strings.TrimSpace(in.Name)
	if !cleanText(in.Name, 120) {
		return store.CAProfile{}, input("enter a profile name of up to 120 bytes")
	}
	ca, err := store.CAForWork(ctx, q, in.CAID)
	if errors.Is(err, store.ErrNotFound) {
		return ca, input("choose a CA")
	}
	if errors.As(err, new(*store.RetiredError)) {
		return ca, conflict(err.Error())
	}
	if err != nil {
		return ca, err
	}
	if err := s.ca.Environments.CheckCAProfile(ctx, q, ca); err != nil {
		return ca, err
	}
	in.RegistrationCertificateID = strings.TrimSpace(in.RegistrationCertificateID)
	if in.RegistrationCertificateID != "" && (ca.Source != store.CASourceADCS || in.Protocol == ProtocolEST) {
		return ca, input("only a SCEP profile with a Microsoft AD CS CA takes a registration certificate")
	}
	if in.deviceIdentity() && ca.Source != store.CASourceVernimp {
		return ca, input("a device identity profile needs a VERNIMP CA. AD CS builds the certificate from its template and a public CA issues server certificates for DNS names, so neither can be held to the device ID and client sign-in alone. Choose a VERNIMP issuing CA")
	}
	if ca.Source == store.CASourceACME && s.opts.Orders != nil {
		return s.checkPublic(ctx, q, ca, in)
	}
	if ca.Source == store.CASourceADCS && s.opts.Orders != nil {
		return s.checkADCS(ctx, q, ca, in)
	}
	in.Template = ""
	if ca.Source != store.CASourceVernimp {
		return ca, input("choose an active VERNIMP issuing CA, an ACME CA or a Microsoft AD CS CA")
	}
	policy, err := s.ca.LeafPolicy(ctx, q, ca.ID)
	if err != nil {
		return ca, err
	}
	if in.deviceIdentity() {
		in.fillDeviceIdentity()
	}
	// Without a choice the profile takes over what the CA issues.
	if len(in.KeyUsages) == 0 {
		in.KeyUsages = slices.Clone(policy.KeyUsages)
	}
	if len(in.ExtendedUsage) == 0 {
		in.ExtendedUsage = map[string][]string{"tls_server": {"server_auth"}, "tls_client": {"client_auth"},
			"tls_both": {"server_auth", "client_auth"}}[policy.EKUTemplate]
	}
	if in.ValidityDays == 0 {
		in.ValidityDays = policy.LeafValidityDays
	}
	in.DNSProfileIDs = nil
	in.normalize()
	if err := in.validate(); err != nil {
		return ca, input(err.Error())
	}
	if _, err := s.ca.Chain(ctx, q, ca.ID); errors.Is(err, store.ErrNotFound) {
		return ca, input("choose an active VERNIMP issuing CA")
	} else if err != nil {
		return ca, err
	}
	if in.ValidityDays > policy.LeafValidityDays {
		return ca, input("the validity exceeds what the CA allows")
	}
	if in.deviceIdentity() {
		if err := s.deviceIssuer(ctx, q, ca.ID); errors.As(err, new(deviceCAError)) {
			return ca, input(err.Error())
		} else if err != nil {
			return ca, err
		}
	}
	if err := s.ca.CheckEnrollmentUsage(ctx, q, ca.ID, in.usage()); errors.Is(err, issuingca.ErrCSRPolicy) {
		return ca, input("the CA does not allow the chosen key usages or extended key usages. Change the CA policy or the profile")
	} else if err != nil {
		return ca, err
	}
	n := in.Names
	if len(policy.AllowedNamePatterns) > 0 && len(n.CommonNames)+len(n.IPRanges)+len(n.EmailDomains)+len(n.UPNSuffixes)+len(n.URIPrefixes)+len(n.Subject[fieldEmail])+len(n.Intune) > 0 {
		return ca, input("this CA only issues its configured DNS names. Remove the other kinds of names or choose another CA")
	}
	return ca, nil
}

// checkPublic checks a profile whose certificates an ACME CA issues. The
// returned CA carries the environment of the profile, which is the higher one of
// the CA and its DNS profiles.
func (s *Server) checkPublic(ctx context.Context, q store.Querier, ca store.CAProfile, in *ProfileInput) (store.CAProfile, error) {
	if len(in.ExtendedUsage) == 0 {
		in.ExtendedUsage = []string{"server_auth"}
	}
	if in.RenewalDays == 0 {
		in.RenewalDays = 30
	}
	usages, days := in.KeyUsages, in.ValidityDays
	in.Template = ""
	in.normalize()
	slices.Sort(in.DNSProfileIDs)
	in.KeyUsages = usages
	if len(in.DNSProfileIDs) == 0 || len(in.DNSProfileIDs) > 10 {
		return ca, input("choose between 1 and 10 DNS profiles. The CA validates every name through DNS")
	}
	environment, zones, err := s.publicEnvironment(ctx, q, ca, in.DNSProfileIDs)
	if err != nil {
		return ca, err
	}
	if err := in.restrictToPublic(ca.PrivateDirectory, zones); err != nil {
		return ca, input(err.Error())
	}
	if in.RenewalDays > 90 {
		return ca, input("renewalDays must be between 1 and 90 for a public CA")
	}
	// The remaining rules are those of every profile. Usages and validity are
	// placeholders here and are not stored.
	in.KeyUsages, in.ValidityDays = []string{"digital_signature"}, 90
	err = in.validate()
	in.KeyUsages, in.ValidityDays = []string{}, days
	if err != nil {
		return ca, input(err.Error())
	}
	ca.Environment = environment
	return ca, nil
}

func (s *Server) publicEnvironment(ctx context.Context, q store.Querier, ca store.CAProfile, dns []string) (string, []string, error) {
	order := []string{store.EnvLab, store.EnvStaging, store.EnvProduction}
	environment := ca.Environment
	var zones []string
	for _, id := range dns {
		p, err := store.DNSForWork(ctx, q, id)
		if errors.Is(err, store.ErrNotFound) {
			return "", nil, input("one of the DNS profiles no longer exists")
		}
		if errors.As(err, new(*store.RetiredError)) {
			return "", nil, conflict(err.Error())
		}
		if err != nil {
			return "", nil, err
		}
		if slices.Index(order, p.Environment) > slices.Index(order, environment) {
			environment = p.Environment
		}
		zones = append(zones, p.Zones...)
	}
	return environment, zones, nil
}

func uniqueName(ctx context.Context, tx *sql.Tx, id, name string) error {
	var taken bool
	if err := tx.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM scep_profiles WHERE name=? AND id<>?)", name, id).Scan(&taken); err != nil {
		return err
	}
	if taken {
		return conflict("another SCEP or EST profile already has this name")
	}
	return nil
}

// CreateProfile returns the static challenge once, when the profile uses one.
func (s *Server) CreateProfile(ctx context.Context, actor string, in ProfileInput) (Profile, vault.Secret, error) {
	var none vault.Secret
	if s.opts.Origin == "" {
		return Profile{}, none, input("set the server address under Settings > Server settings > Console access before creating a profile")
	}
	id := store.NewID("scp")
	if in.Protocol == ProtocolEST {
		if s.opts.ESTOrigin == "" {
			return Profile{}, none, input("the EST listener of this server is off. Enter its address under Settings > Server settings > Listeners")
		}
		id = store.NewID("est")
	}
	if len(in.Names.Intune) != 0 && !s.opts.IntuneNames {
		return Profile{}, none, input(namesClosed)
	}
	// Without IDs a new device identity profile has no list. That is the choice
	// of the owner of this product, and it is stored as such.
	if in.deviceIdentity() && len(in.Names.CommonNames) == 0 {
		in.WithoutList = true
	}
	key, err := s.prepareRA(in.Settings)
	if err != nil {
		return Profile{}, none, err
	}
	var credential intuneCredential
	if in.Authorization == AuthIntune {
		if credential, err = s.newIntuneCredential(); err != nil {
			return Profile{}, none, err
		}
		defer credential.key.Zero()
	}
	var challenge vault.Secret
	// The route exists before the profile. A route without a profile answers
	// like an unknown address.
	if s.opts.Publish != nil {
		if err := s.opts.Publish(ctx, id); err != nil {
			return Profile{}, none, err
		}
	}
	err = s.ca.DB.Tx(ctx, func(tx *sql.Tx) error {
		if err := s.requireWork(ctx, tx); err != nil {
			return err
		}
		ca, err := s.check(ctx, tx, &in)
		if err != nil {
			return err
		}
		if in.RegistrationCertificateID != "" {
			if err := s.checkRegistration(ctx, tx, ca, in.RegistrationCertificateID); err != nil {
				return err
			}
		}
		if err := uniqueName(ctx, tx, id, in.Name); err != nil {
			return err
		}
		now := store.Ms(s.now())
		if _, err := tx.ExecContext(ctx, `INSERT INTO scep_profiles(id,name,ca_id,environment,policy,enabled,created_by,created_ms,updated_ms)
			VALUES(?,?,?,?,?,?,?,?,?)`, id, in.Name, ca.ID, ca.Environment, store.JSONString(in.Settings), in.Enabled == nil || *in.Enabled, actor, now, now); err != nil {
			return err
		}
		if in.Authorization == AuthStatic {
			if challenge, err = s.newStaticChallenge(ctx, tx, id); err != nil {
				return err
			}
		}
		if in.deviceIdentity() {
			if _, err := freshMark(ctx, tx, id); err != nil {
				return err
			}
		}
		if in.Authorization == AuthIntune {
			if err := s.installIntune(ctx, tx, actor, id, credential); err != nil {
				return err
			}
		}
		if ca.Environment != store.EnvProduction && key != nil {
			if err := s.installRA(ctx, tx, actor, id, ca, key); err != nil {
				return err
			}
		}
		return s.event(ctx, tx, actor, in.Protocol+".profile_created", id, map[string]any{"ca_profile": ca.ID, "environment": ca.Environment, "authorization": in.Authorization,
			"registration_certificate": in.RegistrationCertificateID})
	})
	if err != nil {
		challenge.Zero()
		if s.opts.Withdraw != nil {
			if e := s.opts.Withdraw(context.WithoutCancel(ctx), id); e != nil {
				s.opts.Log.Warn("the route of an uncreated enrollment profile was not removed", "error", e.Error())
			}
		}
		return Profile{}, none, err
	}
	p, err := s.Profile(ctx, id)
	return p, challenge, err
}

// UpdateProfile replaces the settings. The grant of a production profile was
// given for the reviewed settings, so any other change than the name or
// switching the profile off ends it. The registration certificate stays outside
// the grant: it answers devices and lets nobody get a certificate.
func (s *Server) UpdateProfile(ctx context.Context, actor, id string, in ProfileInput) (Profile, vault.Secret, error) {
	var challenge vault.Secret
	var credential intuneCredential
	var key *rsa.PrivateKey
	seen, err := s.profile(ctx, s.db(), id)
	if err != nil {
		return Profile{}, challenge, err
	}
	if in.Revision != nil && *in.Revision != seen.Revision {
		return Profile{}, challenge, ErrProfileChanged
	}
	if in.Authorization == AuthIntune && seen.intuneEnd == 0 {
		if credential, err = s.newIntuneCredential(); err != nil {
			return Profile{}, challenge, err
		}
		defer credential.key.Zero()
	}
	if seen.RegistrationCertificateID != "" && in.RegistrationCertificateID == "" {
		if key, err = newRAKey(); err != nil {
			return Profile{}, challenge, err
		}
	}
	// What the CA answered before this change says nothing about the new settings.
	// A conditional save must also roll back settlement if another editor won.
	if in.Revision == nil {
		if err := s.settle(ctx, id); err != nil {
			return Profile{}, challenge, err
		}
	}
	err = s.ca.DB.Tx(ctx, func(tx *sql.Tx) error {
		p, err := s.profile(ctx, tx, id)
		if err != nil {
			return err
		}
		if in.Revision != nil {
			if *in.Revision != p.Revision {
				return ErrProfileChanged
			}
			ids, err := finishedOrders(ctx, tx, id)
			if err != nil {
				return err
			}
			for _, order := range ids {
				if err := s.settleOne(ctx, tx, order); err != nil {
					return err
				}
			}
			if len(ids) > 0 {
				p, err = s.profile(ctx, tx, id)
				if err != nil {
					return err
				}
			}
		}
		if in.CAID == "" {
			in.CAID = p.CAID
		}
		if in.CAID != p.CAID {
			return input("the CA of a profile cannot be changed. Create another profile")
		}
		if in.Protocol == "" {
			in.Protocol = p.Protocol
		}
		if in.Protocol != p.Protocol {
			return input("the protocol of a profile cannot be changed. Create another profile")
		}
		if in.Kind == "" {
			in.Kind = p.Kind
		}
		if in.Kind != p.Kind {
			return input("the kind of a profile cannot be changed. Create another profile")
		}
		if in.onlyTurnsOff(p) {
			return s.turnOff(ctx, tx, actor, p)
		}
		// An empty list stays what it was. It never opens a profile that had one.
		in.WithoutList = in.WithoutList || p.WithoutList && len(in.Names.CommonNames) == 0
		if s.closedNames(p.Settings) {
			return closedProfile()
		}
		if len(in.Names.Intune) != 0 && !s.opts.IntuneNames {
			return input(namesClosed)
		}
		if len(p.managed()) != 0 && in.Authorization != AuthIntune {
			return input("a profile whose names Intune manages stays with Microsoft Intune. Create a new profile, because Intune needs a new profile for it too")
		}
		fixed := input("which names Intune manages cannot be changed after a profile is created. Create a new profile, because Intune needs a new profile for it too")
		if len(p.managed()) != 0 && len(in.managed()) == 0 {
			return fixed // otherwise the check asks for names on a list
		}
		ca, err := s.check(ctx, tx, &in)
		if err != nil {
			return err
		}
		if !slices.Equal(in.managed(), p.managed()) {
			return fixed
		}
		// Open reports and answers belong to the app registration. A profile
		// that lost it would hand out certificates Intune does not know.
		if p.Intune != nil && in.unconnected() {
			return input("a connected profile needs both IDs. Enter those of another app registration, or turn the profile off")
		}
		// A profile with managed names stays with its Entra tenant even before any request.
		if len(p.managed()) != 0 && p.Intune != nil && (in.Intune == nil || in.Intune.TenantID != p.Intune.TenantID) {
			return input("a profile whose names Intune manages stays with its Entra tenant. Create a new profile, because Intune needs a new profile for it too")
		}
		if p.deviceIdentity() && p.Intune != nil && (in.Intune == nil || in.Intune.TenantID != p.Intune.TenantID) {
			return input("a device identity profile stays with its Entra tenant. Create another profile for another tenant")
		}
		// The tenant decided about these certificates and waits for their reports.
		if p.Intune != nil && in.Intune != nil && in.Intune.TenantID != p.Intune.TenantID {
			if used, err := profileUsed(ctx, tx, id); err != nil {
				return err
			} else if used {
				return conflict("this profile has issued certificates or has open requests, so it stays with its Entra tenant. Create another profile for another tenant")
			}
		}
		if err := p.stays(ca.Environment); err != nil {
			return err
		}
		registration := in.RegistrationCertificateID != p.RegistrationCertificateID
		if registration && in.RegistrationCertificateID != "" {
			if err := s.checkRegistration(ctx, tx, ca, in.RegistrationCertificateID); err != nil {
				return err
			}
		}
		if err := uniqueName(ctx, tx, id, in.Name); err != nil {
			return err
		}
		enabled := p.Enabled
		if in.Enabled != nil {
			enabled = *in.Enabled
		}
		changed := in.approved() != p.approved()
		if _, err := tx.ExecContext(ctx, "UPDATE scep_profiles SET name=?,policy=?,enabled=?,updated_ms=? WHERE id=?",
			in.Name, store.JSONString(in.Settings), enabled, store.Ms(s.now()), id); err != nil {
			return err
		}
		// Saving a profile says that its CA or its settings were corrected.
		// Turning it on alone does not.
		if changed || enabled == p.Enabled {
			if err := s.goOn(ctx, tx, actor, p, "saved"); err != nil {
				return err
			}
		}
		if in.WithoutList != p.WithoutList {
			// The mark of a time with a list was used without a reading of the
			// Intune profiles. With a list nothing depends on them.
			if in.WithoutList {
				if _, err := freshMark(ctx, tx, id); err != nil {
					return err
				}
			}
			if err := s.ca.Audit.CloseAlert(ctx, tx, "scep_profile", id, proofCondition); err != nil {
				return err
			}
		} else if in.WithoutList && p.Intune != nil && *in.Intune != *p.Intune {
			// The proof was made through the app registration from before.
			if p.proven.end(proofChanged); p.proven.lost == "" {
				p.proven.problem = proofUnread // no device knows the mark
			}
			if err := saveProof(ctx, tx, id, p.proven); err != nil {
				return err
			}
		}
		if changed && p.openGrant() {
			if err := s.ca.Approvals.RevokeSCEPEnrollment(ctx, tx, actor, p.GrantID); err != nil {
				return err
			}
		}
		switch {
		case !registration:
		case in.RegistrationCertificateID != "":
			if err := s.retireRA(ctx, tx, id); err != nil {
				return err
			}
		case p.Environment != store.EnvProduction || (p.GrantState == approval.StateActive && !changed):
			if key == nil {
				return conflict("this profile was changed at the same time. Try again")
			}
			if err := s.installRA(ctx, tx, actor, id, ca, key); err != nil {
				return err
			}
		}
		if in.Authorization == AuthStatic && !p.ChallengeSet {
			if challenge, err = s.newStaticChallenge(ctx, tx, id); err != nil {
				return err
			}
		}
		if in.Authorization != AuthStatic {
			if err := s.dropCredentials(ctx, tx, id, "challenge", purposeChallenge); err != nil {
				return err
			}
		}
		// Another app registration of the same tenant goes on with the open reports.
		if p.Intune == nil || in.Intune == nil || in.Intune.TenantID != p.Intune.TenantID {
			if err := s.leaveIntune(ctx, tx, id); err != nil {
				return err
			}
		}
		switch {
		case in.Authorization != AuthIntune:
			if err := s.dropIntune(ctx, tx, id, "TRUE"); err != nil {
				return err
			}
			if err := s.ca.Audit.CloseAlert(ctx, tx, "scep_profile", id, intuneCondition); err != nil {
				return err
			}
		case p.intuneEnd == 0 && credential.certificate == nil:
			return conflict("this profile was changed at the same time. Try again")
		case p.intuneEnd == 0:
			if err := s.installIntune(ctx, tx, actor, id, credential); err != nil {
				return err
			}
		}
		return s.event(ctx, tx, actor, p.Protocol+".profile_changed", id, map[string]any{"enabled": enabled, "settings_changed": changed || registration, "authorization": in.Authorization,
			"registration_certificate": in.RegistrationCertificateID, "previous_registration_certificate": p.RegistrationCertificateID})
	})
	if err != nil {
		challenge.Zero()
		return Profile{}, vault.Secret{}, err
	}
	p, err := s.Profile(ctx, id)
	return p, challenge, err
}

// onlyTurnsOff says whether the input leaves everything of the profile as it is
// and turns it off. The key usages and the renewal window are compared as they
// are, because what an empty value stands for depends on the CA.
func (in ProfileInput) onlyTurnsOff(p Profile) bool {
	if in.Enabled == nil || *in.Enabled {
		return false
	}
	asked, stored := in.Settings, p.Settings
	asked.normalize()
	stored.normalize()
	return strings.TrimSpace(in.Name) == p.Name && slices.Equal(in.KeyUsages, p.KeyUsages) && in.RenewalDays == p.RenewalDays &&
		store.JSONString(asked) == store.JSONString(stored)
}

// turnOff does not check the settings. The rules of the CA may have become
// stricter since they were saved, and that may not keep a profile on. A stop
// stays: turning a profile off corrects nothing.
func (s *Server) turnOff(ctx context.Context, tx *sql.Tx, actor string, p Profile) error {
	if _, err := tx.ExecContext(ctx, "UPDATE scep_profiles SET enabled=0,updated_ms=? WHERE id=?", store.Ms(s.now()), p.ID); err != nil {
		return err
	}
	return s.event(ctx, tx, actor, p.Protocol+".profile_changed", p.ID, map[string]any{"enabled": false, "settings_changed": false, "authorization": p.Authorization,
		"registration_certificate": p.RegistrationCertificateID, "previous_registration_certificate": p.RegistrationCertificateID})
}

// ConnectIntune saves the app registration of a profile that has none yet, and
// nothing else. Such a profile has issued nothing through Intune, so there is
// no report or answer that belongs to another one.
func (s *Server) ConnectIntune(ctx context.Context, actor, id string, app Intune) (Profile, error) {
	app.normalize()
	err := s.ca.DB.Tx(ctx, func(tx *sql.Tx) error {
		p, err := s.profile(ctx, tx, id)
		switch {
		case err != nil:
			return err
		case p.Authorization != AuthIntune:
			return conflict("this profile does not use Intune")
		case app.validate() != nil:
			return input(app.validate().Error())
		case p.Intune != nil && *p.Intune == app:
			return nil
		case p.Intune != nil:
			return conflict("this profile is already connected to another app registration. Edit the profile to change it")
		}
		if err := s.leaveIntune(ctx, tx, id); err != nil {
			return err
		}
		p.Intune = &app
		if _, err := tx.ExecContext(ctx, "UPDATE scep_profiles SET policy=?,updated_ms=? WHERE id=?", store.JSONString(p.Settings), store.Ms(s.now()), id); err != nil {
			return err
		}
		return s.event(ctx, tx, actor, p.Protocol+".profile_changed", id, map[string]any{"enabled": p.Enabled, "settings_changed": true, "authorization": p.Authorization})
	})
	if err != nil {
		return Profile{}, err
	}
	return s.Profile(ctx, id)
}

// profileUsed says whether a profile has issued anything or still might.
func profileUsed(ctx context.Context, q store.Querier, id string) (used bool, err error) {
	err = q.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM scep_requests WHERE profile_id=? AND (certificate_id IS NOT NULL OR state IN ('pending','issuing')))", id).Scan(&used)
	return used, err
}

// DeleteProfile removes a profile that never issued anything. Any other profile
// can only be switched off, because its history prevents a second issuance.
func (s *Server) DeleteProfile(ctx context.Context, actor, id string) error {
	err := s.ca.DB.Tx(ctx, func(tx *sql.Tx) error {
		p, err := s.profile(ctx, tx, id)
		if err != nil {
			return err
		}
		if used, err := profileUsed(ctx, tx, id); err != nil {
			return err
		} else if used {
			return conflict("this profile has issued certificates or has open requests. Switch it off instead")
		}
		if p.openGrant() {
			if err := s.ca.Approvals.RevokeSCEPEnrollment(ctx, tx, actor, p.GrantID); err != nil {
				return err
			}
		}
		for kind, purpose := range map[string]string{"ra": purposeRA, "challenge": purposeChallenge, "intune": purposeIntune} {
			if err := s.dropCredentials(ctx, tx, id, kind, purpose); err != nil {
				return err
			}
		}
		for _, table := range []string{"scep_requests", "scep_challenges", "scep_device_proofs"} {
			if _, err := tx.ExecContext(ctx, "DELETE FROM "+table+" WHERE profile_id=?", id); err != nil {
				return err
			}
		}
		if _, err := tx.ExecContext(ctx, "DELETE FROM scep_profiles WHERE id=?", id); err != nil {
			return err
		}
		for _, condition := range []string{grantCondition, intuneCondition, stopCondition, registrationCondition, proofCondition} {
			if err := s.ca.Audit.CloseAlert(ctx, tx, "scep_profile", id, condition); err != nil {
				return err
			}
		}
		return s.event(ctx, tx, actor, p.Protocol+".profile_deleted", id, map[string]any{"name": p.Name})
	})
	if err == nil && s.opts.Withdraw != nil {
		err = s.opts.Withdraw(ctx, id)
	}
	return err
}

// approved is the part of the settings that a grant is given for. The
// registration certificate only answers devices and lets nobody get one.
func (s Settings) approved() string {
	s.RegistrationCertificateID = ""
	return store.JSONString(s)
}

// GrantScope is what the single-use approval of a production profile covers.
func (s *Server) GrantScope(ctx context.Context, q store.Querier, id string) (approval.Scope, error) {
	p, err := s.profile(ctx, q, id)
	if err != nil {
		return approval.Scope{}, err
	}
	return s.grantScope(ctx, q, p)
}

func (s *Server) grantScope(ctx context.Context, q store.Querier, p Profile) (approval.Scope, error) {
	settings := sha256.Sum256([]byte(p.approved()))
	sc := approval.Scope{Action: approval.ActionSCEPGrant, SCEPProfile: p.ID, SCEPSettings: hex.EncodeToString(settings[:]), CAProfile: p.CAID, DNSProfiles: p.DNSProfileIDs}
	var err error
	if p.Issuer == issuerADCS {
		sc.Enrollment, err = approval.ProfileEnrollment(ctx, q, p.CAID, p.Template)
	}
	return sc, err
}

// openGrant says whether a grant has to be ended when the profile gets another
// one or none.
func (p Profile) openGrant() bool {
	return p.GrantState == approval.StateActive || p.GrantState == approval.StateScopeChanged
}

// Grant spends one single-use approval and opens a production profile for the
// chosen days, 90 without a choice. It also creates the registration authority certificate, which
// is the first thing the production CA signs for the profile.
func (s *Server) Grant(ctx context.Context, actor, id string, days int) (Profile, error) {
	seen, err := s.profile(ctx, s.db(), id)
	if err != nil {
		return Profile{}, err
	}
	key, err := s.prepareRA(seen.Settings)
	if err != nil {
		return Profile{}, err
	}
	err = s.ca.DB.Tx(ctx, func(tx *sql.Tx) error {
		if err := s.requireWork(ctx, tx); err != nil {
			return err
		}
		p, err := s.profile(ctx, tx, id)
		if err != nil {
			return err
		}
		if p.Environment != store.EnvProduction {
			return input("only production profiles need an enrollment grant")
		}
		if p.unconnected() {
			return conflict("connect this profile to Intune first. Saving the two IDs would end the grant")
		}
		ca, err := s.issuer(ctx, tx, p)
		if err != nil {
			return err
		}
		scope, err := s.grantScope(ctx, tx, p)
		if err != nil {
			return err
		}
		grant, err := s.ca.Approvals.GrantSCEPEnrollment(ctx, tx, actor, id, scope, days)
		if err != nil {
			return err
		}
		if p.openGrant() {
			if err := s.ca.Approvals.RevokeSCEPEnrollment(ctx, tx, actor, p.GrantID); err != nil {
				return err
			}
		}
		if _, err := tx.ExecContext(ctx, "UPDATE scep_profiles SET grant_id=?,updated_ms=? WHERE id=?", grant.ID, store.Ms(s.now()), id); err != nil {
			return err
		}
		if key != nil {
			due, err := s.raDue(ctx, tx, p)
			if err != nil {
				return err
			}
			if due {
				if err := s.installRA(ctx, tx, actor, id, ca, key); err != nil {
					return err
				}
			}
		}
		if err := s.ca.Audit.CloseAlert(ctx, tx, "scep_profile", id, grantCondition); err != nil {
			return err
		}
		return s.event(ctx, tx, actor, p.Protocol+".grant_created", id, map[string]any{"approval": grant.ID, "expires": grant.Expires.UTC().Format(time.RFC3339), "previous_approval": p.GrantID})
	})
	if err != nil {
		return Profile{}, err
	}
	return s.Profile(ctx, id)
}

// RevokeGrant closes a production profile at once.
func (s *Server) RevokeGrant(ctx context.Context, actor, id string) error {
	return s.ca.DB.Tx(ctx, func(tx *sql.Tx) error {
		p, err := s.profile(ctx, tx, id)
		if err != nil {
			return err
		}
		if !p.openGrant() {
			return conflict("this profile has no active enrollment grant")
		}
		return s.ca.Approvals.RevokeSCEPEnrollment(ctx, tx, actor, p.GrantID)
	})
}

// issuer checks that the CA still is what the profile was created for.
func (s *Server) issuer(ctx context.Context, q store.Querier, p Profile) (store.CAProfile, error) {
	ca, err := store.CAForWork(ctx, q, p.CAID)
	if errors.As(err, new(*store.RetiredError)) {
		return ca, conflict(err.Error())
	}
	if err != nil {
		return ca, err
	}
	if err := s.ca.Environments.CheckCAProfile(ctx, q, ca); err != nil {
		return ca, err
	}
	if ca.Source == store.CASourceACME {
		if s.opts.Orders == nil {
			return ca, conflict("public CAs are not available")
		}
		environment, zones, err := s.publicEnvironment(ctx, q, ca, p.DNSProfileIDs)
		if errors.Is(err, ErrInput) {
			return ca, conflict(err.Error())
		}
		if err != nil {
			return ca, err
		}
		if err := p.restrictToPublic(ca.PrivateDirectory, zones); err != nil {
			return ca, conflict(err.Error())
		}
		ca.Environment = environment
	}
	if ca.Source == store.CASourceADCS {
		if s.opts.Orders == nil {
			return ca, conflict("AD CS is not available")
		}
		if err := s.restrictToADCS(ctx, q, ca.ID, p.Settings); errors.Is(err, ErrInput) {
			return ca, conflict(err.Error())
		} else if err != nil {
			return ca, err
		}
	}
	if ca.Environment != p.Environment {
		return ca, conflict("the environment of the CA or of a DNS profile changed. Create a new profile")
	}
	return ca, nil
}

// ---- credentials ----

type raCredential struct {
	cert *x509.Certificate
	key  *rsa.PrivateKey
}

func (s *Server) dropCredentials(ctx context.Context, tx *sql.Tx, profile, kind, purpose string) error {
	rows, err := tx.QueryContext(ctx, "SELECT id,secret_id FROM scep_credentials WHERE profile_id=? AND kind=?", profile, kind)
	if err != nil {
		return err
	}
	return s.dropRows(ctx, tx, rows, purpose)
}

// dropRows deletes the credentials rows names with id and secret_id.
func (s *Server) dropRows(ctx context.Context, tx *sql.Tx, rows *sql.Rows, purpose string) error {
	var held [][2]string
	for rows.Next() {
		var c [2]string
		if err := rows.Scan(&c[0], &c[1]); err != nil {
			rows.Close()
			return err
		}
		held = append(held, c)
	}
	if err := errors.Join(rows.Err(), rows.Close()); err != nil {
		return err
	}
	for _, c := range held {
		if err := s.dropCredential(ctx, tx, c[0], c[1], purpose); err != nil {
			return err
		}
	}
	return nil
}

func (s *Server) dropCredential(ctx context.Context, tx *sql.Tx, id, secret, purpose string) error {
	if _, err := tx.ExecContext(ctx, "DELETE FROM scep_credentials WHERE id=?", id); err != nil {
		return err
	}
	return s.ca.Keys.Delete(ctx, tx, secret, id, purpose)
}

func (s *Server) newStaticChallenge(ctx context.Context, tx *sql.Tx, profile string) (vault.Secret, error) {
	if err := s.dropCredentials(ctx, tx, profile, "challenge", purposeChallenge); err != nil {
		return vault.Secret{}, err
	}
	secret, err := newChallenge()
	if err != nil {
		return secret, err
	}
	id := store.NewID("scc")
	ref, err := s.ca.Keys.Put(ctx, tx, id, purposeChallenge, secret)
	if err != nil {
		return secret, err
	}
	_, err = tx.ExecContext(ctx, "INSERT INTO scep_credentials(id,profile_id,kind,secret_id,created_ms) VALUES(?,?,'challenge',?,?)", id, profile, ref, store.Ms(s.now()))
	return secret, err
}

// RotateChallenge replaces the static challenge. The old one stops at once.
func (s *Server) RotateChallenge(ctx context.Context, actor, id string) (vault.Secret, error) {
	var secret vault.Secret
	err := s.ca.DB.Tx(ctx, func(tx *sql.Tx) error {
		p, err := s.profile(ctx, tx, id)
		if err != nil {
			return err
		}
		if p.Authorization != AuthStatic {
			return input("this profile does not use a static challenge")
		}
		if secret, err = s.newStaticChallenge(ctx, tx, id); err != nil {
			return err
		}
		return s.event(ctx, tx, actor, p.Protocol+".challenge_rotated", id, nil)
	})
	if err != nil {
		secret.Zero()
	}
	return secret, err
}

func (s *Server) checkStatic(ctx context.Context, q store.Querier, profile, presented string) (bool, error) {
	var id, ref string
	err := q.QueryRowContext(ctx, "SELECT id,secret_id FROM scep_credentials WHERE profile_id=? AND kind='challenge' AND retired_ms IS NULL", profile).Scan(&id, &ref)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	want, err := s.ca.Keys.Get(ctx, q, ref, id, purposeChallenge)
	if err != nil {
		return false, err
	}
	defer want.Zero()
	a, b := sha256.Sum256(want.Reveal()), sha256.Sum256([]byte(presented))
	return subtle.ConstantTimeCompare(a[:], b[:]) == 1, nil
}
