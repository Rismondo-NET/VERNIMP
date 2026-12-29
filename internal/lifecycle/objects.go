// Package lifecycle is the application service behind the API: it creates
// objects, refuses what is not allowed before anything is stored or called,
// submits jobs and schedules renewal and delivery.
package lifecycle

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/acme"
	"github.com/Rismondo-NET/VERNIMP/internal/acmeserver"
	"github.com/Rismondo-NET/VERNIMP/internal/adapters"
	"github.com/Rismondo-NET/VERNIMP/internal/approval"
	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/backup"
	"github.com/Rismondo-NET/VERNIMP/internal/cacatalogue"
	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	causes "github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/deploy"
	"github.com/Rismondo-NET/VERNIMP/internal/discovery"
	"github.com/Rismondo-NET/VERNIMP/internal/dnscheck"
	"github.com/Rismondo-NET/VERNIMP/internal/dnsplan"
	"github.com/Rismondo-NET/VERNIMP/internal/dnsprovider"
	"github.com/Rismondo-NET/VERNIMP/internal/engine"
	"github.com/Rismondo-NET/VERNIMP/internal/heartbeat"
	"github.com/Rismondo-NET/VERNIMP/internal/issuingca"
	"github.com/Rismondo-NET/VERNIMP/internal/keystore"
	"github.com/Rismondo-NET/VERNIMP/internal/metrics"
	"github.com/Rismondo-NET/VERNIMP/internal/monitor"
	"github.com/Rismondo-NET/VERNIMP/internal/namepolicy"
	"github.com/Rismondo-NET/VERNIMP/internal/netguard"
	"github.com/Rismondo-NET/VERNIMP/internal/notify"
	"github.com/Rismondo-NET/VERNIMP/internal/pki"
	"github.com/Rismondo-NET/VERNIMP/internal/remote"
	"github.com/Rismondo-NET/VERNIMP/internal/scep"
	"github.com/Rismondo-NET/VERNIMP/internal/scep/intune"
	"github.com/Rismondo-NET/VERNIMP/internal/secretstore"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/updates"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
	"github.com/Rismondo-NET/VERNIMP/internal/workerchan"
)

// Errors the API maps to responses.
var (
	ErrInvalid  = errors.New("invalid request")
	ErrConflict = errors.New("conflict")
)

func invalid(format string, args ...any) error {
	return fmt.Errorf("%w: %s", ErrInvalid, fmt.Sprintf(format, args...))
}

func conflictf(format string, args ...any) error {
	return fmt.Errorf("%w: %s", ErrConflict, fmt.Sprintf(format, args...))
}

// Service is the application service.
type Service struct {
	issuanceSettings *issuancePolicy
	approvalSchedule approvalSchedule
	retention        backup.RetentionWatch // used by Schedule only
	// refusedDeliveries are the first deliveries that the last scheduler pass left
	// to a person, with the version. It is nil before the first pass.
	refusedDeliveries atomic.Pointer[map[DeliveryPair]string]
	expiryScan        expiryScan
	nextHostWatch     time.Time
	nextStoreCheck    time.Time
	storeAsked        map[string]time.Time // when the store was asked about the refused credential of a DNS provider or connection
	ordersSeen        int64                // the stopped order that the last look at the stores ended with
	nextFoundWatch    time.Time
	foundWatch        sync.Mutex   // one comparison of the alerts about found certificates at a time
	heldExpiryAt      atomic.Int64 // Last complete local expiry pass, in ms. Read without the scheduler mutex.
	deviceCodes       deviceCodeCache
	setupLocks        sync.Map // system setup ID to the gate of its one runner

	DB            *store.DB
	Clock         clock.Clock
	Keys          *keystore.Keystore
	SecretStores  *secretstore.Reader
	Engine        *engine.Engine
	Issuer        *acme.Issuer
	IssuingCA     *issuingca.Authority
	Enrollment    *acmeserver.Server
	SCEP          *scep.Server
	ESTOrigin     string         // HTTPS address of the EST listener, empty when it is off
	Intune        *intune.Client // nil: the public cloud, reached through Guard
	IntuneNames   bool           // see scep.Options
	SCEPWait      time.Duration  // see scep.Options.AnswerWait
	Deployer      *deploy.Deployer
	Adapters      *adapters.Registry
	DNS           *dnsprovider.Registry
	Guard         *netguard.Guard
	Audit         *audit.Writer
	Log           *slog.Logger
	Environments  authz.Environments
	DevicesBefore *authz.Environments // before the last change of the server settings, see LoadDeviceAddresses
	Approvals     *approval.Service
	PortalGrants  PortalGrantRecorder
	RequestPolicy RequestPolicy
	Workers       *workerchan.Channel
	WorkerAdapter string
	Notifications *notify.Service
	ReportFiles   CustomerReportFiles
	Discovery     *discovery.Service
	Monitor       *monitor.Service
	Updates       *updates.Service
	UpdateHold    func() (bool, error)
	UpdateWork    func() (func(), bool)
	ConsoleBackup *ConsoleBackup
	Addresses     *store.TenantAddresses // nil in a combined installation
	Heartbeat     *heartbeat.Service
	Metrics       *metrics.Service
	// Agent links use the configured public URL or a separate explicit choice
	// among the names the console can currently serve over HTTPS.
	ConsoleDefaultURL   string
	HostSettings        *HostSettings
	ConsolePublicURL    string
	AgentConsoleOptions func(context.Context) []string
	// SchedulerResult observes a completed scheduler pass, including failures.
	SchedulerResult func(healthy bool)
	// Resolver answers the DNS questions of validation (CNAMEs at challenge
	// names, name servers). Nil or unconfigured: CNAMEs are not followed.
	Resolver *dnscheck.Resolver
	// Paired runs in the transaction that stores a new binding and may refuse
	// it: a tenant of several does not decide alone about shared parts of the
	// server. Nil allows every pairing.
	Paired func(ctx context.Context, tx *sql.Tx, actor string, b store.Binding, otherPlaces []string) error
	// Initializations runs the first setup of a binding (see
	// binding_initialization.go). Nil: every first setup is refused.
	Initializations BindingInitializations
}

var (
	objectName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9 ._-]{0,63}$`)
	dnsLabel   = regexp.MustCompile(`^[a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?$`)
	hexPin     = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

func validHostName(h string) bool {
	if _, err := netip.ParseAddr(h); err == nil {
		return true
	}
	if len(h) == 0 || len(h) > 253 || !namepolicy.ASCII(h) {
		return false
	}
	for _, l := range strings.Split(strings.TrimSuffix(strings.ToLower(h), "."), ".") {
		if !dnsLabel.MatchString(l) {
			return false
		}
	}
	return true
}

func checkName(name string) error {
	if !objectName.MatchString(name) {
		return invalid("name must be 1 to 64 letters, digits, spaces, dots, hyphens or underscores")
	}
	return nil
}

// checkEnvironment refuses a label that is not an environment. Production
// objects can be created; acting on them needs an approval.
func checkEnvironment(env string) error {
	if !store.ValidEnv(env) {
		return invalid("environment must be lab, staging or production")
	}
	return nil
}

var environmentOrder = []string{store.EnvLab, store.EnvStaging, store.EnvProduction}

func checkLoopback(env string, allow bool) error {
	if allow && env != store.EnvLab {
		return invalid("only lab profiles may allow loopback addresses")
	}
	return nil
}

func checkPEM(what, pem string) error {
	if pem == "" {
		return nil
	}
	if _, err := pki.ParseCertificatesPEM([]byte(pem)); err != nil {
		return invalid("%s: not a PEM certificate list", what)
	}
	return nil
}

// created stores an object and its audit row together.
func (s *Service) created(ctx context.Context, actor, objectType, id string, detail map[string]any, insert func(*sql.Tx) error) error {
	err := s.DB.Tx(ctx, func(tx *sql.Tx) error {
		if err := recheckTeamAuthorization(ctx, tx); err != nil {
			return err
		}
		if err := insert(tx); err != nil {
			return err
		}
		return s.Audit.AppendTx(ctx, tx, audit.Event{Actor: actor, Action: objectType + ".created", ObjectType: objectType, ObjectID: id, Detail: detail})
	})
	if errors.Is(err, store.ErrConflict) {
		return conflictf("a %s with these identifying values already exists", strings.ReplaceAll(objectType, "_", " "))
	}
	return err
}

// CAProfileInput creates a CA profile.
type CAProfileInput struct {
	Name, DirectoryURL, Environment, TLSRootsPEM, IssuerRootsPEM, ContactEmail string
	AllowLoopback                                                              bool
	// CatalogueID names a row of the CA catalogue; it supplies the directory URL
	// of a CA that has one. Empty is allowed.
	CatalogueID string
	// EABKid and EABHMACKey are the External Account Binding credential, both
	// or neither.
	EABKid     string
	EABHMACKey vault.Secret
}

// maxEABKid bounds a key ID: real ones are a few dozen characters.
const maxEABKid = 512

// eabRequired refuses a profile at a CA that registers accounts only with
// External Account Binding, and says where the credential comes from.
func eabRequired(row cacatalogue.Entry) error {
	return cause.With(invalid("%s requires External Account Binding: enter the EAB key ID and HMAC key. %s", row.Name, row.EABHelp),
		cause.CAEABRequired, nil)
}

// checkEAB validates an EAB credential for a CA profile, and returns the key ID
// and HMAC key without the spaces a paste brings along. Nothing is called.
func (s *Service) checkEAB(catalogueID, directoryURL, kid string, key vault.Secret) (string, vault.Secret, error) {
	catalogue := s.Issuer.CACatalogue()
	kid = strings.TrimSpace(kid)
	key = vault.SecretString(strings.TrimSpace(string(key.Reveal())))
	required, needs := catalogue.Requiring(catalogueID, directoryURL)
	if kid == "" && key.IsZero() {
		if needs {
			return "", key, eabRequired(required)
		}
		return "", key, nil
	}
	if kid == "" || key.IsZero() {
		return "", key, invalid("External Account Binding takes both the key ID (eabKid) and the HMAC key (eabHmacKey)")
	}
	if row, ok := catalogue.ByDirectory(directoryURL); ok && row.EAB == cacatalogue.EABNone {
		return "", key, invalid("%s does not use External Account Binding: leave the EAB key ID and HMAC key empty", row.Name)
	}
	if len(kid) > maxEABKid || strings.ContainsFunc(kid, func(r rune) bool { return r <= ' ' || r == 0x7f }) {
		return "", key, invalid("the EAB key ID has at most %d characters and no spaces", maxEABKid)
	}
	if kid == string(key.Reveal()) {
		return "", key, invalid("the EAB key ID and the HMAC key are the same value: the key ID is the public name the CA shows beside the HMAC key")
	}
	if !acme.ValidEABKey(key) {
		return "", key, invalid("the EAB HMAC key is not base64url text; copy it exactly as the CA shows it")
	}
	return kid, key, nil
}

// doCreateCAProfile validates and stores a CA profile.
func (s *Service) doCreateCAProfile(ctx context.Context, actor string, in CAProfileInput) (store.CAProfile, error) {
	var p store.CAProfile
	if in.Environment != "" {
		if err := checkEnvironment(in.Environment); err != nil {
			return p, err
		}
	}
	if err := checkName(in.Name); err != nil {
		return p, err
	}
	catalogue := s.Issuer.CACatalogue()
	if in.CatalogueID != "" {
		row, ok := catalogue.ByID(in.CatalogueID)
		if !ok {
			return p, invalid("unknown CA catalogue entry %q", in.CatalogueID)
		}
		if row.DirectoryURL != "" {
			if in.DirectoryURL != "" && !cacatalogue.SameDirectory(in.DirectoryURL, row.DirectoryURL) {
				return p, invalid("%s has the directory %s; choose the entry for another ACME CA to enter a different one", row.Name, row.DirectoryURL)
			}
			in.DirectoryURL = row.DirectoryURL
		}
	} else if row, ok := catalogue.ByDirectory(in.DirectoryURL); ok {
		in.CatalogueID = row.ID
	}
	u, err := url.Parse(in.DirectoryURL)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil {
		return p, invalid("directory_url must be an https URL")
	}
	// Before the directory is looked at: a CA that requires EAB is not contacted,
	// or even resolved, for a profile that has none.
	kid, hmac, err := s.checkEAB(in.CatalogueID, in.DirectoryURL, in.EABKid, in.EABHMACKey)
	if err != nil {
		return p, err
	}
	// The environment follows from the directory, not from the label: one that
	// is not a configured staging directory and not a lab address is production.
	derived, err := s.Environments.ClassifyCA(ctx, s.Guard, in.DirectoryURL)
	if err != nil {
		return p, err
	}
	if in.Environment == "" {
		in.Environment = derived
	}
	if err := s.Environments.CheckCA(ctx, s.Guard, in.Environment, in.DirectoryURL); err != nil {
		return p, err
	}
	if err := errors.Join(checkLoopback(in.Environment, in.AllowLoopback), checkPEM("tls_roots_pem", in.TLSRootsPEM), checkPEM("issuer_roots_pem", in.IssuerRootsPEM)); err != nil {
		return p, err
	}
	_, private := s.Environments.PrivateACMEPolicy(in.DirectoryURL)
	if private && (in.TLSRootsPEM == "" || in.IssuerRootsPEM == "") {
		return p, invalid("provide both TLS server roots and issuing roots for a private ACME directory")
	}
	p = store.CAProfile{ID: store.NewID("ca"), Name: in.Name, DirectoryURL: in.DirectoryURL, Environment: in.Environment, PrivateDirectory: private,
		TLSRootsPEM: in.TLSRootsPEM, IssuerRootsPEM: in.IssuerRootsPEM, ContactEmail: in.ContactEmail,
		AllowLoopback: in.AllowLoopback, Status: store.StatusOK, Created: s.Clock.Now(), CatalogueID: in.CatalogueID, EABKid: kid}
	// The key ID is left out of the audit row on purpose: the row cannot be taken
	// back, and a key pasted into the wrong field would stay in it.
	err = s.created(ctx, actor, "ca_profile", p.ID, map[string]any{"name": p.Name, "environment": p.Environment, "directory_url": p.DirectoryURL,
		"catalogue": p.CatalogueID, "eab": !hmac.IsZero(), "private_directory": private},
		func(tx *sql.Tx) error {
			if !hmac.IsZero() {
				id, err := s.Keys.Put(ctx, tx, p.ID, acme.PurposeEABKey, hmac)
				if err != nil {
					return err
				}
				p.EABSecretID = id
			}
			return profileNameTaken(ctx, tx, "ca_profile", p.Name, store.CreateCAProfile(ctx, tx, p))
		})
	return p, err
}

// doSetCAProfileEAB replaces the EAB credential of a CA profile that has no
// account yet, and allows the CA to be called again.
func (s *Service) doSetCAProfileEAB(ctx context.Context, actor, id, kid string, key vault.Secret) error {
	p, err := store.GetCAProfile(ctx, s.DB.SQL(), id)
	if err != nil {
		return err
	}
	if p.Source != store.CASourceACME {
		return invalid("only an ACME profile uses External Account Binding")
	}
	kid, key, err = s.checkEAB(p.CatalogueID, p.DirectoryURL, kid, key)
	if err != nil {
		return err
	}
	if key.IsZero() {
		return invalid("enter the EAB key ID and HMAC key")
	}
	registered := conflictf("CA profile %s already has an account at the CA, and an EAB credential is only used to register one; to use another credential, add a new CA profile", p.Name)
	if p.AccountURL != "" {
		return registered
	}
	return s.changed(ctx, actor, "ca_profile", id, "ca_profile.eab_replaced", func(tx *sql.Tx) error {
		before, err := store.GetCAProfile(ctx, tx, id)
		if err != nil {
			return err
		}
		if err := refuseRetired(before.Name, before.Retired); err != nil {
			return err
		}
		if before.DirectoryURL != p.DirectoryURL || before.CatalogueID != p.CatalogueID {
			return conflictf("the CA directory changed. Review it before adding an EAB credential")
		}
		secretID, err := s.Keys.Put(ctx, tx, id, acme.PurposeEABKey, key)
		if err != nil {
			return err
		}
		set, err := store.SetCAEAB(ctx, tx, id, kid, secretID)
		if err == nil && !set {
			return registered
		}
		if err != nil || before.EABSecretID == "" {
			return err
		}
		// The key that was replaced is of no further use.
		return store.DeleteSecret(ctx, tx, before.EABSecretID)
	})
}

// DNSProfileInput creates a DNS profile.
type DNSProfileInput struct {
	Name, Provider, Environment string
	Zones                       []string
	Credential                  Credential
	AllowLoopback               bool
}

func (s *Service) checkDNSCredential(ctx context.Context, tx *sql.Tx, p store.DNSProfile, credential vault.Secret) error {
	provider, env, loopback, zones := p.Provider, p.Environment, p.AllowLoopback, p.Zones
	def, err := s.DNS.Lookup(provider)
	if err != nil {
		return invalid("unknown DNS provider %q", provider)
	}
	if def.LabOnly && env != store.EnvLab {
		return invalid("provider %s is for lab profiles only", def.ID)
	}
	if credential.IsZero() {
		return invalid("credential is required")
	}
	if err := def.CheckFields(credential); err != nil {
		return invalid("%v", err)
	}
	if err := s.Environments.CheckDNS(env, def.LabOnly, zones); err != nil {
		return err
	}
	// Building the provider validates the credential's shape; nothing is called.
	config := dnsprovider.Env{Zones: zones, Guard: s.Guard, Policy: netguard.Policy{AllowLoopback: loopback, PublicOnly: env != store.EnvLab}, Now: s.Clock.Now}
	if env == store.EnvLab && s.Environments.TenantNetworks != nil {
		config.Policy.Tenant = s.Environments.TenantNetworks
		config.Policy.Purpose, config.Policy.Environment = netguard.PurposeDevice, env
	}
	client, err := def.New(credential, config)
	if err != nil {
		return invalid("%v", err)
	}
	if l, ok := client.(dnsprovider.Listening); ok {
		var members map[string]any
		if json.Unmarshal(credential.Reveal(), &members) != nil || len(members) != 0 {
			return invalid("%s has no credential: send an empty object", def.ID)
		}
		for _, zone := range zones {
			// A name that waits for permission is asked for here. The job that
			// needs it waits, so the profile can be saved now.
			var wait *engine.Wait
			if err := l.Ready(ctx, zone); err != nil && !errors.As(err, &wait) {
				return invalid("%s", errText(err))
			}
		}
	}
	if next, ok := client.(dnsprovider.FixedProfile); ok {
		if next.ProfileIdentity() == "" {
			return invalid("the DNS profile needs a destination")
		}
		if p.CredentialSecretID != "" {
			// Compare inside the same writer transaction as the replacement.
			// No gap between looking for open work and accepting a new intent.
			old, err := s.Keys.Local(ctx, tx, p.CredentialSecretID, p.ID, keystore.PurposeDNSCredential)
			if err != nil {
				return conflictf("the stored credential of %s can't be opened, so VERNIMP can't confirm that the new one leads to the same destination. Add a new DNS provider, then choose Retire profile… for %s. The dialog moves its certificates to the new provider first", p.Name, p.Name)
			}
			defer old.Zero()
			previous, err := def.New(old, config)
			current, fixed := previous.(dnsprovider.FixedProfile)
			if err != nil || !fixed || current.ProfileIdentity() != next.ProfileIdentity() {
				return conflictf("keep the original DNS destination when replacing credentials. Create a separate profile for another destination")
			}
		}
	}
	if local, ok := client.(dnsprovider.AgentBacked); ok {
		id, platform := local.RequiredAgent()
		h, err := workerchan.GetHost(ctx, tx, id)
		if err != nil && !errors.Is(err, store.ErrNotFound) {
			return err
		}
		if !h.ReadyForDelivery(platform, s.Clock.Now()) {
			return invalid("select an active %s agent in Deliver mode after its first check-in", platform)
		}
		if h.Environment != env {
			return invalid("select an agent in the %s environment of the DNS zone", env)
		}
		if p.CredentialSecretID != "" {
			err := s.Workers.CheckDNSAgentChange(ctx, tx, p, id)
			if errors.Is(err, workerchan.ErrInvalid) {
				return conflictf("keep the current DNS agent until all DNS challenges for this profile have been cleaned up")
			}
			return err
		}
	}
	return nil
}

// doCreateDNSProfile validates, seals the credential and stores the profile.
func (s *Service) doCreateDNSProfile(ctx context.Context, actor string, in DNSProfileInput) (store.DNSProfile, error) {
	var p store.DNSProfile
	if in.Environment != "" {
		if err := checkEnvironment(in.Environment); err != nil {
			return p, err
		}
	}
	zones, err := profileZones(in.Zones)
	if err != nil {
		return p, err
	}
	in.Zones = zones
	// The environment follows from the provider and the zones, not from the
	// label: a label that says otherwise is refused with the reason.
	def, err := s.DNS.Lookup(in.Provider)
	if err != nil {
		return p, invalid("unknown DNS provider %q", in.Provider)
	}
	derived, _ := s.Environments.ClassifyDNS(def.LabOnly, in.Zones)
	if in.Environment == "" {
		in.Environment = derived
	}
	if err := errors.Join(checkName(in.Name), checkLoopback(in.Environment, in.AllowLoopback)); err != nil {
		return p, err
	}
	credential, err := s.resolve(ctx, in.Credential, s.dnsStoreFields(in.Provider), false)
	if err != nil {
		return p, err
	}
	p = store.DNSProfile{ID: store.NewID("dns"), Name: in.Name, Provider: in.Provider, Zones: in.Zones, Environment: in.Environment,
		AllowLoopback: in.AllowLoopback, Status: store.StatusOK, Created: s.Clock.Now()}
	err = s.created(ctx, actor, "dns_profile", p.ID, map[string]any{"name": p.Name, "provider": p.Provider, "environment": p.Environment, "zones": p.Zones},
		func(tx *sql.Tx) error {
			if err := s.checkDNSCredential(ctx, tx, p, credential.value); err != nil {
				return err
			}
			id, err := s.put(ctx, tx, p.ID, keystore.PurposeDNSCredential, credential)
			if err != nil {
				return err
			}
			p.CredentialSecretID = id
			return profileNameTaken(ctx, tx, "dns_profile", p.Name, store.CreateDNSProfile(ctx, tx, p))
		})
	return p, err
}

// changed applies an operator's change with its audit row, and closes the
// credential alert.
func (s *Service) changed(ctx context.Context, actor, objectType, id, action string, apply func(*sql.Tx) error) error {
	return s.DB.Tx(ctx, func(tx *sql.Tx) error {
		if err := apply(tx); err != nil {
			return err
		}
		if err := s.Audit.CloseAlert(ctx, tx, objectType, id, store.StatusCredentialRejected); err != nil {
			return err
		}
		return s.Audit.AppendTx(ctx, tx, audit.Event{Actor: actor, Action: action, ObjectType: objectType, ObjectID: id})
	})
}

// doSetDNSCredential replaces a DNS credential.
func (s *Service) doSetDNSCredential(ctx context.Context, actor, id string, given Credential, revision *string) (string, error) {
	var credential resolved
	if profile, err := store.GetDNSProfile(ctx, s.DB.SQL(), id); err != nil {
		return "", err
	} else if revision != nil && *revision != store.EditRevision(id, profile.CredentialSecretID) {
		return "", store.ErrSettingsChanged
	} else if credential, err = s.resolve(ctx, given, s.dnsStoreFields(profile.Provider), false); err != nil {
		return "", err
	}
	var next string
	err := s.changed(ctx, actor, "dns_profile", id, "dns_profile.credential_replaced", func(tx *sql.Tx) error {
		p, err := store.GetDNSProfile(ctx, tx, id)
		if err != nil {
			return err
		}
		if err := refuseRetired(p.Name, p.Retired); err != nil {
			return err
		}
		if revision != nil && *revision != store.EditRevision(id, p.CredentialSecretID) {
			return store.ErrSettingsChanged
		}
		if err := s.checkDNSCredential(ctx, tx, p, credential.value); err != nil {
			return err
		}
		secretID, err := s.put(ctx, tx, id, keystore.PurposeDNSCredential, credential)
		if err != nil {
			return err
		}
		if err := store.SetDNSCredential(ctx, tx, id, secretID); err != nil {
			return err
		}
		next = store.EditRevision(id, secretID)
		return s.Keys.DropSuperseded(ctx, tx, id, keystore.PurposeDNSCredential, secretID, p.CredentialSecretID)
	})
	return next, err
}

// doResetCAProfile lets a CA profile be used again after an operator acted.
func (s *Service) doResetCAProfile(ctx context.Context, actor, id string) error {
	p, err := store.GetCAProfile(ctx, s.DB.SQL(), id)
	if err != nil {
		return err
	}
	if p.Source != store.CASourceACME {
		return invalid("only an ACME profile has an account to reset")
	}
	// A reset would send the refused credential again.
	if acme.EABRejected(p) {
		return conflictf("the CA refused the EAB credential of CA profile %s: replace the EAB key ID and HMAC key instead of resetting", p.Name)
	}
	return s.changed(ctx, actor, "ca_profile", id, "ca_profile.status_reset", func(tx *sql.Tx) error {
		if err := checkProfilesInUse(ctx, tx, id, nil); err != nil {
			return err
		}
		return store.SetCAStatus(ctx, tx, id, store.StatusOK, "")
	})
}

// ConnectionProfileInput creates a connection profile.
type ConnectionProfileInput struct {
	Name, Adapter, Host, Environment, TrustedRootsPEM string
	Port                                              int
	Pins                                              []string
	Token                                             Credential
	AllowLoopback                                     bool
	Config                                            map[string]string
}

// doCreateConnectionProfile validates, seals the token and stores the profile.
func (s *Service) doCreateConnectionProfile(ctx context.Context, actor string, in ConnectionProfileInput) (store.ConnectionProfile, error) {
	var p store.ConnectionProfile
	a, err := s.Adapters.Get(in.Adapter)
	if err != nil {
		return p, invalid("unknown adapter %q", in.Adapter)
	}
	if fixed := a.Manifest().Connection; fixed != nil {
		return s.createFixedConnection(ctx, actor, in, a, fixed)
	}
	if a.Manifest().Capabilities.InProcess {
		return s.createInProcessConnection(ctx, actor, in)
	}
	if len(in.Config) != 0 {
		return p, invalid("this connection takes no additional configuration")
	}
	if in.Environment == "" {
		in.Environment = store.EnvStaging
	}
	if err := checkEnvironment(in.Environment); err != nil {
		return p, err
	}
	if err := errors.Join(checkName(in.Name), checkLoopback(in.Environment, in.AllowLoopback), checkPEM("trusted_roots_pem", in.TrustedRootsPEM)); err != nil {
		return p, err
	}
	if a.Manifest().Capabilities.AsyncExternalActor {
		return p, invalid("enroll and confirm the worker to create its connection profile")
	}
	if !validHostName(in.Host) {
		return p, invalid("host must be a host name or address without scheme or port")
	}
	if in.Port < 1 || in.Port > 65535 {
		return p, invalid("port must be between 1 and 65535")
	}
	in.Host = normalHost(in.Host)
	answers, err := s.Environments.ResolveDevice(ctx, s.Guard, in.Environment, in.Host, in.AllowLoopback)
	if err != nil {
		return p, err
	}
	if err := s.checkOneProfilePerDevice(ctx, "", in.Adapter, in.Host, in.Port); err != nil {
		return p, err
	}
	if err := checkDeviceTrust(a.Manifest(), in.Pins, in.TrustedRootsPEM); err != nil {
		return p, err
	}
	token, err := s.resolveConnection(ctx, a, in.Token)
	if err != nil {
		return p, err
	}
	if token.value.IsZero() {
		return p, invalid("token is required")
	}
	p = store.ConnectionProfile{ID: store.NewID("con"), Name: in.Name, Adapter: in.Adapter, Host: in.Host, Port: in.Port, Pins: in.Pins,
		TrustedRootsPEM: in.TrustedRootsPEM, Environment: in.Environment, AllowLoopback: in.AllowLoopback, Status: store.StatusOK, Created: s.Clock.Now()}
	err = s.created(ctx, actor, "connection_profile", p.ID, map[string]any{"name": p.Name, "adapter": p.Adapter, "host": p.Host, "port": p.Port, "environment": p.Environment},
		func(tx *sql.Tx) error {
			// A withdrawal may have committed between lookup and this write.
			if err := s.Environments.CheckDevice(ctx, &netguard.Guard{Resolver: checkedAnswer(answers)}, in.Environment, in.Host, in.AllowLoopback); err != nil {
				return err
			}
			id, err := s.put(ctx, tx, p.ID, keystore.PurposeDeviceToken, token)
			if err != nil {
				return err
			}
			p.AuthSecretID = id
			return store.CreateConnectionProfile(ctx, tx, p)
		})
	return p, err
}

// checkDeviceTrust checks what a device is verified by and writes the pins in
// lower case.
func checkDeviceTrust(m adapters.Manifest, pins []string, rootsPEM string) error {
	for i, pin := range pins {
		pins[i] = strings.ToLower(pin)
		if !hexPin.MatchString(pins[i]) {
			return invalid("a pin is the SHA-256 of the server's public key as 64 hex characters")
		}
	}
	if m.Capabilities.RequiresTrustedCA && (len(pins) != 0 || rootsPEM == "") {
		return invalid("this target is verified by its CA certificate: enter it as trusted_roots_pem and no pins")
	}
	if len(pins) == 0 && rootsPEM == "" {
		return invalid("a pinned key or a trusted chain is required; verification cannot be switched off")
	}
	return nil
}

// createInProcessConnection stores the connection profile of a target that is
// this server: a name and an environment, no address, credential or pins. There
// is at most one per adapter type (the unique key is adapter, host and port).
func (s *Service) createInProcessConnection(ctx context.Context, actor string, in ConnectionProfileInput) (store.ConnectionProfile, error) {
	var p store.ConnectionProfile
	if in.Host != "" || in.Port != 0 || len(in.Pins) != 0 || in.TrustedRootsPEM != "" || !in.Token.Typed.IsZero() || in.Token.From != nil || len(in.Config) != 0 {
		return p, invalid("this target is the server itself: it takes a name and an environment, no host, port, pins, roots, token or configuration")
	}
	if in.Environment == "" {
		in.Environment = store.EnvStaging
	}
	if err := checkEnvironment(in.Environment); err != nil {
		return p, err
	}
	if err := errors.Join(checkName(in.Name), checkLoopback(in.Environment, in.AllowLoopback)); err != nil {
		return p, err
	}
	p = store.ConnectionProfile{ID: store.NewID("con"), Name: in.Name, Adapter: in.Adapter, Environment: in.Environment,
		AllowLoopback: in.AllowLoopback, Status: store.StatusOK, Created: s.Clock.Now()}
	err := s.created(ctx, actor, "connection_profile", p.ID, map[string]any{"name": p.Name, "adapter": p.Adapter, "environment": p.Environment},
		func(tx *sql.Tx) error { return store.CreateConnectionProfile(ctx, tx, p) })
	return p, err
}

// normalHost is a host as it is stored and compared: lower case, no trailing
// dot, and an address literal in its canonical form.
func normalHost(h string) string {
	h = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(h), "."))
	if a, err := netip.ParseAddr(h); err == nil {
		return a.Unmap().String()
	}
	return h
}

// checkOneProfilePerDevice refuses a connection profile for a device another
// profile already reaches: the same adapter, host and port, or any address and
// port the other profile's host resolves to. The lock that keeps two deliveries
// from writing one device, the one-place rule and the pin handover are all per
// profile, so two profiles for one device would escape every one of them. own is
// the profile that is changed, empty for a new one.
func (s *Service) checkOneProfilePerDevice(ctx context.Context, own, adapter, host string, port int) error {
	existing, err := store.ListConnectionProfiles(ctx, s.DB.SQL())
	if err != nil {
		return err
	}
	var mine []netip.Addr
	resolved := false
	for _, other := range existing {
		if a, err := s.Adapters.Get(other.Adapter); err == nil && a.Manifest().Capabilities.AsyncExternalActor {
			continue
		}
		if other.Port != port || other.ID == own {
			continue
		}
		if other.Adapter == adapter && normalHost(other.Host) == host {
			return conflictf("connection profile %q already reaches %s:%d with this adapter: a device has one connection profile, so that its deliveries are serialised and its pins are kept in one place; use that profile", other.Name, host, port)
		}
		// A name that does not resolve now cannot be compared, and "cannot tell"
		// must not mean "different device": refuse, and say which name.
		if !resolved {
			if mine, err = s.Guard.Resolve(ctx, host); err != nil {
				return conflictf("%s does not resolve now, so it cannot be compared with connection profile %q on the same port: a device has one connection profile; try again when the name resolves, or use its address", host, other.Name)
			}
			resolved = true
		}
		theirs, err := s.Guard.Resolve(ctx, other.Host)
		if err != nil {
			return conflictf("connection profile %q (%s) uses the same port and its host does not resolve now, so it cannot be ruled out that it reaches the same device: a device has one connection profile; try again when that name resolves", other.Name, other.Host)
		}
		for _, a := range theirs {
			if slices.ContainsFunc(mine, func(m netip.Addr) bool { return m.Unmap() == a.Unmap() }) {
				return conflictf("connection profile %q (%s) already reaches %s on port %d, the address %s resolves to: a device has one connection profile; use that profile", other.Name, other.Host, a.Unmap(), port, host)
			}
		}
	}
	return nil
}

// doSetConnectionCredential replaces a device token and allows calls again.
func (s *Service) doSetConnectionCredential(ctx context.Context, actor, id string, given Credential) error {
	profile, err := store.GetConnectionProfile(ctx, s.DB.SQL(), id)
	if err != nil {
		return err
	}
	a, err := s.Adapters.Get(profile.Adapter)
	if err != nil {
		return err
	}
	token, err := s.resolveConnection(ctx, a, given)
	if err != nil {
		return err
	}
	purpose := keystore.PurposeDeviceToken
	if spec := a.Manifest().Connection; spec != nil {
		kind, err := spec.Credential(profile.Config)
		if err != nil {
			return invalid("%v", err)
		}
		if kind == adapters.CertificateAssertion {
			if !token.value.IsZero() {
				return invalid("omit token to generate a replacement certificate credential")
			}
			return s.replaceAssertionCertificate(ctx, actor, profile, kind)
		}
		if err := checkFixedSecret(a, profile.Config, token.value); err != nil {
			return err
		}
		purpose = kind
	}
	if a.Manifest().Capabilities.InProcess {
		return invalid("this target is the server itself and has no credential")
	}
	if token.value.IsZero() {
		return invalid("token is required")
	}
	return s.changed(ctx, actor, "connection_profile", id, "connection_profile.credential_replaced", func(tx *sql.Tx) error {
		p, err := store.GetConnectionProfile(ctx, tx, id)
		if err != nil {
			return err
		}
		if a, e := s.Adapters.Get(p.Adapter); e == nil && a.Manifest().Capabilities.AsyncExternalActor {
			return invalid("a worker uses its enrolled key, not a device token")
		}
		sc, err := s.connectionChangeScope(ctx, tx, approval.ActionCredentialReplace, p)
		if err != nil {
			return err
		}
		if _, err := s.Approvals.Admit(ctx, tx, sc, actor, id); err != nil {
			return err
		}
		secretID, err := s.put(ctx, tx, id, purpose, token)
		if err != nil {
			return err
		}
		if err := store.SetConnectionCredential(ctx, tx, id, secretID); err != nil {
			return err
		}
		return s.Keys.DropSuperseded(ctx, tx, id, purpose, secretID, p.AuthSecretID)
	})
}

// maxPins bounds the pins of one connection profile: a few are needed to
// overlap a key change, many would mean the pin no longer says much.
const maxPins = 8

// ConnectionPins is what a connection profile accepts as the device's key.
type ConnectionPins struct {
	Pins         []string
	TrustedRoots bool
	// Trusted are the CA certificates the connection accepts, nil without any.
	Trusted []TrustedCertificate
}

// ConnectionPins reads the pins of a connection profile.
func (s *Service) ConnectionPins(ctx context.Context, id string) (ConnectionPins, error) {
	p, err := store.GetConnectionProfile(ctx, s.DB.SQL(), id)
	if err != nil {
		return ConnectionPins{}, err
	}
	out := ConnectionPins{Pins: p.Pins, TrustedRoots: p.TrustedRootsPEM != ""}
	if out.TrustedRoots {
		// A stored list was parsed when it was saved. One that no longer reads
		// must not hide the pins.
		if certs, err := pki.ParseCertificatesPEM([]byte(p.TrustedRootsPEM)); err == nil {
			out.Trusted = trustedCertificates(certs)
		}
	}
	return out, nil
}

// doReplaceConnectionPins replaces the pins a connection profile accepts. What
// the device is expected to present is what stands between the manager and a
// stranger holding the device token, so it is audited with the old and the new
// pins, and for a profile of a production device (or one a production consumer
// uses) it needs a single-use approval naming the profile, spent in the same
// transaction as the change.
func (s *Service) doReplaceConnectionPins(ctx context.Context, actor, id string, pins []string) (ConnectionPins, error) {
	p, err := store.GetConnectionProfile(ctx, s.DB.SQL(), id)
	if err != nil {
		return ConnectionPins{}, err
	}
	if a, e := s.Adapters.Get(p.Adapter); e == nil && a.Manifest().Capabilities.AsyncExternalActor {
		return ConnectionPins{}, invalid("a pull worker has no management TLS pins")
	}
	if a, e := s.Adapters.Get(p.Adapter); e == nil && a.Manifest().Connection != nil {
		return ConnectionPins{}, invalid("this connection uses TLS system trust and does not accept operator-managed pins")
	}
	if a, e := s.Adapters.Get(p.Adapter); e == nil && a.Manifest().Capabilities.InProcess {
		return ConnectionPins{}, invalid("this target is the server itself and has no management TLS pins")
	}
	seen := map[string]bool{}
	var want []string
	for _, pin := range pins {
		pin = strings.ToLower(strings.TrimSpace(pin))
		if !hexPin.MatchString(pin) {
			return ConnectionPins{}, invalid("a pin is the SHA-256 of the server's public key as 64 hex characters")
		}
		if !seen[pin] {
			seen[pin] = true
			want = append(want, pin)
		}
	}
	if len(want) > maxPins {
		return ConnectionPins{}, invalid("at most %d pins are accepted", maxPins)
	}
	if len(want) == 0 && p.TrustedRootsPEM == "" {
		return ConnectionPins{}, invalid("a pinned key or a trusted chain is required; verification cannot be switched off")
	}
	if slices.Equal(want, p.Pins) {
		return ConnectionPins{Pins: p.Pins, TrustedRoots: p.TrustedRootsPEM != ""}, nil
	}
	err = s.DB.Tx(ctx, func(tx *sql.Tx) error {
		// The profile is read again inside the transaction: the approval and the
		// pins it was given for belong together.
		cur, err := store.GetConnectionProfile(ctx, tx, id)
		if err != nil {
			return err
		}
		if err := trustChangeHeld(ctx, tx, cur, "pins"); err != nil {
			return err
		}
		scope, err := s.connectionChangeScope(ctx, tx, approval.ActionPinChange, cur)
		if err != nil {
			return err
		}
		if _, err := s.Approvals.Admit(ctx, tx, scope, actor, "connection_profile:"+id); err != nil {
			return err
		}
		if err := store.SetConnectionPins(ctx, tx, id, want); err != nil {
			return err
		}
		return s.Audit.AppendTx(ctx, tx, audit.Event{Actor: actor, Action: "connection_profile.pins_replaced", ObjectType: "connection_profile", ObjectID: id,
			Detail: map[string]any{"before": cur.Pins, "after": want, "environment": cur.Environment}})
	})
	if err != nil {
		return ConnectionPins{}, err
	}
	return ConnectionPins{Pins: want, TrustedRoots: p.TrustedRootsPEM != ""}, nil
}

// trustChangeHeld says why what identifies a device cannot be replaced now. what
// names it: the pins or the CA certificate.
func trustChangeHeld(ctx context.Context, q store.Querier, cur store.ConnectionProfile, what string) error {
	// Not while a job holds or waits for the device: a handover that is half
	// done needs the pin it is about to drop, and a change made now could lock
	// this server out of the device and keep the rollback from connecting too.
	var jobID, jobKind, jobState string
	err := q.QueryRowContext(ctx, `SELECT id,kind,state FROM jobs WHERE lock_key IN (?,?) AND state IN ('queued','running') ORDER BY created_ms LIMIT 1`,
		deploy.LockKey(cur), "connection:"+cur.ID).Scan(&jobID, &jobKind, &jobState)
	if err == nil {
		return conflictf("job %s (%s) is %s on this device: replacing the %s during a delivery could lock this server out of it; wait for the job to finish", jobID, jobKind, jobState, what)
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	// A parked job is no reason to wait: repairing the pins can be what it
	// needs. Except when it is parked in the middle of a handover of the
	// management certificate: the management binding is written (or being
	// written back) and not proved, so what the device serves now is not
	// known, and the pins that are there are the way back in.
	var parkedID, parkedKind, parkedState string
	err = q.QueryRowContext(ctx, `SELECT j.id,j.kind,b.state FROM jobs j JOIN deployment_bindings b ON b.deployment_id=j.subject_id
		WHERE j.subject_type='deployment' AND j.lock_key IN (?,?) AND j.state IN (?,?) AND b.control_channel=1 AND b.state IN (?,?,?)
		ORDER BY j.created_ms LIMIT 1`,
		deploy.LockKey(cur), "connection:"+cur.ID, engine.JobNeedsAttention, engine.JobFailed, store.BindWriting, store.BindBound, store.BindRestoring).
		Scan(&parkedID, &parkedKind, &parkedState)
	if err == nil {
		return conflictf("job %s (%s) is parked with the management certificate of this device %s and not yet verified: replacing the %s now could lock this server out of it; verify or roll back that delivery first",
			parkedID, parkedKind, map[string]string{store.BindWriting: "being written", store.BindBound: "bound", store.BindRestoring: "being restored"}[parkedState], what)
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	return nil
}

// CertificateInput creates a certificate entry.
type CertificateInput struct {
	RegistrationOnly                          bool
	RequestID, RequestConsumerID              string
	Name, CAProfileID, KeyPolicy, Environment string
	TemplateID, TemplateVersionID             string
	Identity                                  *pki.Identity
	OwnerTeamID                               string
	// DNSProfileIDs are the profiles the certificate may use; each name is
	// answered by the one whose zone list has the longest suffix match.
	DNSProfileIDs         []string
	ACMEPreauthorizedOnly bool
	Names                 []string
	RenewBeforeDays       int
	// KeyConnectionID is the computer that makes every private key of the
	// certificate and never sends one. Without it VERNIMP makes them.
	KeyConnectionID string
	setupID         string // the system setup this certificate is made for
	externalID      string
	externalCSR     []byte
	changes         bool // it describes an existing certificate, see ChangeCertificate
}

// maxDNSProfiles bounds the profiles one certificate may use.
const maxDNSProfiles = 16

// dnsProfiles loads the profiles of a certificate as the resolution sees them.
func (s *Service) dnsProfiles(ctx context.Context, q store.Querier, ids []string) ([]dnsplan.Profile, error) {
	out := make([]dnsplan.Profile, 0, len(ids))
	for _, id := range ids {
		p, err := store.GetDNSProfile(ctx, q, id)
		if err != nil {
			return nil, err
		}
		out = append(out, s.Issuer.DNSPlanProfile(ctx, p))
	}
	return out, nil
}

// DNSDraft validates an unsaved set of names and DNS profiles like certificate creation.
func (s *Service) DNSDraft(names, profiles []string, caID string, preauthorized bool) (store.Certificate, error) {
	if preauthorized {
		if caID == "" || len(profiles) != 0 {
			return store.Certificate{}, invalid("existing authorizations require an ACME CA profile and no DNS profiles")
		}
	} else if len(profiles) == 0 || len(profiles) > maxDNSProfiles {
		return store.Certificate{}, invalid("between 1 and %d DNS profiles are required", maxDNSProfiles)
	}
	ids := make([]string, 0, len(profiles))
	for _, id := range profiles {
		if !slices.Contains(ids, id) {
			ids = append(ids, id)
		}
	}
	slices.Sort(ids)
	normal, err := certificateNames(names)
	return store.Certificate{Names: normal, DNSProfileIDs: ids, CAProfileID: caID, ACMEPreauthorizedOnly: preauthorized}, err
}

func certificateNames(input []string) ([]string, error) {
	if len(input) == 0 || len(input) > 100 {
		return nil, invalid("between 1 and 100 names are required")
	}
	names := make([]string, 0, len(input))
	for _, n := range input {
		n = strings.TrimSuffix(n, ".")
		base := strings.TrimPrefix(n, "*.")
		if !validHostName(base) || !strings.Contains(base, ".") {
			return nil, invalid("%q is not a DNS name", n)
		}
		if _, err := netip.ParseAddr(base); err == nil {
			return nil, invalid("IP addresses are not supported")
		}
		n = strings.ToLower(n)
		if !slices.Contains(names, n) {
			names = append(names, n)
		}
	}
	return names, nil
}

// PlanDNS says which DNS profile answers each validated domain of a
// certificate, and where the record ends up. It follows CNAMEs at challenge
// names, so it asks DNS; cnamesChecked says whether it could.
func (s *Service) PlanDNS(ctx context.Context, c store.Certificate) (plan []dnsplan.Assignment, cnamesChecked bool, err error) {
	if c.CAProfileID != "" {
		ca, err := store.GetCAProfile(ctx, s.DB.SQL(), c.CAProfileID)
		if c.ACMEPreauthorizedOnly {
			if err != nil && !errors.Is(err, store.ErrNotFound) {
				return nil, false, err
			}
			if ca.Source != store.CASourceACME || len(c.DNSProfileIDs) != 0 {
				return nil, false, invalid("existing authorizations require an ACME CA profile and no DNS profiles")
			}
			return nil, false, nil
		}
		if err != nil || ca.Source != store.CASourceACME {
			return nil, false, err
		}
	}
	profiles, err := s.dnsProfiles(ctx, s.DB.SQL(), c.DNSProfileIDs)
	if err != nil {
		return nil, false, err
	}
	var cn dnsplan.CNAMEs
	if s.Resolver.Configured() {
		cn = s.Resolver
	}
	plan, err = dnsplan.Resolve(ctx, c.Names, profiles, cn)
	return plan, cn != nil, err
}

// CheckName is the check of a name that is validated through a listener of this
// server: the answer is asked for through the public name.
const CheckName = "name"

// DNSCheck says how the record of a planned domain is waited for before the CA
// is asked (dnscheck.ModeAuthoritative, ModeResolvers or ModeDelay) and, for the
// delay, how long it is.
func (s *Service) DNSCheck(ctx context.Context, a dnsplan.Assignment) (mode string, delay time.Duration) {
	if a.Method != "" {
		return CheckName, 0
	}
	var prov dnsprovider.Provider
	if p, err := store.GetDNSProfile(ctx, s.DB.SQL(), a.Profile.ID); err == nil {
		if built, err := s.Issuer.LocalProvider(ctx, p); err == nil {
			prov = built
		}
	}
	mode = s.Issuer.Mode(prov, a.Zone)
	if mode == dnscheck.ModeDelay {
		delay = 60 * time.Second
		if pol, err := store.GetPolicy(ctx, s.DB.SQL()); err == nil && pol.DNSFixedDelay > 0 {
			delay = pol.DNSFixedDelay
		}
	}
	return mode, delay
}

// doCreateCertificate validates and stores a certificate entry.
func (s *Service) doCreateCertificate(ctx context.Context, actor, actingTeam string, in CertificateInput) (store.Certificate, error) {
	return s.prepareCertificate(ctx, actor, actingTeam, in, s.created)
}

// prepareCertificate allows request review to commit the certificate, the
// approval and the review in one transaction. DNS planning stays outside it.
func (s *Service) prepareCertificate(ctx context.Context, actor, actingTeam string, in CertificateInput, save func(context.Context, string, string, string, map[string]any, func(*sql.Tx) error) error) (store.Certificate, error) {
	var c store.Certificate
	if in.Environment != "" {
		if err := checkEnvironment(in.Environment); err != nil {
			return c, err
		}
	}
	checkTeam := func(q store.Querier) error {
		if in.OwnerTeamID == "" {
			return nil
		}
		owner, err := store.GetTeam(ctx, q, in.OwnerTeamID)
		if err != nil {
			return err
		}
		if actingTeam != "" || len(in.externalCSR) != 0 || in.changes {
			if err := authz.CheckTeamNames(owner, c.Names); err != nil {
				return invalid("%v", err)
			}
			if err := authz.CheckTeamProfiles(ctx, q, owner.ID, in.CAProfileID, in.DNSProfileIDs); err != nil {
				if errors.Is(err, authz.ErrTeamCertificatePolicy) {
					return invalid("%v", err)
				}
				return err
			}
		}
		return nil
	}
	if err := checkTeam(s.DB.SQL()); err != nil {
		return c, err
	}
	ca, err := store.GetCAProfile(ctx, s.DB.SQL(), in.CAProfileID)
	if err != nil {
		return c, invalid("unknown CA profile")
	}
	if err := checkProfilesInUse(ctx, s.DB.SQL(), ca.ID, in.DNSProfileIDs); err != nil {
		return c, err
	}
	if ca.Source != store.CASourceACME && len(in.DNSProfileIDs) != 0 {
		return c, invalid("the selected certificate authority does not use a DNS profile")
	}
	if ca.Source == store.CASourceManual {
		return c, invalid("use the manual CSR wizard to create a certificate for this source")
	}
	if in.ACMEPreauthorizedOnly {
		if ca.Source != store.CASourceACME || len(in.DNSProfileIDs) != 0 || actingTeam != "" || len(in.externalCSR) != 0 {
			return c, invalid("existing authorizations require a managed ACME certificate without DNS profiles")
		}
	} else if ca.Source == store.CASourceACME && (len(in.DNSProfileIDs) == 0 || len(in.DNSProfileIDs) > maxDNSProfiles) {
		return c, invalid("between 1 and %d DNS profiles are required", maxDNSProfiles)
	}
	minimum := max(0, slices.Index(environmentOrder, ca.Environment))
	var dnsIDs []string
	plannedZones := make(map[string][]string)
	for _, id := range in.DNSProfileIDs {
		profile, err := store.GetDNSProfile(ctx, s.DB.SQL(), id)
		if err != nil {
			return c, invalid("unknown DNS profile %q", id)
		}
		minimum = max(minimum, slices.Index(environmentOrder, profile.Environment))
		plannedZones[id] = profile.Zones
		if !slices.Contains(dnsIDs, id) {
			dnsIDs = append(dnsIDs, id)
		}
	}
	if in.Environment == "" {
		in.Environment = environmentOrder[minimum]
	} else if slices.Index(environmentOrder, in.Environment) < minimum {
		return c, refusal(invalid, causes.CertificateEnvironmentTooLow, map[string]any{"minimumEnvironment": environmentOrder[minimum]})
	}
	slices.Sort(dnsIDs)
	if err := checkName(in.Name); err != nil {
		return c, err
	}
	if in.KeyPolicy == "" {
		in.KeyPolicy = string(pki.RSA3072)
	}
	allowedKeys := managedLeafKeyPolicies(ca.Source)
	if len(in.externalCSR) != 0 {
		allowedKeys = pki.LeafKeyPolicies()
	}
	if !slices.Contains(allowedKeys, pki.KeyPolicy(in.KeyPolicy)) {
		choices := make([]string, len(allowedKeys))
		for i, key := range allowedKeys {
			choices[i] = string(key)
		}
		return c, invalid("keyPolicy must be one of %s", strings.Join(choices, ", "))
	}
	if err := s.checkKeyConnection(ctx, s.DB.SQL(), actingTeam, in); err != nil {
		return c, err
	}
	if in.RenewBeforeDays != 0 && !UnissuedRenewalRange().allows(in.RenewBeforeDays) {
		return c, invalid("renewBeforeDays must be zero for automatic timing or 1 to %d days before expiry", maxRenewBeforeDays)
	}
	var id string
	switch {
	case in.RegistrationOnly:
		if ca.Source != store.CASourceADCS || in.Environment != ca.Environment || in.KeyPolicy != string(pki.RSA3072) ||
			in.KeyConnectionID != "" || in.OwnerTeamID != "" || in.RequestID != "" || in.setupID != "" || in.externalID != "" || len(in.externalCSR) != 0 {
			return c, invalid("SCEP registration needs a standalone AD CS certificate in the CA’s environment with an RSA key made by VERNIMP")
		}
		id = store.NewRegistrationCertificateID()
	case in.externalID != "":
		id = in.externalID
	default:
		id = store.NewID("crt")
	}
	c = store.Certificate{ID: id, Name: in.Name, CAProfileID: ca.ID, DNSProfileIDs: dnsIDs, ACMEPreauthorizedOnly: in.ACMEPreauthorizedOnly,
		KeyPolicy: in.KeyPolicy, RenewBeforeDays: in.RenewBeforeDays, Environment: in.Environment, Created: s.Clock.Now(), OwnerTeamID: in.OwnerTeamID}
	if err := certificateIdentity(in, ca, &c); err != nil {
		return c, err
	}
	if err := checkTeam(s.DB.SQL()); err != nil {
		return c, err
	}
	// Refuse locally before following any DNS challenge CNAMEs.
	if err := checkCertificateIdentity(ctx, s.DB.SQL(), ca, &c, false); err != nil {
		return c, err
	}
	if err := s.checkIssuerNames(ctx, s.DB.SQL(), ca, c); err != nil {
		return c, err
	}
	// For DNS-01 every name needs a matching profile now. The CA decides
	// whether prior authorizations suffice when each order is placed.
	plan, _, err := s.PlanDNS(ctx, c)
	if err != nil {
		var refusal *dnsplan.Error
		if errors.As(err, &refusal) {
			return c, invalid("%s", refusal.Msg)
		}
		return c, err
	}
	detail := map[string]any{"name": c.Name, "names": c.Names, "environment": c.Environment, "dns_profiles": dnsIDs, "dns_plan": planDetail(plan)}
	if in.RegistrationOnly {
		detail["registrationOnly"] = true
	}
	if c.ACMEPreauthorizedOnly {
		detail["acmePreauthorizedOnly"] = true
	}
	if c.TemplateID != "" {
		detail["template"] = c.TemplateID
		detail["template_version"] = c.TemplateVersionID
	}
	if c.OwnerTeamID != "" {
		detail["ownerTeamId"] = c.OwnerTeamID
	}
	if actingTeam != "" {
		detail["actingTeamId"] = actingTeam
	}
	if in.KeyConnectionID != "" {
		detail["key_made_on"] = in.KeyConnectionID
	}
	err = save(ctx, actor, "certificate", c.ID, detail, func(tx *sql.Tx) error {
		if err := checkPlannedZones(ctx, tx, plannedZones); err != nil {
			return err
		}
		if err := checkProfilesInUse(ctx, tx, ca.ID, nil); err != nil {
			return err
		}
		if err := checkTeam(tx); err != nil {
			return err
		}
		if err := checkCertificateIdentity(ctx, tx, ca, &c, false); err != nil {
			return err
		}
		if err := s.checkIssuerNames(ctx, tx, ca, c); err != nil {
			return err
		}
		if in.changes {
			return nil
		}
		if err := store.CreateCertificate(ctx, tx, c); err != nil {
			return err
		}
		if in.KeyConnectionID != "" {
			if err := s.checkKeyConnection(ctx, tx, actingTeam, in); err != nil {
				return err
			}
			if err := store.SetCertificateLocalKey(ctx, tx, c.ID, in.KeyConnectionID, c.Created); err != nil {
				return err
			}
		}
		if in.setupID != "" {
			return store.SetSetupCertificate(ctx, tx, in.setupID, c.ID)
		}
		if in.RequestID != "" {
			return s.linkRequest(ctx, tx, actor, in.RequestID, c.ID, in.RequestConsumerID, "", nil)
		}
		if len(in.externalCSR) > 0 {
			return store.SetCertificatePublicCSR(ctx, tx, c.ID, in.externalCSR)
		}
		return nil
	})
	return c, err
}

// ConsumerInput creates a consumer.
type ConsumerInput struct {
	Name, Adapter, ConnectionProfileID, Environment string
	OwnerTeamID                                     string
	Config                                          json.RawMessage
}

// doCreateConsumer validates and stores a consumer.
func (s *Service) doCreateConsumer(ctx context.Context, actor, actingTeam string, in ConsumerInput) (store.Consumer, error) {
	var c store.Consumer
	if err := checkName(in.Name); err != nil {
		return c, err
	}
	if len(in.Config) > 0 {
		var obj map[string]any
		if err := json.Unmarshal(in.Config, &obj); err != nil || len(obj) > 0 {
			return c, invalid("this adapter takes no configuration")
		}
	}
	c = store.Consumer{ID: store.NewID("cns"), Name: in.Name, Adapter: in.Adapter, ConnectionProfileID: in.ConnectionProfileID, OwnerTeamID: in.OwnerTeamID,
		Config: json.RawMessage(`{}`), Created: s.Clock.Now()}
	detail := map[string]any{"name": c.Name, "adapter": c.Adapter}
	if c.OwnerTeamID != "" {
		detail["ownerTeamId"] = c.OwnerTeamID
	}
	ctx = audit.WithActingTeam(ctx, actingTeam)
	err := s.created(ctx, actor, "consumer", c.ID, detail, func(tx *sql.Tx) error {
		if c.OwnerTeamID != "" {
			if _, err := store.GetTeam(ctx, tx, c.OwnerTeamID); err != nil {
				return err
			}
		}
		if actingTeam != "" {
			if err := authz.CheckTeamConnection(ctx, tx, actingTeam, c.ConnectionProfileID); err != nil {
				return err
			}
		}
		conn, err := store.GetConnectionProfile(ctx, tx, in.ConnectionProfileID)
		if errors.Is(err, store.ErrNotFound) {
			return invalid("unknown connection profile")
		}
		if err != nil {
			return err
		}
		if conn.Adapter != in.Adapter {
			return invalid("the connection profile belongs to another adapter")
		}
		if in.Environment != "" && in.Environment != conn.Environment {
			return refusal(invalid, causes.ConsumerEnvironmentMismatch, map[string]any{"connectionEnvironment": conn.Environment})
		}
		c.Environment = conn.Environment
		detail["environment"] = c.Environment
		return store.CreateConsumer(ctx, tx, c)
	})
	return c, err
}

// BindingInput pairs a certificate with one place on a consumer.
type BindingInput struct {
	FirstDelivery                   string
	RequestID                       string
	RequestVersion                  *int
	ConsumerID, CertificateID, Kind string
	// Params identify the place within the kind, for example a table entry.
	Params    map[string]string
	Endpoints []store.Endpoint
	// Names are what a person entered for the system, if that is known. The
	// first is asked for where VERNIMP reaches the system by its IP address.
	Names []string
	// OtherPlaces are the bindings of the certificate that the person has seen
	// and that will receive the keys of the console too. See Service.Paired.
	OtherPlaces []string
	// Replaced is what the person agreed to lose there, ConfirmReplaced its token
	// from the refusal that said what it is.
	Replaced        *store.Replaced
	ConfirmReplaced string
	// Window is the Schedule.Revision that the person was shown for the
	// certificate on this system. Empty for a caller that was shown none.
	Window string
}

// agreedLoss is what an automatic first delivery replaces for good at a place,
// with the person who agreed to it. Without that nothing is saved: a delivery
// that nobody can carry out would only wait.
func (s *Service) agreedLoss(ctx context.Context, actor string, in BindingInput, connectionID string, place adapters.Binding) (*store.Replaced, error) {
	lost := in.Replaced
	if lost == nil {
		ctx, cancel := clock.WithTimeout(ctx, setupReadTime)
		defer cancel()
		var err error
		if lost, _, err = s.Deployer.Replaced(ctx, connectionID, in.CertificateID, place); err != nil || lost == nil {
			return nil, unreadPlace(err)
		}
		if in.ConfirmReplaced != lost.Token() {
			parked := deploy.LossNotAgreed("", lost)
			return nil, causes.With(conflictf("%s", causes.Sentence(parked.Cause(), false)), parked.Code, parked.Evidence)
		}
	}
	agreed := *lost
	agreed.Actor = actor
	return &agreed, nil
}

// unreadPlace refuses what cannot be saved until the system answers.
func unreadPlace(err error) error {
	if _, ok := remote.As(err); !ok {
		return err
	}
	why := causes.Of(err)
	if text := causes.Sentence(why, false); text != "" {
		if why.Code == causes.DeviceUnreachable {
			text += " Check the address of the connection and that this server reaches it, then try again."
		}
		return causes.With(conflictf("%s", text), why.Code, why.Evidence)
	}
	return causes.With(conflictf("the certificate that is there now could not be read: %v", err), why.Code, why.Evidence)
}

// pairingTarget supplies the public profile fields for a fixed service so
// the adapter can check the place before any credentials are opened.
func (s *Service) pairingTarget(ctx context.Context, id string, a adapters.Adapter) (adapters.Target, error) {
	target := adapters.Target{ConnectionID: id}
	if a.Manifest().Connection != nil {
		conn, err := store.GetConnectionProfile(ctx, s.DB.SQL(), id)
		if err != nil {
			return target, err
		}
		target.Config = conn.Config
	}
	if s.Workers != nil {
		target.External = s.Workers
	}
	return target, nil
}

// doCreateBinding creates a pairing. With a target that receives the private key
// this decides where the key may go, so it is an administrator action.
func (s *Service) doCreateBinding(ctx context.Context, actor string, in BindingInput) (store.Binding, error) {
	var b store.Binding
	switch in.FirstDelivery {
	case "", store.FirstDeliveryHold, store.FirstDeliveryAutomatic:
	default:
		return b, invalid("choose hold or automatic for firstDelivery")
	}
	consumer, err := store.GetConsumer(ctx, s.DB.SQL(), in.ConsumerID)
	if err != nil {
		return b, err
	}
	cert, err := store.GetCertificate(ctx, s.DB.SQL(), in.CertificateID)
	if err != nil {
		return b, invalid("unknown certificate")
	}
	if cert.Archived {
		return b, conflictf("restore the archived certificate before adding a binding")
	}
	if err := allowPairing(ctx, s.DB.SQL(), cert.ID); err != nil {
		return b, err
	}
	adapter, err := s.Adapters.Get(consumer.Adapter)
	if err != nil {
		return b, err
	}
	if adapter.Manifest().Capabilities.ReceivesPrivateKey {
		if err := checkKeyReaches(ctx, s.DB.SQL(), cert.ID, consumer.ConnectionProfileID, in.Kind); err != nil {
			return b, err
		}
	}
	kind, ok := adapter.Manifest().KindAt(in.Kind, in.Params)
	if !ok {
		return b, invalid("unknown binding kind %q", in.Kind)
	}
	if in.Params == nil {
		in.Params = map[string]string{}
	}
	place := adapters.Binding{Kind: in.Kind, Params: in.Params}
	if err := adapter.CheckBinding(place); err != nil {
		return b, invalid("%v", err)
	}
	if checker, ok := adapter.(adapters.TargetBindingCheck); ok {
		target, err := s.pairingTarget(ctx, consumer.ConnectionProfileID, adapter)
		if err != nil {
			return b, err
		}
		if err := checker.CheckTargetBinding(ctx, target, place); err != nil {
			why := causes.Of(err)
			return b, causes.With(conflictf("%v", err), why.Code, why.Evidence)
		}
	}
	if err := checkPlaceCertificate(adapter, place, cert); err != nil {
		return b, err
	}
	if kind.EndpointFromTarget && len(in.Endpoints) != 0 {
		return b, invalid("this binding takes its verification endpoint from the target, not from operator input")
	}
	if kind.ReadBackOnly && len(in.Endpoints) != 0 {
		return b, refusal(invalid, causes.BindingReadBackOnly, nil)
	}
	if len(in.Endpoints) > 8 || (len(in.Endpoints) == 0 && !kind.EndpointOptional && !kind.EndpointFromTarget && !kind.ReadBackOnly) {
		return b, invalid("between 1 and 8 endpoints are required, so the selection can be verified")
	}
	if err := checkEndpointSyntax(in.Endpoints); err != nil {
		return b, err
	}
	if err := s.checkEndpointAddresses(ctx, consumer, place, in.Endpoints); err != nil {
		return b, err
	}
	checkHold := func(q store.Querier) error {
		if !adapter.Manifest().Capabilities.EventuallyConsistentReadBack {
			return nil
		}
		hold, err := deploy.UnresolvedAtomicWrite(ctx, q, consumer.ConnectionProfileID, []adapters.Binding{place}, "", "")
		if err != nil {
			return err
		}
		if hold != nil {
			return causes.With(conflictf("%s", hold.Reason), hold.Code, hold.Evidence)
		}
		return nil
	}
	if err := checkHold(s.DB.SQL()); err != nil {
		return b, err
	}
	checkPairing := func(q store.Querier) error {
		other, overlap, err := bindingAt(ctx, q, adapter, kind, consumer.ConnectionProfileID, cert.ID, place)
		if err != nil {
			return err
		}
		if other.ID != "" {
			return pairingConflict(ctx, q, other, overlap)
		}
		beside, err := store.ListConsumerBindings(ctx, q, consumer.ID)
		if err != nil {
			return err
		}
		for _, binding := range beside {
			if other, _ := adapter.Manifest().BindingKind(binding.Kind); kind.OwnConsumer || other.OwnConsumer {
				return refusal(conflictf, causes.BindingNeedsOwnConsumer, nil)
			}
		}
		return nil
	}
	if err := checkPairing(s.DB.SQL()); err != nil {
		return b, err
	}
	b = store.Binding{FirstDelivery: in.FirstDelivery, ID: store.NewID("bnd"), ConsumerID: consumer.ID, ConnectionProfileID: consumer.ConnectionProfileID, CertificateID: cert.ID,
		Kind: in.Kind, Params: in.Params, Endpoints: in.Endpoints, Created: s.Clock.Now()}
	if kind.EndpointFromTarget {
		conn, err := store.GetConnectionProfile(ctx, s.DB.SQL(), consumer.ConnectionProfileID)
		if err != nil {
			return b, err
		}
		entered := []store.Endpoint{{SNI: deploy.CheckName(in.Names)}}
		b.Endpoints = deploy.SavedAddress(deploy.AddressEndpoint(store.Endpoint{Host: conn.Host, Port: conn.Port, SNI: conn.Host}, entered, cert.Names))
	}
	// A pairing decides where a certificate goes. For a production object, and
	// whenever the target receives the private key, it needs a single-use
	// approval naming the certificate, the consumer and the place (kind and
	// parameters); it is spent in the
	// transaction that stores the pairing.
	scope := approval.Scope{Action: approval.ActionPair, Certificate: cert.ID, CAProfile: cert.CAProfileID, Consumer: consumer.ID, Connection: consumer.ConnectionProfileID,
		ForcePair: adapter.Manifest().Capabilities.ReceivesPrivateKey, PairKind: in.Kind, PairParams: in.Params}
	if err := s.workerPairScope(ctx, &scope); err != nil {
		return b, err
	}
	if in.FirstDelivery == store.FirstDeliveryAutomatic {
		if err := s.withFirstDelivery(ctx, s.DB.SQL(), cert, &scope); err != nil {
			return b, err
		}
		if b.Replaced, err = s.agreedLoss(ctx, actor, in, consumer.ConnectionProfileID, place); err != nil {
			return b, err
		}
	}
	detail := map[string]any{"consumer": consumer.ID, "certificate": cert.ID, "kind": b.Kind, "params": b.Params, "receives_private_key": scope.ForcePair, "first_delivery": b.FirstDelivery}
	if b.Replaced != nil {
		detail["replaced"], detail["replaced_agreed_by"] = b.Replaced.Fingerprint, b.Replaced.Actor
	}
	err = s.created(ctx, actor, "binding", b.ID, detail,
		func(tx *sql.Tx) error {
			// The consumer may have moved during endpoint or target checks.
			// Never spend an approval or pair a place checked on another device.
			current, err := store.GetConsumer(ctx, tx, consumer.ID)
			if err != nil {
				return err
			}
			if current.ConnectionProfileID != consumer.ConnectionProfileID || current.Environment != consumer.Environment || current.OwnerTeamID != consumer.OwnerTeamID {
				return conflictf("the consumer changed. Reload it and review the destination before adding this binding")
			}
			if err := requireUnarchived(ctx, tx, cert.ID); err != nil {
				return err
			}
			// A SCEP profile may have taken it since.
			if err := allowPairing(ctx, tx, cert.ID); err != nil {
				return err
			}
			if err := checkHold(tx); err != nil {
				return err
			}
			if err := checkPairing(tx); err != nil {
				return err
			}
			if in.Window != "" {
				rule, err := ScheduleIn(ctx, tx, current, cert.ID)
				if err != nil {
					return err
				}
				if !rule.allows(in.Window, s.Clock.Now()) {
					return conflictf("the maintenance window of this certificate on the system changed. Review the place again")
				}
			}
			if scope.FirstDelivery != "" {
				// The certificate may have been changed since it was read.
				live, err := store.GetCertificate(ctx, tx, cert.ID)
				if err != nil {
					return err
				}
				scope.FirstDelivery = approval.FirstDeliveryOf(live)
			}
			paid, err := s.Approvals.Admit(ctx, tx, scope, actor, "binding:"+b.ID)
			if err != nil {
				return err
			}
			row := b
			if kind.CertificateStore {
				row.Params = store.CertificateSlot(cert.ID)
			}
			if err := s.addBinding(ctx, tx, actor, row, in.OtherPlaces); err != nil {
				return err
			}
			if in.RequestID != "" {
				if err := s.linkRequest(ctx, tx, actor, in.RequestID, cert.ID, consumer.ID, b.ID, in.RequestVersion); err != nil {
					return err
				}
			}
			if err := s.Approvals.BindingAdded(ctx, tx, actor, b); err != nil {
				return err
			}
			return s.Approvals.PairFirstDelivery(ctx, tx, paid, scope, b.ID)
		})
	return b, err
}

// addBinding stores a binding that was reviewed and admitted.
func (s *Service) addBinding(ctx context.Context, tx *sql.Tx, actor string, b store.Binding, otherPlaces []string) error {
	if err := store.CreateBinding(ctx, tx, b); err != nil {
		return err
	}
	if s.Paired == nil {
		return nil
	}
	return s.Paired(ctx, tx, actor, b, otherPlaces)
}

// bindingAt is the pairing that holds a place of a connection, whichever
// consumer names it, or none. An option does not make it another place. overlap
// names what is shared with a pairing of another place.
func bindingAt(ctx context.Context, q store.Querier, adapter adapters.Adapter, kind adapters.BindingKind, connectionID, certificateID string, place adapters.Binding) (b store.Binding, overlap string, err error) {
	selection := maps.Clone(place.Params)
	if kind.CertificateStore {
		selection = store.CertificateSlot(certificateID)
	}
	var options []string
	for _, opt := range kind.Options {
		options = append(options, opt.Name)
		delete(selection, opt.Name)
	}
	b, err = store.FindBindingByPlace(ctx, q, connectionID, kind.Kind, selection, options...)
	checker, overlaps := adapter.(adapters.BindingOverlap)
	if !errors.Is(err, store.ErrNotFound) {
		return b, "", err
	}
	if !overlaps {
		return store.Binding{}, "", nil
	}
	all, err := store.ListConnectionBindings(ctx, q, connectionID)
	for _, other := range all {
		if key := checker.BindingOverlap(place, adapters.Binding{Kind: other.Kind, Params: other.Params}); key != "" {
			return other, key, nil
		}
	}
	return store.Binding{}, "", err
}

// checkEndpointSyntax is what every endpoint given by an operator has to be, at
// pairing and when it is changed later.
func checkEndpointSyntax(endpoints []store.Endpoint) error {
	for _, e := range endpoints {
		if !validHostName(e.Host) || e.Port < 1 || e.Port > 65535 || (e.SNI != "" && !validHostName(e.SNI)) {
			return invalid("an endpoint needs a host, a port and optionally an SNI name")
		}
	}
	return nil
}

// doSetPaused pauses or resumes scheduling for a certificate or a consumer.
func (s *Service) doSetPaused(ctx context.Context, actor, objectType, id string, paused bool) error {
	table := map[string]string{"certificate": "certificates", "consumer": "consumers"}[objectType]
	if table == "" {
		return invalid("unknown object type")
	}
	return s.DB.Tx(ctx, func(tx *sql.Tx) error {
		deleted := false
		if objectType == "consumer" {
			if _, err := store.GetConsumer(ctx, tx, id); err != nil {
				return err
			}
		} else if c, err := store.GetCertificate(ctx, tx, id); err != nil {
			return err
		} else {
			deleted = c.Deleted
		}
		if err := recheckTeamAuthorization(ctx, tx); err != nil {
			return err
		}
		if deleted {
			return errDeleted()
		}
		if objectType == "certificate" && !paused {
			if err := requireUnarchived(ctx, tx, id); err != nil {
				return err
			}
		}
		v := 0
		if paused {
			v = 1
		}
		if _, err := tx.ExecContext(ctx, `UPDATE `+table+` SET paused=? WHERE id=?`, v, id); err != nil {
			return err
		}
		if err := s.Audit.AppendTx(ctx, tx, audit.Event{Actor: actor, Action: objectType + ".paused_set", ObjectType: objectType, ObjectID: id, Detail: map[string]any{"paused": paused}}); err != nil {
			return err
		}
		if objectType != "certificate" || paused || s.checkRestoreIn(ctx, tx) != nil {
			return nil
		}
		// The credential of its DNS provider can have changed during the pause.
		_, err := s.continueOrders(ctx, tx, id, 0)
		return err
	})
}

// planDetail is what the audit row of a certificate keeps of its DNS plan.
func planDetail(plan []dnsplan.Assignment) []map[string]any {
	out := make([]map[string]any, 0, len(plan))
	for _, a := range plan {
		out = append(out, map[string]any{"domain": a.Domain, "record": a.Record, "profile": a.Profile.ID, "zone": a.Zone})
	}
	return out
}
