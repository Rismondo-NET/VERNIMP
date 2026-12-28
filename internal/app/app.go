// Package app loads the configuration and wires the server. The adapter and DNS
// provider registries are passed in, so only the command names concrete ones.
package app

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/acme"
	"github.com/Rismondo-NET/VERNIMP/internal/adapters"
	"github.com/Rismondo-NET/VERNIMP/internal/adapters/tlsprobe"
	"github.com/Rismondo-NET/VERNIMP/internal/agentrelease"
	"github.com/Rismondo-NET/VERNIMP/internal/approval"
	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/authn"
	"github.com/Rismondo-NET/VERNIMP/internal/authn/entraid"
	"github.com/Rismondo-NET/VERNIMP/internal/authn/ldap"
	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/backup"
	"github.com/Rismondo-NET/VERNIMP/internal/challenge"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/deploy"
	"github.com/Rismondo-NET/VERNIMP/internal/discovery"
	"github.com/Rismondo-NET/VERNIMP/internal/dnscheck"
	"github.com/Rismondo-NET/VERNIMP/internal/dnsprovider"
	"github.com/Rismondo-NET/VERNIMP/internal/engine"
	"github.com/Rismondo-NET/VERNIMP/internal/erasure"
	"github.com/Rismondo-NET/VERNIMP/internal/httpapi"
	"github.com/Rismondo-NET/VERNIMP/internal/instancelock"
	"github.com/Rismondo-NET/VERNIMP/internal/internalca"
	"github.com/Rismondo-NET/VERNIMP/internal/issuingca"
	"github.com/Rismondo-NET/VERNIMP/internal/keystore"
	"github.com/Rismondo-NET/VERNIMP/internal/lifecycle"
	"github.com/Rismondo-NET/VERNIMP/internal/logging"
	"github.com/Rismondo-NET/VERNIMP/internal/monitor"
	"github.com/Rismondo-NET/VERNIMP/internal/netguard"
	"github.com/Rismondo-NET/VERNIMP/internal/notify"
	"github.com/Rismondo-NET/VERNIMP/internal/processwork"
	"github.com/Rismondo-NET/VERNIMP/internal/secretstore"
	"github.com/Rismondo-NET/VERNIMP/internal/serversettings"
	"github.com/Rismondo-NET/VERNIMP/internal/serverstop"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/tenancy"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
	"github.com/Rismondo-NET/VERNIMP/internal/workerchan"
)

var validZone = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$`)

// bootstrapLifetime is how long a first-administrator token is accepted.
const bootstrapLifetime = time.Hour

// Config is the server configuration file (JSON).
type Config struct {
	Listen string `json:"listen"`
	// WorkerListen is an optional private address for the dedicated worker
	// HTTPS listener. It always uses the internal CA, independently of TLSCert.
	WorkerListen string `json:"worker_listen"`
	// HTTPValidationListen and TLSValidationListen are the addresses where this
	// server answers a public or private ACME CA for HTTP-01 (port 80) and
	// TLS-ALPN-01 (port 443), directly or behind a proxy or port forwarding.
	// They serve nothing else. Empty is off.
	HTTPValidationListen string `json:"http_validation_listen,omitempty"`
	TLSValidationListen  string `json:"tls_validation_listen,omitempty"`
	// ESTListen is an optional address where devices enroll and renew through
	// EST. Devices must reach it directly, because a client certificate only
	// counts when the TLS connection ends in this server. Empty is off.
	ESTListen string `json:"est_listen,omitempty"`
	// Refuse code-free requests on installations that require prepared codes.
	DisableWorkerAdoption bool `json:"disable_worker_adoption,omitempty"`
	// Refuse code-free requests from source addresses in no configured
	// environment. Adoption from configured device networks is unaffected.
	DisableUnassignedWorkerAdoption bool `json:"disable_unassigned_worker_adoption,omitempty"`
	// TLSCert and TLSKey, when both are set, are the certificate the console
	// serves. Unset, the console serves a certificate of the internal CA for
	// every entry of AllowedHosts, renewed by the server itself.
	TLSCert  string `json:"tls_cert"`
	TLSKey   string `json:"tls_key"`
	Database string `json:"database"`
	// KEKFile is the file the server reads the key-encryption key from. On the
	// target that is the path of a systemd credential (LoadCredential).
	KEKFile string `json:"kek_file"`
	// KEKSourceFile is where `vernimpd init` creates the key and where the unit's
	// LoadCredential reads it, when KEKFile is a credential path that exists only
	// while the service runs. Unset, init uses KEKFile.
	KEKSourceFile string `json:"kek_source_file"`
	KEKVersion    uint32 `json:"kek_version"`
	// ServiceUser is the account the service runs as. `vernimpd init`, run as
	// root, hands the files it creates to it; the server does not read it.
	ServiceUser        string   `json:"service_user"`
	BootstrapTokenFile string   `json:"bootstrap_token_file"`
	AllowedHosts       []string `json:"allowed_hosts"`
	// LabNetworks, StagingDeviceNetworks and DeviceAllowCIDRs are the address
	// lists (CIDRs, addresses or exact host names) that the hosts of lab,
	// staging and production connection profiles, and every endpoint probed
	// for them, must be in. An empty list allows nothing: there are no
	// defaults, and no list is implied by a label.
	LabNetworks            []string               `json:"lab_networks"`
	StagingDeviceNetworks  []string               `json:"staging_device_networks"`
	DeviceAllowCIDRs       []string               `json:"device_allow_cidrs"`
	StagingDirectories     []string               `json:"staging_directories"`
	PrivateACMEDirectories map[string]string      `json:"private_acme_directories,omitempty"`
	IssuingCAAnchors       authz.IssuingCAAnchors `json:"issuing_ca_trust_anchors"`
	// ScanAllowCIDRs grants read-only discovery separately from device access.
	ScanAllowCIDRs []string `json:"scan_allow_cidrs,omitempty"`
	// DNSResolvers are the resolvers (host:port) that answer the CNAME and NS
	// questions of validation. Unset, the host's resolvers are used
	// (/etc/resolv.conf on Linux); with none of those either, CNAMEs at
	// _acme-challenge names are not followed, the name servers of a zone are
	// found only where DNSZoneServers names them, and the fixed DNS delay of the
	// policy is waited instead of a check.
	DNSResolvers []string `json:"dns_resolvers"`
	// ACMEValidationResolvers are private TCP DNS resolvers for inbound enrollment.
	ACMEValidationResolvers []string `json:"acme_validation_resolvers"`
	// ACMEGrantWarningDays advances the grant expiry alert. Zero uses 14 days.
	ACMEGrantWarningDays int `json:"acme_grant_warning_days"`
	// StagingZones are the DNS zones whose profiles are staging. A DNS profile
	// is staging only if every one of its zones is one of these or inside one,
	// lab if its provider is a lab provider, and production otherwise. Empty: no
	// zone is staging.
	StagingZones []string `json:"staging_zones"`
	// DNSZoneServers pins the authoritative servers (host:port) of a zone.
	DNSZoneServers map[string][]string `json:"dns_zone_servers"`
	StaticDir      string              `json:"static_dir"`
	BrandDir       string              `json:"brand_dir"`
	TickSeconds    int                 `json:"tick_seconds"`
	// AllowPublicListen lets the server listen on an address that is not private
	// or loopback (or on every address). The console is for the local network,
	// so without it such a listen address is refused at start, not only by init.
	AllowPublicListen bool `json:"allow_public_listen"`
	// PublicURL is the installation default for console links and callbacks.
	// A saved console choice applies only while this default still matches.
	PublicURL string `json:"public_url"`
	// UpdateRepository is root configuration on a managed host. Empty disables updates.
	UpdateRepository string                  `json:"update_repository,omitempty"`
	RequestPolicy    lifecycle.RequestPolicy `json:"request_policy,omitempty"`
	// PreparingTenants is written by the installer for a server that is converted
	// to tenants before anyone signs in. The first page then signs nobody in.
	PreparingTenants bool `json:"preparing_tenants,omitempty"`
}

func (c Config) tickInterval() time.Duration {
	interval := time.Duration(c.TickSeconds) * time.Second
	if interval <= 0 {
		return 2 * time.Second
	}
	return interval
}

// LoadConfig reads a configuration file. Relative paths are relative to it.
func LoadConfig(path string) (Config, error) {
	var c Config
	raw, err := os.ReadFile(path)
	if err != nil {
		return c, fmt.Errorf("config: %w", err)
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if err := d.Decode(&c); err != nil {
		return c, fmt.Errorf("config: %w", err)
	}
	dir := filepath.Dir(path)
	for _, p := range []*string{&c.TLSCert, &c.TLSKey, &c.Database, &c.KEKFile, &c.KEKSourceFile, &c.BootstrapTokenFile, &c.StaticDir, &c.BrandDir} {
		if *p != "" && !filepath.IsAbs(*p) {
			*p = filepath.Join(dir, *p)
		}
	}
	if c.Listen == "" || c.Database == "" || c.KEKFile == "" || len(c.AllowedHosts) == 0 {
		return c, errors.New("config: listen, database, kek_file and allowed_hosts are required")
	}
	if (c.TLSCert == "") != (c.TLSKey == "") {
		return c, errors.New("config: tls_cert and tls_key are set together or not at all")
	}
	if c.ACMEGrantWarningDays < 0 || c.ACMEGrantWarningDays > 90 {
		return c, errors.New("config: acme_grant_warning_days must be between 0 and 90")
	}
	if c.TLSCert == "" {
		// The console's own certificate names every allowed host.
		if _, err := consoleHosts(c.AllowedHosts); err != nil {
			return c, fmt.Errorf("config: %w", err)
		}
	}
	return c, nil
}

// Options are the parts that are not configuration.
type Options struct {
	// Split opens an already active platform and existing cells. Never read
	// from configuration. TenantLaunch sets it only for a supervised run.
	Split bool
	// Offline is a start that serves nobody: it opens no listener to try it and
	// does not count as an attempt with unconfirmed settings.
	Offline bool
	// Create lets this start make the database. Only init sets it: a server
	// that finds none must not go on with an empty one.
	Create   bool
	initial  *splitStartRequest // offline supervisor, initial generation only
	live     *liveCheckpoint    // only the supervised service, never an offline writer
	Clock    clock.Clock
	Adapters *adapters.Registry
	// PersistentAdapters construct adapters that need the opened store.
	PersistentAdapters []func(*store.DB) adapters.Adapter
	DNS                *dnsprovider.Registry
	Log                *slog.Logger
	Version            string
	ManagedUpdates     bool
	WorkerAdapter      string        // adapter name supplied by the command, not configuration
	WorkerHold         time.Duration // see workerchan.Channel.Hold
	SCEPWait           time.Duration // see scep.Options.AnswerWait
	WorkerDNS          func(*workerchan.Channel, *engine.Engine) dnsprovider.Definition
	// LoopbackForTests lets objects of any environment reach loopback addresses,
	// so that a test can drive production objects against doubles. It is not
	// configuration and exists only for tests: the repository rules fail the
	// build of any other use.
	LoopbackForTests bool
	// IntuneNamesForTests lets new SCEP profiles leave names to Intune. No release
	// offers that until it was shown against the real service, see
	// internal/scep/managed.go. Like LoopbackForTests it exists only for tests.
	IntuneNamesForTests bool
	FixedTestNetwork    *deploy.FixedTestNetwork // optional test origins; never loaded from config
	// HostResolvers returns the resolvers (host:port) of the host, which are used
	// for CNAME and name server questions when dns_resolvers is unset. Nil means
	// the system's own (/etc/resolv.conf on Linux); tests pass a function
	// returning none so that they never depend on the machine they run on.
	HostResolvers func() []string
	// Validation carries the ports and the resolver that a test uses for
	// HTTP-01 and TLS-ALPN-01. Nil is ports 80 and 443 and the system resolver.
	Validation *challenge.Index
}

// App is a wired server.
type App struct {
	// Config is what this process uses: the configuration file with the values
	// saved in the console. fileConfig is the file alone.
	Config        Config
	fileConfig    Config
	Platform      *tenancy.Platform
	*tenancy.Cell // the one cell wired for the daemon and offline commands
	registry      *tenancy.Registry
	budget        processwork.Budget
	// splitCells is non-nil only on the platform owner. Child runtimes do
	// not have a registry or any references to their siblings.
	splitBase     string // original configured database, before the root takes platform.db
	splitCells    []*App // guarded by tenants once the service runs, see cells
	tenants       tenantRuntime
	shared        *sharedConsole       // set for the default tenant of a tenant installation
	recovery      *tenantRecoveryPoint // protected by stateChange
	networkChange sync.Mutex           // on the platform owner: one assignment of networks at a time
	stateChange   tenantLock           // per child, the lifecycle lock of its tenant; never taken by ordinary admissions
	admission     tenantAdmission
	endWork       atomic.Pointer[context.CancelFunc] // cancels the background work of this tenant
	retired       atomic.Bool                        // this runtime never serves again; the tenant opens as a new one
	dbUse         sync.RWMutex                       // held while something without admission reads the tenant's database
	dbClosed      bool
	sharedBudget  *processwork.Budget
	validation    *challenge.Index // one for the process, shared with the children
	Issuer        *acme.Issuer
	Deployer      *deploy.Deployer
	Approvals     *approval.Service
	Auth          *authn.Service // same service as Platform.Auth for existing callers
	Log           *slog.Logger
	// A committed change requests a drain. The handler that requested it
	// must be able to finish writing its response before we return.
	consoleAddressReload <-chan struct{}
	reloads              chan<- struct{}
	restarting           atomic.Bool
	work                 workGate // the schedule of this cell
	settings             *serversettings.Service
	settingsPlan         serversettings.Plan
	settingsResets       []serversettings.Order // read at the start, recorded after the audit check
	triesSettings        bool                   // this start uses unconfirmed values
	closedListeners      map[string]string      // listeners whose address could not be opened, with the reason
	listenerTries        listenerTries          // the restarts they caused
	settingsSaved        serversettings.Values  // what this start found in the database, see ConsoleRecord
	settingsOptions      Options                // of this start, to make the choice of the next one
	previousEnvs         *authz.Environments
	// Only the actual console socket may authorize its own TLS self-check.
	consoleListener atomic.Pointer[net.TCPAddr]
	// CA is the installation's internal CA once it exists (nil before init).
	CA      *internalca.CA
	console atomic.Pointer[tls.Certificate]
	// configured is the pair of tls_cert and tls_key when they are set.
	configured atomic.Pointer[tls.Certificate]
	// managed are the certificates VERNIMP issued and selected for the console
	// (a consumer of type vernimp_console), with their keys in memory.
	managed     atomic.Pointer[managedSet]
	managedMu   sync.Mutex
	lock        *instancelock.Lock
	initialPair *splitStartPair
	restored    *restoredSet // on a tenant: the hold it may be served with
	backingUp   sync.Mutex   // on the platform owner: one backup of the installation at a time
	nextBackup  time.Time    // of the installation pass only
	anchored    atomic.Int64 // sequence number of the head last stored outside the database
	anchorMu    sync.Mutex
	// pendingHold is guarded by anchorMu. Only a split child can have one.
	pendingHold *tenantHold
	// chainAlert stops anchor writes and chain walks. On a split child the
	// stop lasts for its lifetime, independent of persistence and release.
	chainAlert atomic.Bool
	following  followAlert
	updateGate *updateGate
	diskFree   func(directory string) (int64, error) // nil asks the operating system
}

// Keep the first occurrence in each installed list. Resolver order matters,
// and the same address may be trusted separately for different purposes.
func distinctResolvers(installed []string) []string {
	seen := make(map[string]bool, len(installed))
	servers := make([]string, 0, len(installed))
	for _, address := range installed {
		if !seen[address] {
			seen[address] = true
			servers = append(servers, address)
		}
	}
	return servers
}

// New opens the database and wires the components. Close releases them.
func New(ctx context.Context, cfg Config, opt Options) (*App, error) {
	a := &App{Config: cfg, Log: opt.Log}
	err := a.start(ctx, opt)
	if err != nil && a.triesSettings && ctx.Err() == nil && !opt.Split {
		// The start is recorded, so this one goes back to the values before it.
		opt.Log.Error("the server could not start with the changed console address", "error", err.Error())
		a = &App{Config: cfg, Log: opt.Log}
		err = a.start(ctx, opt)
	}
	if err != nil {
		return nil, err
	}
	return a, nil
}

// start owns all acquired resources until construction succeeds. It opens no
// listeners or long-lived services. Failure cleanup must not flush or advance
// an audit anchor: the database or its chain may not have passed preflight.
func (a *App) start(ctx context.Context, opt Options) error {
	a.fileConfig = a.Config
	cfg, d, err := derive(a.Config, opt)
	if err != nil {
		return err
	}
	a.Config = cfg
	if a.validation, err = validationIndex(cfg, opt); err != nil {
		return err
	}
	started := false
	defer func() {
		if !started {
			_ = a.release()
		}
	}()
	if opt.Split {
		if err := a.startSplit(ctx, opt, d); err != nil {
			return errors.New("split platform unavailable")
		}
		started = true
		return nil
	}
	if err := a.buildPlatform(ctx, opt); err != nil {
		return err
	}
	if d, err = a.applySettings(ctx, opt, d); err != nil {
		return err
	}
	cfg = a.Config
	p := a.Platform
	p.InternalCA.Hosts = cfg.AllowedHosts
	publicURL, err := a.consoleURL(ctx, d.defaultURL)
	if err != nil {
		return fmt.Errorf("read console address: %w", err)
	}
	a.Cell = &tenancy.Cell{ID: tenancy.Combined, DB: p.DB, Keys: p.Keys, Audit: p.Audit}
	p.Auth = authn.NewForCell(p.DB, a.Cell.DB, opt.Clock, p.Audit)
	a.Auth = p.Auth
	if err := a.wireCell(ctx, opt, d.envs, d.scan, d.defaultURL, publicURL); err != nil {
		return err
	}
	a.Service.DevicesBefore = a.previousEnvs
	a.wireSettings(opt, publicURL)
	if err := a.reconcileStart(ctx); err != nil {
		return err
	}
	if err := a.settleSettings(ctx, opt); err != nil {
		return err
	}
	a.registry, err = tenancy.NewRegistry(p, a.Cell)
	if err != nil {
		return err
	}
	started = true
	return nil
}

// ErrNoDatabase is why a server without its database does not start.
var ErrNoDatabase = errors.New("no database")

type noDatabase struct{ message string }

func (e noDatabase) Error() string { return e.message }
func (noDatabase) Unwrap() error   { return ErrNoDatabase }

// databaseThere refuses a start without a database and changes nothing. A
// restore that stopped halfway has its own words.
func databaseThere(database string) error {
	if st, err := os.Lstat(database); err == nil {
		if !st.Mode().IsRegular() || st.Size() == 0 {
			return noDatabase{fmt.Sprintf(`%s is a link, a folder or an empty file, not a database, and it was not changed. Put the database itself there.
To bring a server back from its backup: sudo %s`, database, backup.RestoreCommand)}
		}
		return nil
	} else if !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	if err := backup.AfterInterruptedRestore(database); errors.Is(err, backup.ErrUnfinished) {
		return err
	}
	return noDatabase{fmt.Sprintf(`there is no database at %s, and none was made. If it should be there, check that its disk is mounted.
To bring a lost server back from its backup: sudo %s
To begin with an empty installation: vernimpd init -config FILE`, database, backup.RestoreCommand)}
}

// openCombined opens the database for the server. Only init may create it, also
// when it has gone since databaseThere looked.
func openCombined(ctx context.Context, database string, create bool) (*store.DB, error) {
	if create {
		return store.Open(ctx, database)
	}
	db, err := store.OpenUpgrading(ctx, database)
	if err != nil {
		if gone := databaseThere(database); gone != nil {
			return nil, gone
		}
	}
	return db, err
}

func (a *App) buildPlatform(ctx context.Context, opt Options) error {
	cfg := a.Config
	if !opt.Create {
		// Before the lock, the audit anchor or anything else is written there.
		if err := databaseThere(cfg.Database); err != nil {
			return err
		}
	}
	v, err := vault.Load(cfg.KEKFile, cfg.KEKVersion)
	if err != nil {
		return err
	}
	// A rejected migration or failed lock can return before the platform
	// exists. Do not leave the installation key to the garbage collector.
	defer func() {
		if a.Platform == nil || a.Platform.Vault != v {
			v.Zero()
		}
	}()
	keys := &keystore.Keystore{Vault: v, Clock: opt.Clock}
	if os.Geteuid() == 0 { // init or audit accept-head; the service runs as its own user
		if err := checkDatabaseNames(cfg.Database); err != nil {
			return err
		}
	}
	// Refuse a bad key without changing the DB, anchor, or instance lock.
	if err := proveExistingKey(ctx, cfg.Database, keys); err != nil {
		return err
	}
	// One server per database: take the lock before opening it for writes.
	a.lock, err = instancelock.Acquire(cfg.Database + ".lock")
	if err != nil {
		return err
	}
	// No restore runs under the lock. What one left must not stop the start.
	if err := backup.AfterInterruptedRestore(cfg.Database); errors.Is(err, backup.ErrUnfinished) {
		return err
	} else if err != nil {
		opt.Log.Warn("files of an interrupted restore could not be removed", "error", err.Error())
	}
	// Repeat under the lock in case another process changed the database
	// between the no-write preflight and acquisition.
	if err := proveExistingKey(ctx, cfg.Database, keys); err != nil {
		return err
	}
	db, err := openCombined(ctx, cfg.Database, opt.Create)
	if err != nil {
		return err
	}
	p := &tenancy.Platform{DB: db, Vault: v, Keys: keys, Audit: audit.New(db, opt.Clock)}
	a.Platform = p
	if role, err := store.GetDatabaseRole(ctx, db.SQL()); err != nil || role.Role != "combined" {
		return tenancy.ErrUnavailable
	}
	if err := keys.CheckKEK(ctx, db); err != nil {
		return err
	}
	p.InternalCA = &internalca.Authority{DB: p.DB, Keys: p.Keys, Clock: opt.Clock, Audit: p.Audit, Hosts: cfg.AllowedHosts}
	return nil
}

func (a *App) wireCell(ctx context.Context, opt Options, envs authz.Environments, scanAllowlist netguard.AddressList, defaultURL, publicURL string) error {
	cfg, platform, cell := a.Config, a.Platform, a.Cell
	db, keys, aud := cell.DB, cell.Keys, cell.Audit
	clk, log := opt.Clock, logging.ForTenant(opt.Log, string(cell.ID))
	a.Log = log
	if len(opt.PersistentAdapters) != 0 {
		list := make([]adapters.Adapter, 0, len(opt.PersistentAdapters))
		for _, factory := range opt.PersistentAdapters {
			list = append(list, factory(db))
		}
		opt.Adapters = opt.Adapters.With(list...)
	}
	guard := &netguard.Guard{LoopbackForTests: opt.LoopbackForTests}
	if opt.Split && !cell.Default {
		// Its administrators see such errors. The DNS servers belong to the
		// installation, so only the log of the server names them.
		guard.LookupFailed = func(host string, err error) {
			if !errors.Is(err, context.Canceled) {
				log.Warn("a name lookup of the tenant failed", "host", host, "error", err.Error())
			}
		}
	}
	envs.LiveDevices = &authz.DeviceNetworks{}
	budget := &a.budget
	if opt.Split {
		budget = a.sharedBudget
		opt.Adapters = opt.Adapters.ForTenant(cell.Default)
		opt.DNS = opt.DNS.ForTenant(cell.Default)
	}
	eng := engine.NewWithBudget(db, clk, aud, log, budget)
	cell.Engine = eng // cleanup owns the budget share even on a later failure
	eng.CanRun = func(ctx context.Context) (bool, error) {
		if opt.Split && (!cell.Available() || !a.settled(ctx)) {
			return false, nil
		}
		paused, err := backup.Quarantined(ctx, db.SQL())
		return !paused, err
	}
	approvals := &approval.Service{DB: db, Clock: clk, Audit: aud, Environments: envs, CurrentIssueJob: lifecycle.CurrentIssueJobIn}
	hostResolvers := opt.HostResolvers
	if hostResolvers == nil {
		hostResolvers = dnscheck.SystemResolvers
	}
	resolver := &dnscheck.Resolver{Guard: guard, Recursive: cfg.DNSResolvers, HostResolvers: hostResolvers, ZoneServers: cfg.DNSZoneServers}
	resolver.PublicOnly = opt.Split && !cell.Default
	opt.DNS = opt.DNS.With(a.validationProviders()...).WithChallengeJournal(db.SQL())
	issuer := &acme.Issuer{DB: db, Clock: clk, Keys: keys, Guard: guard, DNS: opt.DNS, Audit: aud, Log: log, Environments: envs, Approvals: approvals, Resolver: resolver}
	deployer := &deploy.Deployer{DB: db, Clock: clk, Keys: keys, Guard: guard, Adapters: opt.Adapters,
		Prober: &tlsprobe.Prober{Now: clk.Now, Timeout: 10 * time.Second}, Audit: aud, Log: log, Pauses: eng, Environments: envs, Jobs: eng, Approvals: approvals,
		PublicDNS: cfg.DNSResolvers, DeliveryWindow: func(c store.Consumer, own string, at time.Time) (time.Time, bool, bool) {
			return lifecycle.OutsideDeliveryWindow(lifecycle.ScheduleOf(c, own), at)
		}}
	deployer.FixedTests = opt.FixedTestNetwork
	eng.Register(deploy.Kind, deployer)
	eng.Register(deploy.KindRetire, deploy.Retirement{D: deployer})
	eng.Register(deploy.KindRollback, deployer.RollbackHandler())
	eng.Register(deploy.KindAtomicRecovery, deployer.AtomicRecoveryHandler(eng))
	// The first setup of a binding: its own kind, admitted only by its own
	// single-use approval. Without the worker channel every first setup is
	// refused (approval.ErrPreflightEvidenceUnavailable).
	eng.Register(deploy.KindInitialize, deployer.InitializationHandler())
	svc := &lifecycle.Service{DB: db, Clock: clk, Keys: keys, Engine: eng, Issuer: issuer, Deployer: deployer, Adapters: opt.Adapters,
		DNS: opt.DNS, Guard: guard, Audit: aud, Log: log, Environments: envs, Approvals: approvals, Resolver: resolver}
	svc.Initializations = deployer.Initializations()
	// A secret store is reached like the devices of the tenant.
	svc.SecretStores = &secretstore.Reader{Keystore: keys, Guard: guard, Clock: clk,
		Policies: func() []netguard.Policy {
			e := svc.Environments
			return []netguard.Policy{e.DevicePolicy(store.EnvProduction, false), e.DevicePolicy(store.EnvStaging, false), e.DevicePolicy(store.EnvLab, false)}
		}}
	keys.ReadStore = svc.SecretStores.Read
	if err := svc.ConfigureIssuance(ctx, cfg.ACMEValidationResolvers, cfg.ACMEGrantWarningDays); err != nil {
		return fmt.Errorf("read issuance settings: %w", err)
	}
	svc.Discovery = &discovery.Service{Adapters: opt.Adapters, DB: db, Clock: clk, Audit: aud, Engine: eng, Guard: guard, Keys: keys, Allowlist: scanAllowlist}
	eng.RegisterObserver(discovery.ScanKind, svc.Discovery)
	eng.RegisterObserver(discovery.SSHKind, discovery.SSHJobs{Service: svc.Discovery})
	eng.RegisterObserver(discovery.CTKind, svc.Discovery.CTHandler())
	svc.PortalGrants, svc.RequestPolicy = approvals, cfg.RequestPolicy
	svc.Monitor = &monitor.Service{DB: db, Clock: clk, Audit: aud, Engine: eng, Discovery: svc.Discovery, Keys: keys, Approvals: approvals, Environments: envs}
	eng.RegisterObserver(monitor.Kind, svc.Monitor)
	svc.RegisterADCSListReader()
	svc.IssuingCA = &issuingca.Authority{DB: db, Clock: clk, Keys: keys, Audit: aud, Approvals: approvals,
		PublicationOrigin: pkiOrigin(cfg, publicURL), Environments: envs}
	approvals.PolicyAllows = svc.IssuingCA.ApprovalAllows

	notifications, err := notify.New(db, clk, aud, keys, guard, publicURL)
	if err != nil {
		return err
	}
	if opt.Split {
		svc.Discovery.TenantNetworks = envs.TenantNetworks
		notifications.LimitToTenant(envs.TenantNetworks)
		deployer.ClaimDevice = deviceClaim(platform, string(cell.ID))
	}
	notifications.Adapters = opt.Adapters
	svc.Notifications = notifications
	svc.ReportFiles = httpapi.CustomerReportFiles
	notifications.Reports = lifecycle.CustomerReportMail{Service: svc}
	aud.Observe(notifications.Observe)
	// Reconcile before serving or running jobs, with the observer in place
	// for both the opening of an alert and its resolution after repair.
	if degraded, err := erasure.Start(ctx, db, keys, aud); err != nil {
		return fmt.Errorf("certificate key erasure recovery: %w", err)
	} else if degraded && opt.Split {
		return tenancy.ErrUnavailable
	} else if degraded && log != nil {
		log.Warn("the record of deleted certificate keys failed its check; permanent deletion and backups are refused until an intact copy is back", "condition", erasure.ConditionInvalid, "path", db.Path()+erasure.Suffix)
	}
	cell.Engine, cell.Service = eng, svc
	a.Issuer, a.Deployer, a.Approvals = issuer, deployer, approvals
	requestDigest := func(data []byte) (string, error) {
		sum, err := keys.Vault.MAC("idempotent request", data)
		return hex.EncodeToString(sum), err
	}
	a.API = &httpapi.Server{Auth: platform.Auth, Service: svc, Audit: aud, Log: log, AllowedHosts: cfg.AllowedHosts, Version: opt.Version, PreparingTenants: cfg.PreparingTenants, RequestDigest: requestDigest,
		Static: dirFS(cfg.StaticDir), Brand: dirFS(cfg.BrandDir), Clock: clk, PublicURL: publicURL, ConsoleNames: a.ConsoleNames, CAFiles: a.plainPKI}
	notifications.Overview = a.API
	a.API.RecoverAdmin = a.recoverer(keys.Vault, clk, platform.Auth).recover
	svc.ConsoleDefaultURL, svc.ConsolePublicURL, svc.AgentConsoleOptions = defaultURL, publicURL, a.agentConsoleOptions
	svc.ESTOrigin, svc.IntuneNames, svc.SCEPWait = estOrigin(cfg, publicURL), opt.IntuneNamesForTests, opt.SCEPWait
	svc.HostSettings = &lifecycle.HostSettings{
		ConsoleListen: cfg.Listen, AgentListen: cfg.WorkerListen, AllowedHosts: append([]string{}, cfg.AllowedHosts...),
		PublicAllowed: cfg.AllowPublicListen, FileTLS: cfg.TLSCert != "", TickSeconds: int(cfg.tickInterval() / time.Second),
	}
	// Keep the read-only projection stable without reordering installer data.
	slices.Sort(svc.HostSettings.AllowedHosts)
	if opt.Split {
		// No combined backup, installation changes, worker listener or inbound
		// enrollment before their own split protocols exist.
		a.API.CellID = string(cell.ID)
		a.API.ConsoleNames, svc.AgentConsoleOptions = nil, nil
		a.API.WorkerAdoptionDisabled = true
		a.wireMonitoring(guard, opt.Version)
		svc.Heartbeat.TenantNetworks = envs.TenantNetworks
		eng.Register(acme.Kind, svc.IssuanceHandler())
		return nil
	}
	if opt.ManagedUpdates {
		a.API.TenantConversion = a.consoleConversion(cfg, opt.Version)
	}
	svc.ConsoleBackup = lifecycle.NewConsoleBackup(cfg.Database, cfg.KEKFile, cfg.KEKVersion, opt.Version, a.chainAlert.Load)
	a.acceptReloads()
	a.wireMonitoring(guard, opt.Version)
	deployer.Local = consoleHost{a: a, cell: a}
	provider := &entraid.Client{Guard: guard, Clock: clk}
	a.API.SignIn = &authn.Federation{Service: platform.Auth, Keys: platform.Keys, Provider: provider, LDAP: ldap.Client{Guard: *guard, Clock: clk}, RedirectURI: signInRedirect(publicURL, cfg)}
	if err := a.wireUpdates(opt, guard); err != nil {
		return err
	}
	a.API.WorkerAdoptionDisabled = cfg.DisableWorkerAdoption || cfg.WorkerListen == ""
	a.API.WorkerUnassignedAdoptionDisabled = a.API.WorkerAdoptionDisabled || cfg.DisableUnassignedWorkerAdoption
	if cfg.WorkerListen != "" {
		_, a.API.WorkerPort, _ = net.SplitHostPort(cfg.WorkerListen)
		a.API.WorkerNames = a.workerNames
		if err := CheckListenAddress(cfg.WorkerListen, false); err != nil {
			return err
		}
		if ad, err := opt.Adapters.Get(opt.WorkerAdapter); err != nil || !ad.Manifest().Capabilities.AsyncExternalActor {
			return errors.New("worker listener requires a registered asynchronous adapter")
		}
		workers := &workerchan.Channel{DB: db, Clock: clk, Started: clk.Now(), Hold: opt.WorkerHold, Keys: keys, Audit: aud, CA: platform.InternalCA, Approvals: approvals, AgentReleases: agentrelease.Running(),
			DisableAdoption: cfg.DisableWorkerAdoption, DisableUnassignedAdoption: cfg.DisableUnassignedWorkerAdoption,
			CheckAddress: func(environment, address string) error {
				addr, err := netip.ParseAddr(address)
				if err != nil {
					return err
				}
				return envs.DevicePolicy(environment, environment == store.EnvLab).Check(address, addr)
			}}
		// A host adopted with a reviewed address is held to the console's
		// rule for it on every request, not to the environment's alone.
		workers.CheckSource = svc.WorkerSourceAllowed
		svc.Workers, svc.WorkerAdapter, deployer.Workers = workers, opt.WorkerAdapter, workers
		workers.AgentWindow = deployer.AgentWindow
		eng.Register(workerchan.InspectionKind, workers.InspectionHandler())
		eng.Register(workerchan.TrustRootKind, workers.TrustRootHandler())
		// Explicit preflights of a binding, and the evidence an approval of
		// its first setup names.
		eng.Register(workerchan.PreflightJobKind, workers.PreflightHandler())
		approvals.Preflights = workers
		if opt.WorkerDNS != nil {
			defs := append(opt.DNS.Definitions(), opt.WorkerDNS(workers, eng))
			issuer.DNS = dnsprovider.NewRegistry(defs...)
			svc.DNS = issuer.DNS
			workers.CheckDNSPolicy = func(p store.DNSProfile) error {
				d, err := svc.DNS.Lookup(p.Provider)
				if err != nil {
					return err
				}
				return envs.CheckDNS(p.Environment, d.LabOnly, p.Zones)
			}
		}
	}
	eng.Register(acme.Kind, svc.IssuanceHandler())
	return nil
}

// Keep the original order: load the CA, check the anchor before repairs,
// save the head, install the first-row hook and only then bootstrap.
func (a *App) reconcileStart(ctx context.Context) error {
	if ca, err := a.Platform.InternalCA.Load(ctx); err == nil {
		a.useInternalCA(ca)
	} else if !errors.Is(err, internalca.ErrNotFound) {
		return err
	}
	if err := a.checkAnchor(ctx); err != nil {
		return fmt.Errorf("audit anchor: %w", err)
	}
	if err := a.reconcileCell(ctx); err != nil {
		return err
	}
	return a.finishCombined(ctx)
}

func (a *App) reconcileCell(ctx context.Context) error {
	if err := a.Service.LoadDeviceAddresses(ctx); err != nil {
		return fmt.Errorf("device addresses: %w", err)
	}
	if err := a.Deployer.BackfillSupersessions(ctx); err != nil {
		return fmt.Errorf("delivery supersession: %w", err)
	}
	if err := a.Service.ReconcileBindingAlerts(ctx); err != nil {
		return fmt.Errorf("binding alerts: %w", err)
	}
	return nil
}

func (a *App) finishCombined(ctx context.Context) error {
	// The head is stored now, not only after ten minutes or at a clean
	// shutdown, and again as soon as the first audit row exists: a crash soon
	// after the first administrator was made would otherwise be read, at the next
	// start, as the removal of the anchor. A chain that does not verify is not
	// stored as a head.
	if err := a.writeAnchor(ctx); err != nil && !errors.Is(err, audit.ErrChainBroken) {
		return fmt.Errorf("audit anchor: %w", err)
	}
	a.Platform.DB.AfterCommit(a.anchorFirstRow)
	if err := a.installBootstrap(ctx); err != nil {
		return err
	}
	return nil
}

// proveExistingKey deliberately avoids WAL mode changes and migrations. An
// absent or empty database has no previous key to prove.
func proveExistingKey(ctx context.Context, path string, keys *keystore.Keystore) error {
	st, err := os.Stat(path)
	if errors.Is(err, fs.ErrNotExist) || (err == nil && st.Size() == 0) {
		return nil
	}
	if err != nil {
		return err
	}
	db, err := store.OpenReadOnly(ctx, path)
	if err != nil {
		return err
	}
	// Pre-role installations still need their ordinary migrations. Once a role
	// exists, reject split stores before opening them for a combined upgrade.
	var hasRole bool
	if err := db.SQL().QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name='database_role')`).Scan(&hasRole); err != nil {
		return errors.Join(err, db.Close())
	}
	if hasRole {
		if role, err := store.GetDatabaseRole(ctx, db.SQL()); err != nil || role.Role != "combined" {
			return errors.Join(tenancy.ErrUnavailable, db.Close())
		}
	}
	if err := requireNoSplitAttempt(ctx, db, true); err != nil {
		return errors.Join(err, db.Close())
	}
	_, err = keys.ProveKEK(ctx, db.SQL())
	return errors.Join(err, db.Close())
}

// useInternalCA makes ca the installation's CA for the console and the API.
func (a *App) useInternalCA(ca *internalca.CA) {
	a.CA = ca
	a.API.InternalCA = ca
}

func dirFS(dir string) fs.FS {
	if dir == "" {
		return nil
	}
	return os.DirFS(dir)
}

// installBootstrap reads the first-administrator token from its file. The token
// is never logged; once an administrator exists the file is ignored.
func (a *App) installBootstrap(ctx context.Context) error {
	if a.Config.BootstrapTokenFile == "" {
		return nil
	}
	admins, err := store.CountAdmins(ctx, a.Platform.DB.SQL())
	if err != nil || admins > 0 {
		return err
	}
	raw, err := os.ReadFile(a.Config.BootstrapTokenFile)
	if errors.Is(err, fs.ErrNotExist) {
		a.Log.Warn("no administrator exists and the bootstrap token file is missing")
		return nil
	}
	if err != nil {
		return fmt.Errorf("bootstrap token file: %w", err)
	}
	return a.Platform.Auth.InstallBootstrap(ctx, vault.NewSecret(bytes.TrimSpace(raw)), bootstrapLifetime)
}

// Close releases the database.
func (a *App) Close() error {
	var childErr error
	if a.cells() == nil {
		a.Engine.Stop()
	} else {
		for _, child := range a.splitCells {
			childErr = errors.Join(childErr, child.releaseChild(true))
		}
		a.splitCells = a.splitCells[:0]
	}
	// The refusals counted but not yet written are written now.
	flushErr := a.Audit.Flush(context.Background(), true)
	anchorErr := a.writeAnchor(context.Background())
	err := errors.Join(childErr, flushErr, anchorErr, a.release())
	if a.cells() != nil && err != nil {
		return tenancy.ErrUnavailable
	}
	return err
}

// The cell borrows the platform database. Close it exactly once, before
// releasing the instance lock, including on a partially constructed App.
func (a *App) release() error {
	var err error
	for _, child := range a.splitCells {
		err = errors.Join(err, child.releaseChild(false))
	}
	if a.Platform != nil {
		err = errors.Join(err, a.Platform.DB.Close())
		if a.cells() != nil {
			a.Platform.Vault.Zero()
		}
	}
	return errors.Join(err, a.lock.Release(), a.initialPair.release())
}

// Run serves a single instance until shutdown or a console address change.
func (a *App) Run(ctx context.Context, l net.Listener) error {
	_, err := a.RunUntilReload(ctx, l)
	return err
}

// One gate per run, shared by all listeners. A disconnected
// HTTP/2 peer can leave a handler running after Server.Shutdown returns.
// Platform requests and pre-routing callbacks need no tenant admission.
type runtimeRequests struct {
	tenantAdmission
}

// Seal even if busy. A late callback must never enter a former runtime,
// and an unsuccessful drain is terminal for the process.
func (g *runtimeRequests) seal() bool {
	if g == nil {
		return true
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	idle := !g.closed && g.active == 0
	g.closed = true
	return idle
}

// sealWhenIdle gives the last requests a moment to end. Server.Shutdown does not
// wait for a plain HTTP request, because its connection never got past the first
// byte for the server. A reload can take the time that a device waits for its
// answer; the end of the process cannot.
func (g *runtimeRequests) sealWhenIdle(process context.Context, reload bool) bool {
	if g == nil {
		return true
	}
	wait := func(ctx context.Context, limit time.Duration) {
		ctx, done := clock.WithTimeout(ctx, limit)
		defer done()
		for g.count() != 0 && clock.Real().Sleep(ctx, 20*time.Millisecond) == nil {
		}
	}
	if reload {
		wait(process, 15*time.Second)
	}
	wait(context.WithoutCancel(process), 2*time.Second)
	return g.seal()
}

func (g *runtimeRequests) protect(srv *http.Server) {
	if g == nil {
		return
	}
	next := srv.Handler
	srv.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !g.enter() {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		defer g.leave()
		next.ServeHTTP(w, r)
	})
	cert := srv.TLSConfig.GetCertificate
	srv.TLSConfig.GetCertificate = func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
		if !g.enter() {
			return nil, tenancy.ErrUnavailable
		}
		defer g.leave()
		return cert(hello)
	}
}

// RunUntilReload tells the daemon when a committed console address change
// requires reopening the application with the same installation settings.
func (a *App) RunUntilReload(ctx context.Context, l net.Listener) (bool, error) {
	tlsConfig := &tls.Config{MinVersion: tls.VersionTLS12, Time: a.Service.Clock.Now}
	var nextConsole time.Duration
	var err error
	// The managed certificates first: until they are loaded, a name they cover
	// looks uncovered, and console_names would open and close again, with its
	// notifications, at every start.
	if err := a.reloadManaged(ctx, a.consoleCell()); err != nil {
		a.Log.Error("the certificates selected for the console could not be read", "error", err.Error())
	}
	if a.Config.TLSCert != "" {
		cert, err := tls.LoadX509KeyPair(a.Config.TLSCert, a.Config.TLSKey)
		if err != nil {
			return false, fmt.Errorf("server certificate: %w", err)
		}
		a.configured.Store(&cert)
	} else {
		// The server's own certificate, from the internal CA. A renewal that
		// fails while the current certificate still serves is an alert, not a
		// reason to stop; with nothing to serve there is no server.
		var refreshErr error
		if nextConsole, refreshErr = a.refreshConsoleCertificate(ctx); a.console.Load() == nil {
			return false, fmt.Errorf("server certificate: %w", refreshErr)
		}
	}
	// By the name in the handshake: a managed certificate that covers it,
	// otherwise the fallback, which serves the address and every other name.
	tlsConfig.GetCertificate = a.consoleCertificateFor
	a.checkConsoleNames(ctx)
	if names := uncoveredNames(a.ConsoleNames(ctx)); len(names) > 0 {
		a.Log.Warn("the console has no certificate for these names", "names", strings.Join(names, ", "))
	}
	api := a.API
	if a.cells() == nil {
		cell, err := a.registry.Resolve(tenancy.Combined)
		if err != nil {
			return false, err
		}
		api = cell.API
	} else if api.SessionCell == nil {
		return false, tenancy.ErrUnavailable
	}
	handler := api.Handler()
	if a.updateGate != nil {
		handler = a.updateGate.handler(handler, true)
	}
	srv := &http.Server{
		Handler:           a.logPanics("console", handler),
		TLSConfig:         tlsConfig,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      60 * time.Second,
		IdleTimeout:       2 * time.Minute,
		MaxHeaderBytes:    64 << 10,
		ErrorLog:          slog.NewLogLogger(a.Log.Handler(), slog.LevelDebug),
	}
	if a.Config.WorkerListen != "" && a.Config.TLSCert != "" {
		// The separately configured console certificate remains usable. The
		// refresh path raises an alert; startWorker stays off without a leaf.
		nextConsole, _ = a.refreshConsoleCertificate(ctx)
	}
	requests := &runtimeRequests{}
	requests.protect(srv)
	stopping := announceStop(srv)
	worker, workerDone, err := a.startWorker(requests)
	if err != nil {
		return false, fmt.Errorf("worker listener: %w", err)
	}
	interval := a.Config.tickInterval()
	process := ctx
	ctx, cancel := context.WithCancel(process)
	if tcp, ok := l.(*net.TCPListener); ok {
		a.consoleListener.Store(tcp.Addr().(*net.TCPAddr))
	}
	var wg sync.WaitGroup
	scheduler := processwork.NewScheduler(a.Service.Clock)
	stopCell := a.registerAll(ctx, scheduler, interval)
	wg.Go(func() { scheduler.Run(ctx) })
	wg.Go(func() { a.keep(ctx, "disk", a.watchDisk) })
	wg.Go(func() { a.keep(ctx, "validation", a.serveValidation) })
	wg.Go(func() { a.keep(ctx, "est", func(ctx context.Context) { a.serveEST(ctx, requests) }) })
	if a.updateGate != nil {
		wg.Add(1)
		go func() { defer wg.Done(); a.keep(ctx, "updates", a.checkUpdates) }()
	}
	if a.API.SignIn != nil {
		wg.Go(func() { a.keep(ctx, "sign-in certificate", a.watchSignInCertificate) })
	}
	if a.Config.TLSCert == "" || a.Config.WorkerListen != "" {
		due := a.Service.Clock.Now().Add(nextConsole)
		wg.Add(1)
		go func() {
			defer wg.Done()
			a.keep(ctx, "console certificate", func(ctx context.Context) { a.keepConsoleCertificate(ctx, due) })
		}()
	}
	// A restart waits until every job has finished its step.
	idle := make(chan struct{})
	wg.Go(func() {
		select {
		case <-ctx.Done():
		case <-a.consoleAddressReload:
			a.restarting.Store(true)
			a.finishSteps()
			close(idle)
		}
	})
	served := make(chan error, 1)
	// The same port answers plain HTTP with a redirect to HTTPS.
	redirecting := a.redirectListener(l, requests, stopping)
	go func() { served <- srv.ServeTLS(redirecting, "", "") }()
	if err := a.recordConsole(); err != nil {
		a.Log.Error("the console address could not be recorded for the installer", "error", err.Error())
	}
	if err := a.settings.Serving(ctx); err != nil && ctx.Err() == nil {
		a.Log.Error("the changed console address could not be offered for confirmation", "error", err.Error())
	}
	wg.Go(func() {
		a.settings.Watch(ctx, func(err error) { a.Log.Error("the server settings could not be checked", "error", err.Error()) })
	})
	wg.Go(func() { a.tryClosedListener(ctx) })
	consoleDone := served
	var reload bool
	select {
	case <-ctx.Done():
	case <-idle:
		reload = ctx.Err() == nil
	case err = <-consoleDone:
		consoleDone = nil
	case err = <-workerDone:
		workerDone = nil
	}
	a.consoleListener.Store(nil)
	cancel()
	if errors.Is(err, http.ErrServerClosed) {
		err = nil
	}
	// Stop admitting work on both listeners together, then join the
	// listener goroutines before releasing their ports for a reload.
	var workerErr error
	if worker != nil {
		wg.Go(func() { workerErr = drainListener(process, reload, worker) })
	}
	err = errors.Join(err, drainListener(process, reload, srv))
	if consoleDone != nil {
		<-consoleDone
	}
	if workerDone != nil {
		<-workerDone
	}
	wg.Wait()
	stopCell()
	// With tenants, a request that is still busy must not meet another runtime.
	if !requests.sealWhenIdle(process, reload) && a.cells() != nil {
		return false, tenancy.ErrUnavailable
	}
	err = errors.Join(err, workerErr)
	return reload && process.Err() == nil && err == nil, err
}

type drainingServer interface {
	Shutdown(context.Context) error
	Close() error
}

// An active request (for example an audit export) can legitimately take
// longer than the process shutdown budget. Its own limits still apply.
func drainListener(process context.Context, reload bool, srv drainingServer) error {
	if reload {
		err := srv.Shutdown(process)
		if err == nil || !errors.Is(err, process.Err()) {
			return err
		}
		// A process stop interrupted the reload. Give existing requests the
		// normal shutdown grace period, then let the process exit.
	}
	stop, done := clock.WithTimeout(context.WithoutCancel(process), 10*time.Second)
	defer done()
	err := srv.Shutdown(stop)
	if err != nil {
		_ = srv.Close()
	}
	return err
}

// announceStop lets a request of srv that waits on purpose see the shutdown,
// which waits for it. Call it before srv serves. A request that srv does not
// parse itself needs the returned function.
func announceStop(srv *http.Server) (stopping func() bool) {
	stop := make(chan struct{})
	stopping = func() bool {
		select {
		case <-stop:
			return true
		default:
			return false
		}
	}
	base := srv.BaseContext
	srv.BaseContext = func(l net.Listener) context.Context {
		ctx := context.Background()
		if base != nil {
			ctx = base(l)
		}
		return serverstop.With(ctx, stopping)
	}
	srv.RegisterOnShutdown(sync.OnceFunc(func() { close(stop) }))
	return stopping
}
