package app

import (
	"context"
	"encoding/hex"
	"errors"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/acme"
	"github.com/Rismondo-NET/VERNIMP/internal/agentrelease"
	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/authn"
	"github.com/Rismondo-NET/VERNIMP/internal/authn/entraid"
	"github.com/Rismondo-NET/VERNIMP/internal/authn/ldap"
	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/cellpath"
	"github.com/Rismondo-NET/VERNIMP/internal/dnsprovider"
	"github.com/Rismondo-NET/VERNIMP/internal/edge"
	"github.com/Rismondo-NET/VERNIMP/internal/erasure"
	"github.com/Rismondo-NET/VERNIMP/internal/httpapi"
	"github.com/Rismondo-NET/VERNIMP/internal/instancelock"
	"github.com/Rismondo-NET/VERNIMP/internal/internalca"
	"github.com/Rismondo-NET/VERNIMP/internal/keystore"
	"github.com/Rismondo-NET/VERNIMP/internal/lifecycle"
	"github.com/Rismondo-NET/VERNIMP/internal/logging"
	"github.com/Rismondo-NET/VERNIMP/internal/metrics"
	"github.com/Rismondo-NET/VERNIMP/internal/netguard"
	"github.com/Rismondo-NET/VERNIMP/internal/processwork"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/tenancy"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
	"github.com/Rismondo-NET/VERNIMP/internal/workerchan"
)

const cellUnavailable = cause.TenantUnavailable

// Split startup never creates a file, installs a migration, or establishes a
// new proof. Those are decisions of the offline provisioning/activation step.
func openLinked(ctx context.Context, path string, want store.DatabaseRole, keys *keystore.Keystore, first *splitStartPair) (*store.DB, *instancelock.Lock, error) {
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Size() == 0 {
		return nil, nil, tenancy.ErrUnavailable
	}
	var lock *instancelock.Lock
	if first == nil {
		lock, err = instancelock.Acquire(path + ".lock")
		if err != nil {
			return nil, nil, tenancy.ErrUnavailable
		}
	} else if !first.matches(path, info) {
		return nil, nil, tenancy.ErrUnavailable
	}
	// Under the instance lock, reject aliases and substituted parents
	// before SQLite can create sidecars. Close this handle before opening
	// SQLite so it cannot release process-wide POSIX locks on the database.
	file, err := os.Open(path)
	if err != nil {
		_ = lock.Release()
		return nil, nil, tenancy.ErrUnavailable
	}
	opened, statErr := file.Stat()
	valid := statErr == nil && os.SameFile(info, opened) && instancelock.OfflineFileMatches(path, file)
	if file.Close() != nil || !valid {
		_ = lock.Release()
		return nil, nil, tenancy.ErrUnavailable
	}
	var db *store.DB
	if first != nil && first.live != nil {
		db, err = store.OpenGuardedExisting(ctx, path, first.live.beforeCommit)
	} else {
		db, err = store.OpenExisting(ctx, path)
	}
	if err == nil {
		role, rerr := store.GetDatabaseRole(ctx, db.SQL())
		version, verr := store.SchemaVersion(ctx, db.SQL())
		latest, lerr := store.LatestSchemaVersion()
		if rerr == nil && role == want && verr == nil && lerr == nil && version == latest && checkLinkedStart(ctx, db, path, role, first) == nil {
			if proved, err := keys.ProveKEK(ctx, db.SQL()); err == nil && proved {
				if now, err := os.Lstat(path); err == nil && now.Mode().IsRegular() && os.SameFile(info, now) {
					return db, lock, nil
				}
			}
		}
		_ = db.Close()
	}
	_ = lock.Release()
	return nil, nil, tenancy.ErrUnavailable
}

// Unlike combined recovery, do not raise a local alert in a suspect file.
// Authenticate the complete chain and its external head before any repair.
func (a *App) verifySplitAudit(ctx context.Context) error {
	lines, err := a.anchorLines()
	if err != nil {
		return tenancy.ErrUnavailable
	}
	if seq, hash, ok := lastAnchor(lines); ok {
		if err := a.Audit.CheckAnchor(ctx, seq, hash); err != nil {
			return tenancy.ErrUnavailable
		}
		a.anchored.Store(seq)
	} else if h, err := a.Audit.Head(ctx); err != nil || h.Rows != 0 || len(lines) > 0 {
		return tenancy.ErrUnavailable
	}
	if open, err := a.chainAlertOpen(ctx); err != nil || open {
		return tenancy.ErrUnavailable
	}
	a.DB.AfterCommit(a.anchorFirstRow)
	return nil
}

func checkWorkers(cfg Config, opt Options) error {
	if cfg.WorkerListen == "" {
		return nil
	}
	if err := CheckListenAddress(cfg.WorkerListen, false); err != nil {
		return err
	}
	if ad, err := opt.Adapters.Get(opt.WorkerAdapter); err != nil || !ad.Manifest().Capabilities.AsyncExternalActor {
		return tenancy.ErrUnavailable
	}
	return nil
}

func (a *App) startSplit(ctx context.Context, opt Options, d derived) error {
	cfg := a.Config
	if err := checkWorkers(cfg, opt); err != nil {
		return err
	}
	if opt.ManagedUpdates {
		return tenancy.ErrUnavailable
	}
	v, err := vault.Load(cfg.KEKFile, cfg.KEKVersion)
	if err != nil {
		return err
	}
	keys := &keystore.Keystore{Vault: v, Clock: opt.Clock}
	if opt.initial != nil {
		a.initialPair, err = opt.initial.acquire(ctx, cfg, keys, opt.Version)
		if err != nil {
			v.Zero()
			return err
		}
	}
	if pair := a.initialPair; pair != nil && pair.beforeWriters != nil {
		// Local configuration validation has completed. Check the same
		// loaded key that will serve the platform before opening any writer.
		authorize := pair.beforeWriters
		pair.beforeWriters = nil
		if authorize(keys) != nil {
			v.Zero()
			return tenancy.ErrUnavailable
		}
	}
	if opt.live != nil {
		if !opt.live.initialize(ctx, a.initialPair, v) {
			v.Zero()
			return tenancy.ErrUnavailable
		}
		a.initialPair.live = opt.live
	}
	platformPath := filepath.Join(filepath.Dir(cfg.Database), "platform.db")
	db, lock, err := openLinked(ctx, platformPath, store.DatabaseRole{Role: "platform"}, keys, a.initialPair)
	if err != nil {
		v.Zero()
		return err
	}
	p := &tenancy.Platform{DB: db, Keys: keys, Vault: v, Audit: audit.New(db, opt.Clock)}
	// Mark the writer as platform-only before any startup events. Populate
	// the bindings once after admission, before serving requests.
	p.Audit.BindTenantJournals(make(map[string]audit.TenantJournal))
	db.Serve(true)
	a.Platform, a.lock = p, lock
	a.splitBase = cfg.Database
	a.Config.Database = platformPath
	a.splitCells = make([]*App, 0)
	// The root borrows platform fields only for installation TLS and anchor
	// maintenance. It is not registered, and has no tenant service database.
	a.Cell = &tenancy.Cell{DB: db, Keys: keys, Audit: p.Audit, Service: &lifecycle.Service{Clock: opt.Clock}}
	// A platform activation precedes the original cell's terminal commit.
	// Do not let ordinary per-cell quarantine turn a pending conversion into
	// a running platform. Only the offline coordinator can verify the pair.
	// No verified directory completion protocol yet. Guest creation and its
	// unreconciled denial commit together, before the separate handoff receipt.
	// Neither a later denial nor a cell event releases this startup barrier.
	var allowedActivation string
	if a.initialPair != nil {
		allowedActivation = a.initialPair.activationHash
	}
	if !splitPlatformReady(ctx, db.SQL(), allowedActivation) {
		return tenancy.ErrUnavailable
	}
	if err := a.verifySplitAudit(ctx); err != nil {
		return err
	}
	if d, err = a.applySettings(ctx, opt, d); err != nil {
		return err
	}
	cfg = a.Config
	cfg.Database = a.splitBase
	if err := checkWorkers(cfg, opt); err != nil {
		return err
	}
	instance := a.InstanceID(ctx)
	if instance == "" {
		return tenancy.ErrUnavailable
	}
	rows, err := store.ListTenants(ctx, db.SQL())
	if err != nil {
		return err
	}
	hasDefault := false
	for _, row := range rows {
		if row.Default && a.initialPair != nil && (row.State != "active" || row.Generation != 1 || row.ID != a.initialPair.tenant) {
			return tenancy.ErrUnavailable
		}
		hasDefault = hasDefault || row.Default
	}
	if !hasDefault || opt.initial != nil && len(rows) != 1 || a.initialPair != nil && !a.initialPair.matchesRegistry(cfg.Database, rows) {
		return tenancy.ErrUnavailable
	}
	p.Auth = authn.NewPlatform(db, opt.Clock, p.Audit)
	a.Auth = p.Auth
	p.InternalCA = &internalca.Authority{DB: db, Keys: keys, Clock: opt.Clock, Audit: p.Audit, Hosts: cfg.AllowedHosts}
	publicURL, err := a.consoleURL(ctx, d.defaultURL)
	if err != nil {
		return err
	}
	a.API = &httpapi.Server{Service: a.Service, Auth: p.Auth, Audit: p.Audit, Clock: opt.Clock, Log: opt.Log, AllowedHosts: cfg.AllowedHosts, Version: opt.Version, PublicURL: publicURL, MigratedConsole: a.initialPair != nil, CAFiles: a.plainPKI}
	a.acceptReloads()
	a.wireSettings(opt, publicURL)
	if err := a.wireInstallation(opt, publicURL); err != nil {
		return err
	}
	recovery := a.recoverer(v, opt.Clock, p.Auth)
	recovery.peer = a.admitPeer
	a.API.RecoverAdmin = recovery.recover
	a.API.MetricsScrape = metrics.Process(db, opt.Clock, p.Audit, a.API.RefuseMetrics)
	a.API.MessageHint = func(id string) (string, error) {
		digest, err := v.MAC("notification tenant hint v1", []byte(id))
		return hex.EncodeToString(digest), err
	}
	if ca, err := p.InternalCA.Load(ctx); err == nil {
		a.useInternalCA(ca)
	} else if !errors.Is(err, internalca.ErrNotFound) {
		return err
	}
	if err := store.EnsureDeviceClaimKey(ctx, db, v, opt.Clock.Now()); err != nil {
		return err
	}
	if cfg.WorkerListen != "" {
		a.API.AgentIndex, err = workerchan.NewAgentIndex(ctx, p.InternalCA)
		if err != nil {
			return err
		}
		a.API.AgentIndex.AdoptionTenant = a.adoptionTenant
		if a.CA != nil {
			a.API.AgentRoots = &workerchan.AgentRoots{DB: db, CA: p.InternalCA, Clock: opt.Clock}
			a.API.AgentIndex.Roots = a.API.AgentRoots
			a.refreshAgentRoots(ctx)
		}
	}
	a.tenants.open = func(ctx context.Context, row store.Tenant) (*App, error) {
		return a.openCell(ctx, opt, cfg, instance, row, d, publicURL)
	}
	for _, row := range rows {
		if reason := a.tenantRefusal(row.ID); reason != "" {
			if err := p.Audit.RaiseAlert(ctx, db.SQL(), "tenant", row.ID, cellUnavailable, reason); err != nil {
				return err
			}
			continue
		}
		if row.State != "active" {
			continue
		}
		// Nothing of a tenant that was being suspended runs any more. The
		// first pass ends its suspension without opening it again.
		if held, err := store.TenantSuspendingNow(ctx, db.SQL(), row.ID); err != nil {
			return err
		} else if held {
			continue
		}
		child, err := a.tenants.open(ctx, row)
		if err != nil {
			reason := tenantStartFailed
			if errors.Is(err, faultNetwork) {
				reason = string(faultNetwork)
			}
			if a.initialPair != nil && !a.closeTenant(ctx, row, reason) {
				return tenancy.ErrUnavailable
			}
			if err := p.Audit.RaiseAlert(ctx, db.SQL(), "tenant", row.ID, cellUnavailable, reason); err != nil {
				return err
			}
			continue
		}
		a.splitCells = append(a.splitCells, child)
		if a.initialPair != nil && !row.Default {
			a.initialPair.added[child.DB.Path()].fresh = false
		}
		if err := p.Audit.CloseAlert(ctx, db.SQL(), "tenant", row.ID, cellUnavailable); err != nil {
			return err
		}
	}
	a.registry, err = tenancy.NewSplitRegistry(p)
	if err != nil {
		return err
	}
	if err := a.publishTenants(a.splitCells); err != nil {
		return err
	}
	a.API.PrepareTenant = a.prepareTenant
	a.API.SplitRequest = a.splitRequest
	a.API.TenantTransition = a.tenantTransition
	a.API.TenantControl = &httpapi.TenantControl{Suspend: a.suspendTenant, Resume: a.resumeTenant,
		Overview: a.tenantOverview, Contents: a.tenantContents}
	a.API.ReviewTenantNetworks, a.API.ChangeTenantNetworks = a.reviewTenantNetworks, a.changeTenantNetworks
	if a.initialPair != nil && a.initialPair.live != nil {
		a.API.TenantRestore = a.restoreTenant
	}
	a.API.SessionCell = a.admitSession(edge.Sessions(a.registry))
	a.API.PeerCell = a.admitPeer
	guard := netguard.Guard{LoopbackForTests: opt.LoopbackForTests}
	a.API.SignIn = &authn.Federation{Service: p.Auth, Keys: p.Keys, Provider: &entraid.Client{Guard: &guard, Clock: opt.Clock},
		LDAPClient: func(ctx context.Context, tenant string) (ldap.Client, error) {
			return a.tenantLDAPClient(ctx, guard, tenant)
		}, Tenant: a.signInTenant}
	if a.initialPair != nil {
		a.API.ConvertedSignIn = a.signInConverted
		a.API.SignIn.RedirectURI = signInRedirect(publicURL, cfg)
		if !a.API.SignIn.ConvertedDirectory(ctx) {
			a.API.SplitSAML = a.signInPlatformSAML
		}
	}
	if err := a.settleInstallation(ctx); err != nil {
		return err
	}
	if err := a.settleSettings(ctx, opt); err != nil {
		return err
	}
	return a.writeAnchor(ctx)
}

func splitPlatformReady(ctx context.Context, q store.Querier, allowedActivation string) bool {
	var blocked bool
	err := q.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM main.audit_log
		WHERE typeof(action)<>'text' OR (action='platform.activated' AND (?1='' OR hash IS NOT ?1)) OR action IN (?,?)
		OR (action='session.sign_in' AND actor='anonymous' AND outcome=? AND object_id='' AND json_extract(detail,'$.cell')='unreconciled'
			AND EXISTS(SELECT 1 FROM main.audit_log created WHERE created.seq=audit_log.seq-1
				AND created.action='user.created' AND json_extract(created.detail,'$.by')=?)))`,
		allowedActivation, authn.SAMLRevocationAction, authn.SAMLGuestPreparedAction, audit.OutcomeDenied, authn.SourceDirectory).Scan(&blocked)
	return err == nil && !blocked
}

func (a *App) openCell(ctx context.Context, opt Options, cfg Config, instance string, row store.Tenant, d derived, publicURL string) (*App, error) {
	p := a.Platform
	if held, err := tenantChainHeld(ctx, p.DB.SQL(), row.ID); err != nil || held {
		return nil, tenancy.ErrUnavailable
	}
	latest, err := store.LatestSchemaVersion()
	if err != nil || row.SchemaVersion != latest {
		return nil, tenancy.ErrUnavailable
	}
	path, err := cellpath.CellPath(cfg.Database, row)
	if err != nil {
		return nil, tenancy.ErrUnavailable
	}
	networks, err := store.LoadTenantNetworks(ctx, p.DB.SQL(), row.ID)
	if errors.Is(err, store.ErrDamagedNetworks) {
		return nil, faultNetwork
	}
	if err != nil || networks.Unrestricted() != row.Default {
		return nil, tenancy.ErrUnavailable
	}
	scope := netguard.NewTenantScope(networks)
	d.envs = d.envs.ForTenant(row.Default, scope)
	v, err := p.Keys.LoadTenantVault(ctx, p.DB, row.ID)
	if err != nil {
		return nil, err
	}
	keys := &keystore.Keystore{Vault: v, Clock: opt.Clock}
	want := store.DatabaseRole{Role: "tenant", TenantID: row.ID, PlatformInstanceID: instance}
	db, lock, err := openLinked(ctx, path, want, keys, a.initialPair)
	if err != nil {
		v.Zero()
		return nil, err
	}
	cfg.Database = path
	cfg.KEKFile, cfg.KEKSourceFile, cfg.BootstrapTokenFile = "", "", ""
	if !row.Default {
		// Never inherit private installation pins, validation servers or
		// system resolver addresses. ACME validation asks the DNS servers
		// that are assigned to the tenant.
		cfg.DNSResolvers, cfg.DNSZoneServers, cfg.ACMEValidationResolvers = nil, nil, lifecycle.ValidationServers(networks)
		opt.HostResolvers = func() []string { return nil }
	}
	c := &tenancy.Cell{ID: tenancy.TenantID(row.ID), Default: row.Default, Generation: row.Generation, DB: db, Keys: keys, Audit: audit.New(db, opt.Clock)}
	b := &App{Config: cfg, Platform: p, Cell: c, Auth: p.Auth, Log: logging.ForTenant(opt.Log, row.ID), lock: lock, sharedBudget: &a.budget, validation: a.validation,
		stateChange: a.lifecycle(row.ID)}
	if a.initialPair != nil {
		b.restored = a.initialPair.restored
	}
	ok := false
	defer func() {
		if !ok {
			_ = b.releaseChild(false)
		}
	}()
	platformAlert := &a.chainAlert
	c.Available = func() bool {
		if platformAlert.Load() || b.chainAlert.Load() || !b.admission.open() {
			return false
		}
		t, err := store.GetTenant(context.Background(), p.DB.SQL(), row.ID)
		return err == nil && t.State == "active" && t.Generation == row.Generation && t.Default == row.Default
	}
	if err := b.verifySplitAudit(ctx); err != nil {
		return nil, err
	}
	if err := audit.CheckTenantHead(ctx, p.DB.SQL(), row.ID, db.SQL()); err != nil {
		return nil, tenancy.ErrUnavailable
	}
	if row.Default {
		if err := erasure.Adopt(ctx, db, erasure.Owner{Instance: instance, Vault: p.Keys.Vault}, v, b.Audit); err != nil {
			return nil, tenancy.ErrUnavailable
		}
	}
	if err := b.wireCell(ctx, opt, d.envs, d.scan, d.defaultURL, publicURL); err != nil {
		return nil, err
	}
	if a.previousEnvs != nil {
		before := a.previousEnvs.ForTenant(row.Default, scope)
		b.Service.DevicesBefore = &before
	}
	if a.API.AgentIndex != nil {
		if err := a.bindCellAgents(ctx, b, opt); err != nil {
			return nil, err
		}
	}
	hint, err := a.API.MessageHint(row.ID)
	if err != nil {
		return nil, err
	}
	b.Service.Notifications.SetMessageHint(hint)
	b.Service.Addresses = &store.TenantAddresses{Platform: p.DB, Cell: db, TenantID: row.ID, Available: c.Available, Now: opt.Clock.Now}
	b.API.Addresses = b.Service.Addresses
	// Inbound ACME owns a nonce key and validation queue in this cell only.
	b.API.Enrollment = b.Service.EnableEnrollment(publicURL, cfg.ACMEValidationResolvers, cfg.ACMEGrantWarningDays)
	if err := a.enableCellSCEP(ctx, b, row.ID, publicURL, cfg.ACMEGrantWarningDays); err != nil {
		return nil, err
	}
	if row.Default {
		shared := a.shareConsole(b)
		if err := shared.adopt(ctx); err != nil {
			return nil, err
		}
		b.Deployer.Local, b.API.ConsoleNames = consoleHost{a, b, shared}, a.ConsoleNames
	}
	// Only wiring stands above. A live restore opens the same runtime again
	// and runs nothing but this.
	if err := a.catchUpTenant(ctx, b); err != nil {
		return nil, err
	}
	if err := b.writeAnchor(ctx); err != nil || !c.Available() {
		return nil, tenancy.ErrUnavailable
	}
	ok = true
	return b, nil
}

// Split agents share only the listener, installation CA and release files.
func (a *App) bindCellAgents(ctx context.Context, b *App, opt Options) error {
	svc, envs := b.Service, b.Service.Environments
	_, b.API.WorkerPort, _ = net.SplitHostPort(a.Config.WorkerListen)
	b.API.WorkerNames = a.workerNames
	// A host without a code reaches a tenant only by its address, so one in
	// no assigned network cannot ask at all.
	b.API.WorkerAdoptionDisabled, b.API.WorkerUnassignedAdoptionDisabled = b.Config.DisableWorkerAdoption, true
	ch := &workerchan.Channel{DB: b.DB, Clock: opt.Clock, Started: opt.Clock.Now(), Hold: opt.WorkerHold, Audit: b.Audit, Keys: b.Keys, CA: a.Platform.InternalCA, Approvals: b.Approvals, AgentReleases: agentrelease.Running(), DisableAdoption: b.Config.DisableWorkerAdoption, DisableUnassignedAdoption: true}
	ch.CheckAddress = func(environment, address string) error {
		addr, err := netip.ParseAddr(address)
		if err != nil || (!b.Default && !remoteAgent(addr)) {
			return workerchan.ErrSource
		}
		return envs.AgentPolicy(environment).Check(address, addr)
	}
	ch.CheckSource = func(environment, address, reviewed string) error {
		if !b.Default && (reviewed != "" || ch.CheckAddress(environment, address) != nil) {
			return workerchan.ErrSource
		}
		return svc.WorkerSourceAllowed(environment, address, reviewed)
	}
	if err := a.API.AgentIndex.Bind(ctx, ch, b.API.CellID, b.Available); err != nil {
		return err
	}
	svc.Workers, svc.WorkerAdapter, b.Deployer.Workers = ch, opt.WorkerAdapter, ch
	b.Engine.Register(acme.Kind, svc.IssuanceHandler()) // AD CS needs the agents
	b.Engine.Register(workerchan.InspectionKind, ch.InspectionHandler())
	b.Engine.Register(workerchan.TrustRootKind, ch.TrustRootHandler())
	b.Engine.Register(workerchan.PreflightJobKind, ch.PreflightHandler())
	b.Approvals.Preflights = ch
	if opt.WorkerDNS != nil {
		defs := append(opt.DNS.Definitions(), opt.WorkerDNS(ch, b.Engine))
		// Rebuilding from the installation options must preserve the same
		// identity restrictions and challenge journal as wireCell.
		b.Issuer.DNS = dnsprovider.NewRegistry(defs...).ForTenant(b.Default).With(b.validationProviders()...).WithChallengeJournal(b.DB.SQL())
		svc.DNS = b.Issuer.DNS
		ch.CheckDNSPolicy = func(p store.DNSProfile) error {
			d, err := svc.DNS.Lookup(p.Provider)
			if err != nil {
				return err
			}
			return envs.CheckDNS(p.Environment, d.LabOnly, p.Zones)
		}
	}
	return nil
}

// The dedicated listener needs direct private routing, not a proxy. Compare
// the observed peer with every local unicast address, not the claimed name.
func remoteAgent(addr netip.Addr) bool {
	addr = addr.Unmap()
	return addr.IsPrivate() && addr.Zone() == "" && !netguard.ServerAddress(addr)
}

func deviceClaim(p *tenancy.Platform, id string) func(context.Context, string, string) error {
	return func(ctx context.Context, ns, identity string) error {
		err := store.ClaimDevice(ctx, p.DB, p.Vault, id, ns, identity, p.Keys.Clock.Now())
		var clash *store.DeviceClaimedError
		if errors.As(err, &clash) {
			kind, obj, condition, message, evidence := clash.PlatformAlert()
			if e := p.Audit.RaiseAlertWithEvidence(ctx, p.DB.SQL(), kind, obj, condition, message, evidence); e != nil {
				return tenancy.ErrUnavailable
			}
			// The caller learns that the device is taken, never by whom.
			return errors.Join(tenancy.ErrUnavailable, store.ErrConflict)
		}
		if err != nil {
			return tenancy.ErrUnavailable
		}
		return nil
	}
}

func (a *App) releaseChild(flush bool) error {
	if a.Engine != nil {
		a.Engine.Stop()
	}
	var err error
	if flush {
		if !a.chainAlert.Load() {
			err = a.Audit.Flush(context.Background(), true)
		}
		// On a stopped cell this only retries an outstanding platform hold.
		err = errors.Join(err, a.writeAnchor(context.Background()))
	}
	a.Keys.Vault.Zero()
	return errors.Join(err, a.DB.Close(), a.lock.Release())
}

func (a *App) registerAll(ctx context.Context, s *processwork.Scheduler, interval time.Duration) func() {
	if a.cells() == nil {
		return a.registerBackground(ctx, s, interval)
	}
	g := a.group(ctx, s)
	g.Every("anchor", anchorEvery, anchorEvery, a.anchorPass)
	g.Every("installation", 0, interval, a.installationPass)
	a.tenants.serve(func(b *App) func() { return b.runBackground(ctx, s, interval) }, a.cells())
	g.Every("tenants", tenantsEvery, tenantsEvery, a.TenantsPass)
	return func() {
		g.Stop()
		a.tenants.stopServing()
	}
}
