package app

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/authn"
	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/edge"
	"github.com/Rismondo-NET/VERNIMP/internal/httpapi"
	"github.com/Rismondo-NET/VERNIMP/internal/instancelock"
	"github.com/Rismondo-NET/VERNIMP/internal/internalca"
	"github.com/Rismondo-NET/VERNIMP/internal/keystore"
	"github.com/Rismondo-NET/VERNIMP/internal/lifecycle"
	"github.com/Rismondo-NET/VERNIMP/internal/logging"
	"github.com/Rismondo-NET/VERNIMP/internal/netguard"
	"github.com/Rismondo-NET/VERNIMP/internal/processwork"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/tenancy"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

const cellUnavailable = "tenant_unavailable"

// Split startup never creates a file, installs a migration, or establishes a
// new proof. Those are decisions of the offline provisioning/activation step.
func openLinked(ctx context.Context, path string, want store.DatabaseRole, keys *keystore.Keystore) (*store.DB, *instancelock.Lock, error) {
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Size() == 0 {
		return nil, nil, tenancy.ErrUnavailable
	}
	lock, err := instancelock.Acquire(path + ".lock")
	if err != nil {
		return nil, nil, tenancy.ErrUnavailable
	}
	db, err := store.OpenExisting(ctx, path)
	if err == nil {
		role, rerr := store.GetDatabaseRole(ctx, db.SQL())
		version, verr := store.SchemaVersion(ctx, db.SQL())
		latest, lerr := store.LatestSchemaVersion()
		if rerr == nil && role == want && verr == nil && lerr == nil && version == latest {
			if proved, err := keys.ProveKEK(ctx, db.SQL()); err == nil && proved {
				return db, lock, nil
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

func (a *App) startSplit(ctx context.Context, opt Options, envs authz.Environments, scan netguard.AddressList, defaultURL string) error {
	cfg := a.Config
	if cfg.WorkerListen != "" || opt.ManagedUpdates {
		return tenancy.ErrUnavailable
	}
	v, err := vault.Load(cfg.KEKFile, cfg.KEKVersion)
	if err != nil {
		return err
	}
	keys := &keystore.Keystore{Vault: v, Clock: opt.Clock}
	platformPath := filepath.Join(filepath.Dir(cfg.Database), "platform.db")
	db, lock, err := openLinked(ctx, platformPath, store.DatabaseRole{Role: "platform"}, keys)
	if err != nil {
		v.Zero()
		return err
	}
	p := &tenancy.Platform{DB: db, Keys: keys, Vault: v, Audit: audit.New(db, opt.Clock)}
	a.Platform, a.lock = p, lock
	a.Config.Database = platformPath
	a.splitCells = make([]*App, 0)
	// The root borrows platform fields only for installation TLS and anchor
	// maintenance. It is not registered, and has no tenant service database.
	a.Cell = &tenancy.Cell{DB: db, Keys: keys, Audit: p.Audit, Service: &lifecycle.Service{Clock: opt.Clock}}
	if err := a.verifySplitAudit(ctx); err != nil {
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
		hasDefault = hasDefault || row.Default
	}
	if !hasDefault {
		return tenancy.ErrUnavailable
	}
	p.Auth = authn.NewPlatform(db, opt.Clock, p.Audit)
	a.Auth = p.Auth
	p.InternalCA = &internalca.Authority{DB: db, Keys: keys, Clock: opt.Clock, Audit: p.Audit, Hosts: cfg.AllowedHosts}
	selected, saved, err := store.GetServerConsoleAddress(ctx, db.SQL())
	if err != nil {
		return err
	}
	publicURL := effectiveConsoleURL(cfg, defaultURL, selected, saved)
	a.API = &httpapi.Server{Service: a.Service, Auth: p.Auth, Audit: p.Audit, Clock: opt.Clock, Log: opt.Log, AllowedHosts: cfg.AllowedHosts, Version: opt.Version, PublicURL: publicURL, Static: dirFS(cfg.StaticDir), Brand: dirFS(cfg.BrandDir)}
	if ca, err := p.InternalCA.Load(ctx); err == nil {
		a.useInternalCA(ca)
	} else if !errors.Is(err, internalca.ErrNotFound) {
		return err
	}
	if err := store.EnsureDeviceClaimKey(ctx, db, v, opt.Clock.Now()); err != nil {
		return err
	}
	var cells []*tenancy.Cell
	for _, row := range rows {
		if row.State != "active" {
			continue
		}
		child, err := a.openCell(ctx, opt, cfg, instance, row, envs, scan, defaultURL, publicURL)
		if err != nil {
			if err := p.Audit.RaiseAlert(ctx, db.SQL(), "tenant", row.ID, cellUnavailable, "The tenant failed its startup checks. Check the database, key and audit head, then restart the service."); err != nil {
				return err
			}
			continue
		}
		a.splitCells = append(a.splitCells, child)
		cells = append(cells, child.Cell)
		if err := p.Audit.CloseAlert(ctx, db.SQL(), "tenant", row.ID, cellUnavailable); err != nil {
			return err
		}
	}
	a.registry, err = tenancy.NewSplitRegistry(p, cells...)
	if err != nil {
		return err
	}
	a.API.SessionCell = edge.Sessions(a.registry)
	return a.writeAnchor(ctx)
}

var cellComponent = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,127}$`)

func cellPath(base string, row store.Tenant) (string, error) {
	if !cellComponent.MatchString(row.ID) || !filepath.IsLocal(row.ID) || row.ID == string(tenancy.Combined) || row.Generation < 1 {
		return "", tenancy.ErrUnavailable
	}
	if row.Default && row.Generation == 1 {
		return base, nil
	}
	dir := filepath.Dir(base)
	for _, component := range []string{"tenants", row.ID, strconv.Itoa(row.Generation)} {
		dir = filepath.Join(dir, component)
		if info, err := os.Lstat(dir); err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
			return "", tenancy.ErrUnavailable
		}
	}
	return filepath.Join(dir, "cell.db"), nil
}

func (a *App) openCell(ctx context.Context, opt Options, cfg Config, instance string, row store.Tenant, envs authz.Environments, scan netguard.AddressList, defaultURL, publicURL string) (*App, error) {
	p := a.Platform
	latest, err := store.LatestSchemaVersion()
	if err != nil || row.SchemaVersion != latest {
		return nil, tenancy.ErrUnavailable
	}
	path, err := cellPath(cfg.Database, row)
	if err != nil {
		return nil, err
	}
	networks, err := store.LoadTenantNetworks(ctx, p.DB.SQL(), row.ID)
	if err != nil || networks.Unrestricted() != row.Default {
		return nil, tenancy.ErrUnavailable
	}
	envs = envs.ForTenant(row.Default, netguard.NewTenantScope(networks))
	v, err := p.Keys.LoadTenantVault(ctx, p.DB, row.ID)
	if err != nil {
		return nil, err
	}
	keys := &keystore.Keystore{Vault: v, Clock: opt.Clock}
	want := store.DatabaseRole{Role: "tenant", TenantID: row.ID, PlatformInstanceID: instance}
	db, lock, err := openLinked(ctx, path, want, keys)
	if err != nil {
		v.Zero()
		return nil, err
	}
	cfg.Database = path
	cfg.KEKFile, cfg.KEKSourceFile, cfg.BootstrapTokenFile = "", "", ""
	if !row.Default {
		// Until resolver grants exist, do not inherit private installation pins,
		// validation servers or system resolver addresses.
		cfg.DNSResolvers, cfg.DNSZoneServers, cfg.ACMEValidationResolvers = nil, nil, nil
		opt.HostResolvers = func() []string { return nil }
	}
	c := &tenancy.Cell{ID: tenancy.TenantID(row.ID), Default: row.Default, Generation: row.Generation, DB: db, Keys: keys, Audit: audit.New(db, opt.Clock)}
	b := &App{Config: cfg, Platform: p, Cell: c, Auth: p.Auth, Log: logging.ForTenant(opt.Log, row.ID), lock: lock, sharedBudget: &a.budget}
	ok := false
	defer func() {
		if !ok {
			_ = b.releaseChild(false)
		}
	}()
	platformAlert := &a.chainAlert
	c.Available = func() bool {
		if platformAlert.Load() || b.chainAlert.Load() {
			return false
		}
		t, err := store.GetTenant(context.Background(), p.DB.SQL(), row.ID)
		return err == nil && t.State == "active" && t.Generation == row.Generation && t.Default == row.Default
	}
	if err := b.verifySplitAudit(ctx); err != nil {
		return nil, err
	}
	if err := b.wireCell(ctx, opt, envs, scan, defaultURL, publicURL); err != nil {
		return nil, err
	}
	if err := b.reconcileCell(ctx); err != nil {
		return nil, err
	}
	if err := b.writeAnchor(ctx); err != nil || !c.Available() {
		return nil, tenancy.ErrUnavailable
	}
	ok = true
	return b, nil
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
	if flush && !a.chainAlert.Load() {
		err = errors.Join(a.Audit.Flush(context.Background(), true), a.writeAnchor(context.Background()))
	}
	a.Keys.Vault.Zero()
	return errors.Join(err, a.DB.Close(), a.lock.Release())
}

func (a *App) registerAll(ctx context.Context, s *processwork.Scheduler, interval time.Duration) func() {
	if a.splitCells == nil {
		return a.registerBackground(ctx, s, interval)
	}
	g := s.Group(ctx)
	g.Every("anchor", anchorEvery, anchorEvery, a.anchorPass)
	var stops []func()
	for _, b := range a.splitCells {
		stops = append(stops, b.registerBackground(ctx, s, interval))
	}
	return func() {
		g.Stop()
		for _, stop := range stops {
			stop()
		}
	}
}
