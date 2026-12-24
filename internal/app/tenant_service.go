package app

import (
	"context"
	"net"
	"path/filepath"

	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/keystore"
	"github.com/Rismondo-NET/VERNIMP/internal/splitrecovery"
	"github.com/Rismondo-NET/VERNIMP/internal/tenancy"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

// TenantLaunch is supplied by the offline supervisor over a private pipe.
// Its enrollment and previous stop are independent of the database backup.
// The supervisor must exclude concurrent starts and storage replacement and
// keep the external authority outside the VM's rollback domain.
type TenantLaunch struct {
	Version, Installation             string
	Attempt, State, Records, External string
	Enrollment                        [32]byte
	First                             string
	Previous                          [32]byte
}

func (l TenantLaunch) storage(cfg Config) splitRuntimeStore {
	return splitRuntimeStore{
		Origin:  splitRestartPaths{Original: cfg.Database, KeyFile: cfg.KEKFile, Attempt: l.Attempt, State: l.State, Installation: l.Installation},
		Records: l.Records, External: l.External, Enrollment: l.Enrollment,
	}
}

// ValidFor checks the launch's own fields and paths. It reads no evidence.
func (l TenantLaunch) ValidFor(cfg Config, version string) bool { return l.validFor(cfg, version) }

func (l TenantLaunch) validFor(cfg Config, version string) bool {
	if version == "" || l.Version != version || l.Installation == "" ||
		cfg.KEKVersion > 1 || l.Enrollment == [32]byte{} || (l.First != "") == (l.Previous != [32]byte{}) ||
		CheckListenAddress(cfg.Listen, cfg.AllowPublicListen) != nil {
		return false
	}
	for _, path := range []string{cfg.Database, cfg.KEKFile, l.Attempt, l.State, l.Records, l.External} {
		if !filepath.IsAbs(path) || filepath.Clean(path) != path {
			return false
		}
	}
	return true
}

// CheckLaunch verifies the supervisor's independent expectation before it
// claims a generation. This does not open a listener or spend either receipt.
func (l TenantLaunch) CheckLaunch(ctx context.Context, cfg Config, clk clock.Clock, version string) error {
	if ctx == nil || ctx.Err() != nil || clk == nil || !l.validFor(cfg, version) {
		return tenancy.ErrUnavailable
	}
	if l.First != "" {
		return l.CheckFirst(ctx, cfg, clk)
	}
	// CheckRestart demands that every tenant is intact. A start also accepts a
	// recovered stop and keeps a tenant that fails its checks closed.
	_, err := l.checkIsolated(ctx, cfg, clk, l.Previous)
	return err
}

func (l TenantLaunch) open(ctx context.Context, cfg Config, opt Options) (*App, error) {
	if ctx == nil || ctx.Err() != nil || opt.Clock == nil || opt.Log == nil || !opt.Split || opt.initial != nil ||
		opt.ManagedUpdates || !l.validFor(cfg, opt.Version) {
		return nil, tenancy.ErrUnavailable
	}
	if opt.live != nil {
		opt.live.launch = l
	}
	s := l.storage(cfg)
	if l.First == "" {
		if opt.live != nil {
			return l.startIsolated(ctx, cfg, opt)
		}
		return s.start(ctx, cfg, opt, l.Previous)
	}
	request, err := s.readFirstStart(ctx, l.First)
	if err != nil {
		return nil, tenancy.ErrUnavailable
	}
	if opt.live != nil && s.firstProgress(ctx, request, l.Version) != nil {
		return nil, tenancy.ErrUnavailable
	}
	opt.initial = request
	return New(ctx, cfg, opt)
}

// Serve runs exactly one generation. The caller must exit on every return.
// A successful result becomes authoritative only after the parent has observed
// a clean process exit and verified the independent stop record. Reload also
// requires a fresh process. Never fall back to ordinary startup on failure.
func (l TenantLaunch) Serve(ctx context.Context, cfg Config, opt Options, listen func(string, string) (net.Listener, error)) (digest [32]byte, reload bool, err error) {
	if listen == nil || opt.Split || tenantOfflineKey(cfg.KEKFile) {
		return digest, false, tenancy.ErrUnavailable
	}
	opt.live = &liveCheckpoint{}
	opt.Split = true
	a, err := l.open(ctx, cfg, opt)
	if err != nil && err != tenancy.ErrUnavailable && opt.Log != nil {
		// Only a fault with a fixed, secret-free explanation is logged.
		opt.Log.Error("the tenant service did not start", "reason", err.Error())
	}
	if err != nil || ctx.Err() != nil || a == nil || a.initialPair == nil || a.initialPair.storage != l.storage(cfg) || a.initialPair.runtimeParent != l.Previous {
		return digest, false, tenancy.ErrUnavailable
	}
	listener, err := listen("tcp", a.Config.Listen)
	if err != nil || listener == nil {
		if listener != nil {
			_ = listener.Close()
		}
		return digest, false, tenancy.ErrUnavailable
	}
	return l.storage(cfg).serve(ctx, a, opt, listener)
}

// CheckFirst verifies the conversion evidence without consuming it. The
// supervisor keeps its independent lock through publication of the launch.
func (l TenantLaunch) CheckFirst(ctx context.Context, cfg Config, clk clock.Clock) error {
	if clk == nil || l.First == "" || l.Previous != [32]byte{} || l.Version == "" || cfg.KEKVersion > 1 {
		return tenancy.ErrUnavailable
	}
	s := l.storage(cfg)
	request, err := s.readFirstStart(ctx, l.First)
	if err != nil || request == nil {
		return tenancy.ErrUnavailable
	}
	key, err := vault.Load(cfg.KEKFile, 1)
	if err != nil {
		return tenancy.ErrUnavailable
	}
	defer key.Zero()
	if cfg.KEKVersion == 0 {
		cfg.KEKVersion = 1
	}
	var w splitrecovery.FlipWitness
	pair, err := request.verifyFirst(ctx, cfg, &keystore.Keystore{Vault: key, Clock: clk}, l.Version, &w)
	if err != nil || pair.release() != nil || ctx.Err() != nil {
		return tenancy.ErrUnavailable
	}
	return nil
}

// CheckStop is a readback for the supervisor after a successful process exit.
// The digest must come from that child's private response, never from disk.
// This does not consume the record or authorize another generation.
func (l TenantLaunch) CheckStop(ctx context.Context, cfg Config, clk clock.Clock, digest [32]byte) error {
	if digest == l.Previous {
		return tenancy.ErrUnavailable
	}
	return l.checkStopped(ctx, cfg, clk, digest)
}

// CheckPublishedStop is for offline cleanup after the independent supervisor
// published a successor but did not remove the old claim. Neither argument
// may be reconstructed from local stop files or an unconfirmed pending slot.
func (l TenantLaunch) CheckPublishedStop(ctx context.Context, cfg Config, clk clock.Clock, next TenantLaunch) error {
	want := l
	want.First, want.Previous = "", next.Previous
	if next != want || next.Previous == l.Previous {
		return tenancy.ErrUnavailable
	}
	return l.checkStopped(ctx, cfg, clk, next.Previous)
}

// CheckRestart revalidates the last confirmed stop from the independent
// supervisor before claiming a restart. It cannot confirm a child response.
func (l TenantLaunch) CheckRestart(ctx context.Context, cfg Config, clk clock.Clock) error {
	if l.First != "" {
		return tenancy.ErrUnavailable
	}
	return l.checkStopped(ctx, cfg, clk, l.Previous)
}

func (l TenantLaunch) checkStopped(ctx context.Context, cfg Config, clk clock.Clock, digest [32]byte) (err error) {
	if ctx == nil || ctx.Err() != nil || clk == nil || digest == [32]byte{} ||
		l.Version == "" || cfg.KEKVersion > 1 || (l.First != "") == (l.Previous != [32]byte{}) {
		return tenancy.ErrUnavailable
	}
	storage := l.storage(cfg)
	slot, dir, err := storage.open(ctx)
	if err != nil {
		return tenancy.ErrUnavailable
	}
	defer slot.Key.Zero()
	record, readErr := storage.serviceRecord().read(dir, digest)
	if dir.Close() != nil || readErr != nil || len(record.Files) < 2 || record.Version != l.Version ||
		record.digest() != digest || record.First.Plan == "" {
		return tenancy.ErrUnavailable
	}
	matches := func() bool {
		if digest != l.Previous {
			return slot.CheckPendingAfter(ctx, l.Previous, digest) == nil
		}
		pending, e := slot.Pending(ctx)
		return e == nil && pending == digest
	}
	if !matches() {
		return tenancy.ErrUnavailable
	}
	pair, err := record.acquireStopped()
	if err != nil {
		return tenancy.ErrUnavailable
	}
	defer func() {
		if pair.release() != nil || ctx.Err() != nil {
			err = tenancy.ErrUnavailable
		}
	}()
	if !record.verifyStopped(ctx, pair, &keystore.Keystore{Vault: slot.Key, Clock: clk}) || !record.unchanged(pair) {
		return tenancy.ErrUnavailable
	}
	if !matches() {
		return tenancy.ErrUnavailable
	}
	return nil
}
