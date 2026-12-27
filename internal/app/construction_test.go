package app

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net"
	"os"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters"
	"github.com/Rismondo-NET/VERNIMP/internal/adapters/hostagent"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/dnsprovider"
	"github.com/Rismondo-NET/VERNIMP/internal/engine"
	"github.com/Rismondo-NET/VERNIMP/internal/instancelock"
	"github.com/Rismondo-NET/VERNIMP/internal/internalca"
	"github.com/Rismondo-NET/VERNIMP/internal/pki"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/tenancy"
	"github.com/Rismondo-NET/VERNIMP/internal/workerchan"
)

func constructionOptions(s *site) Options {
	return Options{Clock: s.clk, Log: logging2(s), Adapters: adapters.NewRegistry(hostagent.New()),
		WorkerAdapter: hostagent.Type, DNS: dnsprovider.NewRegistry(), HostResolvers: func() []string { return nil }}
}

func TestCombinedConstruction(t *testing.T) {
	t.Parallel()
	s := newInitializedSite(t)
	cfg := s.cfg
	cfg.WorkerListen = "127.0.0.1:0"
	a, err := New(t.Context(), cfg, constructionOptions(s))
	if err != nil {
		t.Fatal(err)
	}
	p := a.Platform
	role, err := store.GetDatabaseRole(t.Context(), p.DB.SQL())
	if err != nil || role.Role != "combined" {
		t.Fatalf("combined role: %v", err)
	}
	rows, err := store.ListTenants(t.Context(), p.DB.SQL())
	if err != nil || len(rows) != 0 {
		t.Fatalf("combined startup requires no registered tenants: %v", err)
	}
	for _, id := range []tenancy.TenantID{"", "unknown"} {
		if cell, err := a.registry.Resolve(id); cell != nil || !errors.Is(err, tenancy.ErrUnavailable) {
			t.Fatal("combined startup admitted an unregistered ID")
		}
	}
	c, err := a.registry.Resolve(tenancy.Combined)
	if err != nil || c != a.Cell || c.DB != p.DB || c.Keys != p.Keys || c.Keys.Vault != p.Vault || c.Audit != p.Audit ||
		p.Auth != a.Auth || p.Auth.DB != p.DB || c.API.Auth != p.Auth || c.API.SignIn.Service != p.Auth || c.API.SignIn.Keys != p.Keys ||
		p.InternalCA.DB != p.DB || c.Service.Workers.CA != p.InternalCA || c.Service.Workers.DB != c.DB || c.Service.Updates.DB != p.DB ||
		c.Service.DB != c.DB || c.Engine.DB != c.DB || c.API.Service != c.Service || a.Approvals.DB != c.DB || a.Deployer.DB != c.DB || a.Issuer.DB != c.DB {
		t.Errorf("inconsistent combined wiring: %v", err)
	}
	if other, err := New(t.Context(), cfg, constructionOptions(s)); other != nil || !errors.Is(err, instancelock.ErrHeld) {
		t.Errorf("second start did not respect instance lock: %v", err)
	}
	// A kind missing from the list keeps a server with separate tenants from
	// stopping while that check waits for another try.
	var reading []string
	for _, kind := range reflect.ValueOf(c.Engine).Elem().FieldByName("observes").MapKeys() {
		reading = append(reading, "'"+kind.String()+"'")
	}
	listed := strings.Split(store.ReadingJobs, ",")
	slices.Sort(reading)
	slices.Sort(listed)
	if !slices.Equal(reading, listed) {
		t.Errorf("kinds registered as only reading: %v, listed in store.ReadingJobs: %v", reading, listed)
	}
	if err := a.Close(); err != nil {
		t.Fatal(err)
	}
	checkReleased(t, a, s)
}

// Only the platform has a trust anchor; only the cell has a registration.
// Poll authentication must not need the signing keys.
func TestWorkerPollAcrossHandles(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	platform := newInitializedSite(t).open()
	defer platform.Close()
	cell := newSeededSite(t).open()
	defer cell.Close()
	if _, err := store.GetInternalCA(ctx, cell.DB.SQL()); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("expected no cell CA: %v", err)
	}
	key, err := pki.GenerateKey(pki.ECDSAP256)
	if err != nil {
		t.Fatal(err)
	}
	const host, address, id = "poll.example.test", "127.0.0.1", "wrk_1abc2345def67890"
	csr, err := pki.NewCSR(key, []string{host})
	if err != nil {
		t.Fatal(err)
	}
	clk := platform.Auth.Clock
	cert, err := platform.CA.IssueWorker(id, csr, clk.Now())
	if err != nil {
		t.Fatal(err)
	}
	fp := sha256.Sum256(cert.RawSubjectPublicKeyInfo)
	if _, err := cell.DB.SQL().ExecContext(ctx, `INSERT INTO worker_hosts(id,hostname,address,environment,fingerprint,state,created_ms,csr,serial,expires_ms)
		VALUES(?,?,?,'lab',?,'active',?,?,?,?)`, id, host, address, hex.EncodeToString(fp[:]), store.Ms(clk.Now()), csr, cert.SerialNumber.Text(16), store.Ms(cert.NotAfter)); err != nil {
		t.Fatal(err)
	}
	channel := workerchan.Channel{DB: cell.DB, Clock: clk, CA: &internalca.Authority{DB: platform.DB}}
	if _, err := channel.Authenticate(ctx, cert, address); err != nil {
		t.Fatalf("registered worker: %v", err)
	}
	channel.CA.DB = nil
	if _, err := channel.Authenticate(ctx, cert, address); !errors.Is(err, workerchan.ErrAuth) {
		t.Fatalf("missing platform handle: %v", err)
	}
}

// On an empty fixture the first clock read stamps the KEK proof. Cancel
// during that write or immediately after its commit, before the address read.
type proofClock struct {
	clock.Clock
	onProof func()
}

func (c proofClock) Now() time.Time {
	c.onProof()
	return c.Clock.Now()
}

// Exercise the actual start path and retain the partial App only in this
// test, so a fresh Ping can distinguish a closed pool from a released lock.
func TestFailedConstructionReleasesResources(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		step, want     string
		locked, opened bool
	}{
		{"config", "scan_allow_cidrs", false, false},
		{"vault", "vault: read key file", false, false},
		{"preflight", context.Canceled.Error(), false, false},
		{"open", "context canceled", true, false},
		{"KEK proof", context.Canceled.Error(), true, true},
		{"settings", "read server settings", true, true},
		{"issuance", "read issuance settings", true, true},
		{"updates", "repository", true, true},
		{"worker address", "listen", true, true},
		{"worker adapter", "asynchronous adapter", true, true},
		{"load CA", "context canceled", true, true},
		{"anchor", "audit anchor", true, true},
		{"devices", "device addresses", true, true},
		{"supersessions", "delivery supersession", true, true},
		{"bindings", "binding alerts", true, true},
		{"anchor head", "audit anchor", true, true},
		{"bootstrap", "bootstrap token file", true, true},
		{"registration", tenancy.ErrUnavailable.Error(), true, true},
	} {
		t.Run(tc.step, func(t *testing.T) {
			s := newSeededSite(t)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			opt := constructionOptions(s)
			a := &App{Config: s.cfg, Log: opt.Log}
			switch tc.step {
			case "config":
				a.Config.ScanAllowCIDRs = []string{"invalid"}
			case "vault":
				a.Config.KEKFile = s.dir + "/absent"
			case "preflight":
				cancel()
			case "open":
				// An absent database needs no read-only proof; the canceled
				// context first reaches SQLite under the lock.
				a.Config.Database += ".fresh"
				opt.Create = true
				cancel()
			case "KEK proof", "settings":
				opt.Clock = proofClock{s.clk, func() {
					if tc.step == "KEK proof" {
						cancel()
					} else {
						a.Platform.DB.AfterCommit(func(context.Context) { cancel() })
					}
				}}
			case "issuance":
				opt.Adapters = adapters.NewRegistry()
				opt.PersistentAdapters = []func(*store.DB) adapters.Adapter{func(*store.DB) adapters.Adapter {
					cancel()
					return hostagent.New()
				}}
			case "updates":
				opt.ManagedUpdates, a.Config.UpdateRepository = true, "invalid"
			case "worker address":
				a.Config.WorkerListen = "invalid"
			case "worker adapter":
				a.Config.WorkerListen, opt.WorkerAdapter = "127.0.0.1:0", "absent"
			case "load CA", "registration":
				a.Config.WorkerListen = "127.0.0.1:0"
				opt.WorkerDNS = func(*workerchan.Channel, *engine.Engine) dnsprovider.Definition {
					if tc.step == "load CA" {
						cancel()
					} else {
						a.Cell.ID = ""
					}
					return dnsprovider.Definition{ID: "fixture"}
				}
			case "anchor":
				if err := os.Mkdir(a.anchorPath(), 0o700); err != nil {
					t.Fatal(err)
				}
			case "devices":
				// Give LoadDeviceAddresses a closed fixture, leaving the
				// platform and audit readers intact for the preceding checks.
				other := newSeededSite(t).open()
				if err := other.Close(); err != nil {
					t.Fatal(err)
				}
				a.Config.WorkerListen = "127.0.0.1:0"
				opt.WorkerDNS = func(*workerchan.Channel, *engine.Engine) dnsprovider.Definition {
					a.Service.DB = other.DB
					return dnsprovider.Definition{ID: "fixture"}
				}
			case "supersessions", "bindings", "anchor head":
				// On an empty site the erasure reconcile commits first; the next
				// three commits are device policy, delivery supersession and
				// binding alerts.
				// Cancel *after* the preceding commit and assert the named error.
				remaining := map[string]int{"supersessions": 2, "bindings": 3, "anchor head": 4}[tc.step]
				opt.Adapters = adapters.NewRegistry()
				opt.PersistentAdapters = []func(*store.DB) adapters.Adapter{func(db *store.DB) adapters.Adapter {
					db.AfterCommit(func(context.Context) {
						remaining--
						if remaining == 0 {
							cancel()
						}
					})
					return hostagent.New()
				}}
			case "bootstrap":
				a.Config.BootstrapTokenFile = s.dir
			}
			err := a.start(ctx, opt)
			if err == nil || !strings.Contains(err.Error(), tc.want) || a.registry != nil || (a.lock != nil) != tc.locked || (a.Platform != nil) != tc.opened {
				t.Fatalf("wrong failure boundary (locked=%t, opened=%t): %v", a.lock != nil, a.Platform != nil, err)
			}
			if tc.step == "anchor" {
				// Remove only the empty directory this test just made.
				if err := os.Remove(a.anchorPath()); err != nil {
					t.Fatal(err)
				}
			}
			checkReleased(t, a, s)
		})
	}
}

func checkReleased(t *testing.T, a *App, s *site) {
	t.Helper()
	if a.Platform != nil && a.Platform.DB.SQL().PingContext(t.Context()) == nil {
		t.Error("database left open")
	}
	lock, err := instancelock.Acquire(a.Config.Database + ".lock")
	if err != nil {
		t.Fatal(err)
	}
	if err := lock.Release(); err != nil {
		t.Fatal(err)
	}
	if err := s.open().Close(); err != nil {
		t.Fatal(err)
	}
}

func TestListenerStartupFailures(t *testing.T) {
	listen := func(t *testing.T, addr string) net.Listener {
		t.Helper()
		l, err := net.Listen("tcp", addr)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = l.Close() })
		return l
	}
	for _, step := range []string{"console TLS", "resolve", "worker bind", "console serve"} {
		t.Run(step, func(t *testing.T) {
			s := newInitializedSite(t)
			cfg := s.cfg
			worker := listen(t, "127.0.0.1:0")
			cfg.WorkerListen = worker.Addr().String()
			if step == "console TLS" {
				cfg.TLSCert, cfg.TLSKey = s.dir+"/missing.crt", s.dir+"/missing.key"
			}
			a, err := New(t.Context(), cfg, constructionOptions(s))
			if err != nil {
				t.Fatal(err)
			}
			console := listen(t, cfg.Listen)
			addr := console.Addr().String()
			if step == "resolve" {
				a.registry = nil
			}
			if step != "worker bind" {
				_ = worker.Close()
			}
			if step == "console serve" {
				// The worker will already be serving when console Accept fails.
				_ = console.Close()
			}
			reload, err := a.RunUntilReload(t.Context(), console)
			if reload || err == nil || step == "console TLS" && !strings.Contains(err.Error(), "server certificate") ||
				step == "resolve" && !errors.Is(err, tenancy.ErrUnavailable) || step == "worker bind" && !strings.Contains(err.Error(), "worker listener") ||
				step == "console serve" && !errors.Is(err, net.ErrClosed) {
				t.Errorf("unexpected run result: reload=%t, err=%v", reload, err)
			}
			// Just as in the daemon, the caller owns the console until Serve.
			_ = console.Close()
			_ = worker.Close()
			if err := a.Close(); err != nil {
				t.Fatal(err)
			}
			listen(t, cfg.WorkerListen)
			listen(t, addr)
			checkReleased(t, a, s)
		})
	}
}
