package app

import (
	"bytes"
	"context"
	"crypto/rand"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/dnsprovider"
	"github.com/Rismondo-NET/VERNIMP/internal/logging"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/dbfixture"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

// site is one installation directory: a configuration whose files do not exist
// yet, a fake clock, and the output of everything run against it.
type site struct {
	t      *testing.T
	dir    string
	cfg    Config
	clk    *clock.Fake
	logs   *syncBuffer
	stdout *syncBuffer
}

func newSite(t *testing.T) *site {
	t.Helper()
	dir := t.TempDir()
	s := &site{t: t, dir: dir, clk: clock.NewFake(clock.Real().Now().Add(time.Hour)), logs: &syncBuffer{}, stdout: &syncBuffer{}}
	s.cfg = siteConfig(dir)
	return s
}

// The internal CA permits private IP SANs. The simulated console and its
// uncovered neighbour are certificate names only. Listeners use loopback.
func siteIPv4() netip.Addr {
	return netip.AddrFrom4([4]byte{192, 168, 42, 17})
}

func siteConfig(dir string) Config {
	return Config{
		Listen:       "127.0.0.1:0",
		Database:     filepath.Join(dir, "state", "vernimp.db"),
		KEKFile:      filepath.Join(dir, "etc", "kek"),
		AllowedHosts: []string{"console.lab.test", siteIPv4().String(), "127.0.0.1"},
	}
}

// newSeededSite prepares a fresh site with an isolated copy of the empty
// migrated schema and a fresh random key-encryption key. Tests that exercise
// first-time installation or schema upgrades use newSite instead.
func newSeededSite(t *testing.T) *site {
	t.Helper()
	s := newSite(t)
	if err := os.MkdirAll(filepath.Dir(s.cfg.Database), 0o750); err != nil {
		t.Fatal(err)
	}
	dbfixture.Seed(t, s.cfg.Database)
	if err := os.MkdirAll(filepath.Dir(s.cfg.KEKFile), 0o700); err != nil {
		t.Fatal(err)
	}
	key := make([]byte, vault.KeySize)
	if _, err := rand.Read(key); err != nil {
		t.Fatal(err)
	}
	defer clear(key)
	if err := os.WriteFile(s.cfg.KEKFile, key, 0o600); err != nil {
		t.Fatal(err)
	}
	return s
}

type initializedSiteSeed struct {
	now    time.Time
	db     []byte
	anchor []byte
	key    []byte
}

// initializedSiteTemplate runs a real first-time Init once per test binary on
// the default site configuration and captures the resulting closed database,
// audit anchor and test KEK. Each test copies those bytes into its own isolated
// t.TempDir so it opens a completely independent database without repeating
// Init's Argon2id dummy hash and CA key generation on every test.
var initializedSiteTemplate = sync.OnceValues(func() (initializedSiteSeed, error) {
	dir, err := os.MkdirTemp("", "vernimp-app-init-")
	if err != nil {
		return initializedSiteSeed{}, err
	}
	defer os.RemoveAll(dir)
	now := clock.Real().Now().Add(time.Hour)
	cfg := siteConfig(dir)
	opt := InitOptions{
		Stdout:  &syncBuffer{},
		Log:     logging.New(&syncBuffer{}, slog.LevelDebug),
		Clock:   clock.NewFake(now),
		Version: "test",
	}
	if err := Init(context.Background(), cfg, opt); err != nil {
		return initializedSiteSeed{}, err
	}
	db, err := os.ReadFile(cfg.Database)
	if err != nil {
		return initializedSiteSeed{}, err
	}
	key, err := os.ReadFile(cfg.KEKFile)
	if err != nil {
		return initializedSiteSeed{}, err
	}
	anchor, err := os.ReadFile(cfg.Database + ".audit-anchor")
	if err != nil && !os.IsNotExist(err) {
		return initializedSiteSeed{}, err
	}
	return initializedSiteSeed{now: now, db: db, anchor: anchor, key: key}, nil
})

func newInitializedSite(t *testing.T) *site {
	t.Helper()
	seed, err := initializedSiteTemplate()
	if err != nil {
		t.Fatal(err)
	}
	return seed.copySite(t)
}

// Capture only a closed synthetic installation. Each copy owns its clock,
// anchor, database and key file, even when subtests run concurrently.
func (s *site) closedSeed() initializedSiteSeed {
	s.t.Helper()
	splitCheck(s.t, splitClosedSidecars(s.cfg.Database))
	return initializedSiteSeed{now: s.clk.Now(), db: s.read(s.cfg.Database),
		anchor: s.read(s.cfg.Database + ".audit-anchor"), key: s.read(s.cfg.KEKFile)}
}

func (seed initializedSiteSeed) copySite(t *testing.T) *site {
	t.Helper()
	s := newSite(t)
	s.clk = clock.NewFake(seed.now)
	if err := os.MkdirAll(filepath.Dir(s.cfg.Database), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(s.cfg.Database, seed.db, 0o600); err != nil {
		t.Fatal(err)
	}
	if len(seed.anchor) > 0 {
		if err := os.WriteFile(s.cfg.Database+".audit-anchor", seed.anchor, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.MkdirAll(filepath.Dir(s.cfg.KEKFile), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(s.cfg.KEKFile, seed.key, 0o600); err != nil {
		t.Fatal(err)
	}
	return s
}

func (s *site) initOptions() InitOptions {
	return InitOptions{Stdout: s.stdout, Log: logging.New(s.logs, slog.LevelDebug), Clock: s.clk, Version: "test"}
}

// init runs `vernimpd init` and returns what it printed to the terminal.
func (s *site) init(opt func(*InitOptions)) (string, error) {
	s.t.Helper()
	o := s.initOptions()
	o.Stdout = &syncBuffer{}
	if opt != nil {
		opt(&o)
	}
	err := Init(context.Background(), s.cfg, o)
	return o.Stdout.(*syncBuffer).String(), err
}

func (s *site) mustInit() string {
	s.t.Helper()
	out, err := s.init(nil)
	if err != nil {
		// A late failure can follow the one-time bootstrap output.
		s.t.Fatalf("init: %v", err)
	}
	return out
}

// open starts the application as the server does, without serving.
func (s *site) open() *App {
	s.t.Helper()
	a, err := New(context.Background(), s.cfg, Options{Clock: s.clk, Adapters: adapters.NewRegistry(), DNS: dnsprovider.NewRegistry(),
		Log: logging.New(s.logs, slog.LevelDebug), Version: "test", HostResolvers: func() []string { return nil }})
	if err != nil {
		s.t.Fatalf("open: %v", err)
	}
	return a
}

func (s *site) read(path string) []byte {
	s.t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		s.t.Fatal(err)
	}
	return b
}

func logging2(s *site) *slog.Logger { return logging.New(s.logs, slog.LevelDebug) }
