package app

import (
	"bytes"
	"context"
	"log/slog"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/dnsprovider"
	"github.com/Rismondo-NET/VERNIMP/internal/logging"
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
	s.cfg = Config{
		Listen:       "127.0.0.1:0",
		Database:     filepath.Join(dir, "state", "vernimp.db"),
		KEKFile:      filepath.Join(dir, "etc", "kek"),
		AllowedHosts: []string{"console.lab.test", "192.168.218.24", "127.0.0.1"},
		ServiceUser:  "",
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
		s.t.Fatalf("init: %v\n%s", err, out)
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
