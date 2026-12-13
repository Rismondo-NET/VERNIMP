package updater

import (
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/app"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/updates"
)

var testSigning = sync.OnceValues(func() (ed25519.PrivateKey, updates.Trust) {
	publisher, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		panic(err)
	}
	recovery, _, err := ed25519.GenerateKey(nil)
	if err != nil {
		panic(err)
	}
	trust, err := updates.NewTrust(publisher, recovery)
	if err != nil {
		panic(err)
	}
	return key, trust
})

func signCandidate(c updates.Candidate, manifest string) *updates.Signature {
	key, _ := testSigning()
	proof, err := updates.SignRelease(c.Identity(), manifest, key, nil)
	if err != nil {
		panic(err)
	}
	return proof
}

// fakeInstaller records every call the updater makes on the installer's host
// adapter and keeps the little state those calls change (hold, stop marker,
// release link, installer inventory). A call can be made to fail.
type fakeInstaller struct {
	mu          sync.Mutex
	calls       []string
	failures    map[string]error // key: the call as recorded; fails once
	sticky      map[string]error // fails every time
	version     string
	manifest    string
	instance    string
	uid         int
	lab         bool
	held        bool
	stopped     bool
	link        string
	linkTrail   []string
	journal     []byte
	status      []byte
	transaction []byte
	pruned      []string
	layout      error
	writes      int
	failWrite   int // the journal write with this number (1-based) fails
	ready       func(version string, pending bool) (bool, error)
}

func newFakeInstaller() *fakeInstaller {
	return &fakeInstaller{failures: map[string]error{}, sticky: map[string]error{}, version: "1.0.0", manifest: strings.Repeat("c", 64), instance: "inst_test", uid: os.Getuid(), link: "1.0.0",
		ready: func(string, bool) (bool, error) { return true, nil }}
}

func (f *fakeInstaller) Lab() bool { return f.lab }

func (f *fakeInstaller) record(call string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, call)
	if err := f.sticky[call]; err != nil {
		return err
	}
	err := f.failures[call]
	delete(f.failures, call)
	return err
}

func (f *fakeInstaller) Version() string         { return f.version }
func (f *fakeInstaller) Instance() string        { return f.instance }
func (f *fakeInstaller) UID() int                { return f.uid }
func (f *fakeInstaller) CurrentManifest() string { return f.manifest }
func (f *fakeInstaller) CheckUpdateLayout() error {
	_ = f.record("CheckUpdateLayout")
	return f.layout
}
func (f *fakeInstaller) ReadJournal() ([]byte, error) {
	if f.journal == nil {
		return nil, fs.ErrNotExist
	}
	return f.journal, nil
}
func (f *fakeInstaller) WriteJournal(b []byte) error {
	if err := f.record("WriteJournal"); err != nil {
		return err
	}
	f.writes++
	if f.writes == f.failWrite {
		return errors.New("simulated crash while writing the journal")
	}
	f.journal = append([]byte(nil), b...)
	return nil
}
func (f *fakeInstaller) WriteTransaction(b []byte) error {
	f.transaction = append([]byte(nil), b...)
	return f.record("WriteTransaction")
}
func (f *fakeInstaller) WriteStatus(b []byte) error {
	f.status = append([]byte(nil), b...)
	return nil
}
func (f *fakeInstaller) AllowBoot(allow bool) error {
	err := f.record(fmt.Sprintf("AllowBoot %t", allow))
	if err == nil {
		f.stopped = !allow
	}
	return err
}
func (f *fakeInstaller) Hold(on bool) error {
	err := f.record(fmt.Sprintf("Hold %t", on))
	if err == nil {
		f.held = on
	}
	return err
}
func (f *fakeInstaller) Control(_ context.Context, action, unit string) error {
	return f.record("Control " + action + " " + unit)
}
func (f *fakeInstaller) CheckReady(_ context.Context, version string, pending bool) (bool, error) {
	_ = f.record(fmt.Sprintf("CheckReady %s %t", version, pending))
	return f.ready(version, pending)
}
func (f *fakeInstaller) Switch(version, manifest string) error {
	err := f.record("Switch " + version)
	if err == nil {
		f.link = version
		f.linkTrail = append(f.linkTrail, version)
	}
	return err
}
func (f *fakeInstaller) CommitVersion(version, manifest string) error {
	err := f.record("CommitVersion " + version)
	if err == nil {
		f.version, f.manifest = version, manifest
	}
	return err
}
func (f *fakeInstaller) RefreshUpdater() error { return f.record("RefreshUpdater") }
func (f *fakeInstaller) Prune(version string) error {
	err := f.record("Prune " + version)
	if err == nil {
		f.pruned = append(f.pruned, version)
	}
	return err
}
func (f *fakeInstaller) log() string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return strings.Join(f.calls, "\n")
}
func (f *fakeInstaller) reset() {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = nil
}

// fakeSystem plays systemd for the helper units: every start runs the unit's
// script, a list of statuses that successive UnitStatus calls return, the last
// one staying. Without a script a unit is inactive and was never run.
type fakeSystem struct {
	mu      sync.Mutex
	units   map[string]*fakeUnit
	reloads int
	starts  []string
	// onStart runs when a unit is started (it may write the result file).
	onStart func(unit string)
	fragDir string
	failure map[string]error
	// keepLoaded turns the unloading of finished units off.
	keepLoaded bool
}

type fakeUnit struct {
	base   UnitStatus
	script []UnitStatus
	next   int
	active bool
	// runs counts the starts; every start is a new invocation, whatever the
	// script calls it.
	runs int
}

func newFakeSystem(unitDir string) *fakeSystem {
	s := &fakeSystem{units: map[string]*fakeUnit{}, fragDir: unitDir, failure: map[string]error{}}
	return s
}

func (s *fakeSystem) unit(name string) *fakeUnit {
	u := s.units[name]
	if u == nil {
		u = &fakeUnit{base: UnitStatus{Load: "loaded", Active: "inactive", Result: "success", Fragment: s.fragDir + "/" + name, Condition: "yes"}}
		s.units[name] = u
	}
	return u
}

func (s *fakeSystem) UnitStatus(_ context.Context, name string) (UnitStatus, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.failure["status "+name]; err != nil {
		return UnitStatus{}, err
	}
	u := s.unit(name)
	if !u.active || len(u.script) == 0 {
		return u.base, nil
	}
	st := u.script[min(u.next, len(u.script)-1)]
	u.next++
	switch {
	case strings.HasPrefix(st.Invocation, "="): // a literal, shared by every start
		st.Invocation = st.Invocation[1:]
	case st.Invocation != "":
		st.Invocation = fmt.Sprintf("%s#%d", st.Invocation, u.runs)
	}
	if st.Fragment == "" {
		st.Fragment = u.base.Fragment
	}
	if u.next >= len(u.script) {
		u.base = st
		u.active = false
	}
	// systemd unloads a finished oneshot that nothing references, and a unit
	// that is loaded again has lost its exit status and its invocation: it reads
	// as if it had never run (the review's finding 1). A failed unit is kept.
	if !s.keepLoaded && u.next >= len(u.script) && st.Active == "inactive" && st.Result == "success" && st.ExecStatus == 0 && st.Condition != "no" {
		st = UnitStatus{Load: "loaded", Active: "inactive", Result: "success", Condition: "no", Fragment: st.Fragment}
		u.base = st
	}
	return st, nil
}

func (s *fakeSystem) StartUnit(_ context.Context, name string) error {
	s.mu.Lock()
	s.starts = append(s.starts, name)
	err := s.failure["start "+name]
	u := s.unit(name)
	u.active, u.next = true, 0
	u.runs++
	hook := s.onStart
	s.mu.Unlock()
	if hook != nil {
		hook(name)
	}
	return err
}

func (s *fakeSystem) ReloadUnits(context.Context) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.reloads++
	return s.failure["reload"]
}

// runOf returns the statuses of one helper run: n polls while it runs, then the
// end state.
func runOf(invocation string, running int, end UnitStatus) []UnitStatus {
	var out []UnitStatus
	for range running {
		out = append(out, UnitStatus{Load: "loaded", Active: "activating", Result: "success", Invocation: invocation, Condition: "yes"})
	}
	end.Invocation = invocation
	if end.Load == "" {
		end.Load = "loaded"
	}
	return append(out, end)
}

func okEnd() UnitStatus { return UnitStatus{Active: "inactive", Result: "success", Condition: "yes"} }

// testHost assembles a managedHost on a temporary tree. The fake clock is real
// time with a 1 ms poll: nothing waits on a clock that does not move.
func testHost(t *testing.T) (managedHost, *fakeInstaller, *fakeSystem) {
	t.Helper()
	asRoot(t)
	dir := t.TempDir()
	p := paths{runtime: filepath.Join(dir, "run"), units: filepath.Join(dir, "units"), releases: filepath.Join(dir, "releases"), current: filepath.Join(dir, "current"), staging: filepath.Join(dir, "staging"), update: filepath.Join(dir, "update")}
	for _, d := range []string{p.runtime, p.units, p.releases, p.staging, filepath.Join(p.update, updates.Inbox)} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	for _, d := range []string{p.units, p.releases} {
		if err := os.Chmod(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	inst, sys := newFakeInstaller(), newFakeSystem(p.units)
	tm := DefaultTiming()
	tm.Poll, tm.Grace, tm.Backup, tm.Restore = time.Millisecond, 200*time.Millisecond, 3*time.Second, 3*time.Second
	tm.Drain, tm.Ready, tm.RollbackReady = time.Second, time.Second, time.Second
	n := 0
	h := managedHost{inst: inst, sys: sys, cfg: app.Config{Database: filepath.Join(dir, "data", "vernimp.db")}, clk: clock.Real(), timing: tm, paths: p, arch: "amd64",
		nonce: func() string { n++; return fmt.Sprintf("%032x", n) }}
	h.trust = func() (updates.Trust, error) {
		_, trust := testSigning()
		return trust, nil
	}
	return h, inst, sys
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func isErr(err error, target error) bool { return errors.Is(err, target) }

var errUnit = errors.New("simulated systemd failure")
