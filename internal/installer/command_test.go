package installer

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/app"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/updates"
)

var errInterrupt = errors.New("injected interruption")
var serviceOwner = owner{991, 991}

const fakeID = "inst_00112233"

type fakeEntry struct {
	fileState
	data []byte
}
type fakeHost struct {
	t                                                    *testing.T
	facts                                                systemInfo
	free                                                 uint64
	busy, untrusted, unitFailure, accountFailure, dbBusy bool
	files                                                map[string]fakeEntry
	states                                               map[string]unitState
	writes                                               []string
	accountExists                                        bool
	fail                                                 int
	after                                                bool
	initCount                                            int
	probeCount                                           int
	hasAdmin                                             bool
	probeError                                           error
	initialized                                          app.InitIdentity
	checkMedia                                           bool
	atLock                                               func()
	// opened is what stands at a path when it is opened, where that differs
	// from what an earlier look at the path saw: a file swapped in between.
	opened map[string]fakeEntry
	// untrustedUnder makes trustedParent fail only for paths below it; mounted
	// names directories with something mounted at or below them; afterMarker runs
	// once a data marker has been written.
	untrustedUnder string
	mounted        map[string]bool
	afterMarker    func()
	// runtimeNotMemory makes the update runtime directory sit on a disk.
	runtimeNotMemory bool
	// detail overrides what unitStatus reports for a unit; invocations counts
	// the non-blocking starts of each.
	detail      map[string]UnitStatus
	invocations map[string]int
	statusError error
	// withoutCertificate is what the server reports it has no certificate for.
	withoutCertificate []string
	// dies makes the injected failure a crash: nothing after it happens either.
	dies bool
	// restartedWith is the configuration the last restart of the server read.
	restartedWith []byte
}

func fresh(t *testing.T) *fakeHost {
	return &fakeHost{t: t, facts: systemInfo{os: "linux", arch: "amd64", root: true, distro: "debian", distroVersion: "13", managerVersion: 257, synchronized: "yes", security: "SELinux not detected; AppArmor enabled."}, free: 4 << 30, files: map[string]fakeEntry{}, states: map[string]unitState{}}
}

func (h *fakeHost) mutate(name string, f func()) error {
	h.writes = append(h.writes, name)
	if h.dies && h.fail > 0 && len(h.writes) > h.fail {
		return errInterrupt
	}
	if h.fail == len(h.writes) && !h.after {
		return errInterrupt
	}
	f()
	if h.fail == len(h.writes) && h.after {
		return errInterrupt
	}
	return nil
}
func (h *fakeHost) info(context.Context) systemInfo { return h.facts }
func (h *fakeHost) space(string) (uint64, error)    { return h.free, nil }
func (h *fakeHost) port(context.Context, string) error {
	if h.busy || h.states[units[0]].active == "active" {
		return errors.New("in use")
	}
	return nil
}
func (h *fakeHost) inspect(n string) (fileState, error) {
	f, ok := h.files[n]
	if !ok {
		return fileState{}, fs.ErrNotExist
	}
	return f.fileState, nil
}
func (h *fakeHost) read(n string, _ int64) ([]byte, error) {
	f, ok := h.files[n]
	if !ok {
		return nil, fs.ErrNotExist
	}
	if !f.mode.IsRegular() {
		return nil, errors.New("not file")
	}
	return append([]byte(nil), f.data...), nil
}
func (h *fakeHost) readTrusted(n string, _ int64, accept func(fileState) error) ([]byte, error) {
	f, ok := h.opened[n]
	if !ok {
		f, ok = h.files[n]
	}
	if !ok {
		return nil, fs.ErrNotExist
	}
	if err := accept(f.fileState); err != nil {
		return nil, err
	}
	if !f.mode.IsRegular() {
		return nil, errors.New("not file")
	}
	return append([]byte(nil), f.data...), nil
}
func (h *fakeHost) empty(n string) (bool, error) {
	for f := range h.files {
		if strings.HasPrefix(f, n+"/") && f != settingsPath {
			return false, nil
		}
	}
	return true, nil
}
func (h *fakeHost) entries(n string) ([]string, error) {
	var names []string
	for p := range h.files {
		if rel, ok := strings.CutPrefix(p, n+"/"); ok && !strings.Contains(rel, "/") {
			names = append(names, rel)
		}
	}
	return names, nil
}
func (h *fakeHost) checkMounts(n string) error {
	if h.mounted[n] {
		return fmt.Errorf("a mount exists at or below %s; unmount it before removal", n)
	}
	return nil
}
func (h *fakeHost) removeEmptyDir(n string) error {
	if names, _ := h.entries(n); len(names) != 0 {
		return syscall.ENOTEMPTY
	}
	return h.remove(n, false)
}
func (h *fakeHost) checkEntrypoints(string) error {
	if h.checkMedia {
		for _, p := range []string{"/media/vernimp-installer", "/media/deploy/install.sh"} {
			if err := protectedEntrypoint(h, p); err != nil {
				return err
			}
		}
	}
	return nil
}
func (h *fakeHost) mkdir(n string, m fs.FileMode, u owner) error {
	if _, ok := h.files[n]; ok {
		return h.metadata(n, m, u)
	}
	return h.mutate("mkdir "+n, func() {
		h.files[n] = fakeEntry{fileState: fileState{mode: m | fs.ModeDir, owner: u, dev: 1, ino: uint64(len(h.writes))}}
	})
}
func (h *fakeHost) metadata(n string, m fs.FileMode, u owner) error {
	f, ok := h.files[n]
	if !ok {
		return fs.ErrNotExist
	}
	m = m | f.mode.Type()
	if f.mode == m && f.owner == u {
		return nil
	}
	return h.mutate("meta "+n, func() { f.mode, f.owner = m, u; h.files[n] = f })
}
func (h *fakeHost) write(n string, b []byte, m fs.FileMode, u owner) error {
	return h.mutate("write "+n, func() {
		h.files[n] = fakeEntry{fileState: fileState{mode: m, owner: u, links: 1}, data: append([]byte(nil), b...)}
	})
}
func (h *fakeHost) link(n, p string) error {
	if h.files[n].target == p {
		return nil
	}
	return h.mutate("link "+n, func() { h.files[n] = fakeEntry{fileState: fileState{mode: fs.ModeSymlink, target: p}} })
}
func (h *fakeHost) remove(n string, tree bool) error {
	// Like the native host, removing an entry of /opt/vernimp needs that
	// directory to exist, even when the entry itself is absent.
	if path.Dir(n) == optDir {
		if _, ok := h.files[optDir]; !ok {
			return errors.New("cannot inspect parent " + optDir)
		}
	}
	if _, ok := h.files[n]; !ok {
		return nil
	}
	return h.mutate("remove "+n, func() {
		delete(h.files, n)
		if tree {
			for p := range h.files {
				if strings.HasPrefix(p, n+"/") {
					delete(h.files, p)
				}
			}
		}
	})
}
func (h *fakeHost) readDataMarker(dir string, expected fileState) (string, error) {
	if h.files[dir].fileState != expected {
		return "", errDataIdentity
	}
	f, ok := h.files[path.Join(dir, dataMarker)]
	if !ok {
		return "", fs.ErrNotExist
	}
	if f.owner.uid != 0 || f.mode != 0o600 || f.links != 1 || !markerPattern.Match(f.data) {
		return "", errDataIdentity
	}
	return string(f.data), nil
}
func (h *fakeHost) writeDataMarker(dir string, _ fileState, token string) error {
	// The native host never replaces a marker: it publishes with a link or a
	// no-replace rename and refuses a directory that already has one.
	if _, exists := h.files[path.Join(dir, dataMarker)]; exists {
		return errDataIdentity
	}
	err := h.write(path.Join(dir, dataMarker), []byte(token), 0o600, rootOwner)
	if err == nil && h.afterMarker != nil {
		h.afterMarker()
	}
	return err
}
func (h *fakeHost) databaseInstance(_ context.Context, dir string, expected fileState) (string, error) {
	if h.files[dir].fileState != expected {
		return "", errDataIdentity
	}
	f, ok := h.files[path.Join(dir, dbName)]
	id, found := strings.CutPrefix(string(f.data), "database fixture instance=")
	if !ok || !found {
		return "", errors.New("no readable database")
	}
	return id, nil
}
func (h *fakeHost) removeDataMarker(dir string, expected fileState) error {
	if h.files[dir].fileState != expected {
		return errDataIdentity
	}
	return h.remove(path.Join(dir, dataMarker), false)
}
func (h *fakeHost) clearQuarantine(dir string) error {
	return h.mutate("clear data", func() {
		f := h.files[dir]
		f.owner, f.mode = rootOwner, fs.ModeDir|0o700
		h.files[dir] = f
		for name := range h.files {
			if strings.HasPrefix(name, dir+"/") && name != path.Join(dir, dataMarker) {
				delete(h.files, name)
			}
		}
	})
}
func (h *fakeHost) moveData(a, b string) error {
	return h.mutate("rename data", func() {
		entries := map[string]fakeEntry{}
		for n, e := range h.files {
			if n == a || strings.HasPrefix(n, a+"/") {
				entries[b+strings.TrimPrefix(n, a)] = e
				delete(h.files, n)
			}
		}
		for n, e := range entries {
			h.files[n] = e
		}
	})
}
func (h *fakeHost) runtimeDirState() (runtimeState, error) {
	e, ok := h.files[updates.Runtime]
	if !ok {
		return runtimeState{}, fs.ErrNotExist
	}
	return runtimeState{fileState: e.fileState, memory: !h.runtimeNotMemory}, nil
}
func (h *fakeHost) ensureRuntimeDir(service owner) error {
	rs, err := h.runtimeDirState()
	if errors.Is(err, fs.ErrNotExist) {
		return h.mutate("mkdir "+updates.Runtime, func() {
			h.files[updates.Runtime] = fakeEntry{fileState: fileState{mode: 0o700 | fs.ModeDir, owner: service, dev: 2, ino: uint64(len(h.writes))}}
		})
	}
	switch verdict, why := judgeRuntime(rs, service, 0); verdict {
	case runtimeIntact:
		return nil
	case runtimeForeign:
		return runtimeRefusal(why)
	}
	return h.mutate("meta "+updates.Runtime, func() {
		e := h.files[updates.Runtime]
		e.owner, e.mode = service, 0o700|fs.ModeDir
		h.files[updates.Runtime] = e
	})
}
func (h *fakeHost) removeRuntimeDir(service owner) (string, error) {
	rs, err := h.runtimeDirState()
	if errors.Is(err, fs.ErrNotExist) {
		return "", nil
	}
	if !rs.mode.IsDir() || !rs.memory || rs.owner != service && rs.owner != rootOwner {
		return fmt.Sprintf("it is owned by uid %d, not by the service account, so the installer did not remove it", rs.owner.uid), nil
	}
	return "", h.mutate("remove "+updates.Runtime, func() {
		for p := range h.files {
			if p == updates.Runtime || strings.HasPrefix(p, updates.Runtime+"/") {
				delete(h.files, p)
			}
		}
	})
}
func (h *fakeHost) installedBundle(dir, arch string) (*Bundle, error) {
	d := h.t.TempDir()
	for name, entry := range h.files {
		if name, ok := strings.CutPrefix(name, dir+"/"); ok && entry.mode.IsRegular() {
			writeTestFile(h.t, d, name, entry.data)
		}
	}
	return VerifyRelease(d, arch)
}
func (h *fakeHost) trustedParent(n string) error {
	if h.untrusted || h.untrustedUnder != "" && (n == h.untrustedUnder || strings.HasPrefix(n, h.untrustedUnder+"/")) {
		return errors.New("untrusted")
	}
	return nil
}
func (h *fakeHost) account(context.Context) (owner, bool, error) {
	if h.accountFailure {
		return owner{}, false, errors.New("invalid account")
	}
	return serviceOwner, h.accountExists, nil
}
func (h *fakeHost) createAccount(_ context.Context, dir string) error {
	return h.mutate("useradd "+dir, func() { h.accountExists = true })
}
func (h *fakeHost) unit(_ context.Context, n string) (unitState, error) {
	if h.unitFailure {
		return unitState{}, errors.New("manager unreachable")
	}
	u := h.states[n]
	if u.active == "" {
		u.active = "inactive"
	}
	if _, ok := h.files[unitDir+n]; ok {
		u.load, u.fragment = "loaded", unitDir+n
	} else if u.fragment == "" || u.fragment == unitDir+n {
		u.load, u.fragment = "not-found", ""
	}
	return u, nil
}
func (h *fakeHost) unitStatus(ctx context.Context, n string) (UnitStatus, error) {
	if h.statusError != nil {
		return UnitStatus{}, h.statusError
	}
	st, err := h.unit(ctx, n)
	if err != nil {
		return UnitStatus{}, err
	}
	u := UnitStatus{Load: st.load, Active: st.active, Fragment: st.fragment, Result: "success", Condition: "yes", Invocation: fmt.Sprintf("run-%d", h.invocations[n])}
	if d, ok := h.detail[n]; ok {
		u = d
	}
	return u, nil
}
func (h *fakeHost) startNoBlock(ctx context.Context, n string) error {
	return h.mutate("start --no-block "+n, func() {
		if h.invocations == nil {
			h.invocations = map[string]int{}
		}
		h.invocations[n]++
	})
}
func (h *fakeHost) control(ctx context.Context, action, n string) error {
	return h.mutate(action+" "+n, func() {
		if action == "daemon-reload" {
			return
		}
		u, _ := h.unit(ctx, n)
		if action == "restart" {
			h.restartedWith = append([]byte(nil), h.files[configPath].data...)
		}
		switch action {
		case "enable":
			u.enabled = "enabled"
		case "disable":
			u.enabled = "disabled"
		case "start", "restart":
			u.active = "active"
		case "stop":
			u.active = "inactive"
		}
		h.states[n] = u
	})
}
func (h *fakeHost) lock() (io.Closer, error) {
	if h.atLock != nil {
		h.atLock()
	}
	return io.NopCloser(strings.NewReader("")), nil
}
func (h *fakeHost) lockData(string) (io.Closer, error) {
	if h.dbBusy {
		return nil, errors.New("database locked")
	}
	return h.lock()
}
func (h *fakeHost) initialize(_ context.Context, cfg app.Config, _ io.Writer, _ clock.Clock, _ string) (app.InitIdentity, error) {
	if _, exists := h.files[cfg.Database]; exists && h.initialized.InstanceID != "" {
		return h.initialized, nil
	}
	err := h.mutate("first init", func() {
		h.initCount++
		h.initialized = app.InitIdentity{InstanceID: fakeID, CAPEM: []byte("public CA fixture")}
		key := make([]byte, 32)
		_, err := rand.Read(key)
		require(h.t, err)
		h.files[keyPath] = fakeEntry{fileState: fileState{mode: 0o600, owner: rootOwner, links: 1}, data: key}
		h.files[cfg.Database] = fakeEntry{fileState: fileState{mode: 0o600, owner: rootOwner}, data: []byte("database fixture instance=" + fakeID)}
	})
	return h.initialized, err
}
func (h *fakeHost) health(_ context.Context, _ clock.Clock, a Answers, ca []byte, v string) (bool, error) {
	h.probeCount++
	if _, err := h.inspect(statePath); err != nil || !bytes.Equal(ca, h.initialized.CAPEM) || h.files[current].target != "releases/"+v || h.states[units[0]].active != "active" {
		return false, errors.New("invalid health probe")
	}
	return !h.hasAdmin, h.probeError
}

func (h *fakeHost) uncovered(context.Context, clock.Clock, Answers, []byte, string) ([]string, error) {
	return h.withoutCertificate, h.probeError
}

type steppingClock struct{ *clock.Fake }

func (s steppingClock) Sleep(ctx context.Context, d time.Duration) error {
	s.Advance(d)
	return ctx.Err()
}
func fakeClock() steppingClock {
	return steppingClock{clock.NewFake(time.Date(2026, 12, 9, 0, 0, 0, 0, time.UTC))}
}
func runHost(h *fakeHost, in string, args ...string) (string, error) {
	var buf bytes.Buffer
	c := command{host: h, in: bufio.NewScanner(strings.NewReader(in)), out: &buf, clk: fakeClock()}
	if len(args) >= 3 && args[0] == "install" && args[1] == "--release" && !strings.Contains(strings.Join(args, "\x00"), "--archive") {
		raw, err := os.ReadFile(filepath.Join(args[2], manifestName))
		require(h.t, err)
		var m manifest
		require(h.t, decode(raw, &m))
		a, sum := testArchive(h.t, args[2], m.Arch)
		args = append(append([]string(nil), args...), "--archive", a, "--expect-sha256", sum)
	}
	for i := 1; i+1 < len(args); i++ {
		if args[i] == "--archive" {
			signature := args[i+1] + ".sig.json"
			if _, err := os.Stat(signature); err == nil {
				c.loadTrust = func() (updates.Trust, error) {
					_, trust := testMediaKeys()
					return trust, nil
				}
				args = append(args, "--signature", signature)
			} else {
				c.loadTrust = func() (updates.Trust, error) { return updates.Trust{}, nil }
				args = append(args, "--allow-unsigned-development")
			}
			break
		}
	}
	var err error
	if len(args) == 2 && args[0] == "repair" && args[1] == "--rebind-data" {
		// Exercise the rebind state machine separately from the CLI terminal gate.
		err = c.rebind(context.Background())
	} else if len(args) == 2 && args[0] == "uninstall" && args[1] == "--purge" {
		// Exercise the uninstall state machine separately from the CLI terminal gate.
		err = c.uninstall(context.Background(), true)
	} else {
		err = c.run(context.Background(), args)
	}
	return buf.String(), err
}
func installHost(t *testing.T, h *fakeHost, dir string) {
	t.Helper()
	_, err := runHost(h, "\n\n\n", "install", "--release", dir)
	require(t, err)
}

func TestInstallFreshThenNoChangesAndStatus(t *testing.T) {
	t.Parallel()
	d, _ := testRelease(t, "amd64")
	h := fresh(t)
	installHost(t, h, d)
	if h.files[current].target != "releases/"+testVersion || h.files[defaultData].owner != serviceOwner || h.files[keyPath].owner != rootOwner || h.files[configPath].mode.Perm() != 0o640 || !h.states[units[2]].wanted() || h.initCount != 1 || h.probeCount != 1 {
		t.Fatalf("wrong installed state: operations %v", h.writes)
	}
	before := len(h.writes)
	out, err := runHost(h, "", "install", "--release", d)
	require(t, err)
	if len(h.writes) != before || !strings.Contains(out, "nothing changed") {
		t.Fatal("second install modified the host", out)
	}
	out, err = runHost(h, "", "status")
	require(t, err)
	if len(h.writes) != before || !strings.Contains(out, "Version: "+testVersion) || !strings.Contains(out, "vernimpd-backup.timer: load=loaded active=active enabled=enabled") {
		t.Fatal("unexpected status", out)
	}
}

func TestInstallResumesBeforeAndAfterEveryRecordedMutation(t *testing.T) {
	t.Parallel()
	d, _ := testRelease(t, "amd64")
	baseline := fresh(t)
	installHost(t, baseline, d)
	for idx, action := range baseline.writes {
		for _, after := range []bool{false, true} {
			t.Run(fmt.Sprintf("%02d %s after=%t", idx+1, action, after), func(t *testing.T) {
				h := fresh(t)
				h.fail, h.after = idx+1, after
				_, err := runHost(h, "\n\n\n", "install", "--release", d)
				if !errors.Is(err, errInterrupt) {
					t.Fatalf("expected interruption at %s: %v", action, err)
				}
				h.fail = 0
				installHost(t, h, d)
				if h.initCount != 1 || !h.states[units[0]].wanted() || !h.states[units[2]].wanted() || h.files[defaultData].owner != serviceOwner {
					t.Fatal("did not reconcile", h.writes)
				}
			})
		}
	}
}

func TestPreflightFindingsAndForcedRecord(t *testing.T) {
	t.Parallel()
	d, _ := testRelease(t, "amd64")
	for _, tc := range []struct {
		name, want string
		stop       bool
		alter      func(*fakeHost)
	}{
		{"distro", "Use --force-unsupported", true, func(h *fakeHost) { h.facts.distro = "elsewhere" }},
		{"systemd version", "does not support LoadCredential", true, func(h *fakeHost) { h.facts.managerVersion = 246 }},
		{"no manager", "running systemd manager could not be queried", true, func(h *fakeHost) { h.facts.managerVersion = 0 }},
		{"low disk", "512 MiB free", true, func(h *fakeHost) { h.free = 1 }},
		{"port", "cannot bind", true, func(h *fakeHost) { h.busy = true }},
		{"not root", "not running as root", true, func(h *fakeHost) { h.facts.root = false }},
		{"clock", "Clock synchronisation could not be confirmed", false, func(h *fakeHost) { h.facts.synchronized = "no" }},
		{"security", "SELinux is enforcing", false, func(h *fakeHost) { h.facts.security = "SELinux is enforcing." }},
		{"parent", "root-controlled parent", true, func(h *fakeHost) { h.untrusted = true }},
		{"existing", "already exists", true, func(h *fakeHost) { h.files[configPath] = fakeEntry{} }},
		{"unit query", "state could not be established", true, func(h *fakeHost) { h.unitFailure = true }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := fresh(t)
			tc.alter(h)
			out, err := runHost(h, "", "preflight", "--release", d)
			if (err != nil) != tc.stop || !strings.Contains(out, tc.want) || len(h.writes) != 0 {
				t.Fatalf("preflight: %v\n%s\nwrites: %v", err, out, h.writes)
			}
		})
	}
	h := fresh(t)
	h.facts.distro = "elsewhere"
	h.facts.managerVersion = 246
	out, err := runHost(h, "\n\n\n", "install", "--release", d, "--force-unsupported")
	require(t, err)
	if !strings.Contains(out, "WARNING") || !bytes.Contains(h.files[statePath].data, []byte(`"forced_unsupported": true`)) {
		t.Fatal("forced state not recorded")
	}
}

func TestInstallChecksReleaseAndTerminalBeforeAnyMutation(t *testing.T) {
	t.Parallel()
	d, _ := testRelease(t, "arm64")
	h := fresh(t)
	if _, err := runHost(h, "", "install", "--release", d); err == nil || len(h.writes) != 0 {
		t.Fatal("wrong arch was not refused before changes", err, h.writes)
	}
	d, _ = testRelease(t, "amd64")
	f, err := os.Create(filepath.Join(t.TempDir(), "redirected"))
	require(t, err)
	defer f.Close()
	c := command{host: h, in: bufio.NewScanner(strings.NewReader("\n\n\n")), out: f, clk: fakeClock()}
	a, sum := testArchive(t, d, "amd64")
	c.loadTrust = func() (updates.Trust, error) {
		_, trust := testMediaKeys()
		return trust, nil
	}
	if err := c.run(context.Background(), []string{"install", "--release", d, "--archive", a, "--expect-sha256", sum, "--signature", a + ".sig.json"}); err == nil || !strings.Contains(err.Error(), "terminal only") || len(h.writes) != 0 {
		t.Fatal("redirect accepted", err, h.writes)
	}
	r, w, err := os.Pipe()
	require(t, err)
	defer r.Close()
	defer w.Close()
	if err := app.CheckInitTerminal(w); err == nil {
		t.Fatal("pipe accepted as a terminal")
	}
}

func TestAnswersCustomDataAndRepairPreservesStateContents(t *testing.T) {
	t.Parallel()
	d, _ := testRelease(t, "amd64")
	h := fresh(t)
	a := Answers{Listen: "10.20.30.40:9443", AllowedHosts: []string{"10.20.30.40", "console.example.test"}, DataDir: "/srv/console-data"}
	giveAnswers(h, string(jsonFile(a)))
	_, err := runHost(h, "", "install", "--release", d, "--answers", answersPath)
	require(t, err)
	config := h.files[configPath]
	for _, n := range units[:2] {
		u := h.files[unitDir+n].data
		if !bytes.Contains(u, []byte("ReadWritePaths="+a.DataDir)) || bytes.Contains(u, []byte("StateDirectory=vernimp")) {
			t.Fatal("wrong unit path", n)
		}
	}
	if !bytes.Contains(h.files[unitDir+units[1]].data, []byte("-out "+path.Join(a.DataDir, "backups"))) {
		t.Fatal("backup output not configured")
	}
	config.data = bytes.Replace(config.data, []byte(`"tick_seconds": 0`), []byte(`"tick_seconds": 7`), 1)
	config.mode = 0o644
	h.files[configPath] = config
	delete(h.files, unitDir+units[1])
	delete(h.files, current)
	beforeKey := h.files[keyPath].data
	beforeDB := h.files[path.Join(a.DataDir, dbName)].data
	_, err = runHost(h, "", "repair")
	require(t, err)
	if h.files[current].target == "" || h.files[unitDir+units[1]].data == nil || h.files[configPath].mode != 0o640 || !bytes.Equal(config.data, h.files[configPath].data) || !bytes.Equal(beforeKey, h.files[keyPath].data) || !bytes.Equal(beforeDB, h.files[path.Join(a.DataDir, dbName)].data) {
		t.Fatal("repair touched storage or failed to repair")
	}
	p := path.Join(releases, testVersion, "deploy", units[0])
	bad := h.files[p]
	bad.data = append(bad.data, '!')
	h.files[p] = bad
	before := len(h.writes)
	if _, err := runHost(h, "", "repair"); err == nil || len(h.writes) != before {
		t.Fatal("repair trusted tampered installed media", err)
	}
}

func TestReadinessFailureLeavesTimerUnstartedAndResumesWithoutInit(t *testing.T) {
	t.Parallel()
	d, _ := testRelease(t, "amd64")
	h := fresh(t)
	h.probeError = errors.New("not ready")
	_, err := runHost(h, "\n\n\n", "install", "--release", d)
	if err == nil || !strings.Contains(err.Error(), "readiness") || h.states[units[2]].wanted() || h.probeCount != 31 {
		t.Fatal("wrong blocked state", err, h.probeCount)
	}
	h.probeError = nil
	installHost(t, h, d)
	if h.initCount != 1 || !h.states[units[2]].wanted() {
		t.Fatal("did not resume after readiness")
	}
}

func TestUninstallRetainsAndPurgeRefusesRunningWrongIDAndForeignData(t *testing.T) {
	t.Parallel()
	d, _ := testRelease(t, "amd64")
	h := fresh(t)
	installHost(t, h, d)
	before := len(h.writes)
	if _, err := runHost(h, fakeID+"\n", "uninstall", "--purge"); err == nil || len(h.writes) != before {
		t.Fatal("purged while running")
	}
	out, err := runHost(h, "", "uninstall")
	require(t, err)
	if !strings.Contains(out, "Kept configuration") || h.files[configPath].data == nil || h.files[keyPath].data == nil || h.files[defaultData+"/"+dbName].data == nil {
		t.Fatal("ordinary uninstall did not retain state", out)
	}
	if _, exists := h.files[optDir]; exists {
		t.Fatal("release was not removed")
	}
	before = len(h.writes)
	if _, err := runHost(h, "wrong\n", "uninstall", "--purge"); err == nil || len(h.writes) != before {
		t.Fatal("purged without matching ID")
	}
	h.dbBusy = true
	if _, err := runHost(h, fakeID+"\n", "uninstall", "--purge"); err == nil || len(h.writes) != before {
		t.Fatal("purged with a busy DB")
	}
	h.dbBusy = false
	original := h.files[defaultData]
	different := original
	different.ino++
	h.files[defaultData] = different
	if _, err := runHost(h, fakeID+"\n", "uninstall", "--purge"); err == nil || len(h.writes) != before {
		t.Fatal("purged a replacement directory")
	}
	h.files[defaultData] = original
	// Fail after quarantine rename and resume with fresh confirmation.
	h.fail, h.after = before+3, true
	if _, err := runHost(h, fakeID+"\n", "uninstall", "--purge"); !errors.Is(err, errInterrupt) {
		t.Fatalf("want interrupted purge: %v", err)
	}
	h.fail = 0
	out, err = runHost(h, fakeID+"\n", "uninstall", "--purge")
	require(t, err)
	if !strings.Contains(out, "Purged managed data") || !h.accountExists {
		t.Fatal(out)
	}
	for _, p := range []string{defaultData, defaultData + ".vernimp-purge", configPath, keyPath, caPath, statePath} {
		if _, exists := h.files[p]; exists {
			t.Errorf("purge left %s", p)
		}
	}
	installHost(t, h, d)
}
