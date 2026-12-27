package installer

import (
	"bytes"
	"context"
	"errors"
	"io/fs"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/app"
	serviceunits "github.com/Rismondo-NET/VERNIMP/internal/installer/units"
	"github.com/Rismondo-NET/VERNIMP/internal/updates"
)

type tenantFixture struct {
	*fakeHost
	checks                      int
	checkError                  error
	afterCheck                  func()
	managerBlocked, afterReload bool
	// upgrades records each transient upgrade step; upgradeError decides it.
	upgrades     [][]string
	upgradeError func(args []string) error
	foreignExe   bool
	// committed is the service's published new ready; lostAnswer makes a
	// failed commit report an error after it took effect.
	committed, lostAnswer bool
	// consumed: a commit stopped between consuming the old stop and publishing.
	consumed, consumeOnly bool
	// stale: systemd has not read the present drop-in. failReload interrupts
	// the next daemon-reload.
	stale, failReload bool
}

func (h *tenantFixture) write(name string, data []byte, mode fs.FileMode, own owner) error {
	err := h.fakeHost.write(name, data, mode, own)
	h.stale = h.stale || err == nil && name == tenantDrop
	return err
}

func (h *tenantFixture) control(ctx context.Context, action, name string) error {
	if action == "daemon-reload" {
		if h.failReload {
			h.failReload = false
			return errInterrupt
		}
		h.stale = false
	}
	return h.fakeHost.control(ctx, action, name)
}

func (h *tenantFixture) runningFrom(string) error {
	if h.foreignExe {
		return errTenantLayout
	}
	return nil
}

func (h *tenantFixture) tenantUpgrade(_ context.Context, args []string, _ time.Duration) error {
	if !approvedTenantUpgrade(args) {
		h.t.Fatal("unapproved upgrade command")
	}
	h.upgrades = append(h.upgrades, args)
	// A model of the service: commit publishes the new ready (even when the
	// answer is lost), confirm only reads it, rollback refuses after it.
	verb := args[len(args)-5]
	switch verb {
	case "tenant-upgrade-confirm":
		if h.committed {
			return nil
		}
		return errors.New("not committed")
	case "tenant-upgrade-rollback":
		if h.committed || h.consumed {
			return errors.New("refused")
		}
	case "tenant-upgrade-forward-only":
		if h.committed || h.consumed {
			return nil
		}
		return errors.New("way back open")
	}
	var err error
	if h.upgradeError != nil {
		err = h.upgradeError(args)
	}
	if verb == "tenant-upgrade-commit" && h.consumeOnly {
		h.consumed = true
		return errors.New("interrupted after consuming")
	}
	if verb == "tenant-upgrade-commit" && (err == nil || h.lostAnswer) {
		h.committed = true
	}
	return err
}

func (h *tenantFixture) tenantCheck(context.Context) error {
	h.checks++
	if h.afterCheck != nil {
		h.afterCheck()
	}
	return h.checkError
}

func (h *tenantFixture) tenantManager(_ context.Context, installed bool) bool {
	_, found := h.files[tenantDrop]
	return !h.managerBlocked && !h.stale && (!installed || !h.afterReload) && found == installed
}

func (h *tenantFixture) publishTenant(data []byte) error {
	if _, exists := h.files[tenantDrop]; exists {
		return errInterrupt
	}
	if _, exists := h.files[tenantDropDir]; !exists { // the native host makes it here
		h.files[tenantDropDir] = fakeEntry{fileState: fileState{mode: fs.ModeDir | 0755, owner: rootOwner}}
	}
	return h.write(tenantDrop, data, 0644, rootOwner)
}

func newTenantFixture(t *testing.T) *tenantFixture {
	t.Helper()
	d, _ := testRelease(t, "amd64")
	h := fresh(t)
	installHost(t, h, d)
	h.files["/srv"] = fakeEntry{fileState: fileState{mode: fs.ModeDir | 0755, dev: 1}}
	h.files[tenantRoot] = fakeEntry{fileState: fileState{mode: fs.ModeDir | 0755, dev: 2}}
	for _, name := range units {
		enabled := "static"
		if slices.Contains([]string{"vernimpd.service", "vernimpd-backup.timer", "vernimp-updater.service", "vernimp-updater.path"}, name) {
			enabled = "disabled"
		}
		h.states[name] = unitState{active: "inactive", enabled: enabled}
	}
	h.writes = nil
	return &tenantFixture{fakeHost: h}
}

func (h *tenantFixture) run(ctx context.Context, args ...string) (string, error) {
	var out bytes.Buffer
	cmd := command{host: h, out: &out, clk: fakeClock()}
	err := cmd.run(ctx, append([]string{"tenant-service"}, args...))
	return out.String(), err
}

func TestTenantService(t *testing.T) {
	t.Parallel()
	h := newTenantFixture(t)
	out, err := h.run(t.Context())
	if err != nil {
		t.Fatalf("install: %v (%s)", err, out)
	}
	if got := h.files[tenantDrop]; string(got.data) != tenantUnit || got.owner != rootOwner || got.mode != 0644 ||
		h.checks != 1 || !slices.Equal(h.writes, []string{"write " + tenantDrop, "daemon-reload "}) ||
		!strings.Contains(out, "disabled and stopped") {
		t.Fatal("unexpected installation effects")
	}
	if _, err = h.run(t.Context()); err == nil || h.checks != 1 {
		t.Fatal("drop-in replaced")
	}
	for _, cmd := range []string{"repair", "reconfigure", "uninstall"} {
		if _, err = runHost(h.fakeHost, "", cmd); err == nil {
			t.Fatalf("allowed %s", cmd)
		}
	}
	if host, err := openUpdateHost(t.Context(), fakeClock(), h); err == nil {
		_ = host.Close()
		t.Fatal("allowed ordinary update")
	}
	if len(h.writes) != 2 {
		t.Fatal("unexpected maintenance writes")
	}
}

func TestTenantServiceRefusals(t *testing.T) {
	t.Parallel()
	for name, change := range map[string]func(*tenantFixture){
		"non-root":            func(h *tenantFixture) { h.facts.root = false },
		"windows":             func(h *tenantFixture) { h.facts.os = "windows" },
		"unsupported-manager": func(h *tenantFixture) { h.facts.managerVersion = 0 },
		"manager":             func(h *tenantFixture) { h.managerBlocked = true },
		"active":              func(h *tenantFixture) { h.states[units[0]] = unitState{active: "active", enabled: "disabled"} },
		"timer":               func(h *tenantFixture) { h.states[units[2]] = unitState{active: "inactive", enabled: "enabled"} },
		"updater":             func(h *tenantFixture) { h.states[UpdaterService] = unitState{active: "inactive", enabled: "enabled"} },
		"trigger": func(h *tenantFixture) {
			h.states[UpdaterPath] = unitState{active: "inactive", enabled: "enabled-runtime"}
		},
		"restore":    func(h *tenantFixture) { h.states[UpdateRestore] = unitState{active: "activating", enabled: "static"} },
		"account":    func(h *tenantFixture) { h.accountFailure = true },
		"wrong-link": func(h *tenantFixture) { delete(h.files, current) },
		"wrong-key-path": func(h *tenantFixture) {
			editConfig(h.t, h.fakeHost, "/run/credentials/vernimpd.service/kek", "/elsewhere")
		},
		"hold": func(h *tenantFixture) { h.files[updates.Directory+"/hold"] = fakeEntry{} },
		"other-drop": func(h *tenantFixture) {
			h.files[tenantDropDir] = h.files["/srv"]
			h.files[tenantDropDir+"/unknown.conf"] = fakeEntry{}
		},
		"already-installed": func(h *tenantFixture) { h.files[tenantDrop] = fakeEntry{} },
		"mount":             func(h *tenantFixture) { h.files[tenantRoot] = h.files["/srv"] },
		"missing-mount":     func(h *tenantFixture) { delete(h.files, tenantRoot) },
		"untrusted-mount":   func(h *tenantFixture) { h.untrustedUnder = tenantRoot },
		"key-readable":      func(h *tenantFixture) { k := h.files[keyPath]; k.mode = 0644; h.files[keyPath] = k },
		"unit-drift":        func(h *tenantFixture) { delete(h.files, unitDir+units[0]) },
	} {
		t.Run(name, func(t *testing.T) {
			h := newTenantFixture(t)
			change(h)
			if _, err := h.run(t.Context()); err == nil || h.checks != 0 || len(h.writes) != 0 {
				t.Fatal("expected refusal before preflight or writes")
			}
		})
	}
}

func TestTenantServiceCheckFailure(t *testing.T) {
	t.Parallel()
	h := newTenantFixture(t)
	if _, err := h.run(t.Context(), "--force-unsupported"); err == nil || h.checks != 0 || len(h.writes) != 0 {
		t.Fatal("unexpected override")
	}
	h.checkError = errors.New("synthetic private detail")
	out, err := h.run(t.Context())
	if err == nil || h.checks != 1 || len(h.writes) != 0 || strings.Contains(out+err.Error(), "synthetic private detail") {
		t.Fatal("preflight failure")
	}
	h.checkError = nil
	h.afterCheck = func() { h.files[tenantDrop] = fakeEntry{} }
	if _, err = h.run(t.Context()); !errors.Is(err, errTenantLayout) || h.checks != 2 || len(h.writes) != 0 {
		t.Fatal("post-check drift")
	}
}

func TestTenantServiceUnknownOutcome(t *testing.T) {
	t.Parallel()
	for _, mode := range []string{"before-write", "after-write", "reload", "manager", "readback"} {
		t.Run(mode, func(t *testing.T) {
			h := newTenantFixture(t)
			switch mode {
			case "before-write":
				h.fail = 1
			case "after-write":
				h.fail = 1
				h.after = true
			case "reload":
				h.fail = 2
			case "manager":
				h.afterReload = true
			case "readback":
				h.opened = map[string]fakeEntry{tenantDrop: {fileState: fileState{mode: 0644, owner: rootOwner, links: 1}, data: []byte("different")}}
			}
			out, err := h.run(t.Context())
			if !errors.Is(err, errTenantWrite) || h.checks != 1 || strings.Contains(out, "supervisor installed") {
				t.Fatal("missing uncertain outcome")
			}
			if _, found := h.files[tenantDrop]; found != (mode != "before-write") {
				t.Fatal("unexpected compensation")
			}
			want := []string{"write " + tenantDrop}
			if mode == "reload" || mode == "manager" {
				want = append(want, "daemon-reload ")
			}
			if !slices.Equal(h.writes, want) {
				t.Fatal("unexpected service operation")
			}
		})
	}
}

func TestTenantServiceCommands(t *testing.T) {
	t.Parallel()
	const runner = "/usr/bin/systemd-run"
	args := tenantProbeArgs()
	if app.TenantCheckKey != "/run/credentials/vernimp-tenant-check.service/kek" {
		t.Fatal("review the check unit credential binding")
	}
	_, err := hostCommandEnvironment(runner, args)
	require(t, err)
	for _, arg := range []string{"--wait", "--collect", "--unit=vernimp-tenant-check.service", "--property=User=vernimp", "--property=Group=vernimp", "--property=LoadCredential=kek:/etc/vernimp/kek", "--property=ProtectSystem=strict", "--property=NoNewPrivileges=yes"} {
		if !slices.Contains(args, arg) {
			t.Fatal("missing probe parameter")
		}
	}
	if strings.Join(args[len(args)-7:], " ") != "-- /opt/vernimp/current/vernimpd tenant-check-start -config /etc/vernimp/vernimpd.json -authority /srv/vernimp/authority" {
		t.Fatal("wrong probe")
	}
	for i := range args {
		changed := slices.Clone(args)
		changed[i] = "changed"
		if _, err := hostCommandEnvironment(runner, changed); err == nil {
			t.Fatal("probe override")
		}
	}
	const before = "DropInPaths=\nNeedDaemonReload=no"
	const after = "NeedDaemonReload=no\nDropInPaths=" + tenantDrop
	if !tenantManagerState(before, false) || tenantManagerState(before, true) || !tenantManagerState(after, true) || tenantManagerState(after, false) {
		t.Fatal("incorrect manager state")
	}
	for _, bad := range []string{"", after + " /extra.conf", before + "\nDropInPaths=", strings.ReplaceAll(after, "=no", "=yes")} {
		if tenantManagerState(bad, true) || tenantManagerState(bad, false) {
			t.Fatal("accepted uncertain manager")
		}
	}
}

// upgradeFixture is a tenant installation of testVersion with the drop-in
// installed, a backup volume and a signed target release.
func upgradeFixture(t *testing.T, version string) (*tenantFixture, []string) {
	t.Helper()
	h := newTenantFixture(t)
	if out, err := h.run(t.Context()); err != nil {
		t.Fatalf("tenant service: %v (%s)", err, out)
	}
	h.files[tenantBackupRoot] = fakeEntry{fileState: fileState{mode: fs.ModeDir | 0755, dev: 3}}
	h.accountExists = true
	_, commit, _ := strings.Cut(version, "-dev.")
	dir := releaseVersion(t, version, commit)
	archive, sum := testArchive(t, dir, "amd64")
	h.writes = nil
	return h, []string{"tenant-upgrade", "--release", dir, "--archive", archive, "--expect-sha256", sum, "--signature", archive + ".sig.json"}
}

func (h *tenantFixture) upgrade(args []string) (string, error) {
	var out bytes.Buffer
	cmd := command{host: h, out: &out, clk: fakeClock(), loadTrust: func() (updates.Trust, error) {
		_, trust := testMediaKeys()
		return trust, nil
	}}
	err := cmd.run(context.Background(), args)
	return out.String(), err
}

func upgradeVerbs(h *tenantFixture) []string {
	var verbs []string
	for _, args := range h.upgrades {
		verbs = append(verbs, args[len(args)-5])
	}
	return verbs
}

func TestTenantUpgrade(t *testing.T) {
	t.Parallel()
	h, args := upgradeFixture(t, "1.2.4")
	sum := args[6]
	out, err := h.upgrade(args)
	if err != nil {
		t.Fatalf("upgrade: %v (%s)", err, out)
	}
	copyDir := tenantUpgradeCopy(testVersion, "1.2.4", sum)
	stage := h.upgrades[0]
	if !slices.Equal(upgradeVerbs(h), []string{"tenant-upgrade-stage", "tenant-upgrade-commit"}) ||
		!slices.Equal(stage[len(stage)-7:], []string{"--", "/opt/vernimp/current/vernimpd", "tenant-upgrade-stage", testVersion, "1.2.4", sum, "upgrade-" + sum[:32]}) ||
		copyDir != "/srv/vernimp-backup/upgrade-"+sum[:32] {
		t.Fatalf("unexpected steps %v", h.upgrades)
	}
	s, err := (&command{host: h.fakeHost}).state()
	require(t, err)
	pins, err := (&command{host: h.fakeHost}).releaseHistory()
	require(t, err)
	if pins[testVersion].Manifest != digest(h.files[releases+"/"+testVersion+"/"+manifestName].data) || pins[s.Version].Manifest != s.Manifest {
		t.Fatal("the tenant switch did not preserve both verified release digests")
	}
	if h.files[current].target != "releases/1.2.4" || s.Version != "1.2.4" || h.files[copyDir].owner != serviceOwner ||
		chmodBits(h.files[copyDir].mode) != 0700 || string(h.files[tenantDrop].data) != tenantUnit {
		t.Fatal("unexpected upgraded state")
	}
	if _, found := h.files[tenantUpgradeJournal]; found || !strings.Contains(out, "remains disabled and stopped") {
		t.Fatal("journal left or missing report")
	}
	for _, w := range h.writes {
		if strings.HasPrefix(w, "start ") || strings.HasPrefix(w, "enable ") || strings.Contains(w, "daemon-reload") {
			t.Fatalf("upgrade touched units: %v", h.writes)
		}
	}
	// The same command again is a new upgrade to the installed version: refused.
	if _, err = h.upgrade(args); err == nil || len(h.upgrades) != 2 {
		t.Fatal("repeated upgrade")
	}
	// A confirmed upgrade has no way back through the installer.
	if _, err = h.upgrade(append(slices.Clone(args), "--rollback")); !errors.Is(err, errTenantNothingToRevert) || len(h.upgrades) != 2 {
		t.Fatal("rolled back a confirmed upgrade")
	}
}

// An installation of an earlier release keeps its drop-in until the new
// release has confirmed its data, and gets the automatic restart then.
func TestTenantUpgradeReplacesDropIn(t *testing.T) {
	t.Parallel()
	setup := func(t *testing.T, local bool) (*tenantFixture, []string, string) {
		h, args := upgradeFixture(t, "1.2.4")
		before, want := serviceunits.TenantBefore, serviceunits.Tenant
		if local {
			before, want = serviceunits.TenantLocalBefore, serviceunits.TenantLocal
			h.files[tenantLocalMarker] = fakeEntry{fileState: fileState{mode: 0644, owner: rootOwner, links: 1}, data: []byte(tenantLocalContent)}
			for _, name := range []string{tenantRoot, tenantBackupRoot} {
				f := h.files[name]
				f.dev = h.files["/srv"].dev
				h.files[name] = f
			}
		}
		f := h.files[tenantDrop]
		f.data = []byte(before)
		h.files[tenantDrop] = f
		return h, args, want
	}
	count := func(h *tenantFixture, want string) (n int) {
		for _, w := range h.writes {
			if w == want {
				n++
			}
		}
		return n
	}
	for name, local := range map[string]bool{"mounted": false, "local": true} {
		t.Run(name, func(t *testing.T) {
			h, args, want := setup(t, local)
			if out, err := h.upgrade(args); err != nil {
				t.Fatalf("upgrade: %v (%s)", err, out)
			}
			if got := h.files[tenantDrop]; string(got.data) != want || got.owner != rootOwner || got.mode != 0644 ||
				count(h, "write "+tenantDrop) != 1 || count(h, "daemon-reload ") != 1 {
				t.Fatalf("drop-in not replaced once: %v", h.writes)
			}
		})
	}
	t.Run("rollback", func(t *testing.T) {
		h, args, _ := setup(t, false)
		h.upgradeError = func(a []string) error {
			if a[len(a)-5] == "tenant-upgrade-commit" {
				return errors.New("synthetic")
			}
			return nil
		}
		if _, err := h.upgrade(args); err == nil {
			t.Fatal("expected failed commit")
		}
		if _, err := h.upgrade(append(slices.Clone(args), "--rollback")); err != nil {
			t.Fatal(err)
		}
		if string(h.files[tenantDrop].data) != serviceunits.TenantBefore || count(h, "write "+tenantDrop) != 0 {
			t.Fatal("the old release got another drop-in")
		}
	})
	t.Run("lost answer", func(t *testing.T) {
		h, args, want := setup(t, false)
		h.lostAnswer = true
		h.upgradeError = func(a []string) error {
			if a[len(a)-5] == "tenant-upgrade-commit" {
				return errors.New("synthetic")
			}
			return nil
		}
		if _, err := h.upgrade(args); err == nil {
			t.Fatal("expected lost answer")
		}
		if _, err := h.upgrade(append(slices.Clone(args), "--rollback")); err != nil || string(h.files[tenantDrop].data) != want {
			t.Fatal("the confirmed release kept the old drop-in", err)
		}
	})
	t.Run("interrupted before reload", func(t *testing.T) {
		h, args, want := setup(t, false)
		h.failReload = true
		if _, err := h.upgrade(args); err == nil || !h.stale {
			t.Fatal("expected interruption")
		}
		if out, err := h.upgrade(args); err != nil || h.stale || string(h.files[tenantDrop].data) != want {
			t.Fatalf("resume: %v (%s)", err, out)
		}
		if _, found := h.files[tenantUpgradeJournal]; found {
			t.Fatal("journal left")
		}
	})
	t.Run("unknown text", func(t *testing.T) {
		h, args, _ := setup(t, false)
		f := h.files[tenantDrop]
		f.data = []byte(strings.Replace(string(f.data), "Restart=no", "Restart=always", 1))
		h.files[tenantDrop] = f
		if _, err := h.upgrade(args); err == nil || len(h.upgrades) != 0 {
			t.Fatal("changed drop-in accepted")
		}
	})
}

func TestTenantUpgradeResumes(t *testing.T) {
	t.Parallel()
	h, args := upgradeFixture(t, "1.2.4")
	fail := map[string]bool{"tenant-upgrade-stage": true}
	h.upgradeError = func(a []string) error {
		if fail[a[len(a)-5]] {
			return errors.New("synthetic private detail")
		}
		return nil
	}
	out, err := h.upgrade(args)
	if err == nil || strings.Contains(out+err.Error(), "synthetic private detail") || h.files[current].target != "releases/"+testVersion {
		t.Fatal("stage failure switched or leaked")
	}
	// A different target cannot take over an unfinished upgrade.
	_, other := upgradeFixture(t, "1.2.5")
	if _, err = h.upgrade(other); !errors.Is(err, errTenantUpgradeOpen) {
		t.Fatalf("other target: %v", err)
	}
	fail = map[string]bool{"tenant-upgrade-commit": true}
	if _, err = h.upgrade(args); err == nil || h.files[current].target != "releases/1.2.4" {
		t.Fatal("commit failure not reported after switch")
	}
	// A crash between the link and the inventory: link new, inventory old.
	c := &command{host: h.fakeHost}
	j, err := c.readTenantUpgrade()
	require(t, err)
	j.Phase = upgradeSwitch
	require(t, c.writeTenantUpgrade(j))
	s, err := c.state()
	require(t, err)
	s.Version, s.Manifest = testVersion, j.FromManifest
	require(t, c.save(s))
	fail = nil
	if out, err = h.upgrade(args); err != nil {
		t.Fatalf("resume: %v (%s)", err, out)
	}
	want := []string{"tenant-upgrade-stage", "tenant-upgrade-stage", "tenant-upgrade-commit", "tenant-upgrade-commit"}
	if s, _ = c.state(); !slices.Equal(upgradeVerbs(h), want) || s.Version != "1.2.4" {
		t.Fatalf("unexpected resume %v", upgradeVerbs(h))
	}
	if _, found := h.files[tenantUpgradeJournal]; found {
		t.Fatal("journal left")
	}
}

func TestTenantUpgradeRefusals(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		version string
		change  func(*tenantFixture, []string) []string
	}{
		"downgrade":    {"1.2.2", nil},
		"same":         {testVersion, nil},
		"development":  {"1.2.4-dev." + strings.Repeat("b", 40), nil},
		"wrong-sha":    {"1.2.4", func(_ *tenantFixture, a []string) []string { a[6] = strings.Repeat("0", 64); return a }},
		"no-signature": {"1.2.4", func(_ *tenantFixture, a []string) []string { return a[:7] }},
		"unsafe-flag":  {"1.2.4", func(_ *tenantFixture, a []string) []string { return append(a, "--allow-unsigned-development") }},
		"foreign-exe":  {"1.2.4", func(h *tenantFixture, a []string) []string { h.foreignExe = true; return a }},
		"active": {"1.2.4", func(h *tenantFixture, a []string) []string {
			h.states[units[0]] = unitState{active: "active", enabled: "disabled"}
			return a
		}},
		"enabled": {"1.2.4", func(h *tenantFixture, a []string) []string {
			h.states[units[0]] = unitState{active: "inactive", enabled: "enabled"}
			return a
		}},
		"no-drop-in": {"1.2.4", func(h *tenantFixture, a []string) []string { delete(h.files, tenantDrop); return a }},
		"changed-drop": {"1.2.4", func(h *tenantFixture, a []string) []string {
			f := h.files[tenantDrop]
			f.data = []byte("x")
			h.files[tenantDrop] = f
			return a
		}},
		"unit-change": {"1.2.4", func(h *tenantFixture, a []string) []string {
			f := h.files[unitDir+units[0]]
			f.data = append(slices.Clone(f.data), '#')
			h.files[unitDir+units[0]] = f
			return a
		}},
		"backup-same-volume": {"1.2.4", func(h *tenantFixture, a []string) []string {
			f := h.files[tenantBackupRoot]
			f.dev = 2
			h.files[tenantBackupRoot] = f
			return a
		}},
		"backup-missing": {"1.2.4", func(h *tenantFixture, a []string) []string { delete(h.files, tenantBackupRoot); return a }},
		"update-phase": {"1.2.4", func(h *tenantFixture, a []string) []string {
			h.files[UpdaterJournal] = fakeEntry{fileState: fileState{mode: 0600, owner: rootOwner, links: 1}, data: []byte(`{"phase":"switch"}`)}
			return a
		}},
	} {
		t.Run(name, func(t *testing.T) {
			h, args := upgradeFixture(t, tc.version)
			if tc.change != nil {
				args = tc.change(h, args)
			}
			if _, err := h.upgrade(args); err == nil || len(h.upgrades) != 0 || len(h.writes) != 0 {
				t.Fatalf("expected refusal before any step or write: %v %v", err, h.writes)
			}
		})
	}
}

func TestTenantUpgradeCommands(t *testing.T) {
	t.Parallel()
	sum := strings.Repeat("c", 64)
	for _, step := range []string{upgradeStage, upgradeCommit, upgradeRollback, upgradeCancel, upgradeConfirm, upgradeForwardOnly} {
		args := tenantUpgradeArgs(step, "1.2.3", "1.2.4", sum)
		_, err := hostCommandEnvironment("/usr/bin/systemd-run", args)
		require(t, err)
		for _, arg := range []string{"--unit=vernimp-tenant-upgrade.service", "--property=User=vernimp", "--property=LoadCredential=kek:/etc/vernimp/kek", "--property=NoNewPrivileges=yes", "--property=RestrictAddressFamilies=AF_UNIX"} {
			if !slices.Contains(args, arg) {
				t.Fatal("missing upgrade parameter")
			}
		}
		for i := range args {
			changed := slices.Clone(args)
			changed[i] = "changed"
			if _, err := hostCommandEnvironment("/usr/bin/systemd-run", changed); err == nil {
				t.Fatal("upgrade override")
			}
		}
	}
	for _, bad := range [][3]string{{"1.2.4", "1.2.3", sum}, {"1.2.3", "1.2.3", sum}, {"1.2.3", "1.2.4-dev." + strings.Repeat("a", 40), sum}, {"1.2.3", "1.2.4", "short"}, {"../x", "1.2.4", sum}} {
		if tenantUpgradeArgs(upgradeStage, bad[0], bad[1], bad[2]) != nil || tenantUpgradeArgs("other", "1.2.3", "1.2.4", sum) != nil {
			t.Fatal("invalid upgrade values accepted")
		}
	}
}

func TestTenantUpgradeRollback(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		fail []string // steps that fail before the rollback is asked for
		want []string
	}{
		// Before the link moved, no new program has run: only the old one cancels.
		"after-stage": {[]string{"tenant-upgrade-stage"}, []string{"tenant-upgrade-stage", "tenant-upgrade-cancel"}},
		"after-commit": {[]string{"tenant-upgrade-commit"},
			[]string{"tenant-upgrade-stage", "tenant-upgrade-commit", "tenant-upgrade-confirm", "tenant-upgrade-rollback", "tenant-upgrade-cancel"}},
	} {
		t.Run(name, func(t *testing.T) {
			h, args := upgradeFixture(t, "1.2.4")
			fail := map[string]bool{}
			for _, v := range tc.fail {
				fail[v] = true
			}
			h.upgradeError = func(a []string) error {
				if fail[a[len(a)-5]] {
					return errors.New("synthetic")
				}
				return nil
			}
			if _, err := h.upgrade(args); err == nil {
				t.Fatal("expected failed step")
			}
			fail = map[string]bool{}
			back := append(slices.Clone(args), "--rollback")
			out, err := h.upgrade(back)
			s, _ := (&command{host: h.fakeHost}).state()
			if err != nil || !slices.Equal(upgradeVerbs(h), tc.want) || h.files[current].target != "releases/"+testVersion ||
				s.Version != testVersion || !strings.Contains(out, "rolled back") {
				t.Fatalf("rollback: %v %v (%s)", err, upgradeVerbs(h), out)
			}
			if _, found := h.files[tenantUpgradeJournal]; found {
				t.Fatal("journal left")
			}
			pins, err := (&command{host: h}).releaseHistory()
			require(t, err)
			if pins["1.2.4"].Manifest != digest(h.files[releases+"/1.2.4/"+manifestName].data) {
				t.Fatal("lost the proof of the prepared release on rollback")
			}
		})
	}
}

func TestTenantUpgradeRollbackResumes(t *testing.T) {
	t.Parallel()
	h, args := upgradeFixture(t, "1.2.4")
	fail := map[string]bool{"tenant-upgrade-commit": true}
	h.upgradeError = func(a []string) error {
		if fail[a[len(a)-5]] {
			return errors.New("synthetic")
		}
		return nil
	}
	_, _ = h.upgrade(args)
	back := append(slices.Clone(args), "--rollback")
	// The service refuses the way back: nothing is switched back.
	fail = map[string]bool{"tenant-upgrade-rollback": true}
	if _, err := h.upgrade(back); err == nil || h.files[current].target != "releases/1.2.4" {
		t.Fatal("switched back without the service")
	}
	// A refused or unclear rollback never turns into a forward run.
	if _, err := h.upgrade(args); !errors.Is(err, errTenantRollbackOpen) {
		t.Fatalf("forward after rollback: %v", err)
	}
	fail = map[string]bool{"tenant-upgrade-cancel": true}
	if _, err := h.upgrade(back); err == nil || h.files[current].target != "releases/"+testVersion {
		t.Fatal("cancel failure not reported after switching back")
	}
	fail = nil
	if out, err := h.upgrade(back); err != nil {
		t.Fatalf("resume rollback: %v (%s)", err, out)
	}
	want := []string{"tenant-upgrade-stage", "tenant-upgrade-commit", "tenant-upgrade-confirm", "tenant-upgrade-rollback",
		"tenant-upgrade-forward-only", "tenant-upgrade-confirm", "tenant-upgrade-rollback", "tenant-upgrade-cancel", "tenant-upgrade-cancel"}
	if !slices.Equal(upgradeVerbs(h), want) {
		t.Fatalf("unexpected steps %v", upgradeVerbs(h))
	}
}

// A commit whose answer was lost, then --rollback: the new service refuses the
// way back, and the same call recognises the completed upgrade read-only.
// Before stage was ever asked for, a rollback asks the service nothing.
func TestTenantUpgradeRollbackEdges(t *testing.T) {
	t.Parallel()
	h, args := upgradeFixture(t, "1.2.4")
	h.lostAnswer = true
	h.upgradeError = func(a []string) error {
		if a[len(a)-5] == "tenant-upgrade-commit" {
			return errors.New("synthetic lost answer")
		}
		return nil
	}
	if _, err := h.upgrade(args); err == nil || !h.committed {
		t.Fatal("expected a lost commit answer")
	}
	back := append(slices.Clone(args), "--rollback")
	delete(h.files, tenantUpgradeCopy(testVersion, "1.2.4", args[6])) // removed meanwhile
	out, err := h.upgrade(back)
	s, _ := (&command{host: h.fakeHost}).state()
	if err != nil || !slices.Equal(upgradeVerbs(h), []string{"tenant-upgrade-stage", "tenant-upgrade-commit", "tenant-upgrade-confirm"}) ||
		h.files[current].target != "releases/1.2.4" || s.Version != "1.2.4" || !strings.Contains(out, "already complete") {
		t.Fatalf("lost commit: %v %v (%s)", err, upgradeVerbs(h), out)
	}
	if _, found := h.files[tenantUpgradeJournal]; found {
		t.Fatal("journal left")
	}

	// Interrupted before stage: the journal names prepare, nothing was asked.
	h, args = upgradeFixture(t, "1.2.4")
	c := &command{host: h.fakeHost}
	st, err := c.state()
	require(t, err)
	j := &tenantUpgradeState{Schema: 1, Phase: upgradePrepare, From: testVersion, FromManifest: st.Manifest, Target: "1.2.4", Archive: args[6]}
	b, err := VerifyRelease(args[2], "amd64")
	require(t, err)
	j.Manifest = b.Digest()
	require(t, b.Close())
	require(t, c.writeTenantUpgrade(j))
	if out, err = h.upgrade(append(slices.Clone(args), "--rollback")); err != nil || len(h.upgrades) != 0 || h.files[current].target != "releases/"+testVersion {
		t.Fatalf("prepare rollback: %v (%s)", err, out)
	}
	if _, found := h.files[tenantUpgradeJournal]; found {
		t.Fatal("journal left")
	}
}

// B2: a commit consumed the old stop but did not publish; the refused
// rollback leaves the forward way open only after the read-only proof.
func TestTenantUpgradeForwardAfterRefusedRollback(t *testing.T) {
	t.Parallel()
	h, args := upgradeFixture(t, "1.2.4")
	h.consumeOnly = true
	if _, err := h.upgrade(args); err == nil || !h.consumed {
		t.Fatal("expected an interrupted commit")
	}
	back := append(slices.Clone(args), "--rollback")
	if _, err := h.upgrade(back); err == nil || h.files[current].target != "releases/1.2.4" {
		t.Fatal("rollback not refused")
	}
	// Without proof, or with the target no longer in place, still blocked.
	h.consumed = false
	if _, err := h.upgrade(args); !errors.Is(err, errTenantRollbackOpen) {
		t.Fatalf("forward without proof: %v", err)
	}
	h.consumed = true
	h.states[units[0]] = unitState{active: "active", enabled: "disabled"}
	asked := len(h.upgrades)
	if _, err := h.upgrade(args); !errors.Is(err, errTenantRollbackOpen) || len(h.upgrades) != asked {
		t.Fatal("forward step asked with a running service")
	}
	h.states[units[0]] = unitState{active: "inactive", enabled: "disabled"}
	h.consumeOnly = false
	out, err := h.upgrade(args)
	want := []string{"tenant-upgrade-stage", "tenant-upgrade-commit", "tenant-upgrade-confirm", "tenant-upgrade-rollback",
		"tenant-upgrade-forward-only", "tenant-upgrade-forward-only", "tenant-upgrade-commit"}
	if err != nil || !slices.Equal(upgradeVerbs(h), want) || !h.committed {
		t.Fatalf("forward: %v %v (%s)", err, upgradeVerbs(h), out)
	}
	if _, found := h.files[tenantUpgradeJournal]; found {
		t.Fatal("journal left")
	}
}

// A non-empty copy of an earlier, rolled-back attempt is never reused.
func TestTenantUpgradeRefusesLeftoverCopy(t *testing.T) {
	t.Parallel()
	h, args := upgradeFixture(t, "1.2.4")
	dir := tenantUpgradeCopy(testVersion, "1.2.4", args[6])
	h.files[dir] = fakeEntry{fileState: fileState{mode: fs.ModeDir | 0700, owner: serviceOwner}}
	h.files[dir+"/platform.db"] = fakeEntry{fileState: fileState{mode: 0600, owner: serviceOwner, links: 1}}
	if _, err := h.upgrade(args); err == nil || len(h.upgrades) != 0 || len(h.writes) != 0 {
		t.Fatalf("reused leftover copy: %v", err)
	}
	delete(h.files, dir+"/platform.db")
	if out, err := h.upgrade(args); err != nil {
		t.Fatalf("empty leftover: %v (%s)", err, out)
	}
}
