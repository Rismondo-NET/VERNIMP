package installer

import (
	"bytes"
	"context"
	"errors"
	"io/fs"
	"slices"
	"strings"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/app"
	"github.com/Rismondo-NET/VERNIMP/internal/updates"
)

type tenantFixture struct {
	*fakeHost
	checks                      int
	checkError                  error
	afterCheck                  func()
	managerBlocked, afterReload bool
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
	return !h.managerBlocked && (!installed || !h.afterReload) && found == installed
}

func (h *tenantFixture) publishTenant(data []byte) error {
	if _, exists := h.files[tenantDrop]; exists {
		return errInterrupt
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
