package installer

import (
	"bytes"
	"context"
	"errors"
	"io/fs"
	"slices"
	"strings"
	"testing"

	serviceunits "github.com/Rismondo-NET/VERNIMP/internal/installer/units"
)

// An invented identifier; it carries no meaning.
const consoleTestID = "update_0123456789abcdef0123456789abcdef"

type consoleFixture struct {
	*tenantFixture
	orders   int
	declined bool
	fillCold bool
	unknown  bool
	got      []byte
	launched []string
}

// Match Linux's parent walk even before the installer creates tenantRoot.
func (h *consoleFixture) trustedParent(name string) error {
	if name == tenantRoot+"/authority" {
		if _, ok := h.files[tenantRoot]; !ok {
			return fs.ErrNotExist
		}
	}
	return h.fakeHost.trustedParent(name)
}

func (h *consoleFixture) launchTenantConsole(_ context.Context, id string) error {
	if tenantConsoleLaunchArgs(id) == nil {
		h.t.Fatal("unapproved launch")
	}
	h.launched = append(h.launched, id)
	return nil
}

func (h *consoleFixture) consoleOrder(_ context.Context, id string, _ owner, ready func([]byte) error) error {
	if id != consoleTestID {
		h.t.Fatal("unexpected identifier")
	}
	h.orders++
	return ready([]byte("sealed-order-fixture"))
}

// retainDeclined moves a directory and everything below it, refusing to
// replace an existing destination, like renameat2 with RENAME_NOREPLACE.
func (h *consoleFixture) retainDeclined(from, to string) error {
	if _, ok := h.files[to]; ok {
		return fs.ErrExist
	}
	if _, ok := h.files[from]; !ok {
		return fs.ErrNotExist
	}
	for p, e := range h.files {
		if p == from || strings.HasPrefix(p, from+"/") {
			delete(h.files, p)
			h.files[to+strings.TrimPrefix(p, from)] = e
		}
	}
	return nil
}

func (h *consoleFixture) tenantConvert(_ context.Context, id string, order []byte) (string, error) {
	if !approvedTenantConsole(tenantPrepareArgs(id)) {
		h.t.Fatal("unapproved conversion command")
	}
	h.got = append([]byte(nil), order...)
	switch {
	case h.unknown:
		return "", errTenantUnknown
	case h.declined:
		if h.fillCold {
			cold := tenantBackupRoot + "/" + id
			h.files[cold+"/database"] = fakeEntry{fileState: fileState{mode: 0o600, owner: h.files[cold].owner, dev: 1, links: 1}, data: []byte("partial-copy-fixture")}
		}
		return tenantDeclined, nil
	}
	return tenantConverted, nil
}

// newConsoleFixture is a running combined installation with its triggers
// enabled and no tenant storage yet.
func newConsoleFixture(t *testing.T) *consoleFixture {
	h := newTenantFixture(t)
	delete(h.files, tenantRoot)
	h.states["vernimpd.service"] = unitState{active: "active", enabled: "enabled"}
	h.states["vernimpd-backup.timer"] = unitState{active: "active", enabled: "enabled"}
	h.states[UpdaterPath] = unitState{active: "active", enabled: "enabled"}
	h.states[UpdaterService] = unitState{active: "inactive", enabled: "enabled"}
	return &consoleFixture{tenantFixture: h}
}

func (h *consoleFixture) convert(t *testing.T) error {
	t.Helper()
	var out bytes.Buffer
	c := command{host: h, out: &out, clk: fakeClock()}
	return c.tenantConsole(t.Context(), h.info(t.Context()), consoleTestID)
}

func TestTenantConsoleLocalConversion(t *testing.T) {
	t.Parallel()
	h := newConsoleFixture(t)
	if err := h.convert(t); err != nil {
		t.Fatalf("convert: %v", err)
	}
	if string(h.files[tenantLocalMarker].data) != tenantLocalContent || h.files[tenantLocalMarker].owner != rootOwner ||
		h.files[tenantLocalMarker].mode != 0o644 || string(h.got) != "sealed-order-fixture" {
		t.Fatal("marker or order not as expected")
	}
	if d := h.files[tenantDrop]; string(d.data) != serviceunits.TenantLocal || d.owner != rootOwner || h.checks != 1 {
		t.Fatal("local drop-in not installed")
	}
	for _, p := range []string{tenantRoot + "/history", tenantRoot + "/state/reserved", tenantRoot + "/state/restart",
		tenantConversionDir, tenantConversionDir + "/backup", tenantBackupRoot + "/" + consoleTestID} {
		if f := h.files[p]; !f.mode.IsDir() || f.owner != serviceOwner || chmodBits(f.mode) != 0o700 {
			t.Fatalf("%s not a private service directory", p)
		}
	}
	if f := h.files[tenantRoot+"/authority/supervisor.lock"]; f.owner != serviceOwner || f.mode != 0o600 || len(f.data) != 0 {
		t.Fatal("supervisor lock not prepared")
	}
	if f := h.files[tenantRoot]; f.owner != (owner{0, serviceOwner.gid}) || chmodBits(f.mode) != 0o750 {
		t.Fatal("storage root not root-controlled")
	}
	for _, name := range []string{"vernimpd-backup.timer", UpdaterPath, UpdaterService} {
		if u := h.states[name]; u.enabled != "disabled" || u.active != "inactive" {
			t.Fatalf("%s still enabled or running", name)
		}
	}
	if h.states["vernimpd.service"].enabled != "enabled" || h.invocations["vernimpd.service"] != 1 {
		t.Fatal("supervisor not enabled and started")
	}
	// The marked layout keeps the mount drop-in out, and the reverse.
	if !tenantDropIntact(h, true) || tenantDropIntact(h, false) {
		t.Fatal("drop-in accepted for the wrong layout")
	}
}

func TestTenantConsoleDeclinedRestores(t *testing.T) {
	t.Parallel()
	h := newConsoleFixture(t)
	h.declined = true
	if err := h.convert(t); err == nil {
		t.Fatal("declined conversion reported success")
	}
	if _, ok := h.files[tenantDrop]; ok {
		t.Fatal("drop-in installed after decline")
	}
	if _, ok := h.files[tenantBackupRoot+"/"+consoleTestID]; ok {
		t.Fatal("empty cold copy directory left")
	}
	for _, name := range tenantTriggers() {
		if h.states[name].enabled != "enabled" {
			t.Fatalf("%s not enabled again", name)
		}
	}
	for _, name := range []string{"vernimpd.service", "vernimpd-backup.timer", UpdaterPath} {
		if h.invocations[name] != 1 {
			t.Fatalf("%s not started again", name)
		}
	}
	// The marked, empty preparation is accepted again by the next attempt.
	h.declined = false
	h.states["vernimpd.service"] = unitState{active: "active", enabled: "enabled"}
	h.states["vernimpd-backup.timer"] = unitState{active: "active", enabled: "enabled"}
	h.states[UpdaterPath] = unitState{active: "active", enabled: "enabled"}
	if err := h.convert(t); err != nil || string(h.files[tenantDrop].data) != serviceunits.TenantLocal {
		t.Fatalf("second attempt: %v", err)
	}
}

// A cold copy vernimpd began before declining is kept under its declined
// name, never removed, and no longer blocks the next attempt; a non-empty
// copy under the bare identifier still does.
func TestTenantConsoleDeclinedKeepsPartialCopy(t *testing.T) {
	t.Parallel()
	h := newConsoleFixture(t)
	h.declined = true
	h.fillCold = true
	err := h.convert(t)
	if err == nil || !strings.Contains(err.Error(), declinedPrefix+consoleTestID) {
		t.Fatalf("declined conversion: %v", err)
	}
	cold := tenantBackupRoot + "/" + consoleTestID
	kept := tenantBackupRoot + "/" + declinedPrefix + consoleTestID
	if _, ok := h.files[cold]; ok {
		t.Fatal("partial cold copy left under the attempt's identifier")
	}
	if string(h.files[kept+"/database"].data) != "partial-copy-fixture" {
		t.Fatal("partial cold copy not kept unchanged")
	}
	for _, name := range []string{"vernimpd.service", "vernimpd-backup.timer", UpdaterPath} {
		if h.invocations[name] != 1 {
			t.Fatalf("%s not started again", name)
		}
	}
	// The kept copy does not block the next attempt.
	h.declined, h.fillCold = false, false
	h.states["vernimpd.service"] = unitState{active: "active", enabled: "enabled"}
	h.states["vernimpd-backup.timer"] = unitState{active: "active", enabled: "enabled"}
	h.states[UpdaterPath] = unitState{active: "active", enabled: "enabled"}
	if err := h.convert(t); err != nil || string(h.files[tenantDrop].data) != serviceunits.TenantLocal {
		t.Fatalf("attempt after a kept copy: %v", err)
	}
	if string(h.files[kept+"/database"].data) != "partial-copy-fixture" {
		t.Fatal("kept copy changed by the next attempt")
	}
}

func TestTenantConsoleUnknownCopyBlocksLayout(t *testing.T) {
	t.Parallel()
	h := newConsoleFixture(t)
	h.declined = true
	if err := h.convert(t); err == nil {
		t.Fatal("declined conversion reported success")
	}
	cold := tenantBackupRoot + "/" + consoleTestID
	service, _, _ := h.account(t.Context())
	h.files[cold] = fakeEntry{fileState: fileState{mode: 0o700 | fs.ModeDir, owner: service, dev: 1}}
	h.files[cold+"/database"] = fakeEntry{fileState: fileState{mode: 0o600, owner: service, dev: 1, links: 1}, data: []byte("unknown-copy-fixture")}
	c := command{host: h, out: &bytes.Buffer{}, clk: fakeClock()}
	if c.localLayout(h, service, false) == nil {
		t.Fatal("a non-empty cold copy under the bare identifier was accepted")
	}
	if string(h.files[cold+"/database"].data) != "unknown-copy-fixture" {
		t.Fatal("unknown-outcome copy changed")
	}
}

func TestTenantConsoleUnknownStaysOffline(t *testing.T) {
	t.Parallel()
	h := newConsoleFixture(t)
	h.unknown = true
	if err := h.convert(t); !errors.Is(err, errTenantUnknown) {
		t.Fatalf("got %v", err)
	}
	if h.states["vernimpd.service"].enabled != "disabled" || h.states["vernimpd.service"].active != "inactive" || len(h.invocations) != 0 {
		t.Fatal("service restarted after an unknown outcome")
	}
}

func TestTenantConsoleRefusals(t *testing.T) {
	t.Parallel()
	for name, change := range map[string]func(*consoleFixture){
		"external-mount": func(h *consoleFixture) {
			h.files[tenantRoot] = fakeEntry{fileState: fileState{mode: fs.ModeDir | 0o755, dev: 2}}
		},
		"mounted-local": func(h *consoleFixture) {
			h.files[tenantRoot] = h.files["/srv"]
			h.mounted = map[string]bool{tenantRoot: true}
		},
		"foreign-file": func(h *consoleFixture) {
			h.files[tenantRoot] = h.files["/srv"]
			h.files[tenantRoot+"/other"] = fakeEntry{}
		},
		"bad-marker": func(h *consoleFixture) {
			h.files[tenantLocalMarker] = fakeEntry{fileState: fileState{mode: 0o644, owner: rootOwner, links: 1}, data: []byte("local-v2\n")}
		},
		"drop-in": func(h *consoleFixture) {
			h.files[tenantDropDir] = h.files["/srv"]
			h.files[tenantDropDir+"/hardening.conf"] = fakeEntry{}
		},
		"backup-active": func(h *consoleFixture) {
			h.states["vernimpd-backup.service"] = unitState{active: "active", enabled: "static"}
		},
		"stopped": func(h *consoleFixture) {
			h.states["vernimpd.service"] = unitState{active: "inactive", enabled: "enabled"}
		},
	} {
		t.Run(name, func(t *testing.T) {
			h := newConsoleFixture(t)
			change(h)
			h.writes = nil
			if err := h.convert(t); err == nil || h.orders != 0 || len(h.writes) != 0 {
				t.Fatal("expected refusal before the channel or any write")
			}
		})
	}
}

func TestTenantConsoleCommands(t *testing.T) {
	t.Parallel()
	for _, id := range []string{"", "update_0123", "update_0123456789ABCDEF0123456789abcdef", consoleTestID + "\n", "../" + consoleTestID} {
		if tenantConsoleLaunchArgs(id) != nil || tenantPrepareArgs(id) != nil || approvedTenantConsole([]string{id}) {
			t.Fatalf("accepted %q", id)
		}
	}
	launch := tenantConsoleLaunchArgs(consoleTestID)
	if !slices.Contains(launch, "--property=After="+UpdaterService) || !slices.Contains(launch, "--no-block") ||
		!approvedTenantConsole(launch) || !approvedTenantConsole(tenantPrepareArgs(consoleTestID)) {
		t.Fatal("launch or prepare command not approved")
	}
	h := newConsoleFixture(t)
	u := &UpdateHost{cmd: &command{host: h, clk: fakeClock()}}
	s, err := u.cmd.state()
	if err != nil {
		t.Fatal(err)
	}
	u.state = s
	if u.StartTenantConversion(t.Context(), "update_bad") == nil || len(h.launched) != 0 {
		t.Fatal("invalid identifier launched")
	}
	if err := u.StartTenantConversion(t.Context(), consoleTestID); err != nil || !slices.Equal(h.launched, []string{consoleTestID}) {
		t.Fatalf("launch: %v", err)
	}
}
