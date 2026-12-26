package agent

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"golang.org/x/sys/windows"
)

// Only the ACL belongs to a test fixture. The reads, sharing modes,
// commands, status model and menu below use the Windows implementation.
func consentFixture(string, bool, bool, bool, bool) error { return nil }

func TestTrayConsentObservation(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "enrollment-consent.json")
	check := func(want string) {
		t.Helper()
		if got := readTrayConsent(dir, consentFixture); got != want {
			t.Fatalf("read %q, want %q", got, want)
		}
	}
	check("off")
	write := func(raw string) {
		t.Helper()
		if err := os.WriteFile(path, []byte(raw), 0600); err != nil {
			t.Fatal(err)
		}
	}
	for _, raw := range []string{"", "{", strings.Repeat("x", 1025), `{"version":"1.1.52","kinds":[]}`, `{"version":"1.1.52","kinds":[],"kinds":["adcs"]}`, `{"version":"1.1.052","kinds":["adcs"]}`} {
		write(raw)
		check("")
	}
	for _, version := range []string{"1.1.52", "1.1.55"} {
		write(`{"version":"` + version + `","kinds":["adcs"]}`)
		check("on")
	}
	for _, bad := range []string{path, dir} {
		if v := readTrayConsent(dir, func(name string, directory, protected, interactive, ancestor bool) error {
			if interactive || ancestor || directory != (name == dir) || protected != directory {
				t.Fatal("wrong ACL requirements")
			}
			if name == bad {
				return windows.ERROR_ACCESS_DENIED
			}
			return nil
		}); v != "" {
			t.Fatalf("trusted %s", bad)
		}
	}
	held, err := windows.CreateFile(windows.StringToUTF16Ptr(path), windows.GENERIC_READ, 0, nil, windows.OPEN_EXISTING, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	check("")
	windows.CloseHandle(held)
	check("on")
	if err := os.WriteFile(filepath.Join(dir, "adcs-operations.json"), []byte("{}"), 0600); err != nil {
		t.Fatal(err)
	}
	check("")
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	check("")
	if got := readTrayConsent(filepath.Join(dir, "missing"), consentFixture); got != "" {
		t.Fatal("missing tree reported a choice")
	}
}

func TestTrayConsentTwoSessionsAndOldService(t *testing.T) {
	now := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)
	first := &trayWindow{clock: clock.NewFake(now), reread: make(chan struct{}, 1), trayVersion: "0.1.35"}
	second := &trayWindow{clock: clock.NewFake(now), trayVersion: "0.1.35"}
	openTestTray(t, first)
	if first.buildStatusForArea(trayRect{right: 1920, bottom: 1080}) == 0 {
		t.Fatal("hidden panel")
	}
	// Each session reads independently. No message claims to have changed consent.
	for _, consent := range []string{"off", "on", "off", "", "unrecognized"} {
		s := trayScreenStatus(now)
		s.ADCSConsent = consent
		raw := s.JSON()
		if consent == "" && bytes.Contains(raw, []byte("adcs_consent")) {
			t.Fatal("absent consent should stay absent")
		}
		var previous struct{ Hostname string }
		if err := json.Unmarshal(raw, &previous); err != nil || previous.Hostname != s.Hostname {
			t.Fatal("old tray")
		}
		for _, w := range []*trayWindow{first, second} {
			var next Status
			if err := json.Unmarshal(raw, &next); err != nil {
				t.Fatal(err)
			}
			w.status = next
			w.updateStatus()
		}
		state, _ := consentWords(consent)
		if got := trayRow(first.panel.last.statusPage(), consentLabel); !strings.EqualFold(got, state) || second.snapshot().ADCSConsent != consent ||
			!strings.Contains(first.panel.last.detail, consentLabel+": "+got) {
			t.Fatalf("two sessions: %s vs %s", got, consent)
		}
	}
	first.status.ADCSConsent = "on"
	first.menuConsent = "on"
	if first.staleConsentMenu() {
		t.Fatal("fresh menu refused")
	}
	first.status.ADCSConsent = "off"
	if !first.staleConsentMenu() {
		t.Fatal("a command shown before the other session changed consent is still usable")
	}
	first.status.ADCSConsent = "on"
	for _, state := range []uint32{windows.SERVICE_STOPPED, windows.SERVICE_RUNNING, windows.SERVICE_START_PENDING, 0} {
		if first.snapshot().withoutAnswer(state, 0).ADCSConsent != "" {
			t.Fatal("stale choice survived a lost service")
		}
	}
	// A forged notification can't complete the review.
	done := make(chan error, 1)
	first.consentDone = done
	first.hwnd = 1
	first.windowProc(1, trayConsentReady, 1, 1)
	if first.consentDone == nil || len(first.reread) != 0 {
		t.Fatal("unconfirmed close")
	}
	done <- nil
	first.windowProc(1, trayConsentReady, 1, 1)
	if first.consentDone != nil || len(first.reread) != 1 || first.snapshot().ADCSConsent != "" {
		t.Fatal("close did not request fresh state")
	}
}

func TestTrayConsentPromptAndImage(t *testing.T) {
	r := testInstalledTray(t)
	p := r.paths
	calls := 0
	w := &trayWindow{status: Status{ADCSConsent: "on"}, reread: make(chan struct{}, 1)}
	w.elevate = func(_ windows.Handle, exe, args, dir string) (windows.Handle, error) {
		calls++
		if exe != p.trayExecutable() || args != "adcs-window" || dir != p.trayDir() {
			t.Fatal("not the fixed entry point")
		}
		if os.Rename(exe, exe+".moved") == nil || os.Rename(dir, dir+".moved") == nil || os.WriteFile(exe, []byte("other"), 0600) == nil {
			t.Fatal("replacement during the prompt")
		}
		return 0, windows.ERROR_CANCELLED
	}
	open := func(start bool) (windows.Handle, error) {
		return w.openConsentImage(p, r.running, start, consentFixture)
	}
	if _, err := open(false); err != nil || calls != 0 {
		t.Fatalf("opening the menu: %v", err)
	}
	w.startConsent(open)
	if calls != 1 || w.panel.notice.title != "" || w.consentDone != nil || len(w.reread) != 1 {
		t.Fatal("declining UAC must only cause a refresh")
	}
	for _, path := range []string{p.program, p.trayDir(), p.trayExecutable()} {
		for _, sddl := range []string{programACL + "(A;;GW;;;IU)", strings.Replace(programACL, "O:BA", "O:BU", 1)} {
			sd, err := windows.SecurityDescriptorFromString(sddl)
			if err != nil {
				t.Fatal(err)
			}
			_, err = w.openConsentImage(p, r.running, true, func(name string, dir, protected, interactive, ancestor bool) error {
				if name == path {
					if ancestor || !interactive || dir != protected || dir != (path != p.trayExecutable()) {
						t.Fatal("wrong descriptor check")
					}
					return checkPathDescriptor(sd, protected, interactive, ancestor)
				}
				return nil
			})
			if err == nil || calls != 1 {
				t.Fatalf("unsafe %s reached UAC", path)
			}
		}
	}
	replaceTestTray(t, r)
	if _, err := open(true); err == nil || calls != 1 {
		t.Fatal("replaced tray reached UAC")
	}
	if err := os.Remove(p.trayExecutable()); err != nil {
		t.Fatal(err)
	}
	if _, err := open(true); err == nil || calls != 1 {
		t.Fatal("missing tray reached UAC")
	}
}

func TestTrayConsentPinnedWizard(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "Program Files", "page")
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	run := false
	err := runInstalledPage(dir, consentFixture, func(cmd *exec.Cmd) error {
		run = true
		wizard := filepath.Join(dir, "Wizard.ps1")
		if !filepath.IsAbs(cmd.Path) || !slices.Equal(cmd.Args, []string{cmd.Path, "-NoLogo", "-NoProfile", "-NonInteractive", "-STA", "-File", wizard, "-InstalledAdcs"}) || !strings.Contains(cmd.String(), "Wizard.ps1") {
			t.Fatal("unexpected wizard command")
		}
		for _, name := range []string{"Wizard.ps1", "Wizard.xaml", "Steps.ps1", "Windows.ps1", "State.ps1", "Secrets.cs", "installer.ico"} {
			path := filepath.Join(dir, name)
			if _, err := os.Stat(path); err != nil {
				t.Fatal(err)
			}
			if os.Rename(path, path+".moved") == nil || os.WriteFile(path, []byte("other"), 0600) == nil {
				t.Fatalf("page file %s was replaceable", name)
			}
		}
		if _, err := os.Stat(filepath.Join(dir, "Install-Worker.ps1")); !errors.Is(err, os.ErrNotExist) {
			t.Fatal("installed page contains an installer")
		}
		return nil
	})
	if err != nil || !run {
		t.Fatalf("page was not ready: %v", err)
	}
	fail := func(*exec.Cmd) error { t.Fatal("untrusted page launched"); return nil }
	if runInstalledPage(dir, func(path string, dir, protected, interactive, ancestor bool) error {
		if interactive || ancestor || protected != dir {
			t.Fatal("page not private")
		}
		if filepath.Base(path) == "State.ps1" {
			return windows.ERROR_ACCESS_DENIED
		}
		return nil
	}, fail) == nil {
		t.Fatal("ignored ACL")
	}
	if files, err := os.ReadDir(dir); err != nil || len(files) != 0 {
		t.Fatalf("page not cleaned: %v %v", files, err)
	}
	planted := filepath.Join(dir, "Wizard.xaml")
	if err := os.WriteFile(planted, []byte("other"), 0600); err != nil {
		t.Fatal(err)
	}
	if runInstalledPage(dir, consentFixture, fail) == nil {
		t.Fatal("reused a preexisting file")
	}
	if got, err := os.ReadFile(planted); err != nil || string(got) != "other" {
		t.Fatal("changed a preexisting file")
	}
}

func TestTrayConsentStatusPage(t *testing.T) {
	w := &trayWindow{}
	openTestTray(t, w)
	for name, theme := range map[string]trayTheme{"light": themeLight, "dark": themeDark} {
		for _, dpi := range []int32{96, 144} {
			w.testLook = trayLook{theme, 100}
			p := openTrayScreen(t, w, trayScreen{setup: func(w *trayWindow) { w.status.ADCSConsent = "on" }}, dpi, trayRect{right: 1920, bottom: 1040})
			if trayRow(p.last.statusPage(), consentLabel) != "Allowed" {
				t.Fatal("consent absent on Status")
			}
			saveTrayScreen(t, fmt.Sprintf("status-%s-%d", name, dpi*100/96), renderTray(t, p))
		}
	}
}

func TestTrayConsentMenu(t *testing.T) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	w := &trayWindow{}
	openTestTray(t, w)
	now := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)
	v := describeTray(trayScreenStatus(now), "0.1.35", now)
	for _, tc := range []struct {
		value, state, action string
		page                 bool
	}{
		{"off", "not allowed", "Allow…", true}, {"on", "allowed", "Stop allowing…", true}, {"", "unknown", "Review…", true}, {"", "unknown", consentFallback, false},
	} {
		items := trayMenu(v, tc.value, tc.page, false)
		at := len(items) - 3
		if items[at-1].label != consentLabel+": "+tc.state || items[at].label != tc.action || (items[at].id == trayConsent) != tc.page {
			t.Fatalf("wrong offer: %v", items)
		}
		for name, theme := range map[string]trayTheme{"light": themeLight, "dark": themeDark, "contrast": themeContrast} {
			for _, dpi := range []int32{96, 144} {
				if !w.openMenu(items, true, trayLook{theme, 100}, dpi) {
					t.Fatal("menu")
				}
				p := &w.menuSurface
				width, height := int32(0), p.px(12)
				for _, item := range items {
					x, y := p.menuSize(item)
					width, height = max(width, x+p.px(12)), height+y
				}
				img := renderMemory(t, width, height, func(dc uintptr) {
					statusRect(dc, trayRect{0, 0, width, height}, statusColors(theme).surface)
					y := p.px(6)
					for i, item := range items {
						_, h := p.menuSize(item)
						p.drawMenuItem(dc, trayRect{0, y, width, y + h}, item, i == at && tc.page, item.id == 0)
						y += h
					}
				})
				saveTrayScreen(t, fmt.Sprintf("menu-%s-%d-%s-%t", name, dpi*100/96, strings.ReplaceAll(tc.state, " ", "-"), tc.page), img)
				w.closeMenu()
			}
		}
	}
}
