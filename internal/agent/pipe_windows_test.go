package agent

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"image"
	"image/color"
	"image/png"
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"
	"unsafe"

	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/requesttrack"
	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

func TestStatusPipeDescriptorAllowsInteractiveReadOnly(t *testing.T) {
	sd, err := windows.SecurityDescriptorFromString(statusPipeSDDL)
	if err != nil {
		t.Fatal(err)
	}
	owner, _, err := sd.Owner()
	if err != nil || owner.String() != "S-1-5-18" {
		t.Fatalf("status pipe owner = %v, %v", owner, err)
	}
	dacl, _, err := sd.DACL()
	if err != nil || dacl == nil || dacl.AceCount != 2 {
		t.Fatalf("status pipe DACL = %v, %v", dacl, err)
	}
	want := map[string]windows.ACCESS_MASK{
		"S-1-5-18": windows.GENERIC_ALL,
		"S-1-5-4":  windows.GENERIC_READ,
	}
	for i := uint16(0); i < dacl.AceCount; i++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(dacl, uint32(i), &ace); err != nil {
			t.Fatal(err)
		}
		sid := (*windows.SID)(unsafe.Pointer(&ace.SidStart)).String()
		if ace.Header.AceType != windows.ACCESS_ALLOWED_ACE_TYPE || ace.Mask != want[sid] {
			t.Errorf("unexpected access for %s: %#x", sid, ace.Mask)
		}
		delete(want, sid)
	}
	if len(want) != 0 {
		t.Fatalf("missing access rules: %v", want)
	}
}

func TestStatusPipeTransmitsOneSnapshotAndRefusesWrites(t *testing.T) {
	token := windows.GetCurrentProcessToken()
	user, err := token.GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	path := `\\.\pipe\vernimp-status-` + filepath.Base(filepath.Dir(t.TempDir()))
	name, err := windows.UTF16PtrFromString(path)
	if err != nil {
		t.Fatal(err)
	}
	sid := user.User.Sid.String()
	sd, err := windows.SecurityDescriptorFromString("O:" + sid + "D:P(A;;GR;;;" + sid + ")")
	if err != nil {
		t.Fatal(err)
	}
	p, err := newStatusPipe(name, sd)
	if err != nil {
		t.Fatal(err)
	}
	defer windows.CloseHandle(p)
	h, err := windows.CreateFile(name, windows.GENERIC_WRITE, 0, nil, windows.OPEN_EXISTING, 0, 0)
	if err == nil {
		windows.CloseHandle(h)
		t.Fatal("pipe accepted an interactive write")
	}
	if !errors.Is(err, windows.ERROR_ACCESS_DENIED) {
		t.Fatal(err)
	}
	ctx, cancel := clock.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	want := Status{Hostname: "labhost", Version: "0.1.6", Condition: "connected"}
	sent := make(chan error, 1)
	go func() {
		if err := connectStatus(ctx, p); err != nil {
			sent <- err
			return
		}
		sent <- serveStatus(ctx, p, want.JSON())
	}()
	got, err := readStatus(ctx, name, sid)
	if err != nil || got != want {
		t.Fatalf("read status = %+v, %v, want %+v", got, err, want)
	}
	if err := <-sent; err != nil {
		t.Fatal(err)
	}
}

func TestSquattedStatusPipeDoesNotBlockServiceWork(t *testing.T) {
	name, err := windows.UTF16PtrFromString(`\\.\pipe\vernimp-status-busy-` + filepath.Base(filepath.Dir(t.TempDir())))
	if err != nil {
		t.Fatal(err)
	}
	sd, err := windows.SecurityDescriptorFromString("D:P(A;;GRGW;;;OW)")
	if err != nil {
		t.Fatal(err)
	}
	squatter, err := newStatusPipe(name, sd)
	if err != nil {
		t.Fatal(err)
	}
	defer windows.CloseHandle(squatter)
	ctx, cancel := clock.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	attempted := make(chan error, 1)
	work := false
	err = withStatusPublisher(ctx, clock.Real(), func() (windows.Handle, error) {
		h, err := newStatusPipe(name, sd)
		select {
		case attempted <- err:
		default:
		}
		return h, err
	}, func(windows.Handle) Status { return Status{} }, func(ctx context.Context) error {
		select {
		case err := <-attempted:
			if err == nil {
				t.Fatal("squatter did not reserve the pipe name")
			}
			work = true
			return nil
		case <-ctx.Done():
			return ctx.Err()
		}
	})
	if err != nil || !work {
		t.Fatalf("pipe collision blocked service work: %v", err)
	}
}

func TestStatusReaderRejectsSnapshotFromWrongOwner(t *testing.T) {
	token, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	name, err := windows.UTF16PtrFromString(`\\.\pipe\vernimp-status-owner-` + filepath.Base(filepath.Dir(t.TempDir())))
	if err != nil {
		t.Fatal(err)
	}
	sid := token.User.Sid.String()
	sd, err := windows.SecurityDescriptorFromString("O:" + sid + "D:P(A;;GR;;;" + sid + ")")
	if err != nil {
		t.Fatal(err)
	}
	h, err := newStatusPipe(name, sd)
	if err != nil {
		t.Fatal(err)
	}
	defer windows.CloseHandle(h)
	ctx, cancel := clock.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	done := make(chan struct{})
	go func() {
		defer close(done)
		if connectStatus(ctx, h) == nil {
			_ = serveStatus(ctx, h, Status{Hostname: "wrong-owner"}.JSON())
		}
	}()
	defer func() { cancel(); <-done }()
	if _, err := readStatus(ctx, name, "S-1-0-0"); err == nil || err.Error() != "VERNIMP agent status pipe has an unexpected owner" {
		t.Fatalf("read from mismatched owner: %v", err)
	}
}

func TestBridgeEnvironmentIsLimitedToSystemPaths(t *testing.T) {
	system, err := windows.GetSystemDirectory()
	if err != nil {
		t.Fatal(err)
	}
	winDir, err := windows.GetSystemWindowsDirectory()
	if err != nil {
		t.Fatal(err)
	}
	psHome := filepath.Join(system, `WindowsPowerShell\v1.0`)
	state := t.TempDir()
	want := []string{
		"SystemRoot=" + winDir,
		"windir=" + winDir,
		"COMSPEC=" + filepath.Join(system, "cmd.exe"),
		"PATH=" + system + ";" + psHome,
		"PSModulePath=" + filepath.Join(psHome, "Modules"),
		"OS=Windows_NT",
		"TEMP=" + state,
		"TMP=" + state,
		"SystemDrive=" + filepath.VolumeName(winDir),
	}
	programs, err := registry.OpenKey(registry.LOCAL_MACHINE, `SOFTWARE\Microsoft\Windows\CurrentVersion`, registry.QUERY_VALUE|registry.WOW64_64KEY)
	if err != nil {
		t.Fatal(err)
	}
	defer programs.Close()
	var locationKeys []string
	for _, folder := range []struct {
		id            *windows.KNOWNFOLDERID
		keys          []string
		optionalValue string
	}{
		{id: windows.FOLDERID_ProgramData, keys: []string{"ProgramData", "ALLUSERSPROFILE"}},
		{id: windows.FOLDERID_ProgramFiles, keys: []string{"ProgramFiles"}},
		{id: windows.FOLDERID_ProgramFilesX86, keys: []string{"ProgramFiles(x86)"}, optionalValue: "ProgramFilesDir (x86)"},
		{id: windows.FOLDERID_ProgramFilesCommon, keys: []string{"CommonProgramFiles"}, optionalValue: "CommonFilesDir"},
	} {
		locationKeys = append(locationKeys, folder.keys...)
		if folder.optionalValue != "" {
			if _, _, err := programs.GetStringValue(folder.optionalValue); errors.Is(err, registry.ErrNotExist) {
				continue
			} else if err != nil {
				t.Fatal(err)
			}
		}
		path, err := windows.KnownFolderPath(folder.id, windows.KF_FLAG_DONT_VERIFY)
		if err != nil {
			t.Fatal(err)
		}
		if folder.id == windows.FOLDERID_ProgramFilesX86 {
			if info, err := os.Stat(path); errors.Is(err, os.ErrNotExist) || (err == nil && !info.IsDir()) {
				continue
			} else if err != nil {
				t.Fatal(err)
			}
		}
		for _, key := range folder.keys {
			want = append(want, key+"="+path)
		}
	}
	for _, key := range locationKeys {
		t.Setenv(key, "untrusted-location")
	}
	t.Setenv("SystemDrive", "relative-drive")
	t.Setenv("PATH", "untrusted-search-path")
	t.Setenv("VERNIMP_BRIDGE_TEST_PRIVATE", "must-not-be-inherited")

	cmd, err := newBridgeCommand(state)
	if err != nil {
		t.Fatal(err)
	}
	got := cmd.Environ()
	slices.Sort(want)
	slices.Sort(got)
	if !slices.Equal(got, want) {
		t.Fatalf("bridge environment = %v, want %v", got, want)
	}
}

func TestBridgeStartupLogUsesFixedMessages(t *testing.T) {
	dir := t.TempDir()
	at := clock.NewFake(time.Unix(0, 0)).Now()
	for _, err := range []error{errUnsafeBridgeFolder, errors.New("untrusted error detail")} {
		if err := appendTaskOutcome(dir, at, "service_start", bridgeStartFailure(err)); err != nil {
			t.Fatal(err)
		}
	}
	got, err := os.ReadFile(filepath.Join(dir, "agent-install.log"))
	if err != nil {
		t.Fatal(err)
	}
	want := "1970-01-01T00:00:00Z service_start worker_bridge_start_failed: unsafe system directory in Windows registry\n" +
		"1970-01-01T00:00:00Z service_start worker_bridge_start_failed\n"
	if string(got) != want {
		t.Fatalf("bridge startup log = %q, want %q", got, want)
	}
}

func TestBridgeRegistryDirectories(t *testing.T) {
	file := filepath.Join(t.TempDir(), "not-a-directory")
	if err := os.WriteFile(file, nil, 0600); err != nil {
		t.Fatal(err)
	}
	readValues := func(values map[string]string) func(string) (string, uint32, error) {
		return func(name string) (string, uint32, error) {
			value, ok := values[name]
			if !ok {
				return "", 0, registry.ErrNotExist
			}
			return value, registry.SZ, nil
		}
	}
	profile := readValues(map[string]string{"ProgramData": `%SystemDrive%\ProgramData`})
	for _, tt := range []struct{ name, x86, common string }{
		{name: "missing CommonFilesDir", x86: t.TempDir()},
		{name: "x86 is a file", x86: file, common: `C:\Program Files\Common Files`},
	} {
		t.Run(tt.name, func(t *testing.T) {
			values := map[string]string{"ProgramFilesDir": `C:\Program Files`, "ProgramFilesDir (x86)": tt.x86}
			want := []string{`SystemDrive=C:`, `ProgramData=C:\ProgramData`, `ALLUSERSPROFILE=C:\ProgramData`, `ProgramFiles=C:\Program Files`}
			if tt.x86 != file {
				want = append(want, "ProgramFiles(x86)="+tt.x86)
			}
			if tt.common != "" {
				values["CommonFilesDir"] = tt.common
				want = append(want, "CommonProgramFiles="+tt.common)
			}
			got, err := bridgeLocationValues(`C:\Windows`, profile, readValues(values))
			if err != nil || !slices.Equal(got, want) {
				t.Fatalf("bridge environment = %v, %v, want %v", got, err, want)
			}
		})
	}
	program := readValues(map[string]string{"ProgramFilesDir": `%windir%\Programs`, "CommonFilesDir": `C:\Common`})
	for _, path := range []string{`\\host\share\Data`, `\\?\C:\Data`, `\\.\C:\Data`, `C:Data`, `3:\Data`, `C:\%OTHER%\Data`} {
		t.Run(path, func(t *testing.T) {
			got, err := bridgeLocationValues(`C:\Windows`, readValues(map[string]string{"ProgramData": path}), program)
			if err == nil || err.Error() != "unsafe system directory in Windows registry" {
				t.Fatalf("bridge accepted or misclassified %q: %v, %v", path, got, err)
			}
		})
	}
}

func TestVerifyEmbeddedWorkerRejectsModifiedCode(t *testing.T) {
	dir := t.TempDir()
	if err := extractWorkerFiles(dir); err != nil {
		t.Fatal(err)
	}
	if err := verifyWorkerFiles(dir); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "Windows.ps1"), []byte("modified"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := verifyWorkerFiles(dir); err == nil {
		t.Fatal("modified script was accepted")
	}
}

func TestEmbeddedBridgeRefusesUnknownCommand(t *testing.T) {
	dir := t.TempDir()
	if err := extractWorkerFiles(dir); err != nil {
		t.Fatal(err)
	}
	worker, err := startBridge(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer worker.close()
	// The first reply also waits for a cold Windows PowerShell process.
	reply, err := worker.exchange(Request{Action: "unknown"}, time.Minute)
	if err != nil || reply.Failure != "control_action" {
		t.Fatalf("unknown command = %+v, %v", reply, err)
	}
}

func TestEmbeddedBridgeChecksCodeAgainBeforeDispatch(t *testing.T) {
	dir := t.TempDir()
	if err := extractWorkerFiles(dir); err != nil {
		t.Fatal(err)
	}
	worker, err := startBridge(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer worker.close()
	if err := os.WriteFile(filepath.Join(dir, "Windows.ps1"), []byte("modified"), 0600); err != nil {
		t.Fatal(err)
	}
	_, err = worker.exchange(Request{Action: "unknown"}, 15*time.Second)
	if err == nil || err.Error() != "embedded worker code failed integrity check" {
		t.Fatalf("changed code was accepted for dispatch: %v", err)
	}
}

func TestLocalInventoryWindow(t *testing.T) {
	// Create a hidden native window with a synthetic report only. No shell,
	// installed agent, privilege prompt, external services or real inventory.
	called := make(chan bool, 1)
	var selection draftReview
	err := runInventoryWindow(func() inventoryView {
		called <- true
		return inventoryView{text: strings.Repeat("Local test certificate\n", 2000)}
	}, &selection, func(*inventoryControls) {})
	if err != nil || len(called) != 1 {
		t.Fatalf("window completion: %v", err)
	}
}

func TestTrayStatusWindowLifecycle(t *testing.T) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	now := time.Date(2026, 12, 11, 0, 0, 0, 0, time.UTC)
	w := &trayWindow{clock: clock.NewFake(now), status: Status{Hostname: "win.lab.example", Condition: "connected", Mode: "inspect", LastContact: now}}
	module, _, _ := getTrayModule.Call(0)
	name := windows.StringToUTF16Ptr("VERNIMPAgentTrayWindow")
	class := trayClass{proc: windows.NewCallback(w.windowProc), module: windows.Handle(module), className: name}
	class.size = uint32(unsafe.Sizeof(class))
	if ok, _, err := registerTrayClass.Call(uintptr(unsafe.Pointer(&class))); ok == 0 {
		t.Fatal(err)
	}
	defer func() { unregisterTrayClass.Call(uintptr(unsafe.Pointer(name)), module) }()
	defer w.closeStatus()
	for _, width := range []int32{statusWidth, statusWidth - 1} {
		if w.buildStatusForArea(trayRect{right: width, bottom: statusHeight}) == 0 || w.panel.icon == 0 || w.panel.fonts[fontBody] == 0 || w.panel.fonts[fontTitle] == 0 {
			t.Fatal("could not create native status controls")
		}
		if w.panel.compact != (width < statusWidth) {
			t.Fatal("status layout did not adapt to the work area")
		}
		read := func(h uintptr) string {
			var b [512]uint16
			user32.NewProc("GetWindowTextW").Call(h, uintptr(unsafe.Pointer(&b[0])), uintptr(len(b)))
			return windows.UTF16ToString(b[:])
		}
		enabled := func(h uintptr) bool {
			t.Helper()
			ok, _, _ := user32.NewProc("IsWindowEnabled").Call(h)
			// The parent stays hidden during this test. Check WS_VISIBLE on the child.
			style, _, _ := user32.NewProc("GetWindowLongW").Call(h, ^uintptr(15)) // GWL_STYLE
			if (style&0x10000000 != 0) != (ok != 0) {
				t.Fatalf("action %q should be visible only when usable", read(h))
			}
			return ok != 0
		}
		if read(w.panel.values[0]) != "win.lab.example" || !enabled(w.panel.diagnostics) || enabled(w.panel.open) || enabled(w.panel.request) || !enabled(w.panel.setup) {
			t.Fatal("unexpected initial status")
		}
		user32.NewProc("SetFocus").Call(w.panel.setup)
		traySend.Call(w.panel.hwnd, 0x111, 1, 0) // Enter on Console setup
		focus, _, _ := user32.NewProc("GetFocus").Call()
		if w.panel.page != statusConnection || focus != w.panel.nav[statusConnection] || enabled(w.panel.setup) || !strings.Contains(read(w.panel.summary), "Settings → Console address") {
			t.Fatal("setup should lead to the connection instructions and move keyboard focus")
		}
		testTrayPainting(t, &w.panel)
		traySend.Call(w.panel.nav[statusOverview], 0xf5, 0, 0)
		w.status.ConsoleURL = "https://console.lab.example"
		w.status.Mode = "deliver"
		w.updateStatus()
		if read(w.panel.values[1]) != "Delivery allowed" || !enabled(w.panel.open) || !enabled(w.panel.request) || enabled(w.panel.setup) {
			t.Fatal("native controls did not refresh")
		}
		if !enabled(w.panel.diagnostics) || read(w.panel.diagnostics) != "Certificates and bindings" {
			t.Fatal("status needs a local inspection action")
		}
		user32.NewProc("SetFocus").Call(w.panel.diagnostics)
		w.status.Hostname = "bad host?"
		w.updateStatus()
		focus, _, _ = user32.NewProc("GetFocus").Call()
		if !enabled(w.panel.diagnostics) || focus != w.panel.diagnostics {
			t.Fatal("a local inspection must not depend on a host URL or lose focus")
		}
		w.status.Hostname = "win.lab.example"
		w.updateStatus()
		h := w.panel.hwnd
		for i, title := range []string{"Connected", "Connection", "The agent needs an update", "Agent software"} {
			traySend.Call(w.panel.nav[i], 0xf5, 0, 0) // BM_CLICK
			if enabled(w.panel.diagnostics) != (i == statusOverview) {
				t.Fatalf("page %d: unexpected diagnostics visibility", i)
			}
			if w.panel.page != i || read(w.panel.heading) != title || read(w.panel.nav[i]) != statusPages[i]+", selected" {
				t.Fatalf("page %d: heading %q", i, read(w.panel.heading))
			}
		}
		traySend.Call(h, 0x111, 5<<16|statusNav, 0) // BN_DOUBLECLICKED is not a second click.
		if w.panel.page != statusSystem {
			t.Fatal("double click repeated the action")
		}
		user32.NewProc("SetFocus").Call(w.panel.nav[statusRequests])
		traySend.Call(h, 0x111, 1, 0) // Enter
		if w.panel.page != statusRequests {
			t.Fatal("Enter did not activate focused page")
		}
		testTrayPainting(t, &w.panel)
		traySend.Call(w.panel.nav[statusConnection], 0xf5, 0, 0)
		w.status.ConsoleURL = "https://other.lab.example"
		w.updateStatus()
		if read(w.panel.values[3]) != "https://other.lab.example" {
			t.Fatal("console address did not refresh on the current page")
		}
		w.status.LastContact = now.Add(-16 * time.Minute)
		w.updateStatus()
		if read(w.panel.values[0]) != "Disconnected" || w.panel.page != statusConnection {
			t.Fatal("stale connection was not reflected in place")
		}
		w.status.LastContact = now
		user32.NewProc("SetFocus").Call(w.panel.open)
		w.status.ConsoleURL = ""
		w.updateStatus()
		focus, _, _ = user32.NewProc("GetFocus").Call()
		if focus != w.panel.nav[statusConnection] || enabled(w.panel.request) || enabled(w.panel.open) || read(w.panel.values[3]) != "Not configured" {
			t.Fatal("removing the origin left a stale console action")
		}
		if w.windowProc(h, 0x111, 2, 0) != 0 {
			t.Fatal("Escape did not dismiss the panel")
		}
		if live, _, _ := user32.NewProc("IsWindow").Call(h); live != 0 || w.panel.hwnd != 0 {
			t.Fatal("status window did not close")
		}
		w.status.ConsoleURL = ""
		w.status.Mode = "inspect"
	}
}

// WM_PRINT renders the actual hidden Win32 controls, including owner-drawn
// buttons. It does not need a visible desktop or an installed service.
func testTrayPainting(t *testing.T, p *statusWindow) {
	t.Helper()
	original, page := p.contrast, p.page
	for _, contrast := range []bool{false, true} {
		p.contrast = contrast
		theme := statusColors(contrast)
		for page := range statusPages {
			p.selectPage(page)
			img := renderTray(t, p)
			at := func(x, y int32) uint32 {
				c := img.RGBAAt(int(x), int(y))
				return uint32(c.R)<<16 | uint32(c.G)<<8 | uint32(c.B)
			}
			for i := range statusPages {
				stripe, fill := theme.rail, theme.rail
				if i == page {
					stripe, fill = theme.accent, theme.secondary
					if contrast {
						stripe, fill = theme.onAccent, theme.accent
					}
				}
				r := p.navBounds(i)
				middle := (r.top + r.bottom) / 2
				if got := at(r.left+p.px(7), middle); got != stripe {
					t.Fatalf("page %d, contrast %t: navigation %d is marked %06x, want %06x", page, contrast, i, got, stripe)
				}
				if got := at(r.right-p.px(8), middle); got != fill {
					t.Fatalf("page %d, contrast %t: navigation %d is filled %06x, want %06x", page, contrast, i, got, fill)
				}
			}
			left, _ := p.content()
			if at(left-p.px(8), p.height/2) != theme.canvas {
				t.Fatal("missing status background")
			}
		}
	}
	p.contrast = original
	p.selectPage(page)
}

func TestTrayIconsCanBeCreatedInBothContrastModes(t *testing.T) {
	for _, contrast := range []bool{false, true} {
		for glyph := trayOffline; glyph <= trayAttention; glyph++ {
			h := makeTrayIcon(glyph, contrast)
			if h == 0 {
				t.Fatalf("creating tray icon %v (high contrast %t) failed", glyph, contrast)
			}
			destroyTrayIcon(h)
		}
	}
}

func TestTrayRunCommandQuotesTheInstalledPath(t *testing.T) {
	path := agentPaths{program: `C:\Program Files\VERNIMP Agent`}
	if got, want := trayRunCommand(path), `"C:\Program Files\VERNIMP Agent\tray\vernimp-agent.exe" tray`; got != want {
		t.Fatalf("Run command = %q, want %q", got, want)
	}
}

func TestTrayIconPreservesSmallMark(t *testing.T) {
	art, ok := trayArtwork(trayDelivery, false)
	if !ok || art.tile == art.mark || art.tile == art.eyes || art.mark == art.eyes {
		t.Fatal("missing or indistinguishable brand colours")
	}
	for _, s := range []struct {
		part string
		x, y float64
		want uint32
	}{
		{"corner", 0, 0, 0},
		{"left horn", 2.8, 3.8, art.mark},
		{"right horn", 12.2, 3.8, art.mark},
		{"notch", 7.5, 2, art.tile},
		{"left eye", 6, 9.3, art.eyes},
		{"right eye", 9, 9.3, art.eyes},
		{"chin", 7.5, 12.5, art.mark},
		{"badge", 12.5, 10, art.badge},
	} {
		if got := art.sample(s.x, s.y); got != s.want {
			t.Errorf("%s = %08x, want %08x", s.part, got, s.want)
		}
	}
}

func TestTrayIconSymbolsSurviveMonochromeAtShellSizes(t *testing.T) {
	for _, size := range []int{16, 20, 24, 32, 48, 64, 128} {
		var rendered [][]uint32
		for glyph := trayOffline; glyph <= trayAttention; glyph++ {
			art, ok := trayArtwork(glyph, true)
			if !ok || art.badge != art.mark || art.eyes != art.tile {
				t.Fatal("high contrast must use only system foreground and background")
			}
			// Use a deterministic monochrome theme independent of the test user.
			art.tile, art.eyes = 0xff000000, 0xff000000
			art.mark, art.badge = 0xffffffff, 0xffffffff
			pixels := make([]uint32, size*size)
			partial := false
			for y := range size {
				for x := range size {
					c := art.pixel(x, y, size)
					a := c >> 24
					if c&255 > a || (c>>8)&255 > a || (c>>16)&255 > a {
						t.Fatalf("%d px, glyph %d, (%d,%d) is not premultiplied: %08x", size, glyph, x, y, c)
					}
					partial = partial || (a > 0 && a < 255)
					pixels[y*size+x] = c
				}
			}
			if !partial || pixels[0] != 0 {
				t.Fatalf("%d px, glyph %d lost antialiasing or transparency", size, glyph)
			}
			for other, previous := range rendered {
				if slices.Equal(previous, pixels) {
					t.Fatalf("%d px, glyphs %d and %d are indistinguishable", size, other, glyph)
				}
			}
			rendered = append(rendered, pixels)
		}
	}
}

// Installed apps registration, uninstall cleanup and the tray exit. These
// run with the Win32 probes in this file; registry and file changes are faked.

var testEntryTime = time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)

var testProgramPaths = agentPaths{state: `C:\ProgramData\VERNIMP-Worker`, program: `C:\Program Files\VERNIMP Agent`}

type fakeProgramKey struct {
	values  map[string]string
	kinds   map[string]uint32
	dwords  map[string]uint32
	written []string
	failOn  string
	closed  int
}

func newFakeProgramKey() *fakeProgramKey {
	return &fakeProgramKey{values: map[string]string{}, kinds: map[string]uint32{}, dwords: map[string]uint32{}}
}

func (k *fakeProgramKey) GetStringValue(name string) (string, uint32, error) {
	v, ok := k.values[name]
	if !ok {
		return "", 0, registry.ErrNotExist
	}
	return v, k.kinds[name], nil
}

func (k *fakeProgramKey) SetStringValue(name, value string) error {
	if name == k.failOn {
		return errors.New("write refused")
	}
	k.values[name], k.kinds[name] = value, registry.SZ
	k.written = append(k.written, name)
	return nil
}

func (k *fakeProgramKey) SetDWordValue(name string, value uint32) error {
	if name == k.failOn {
		return errors.New("write refused")
	}
	k.dwords[name] = value
	k.written = append(k.written, name)
	return nil
}

func (k *fakeProgramKey) Close() error { k.closed++; return nil }

type fakePrograms struct {
	key     *fakeProgramKey
	removed int
}

func (f *fakePrograms) registry() programRegistry {
	return programRegistry{
		create: func() (programKey, error) {
			if f.key == nil {
				f.key = newFakeProgramKey()
			}
			return f.key, nil
		},
		open: func() (programKey, error) {
			if f.key == nil {
				return nil, registry.ErrNotExist
			}
			return f.key, nil
		},
		remove: func() error {
			f.removed++
			f.key = nil
			return nil
		},
	}
}

func TestProgramEntryDescribesInstalledAgent(t *testing.T) {
	values, dwords, err := programEntry(testProgramPaths, "0.1.21", 25*1024*1024+1)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, v := range values {
		got[v.name] = v.value
	}
	want := map[string]string{
		"DisplayName":          "VERNIMP Agent",
		"DisplayVersion":       "0.1.21",
		"Publisher":            "Rismondo NET",
		"DisplayIcon":          `C:\Program Files\VERNIMP Agent\vernimp-agent.ico`,
		"InstallLocation":      `C:\Program Files\VERNIMP Agent`,
		"UninstallString":      `"C:\Program Files\VERNIMP Agent\tray\vernimp-agent.exe" uninstall-interactive`,
		"QuietUninstallString": `"C:\Program Files\VERNIMP Agent\tray\vernimp-agent.exe" uninstall`,
		"Comments":             "VERNIMP certificate operations for this Windows host",
	}
	for name, value := range want {
		if got[name] != value {
			t.Errorf("%s = %q, want %q", name, got[name], value)
		}
	}
	if values[len(values)-1].name != "DisplayName" {
		t.Fatal("DisplayName must be written last so a partial key stays hidden")
	}
	gotDWords := map[string]uint32{}
	for _, v := range dwords {
		gotDWords[v.name] = v.value
	}
	for name, value := range map[string]uint32{"NoModify": 1, "NoRepair": 1, "EstimatedSize": 25*1024 + 1, "VersionMajor": 0, "VersionMinor": 1} {
		if v, ok := gotDWords[name]; !ok || v != value {
			t.Errorf("%s = %d (%v), want %d", name, v, ok, value)
		}
	}
}

func TestProgramEntryVersionHandling(t *testing.T) {
	for version, parsed := range map[string]bool{"0.0.0-dev.dfd1487afeda": true, "12.3": true, "dev": false, "1.x.2": false} {
		_, dwords, err := programEntry(testProgramPaths, version, 0)
		if err != nil {
			t.Fatalf("%q: %v", version, err)
		}
		has := slices.ContainsFunc(dwords, func(d programDWords) bool { return d.name == "VersionMajor" })
		if has != parsed {
			t.Errorf("%q: version parts present %v, want %v", version, has, parsed)
		}
		if slices.ContainsFunc(dwords, func(d programDWords) bool { return d.name == "EstimatedSize" }) {
			t.Errorf("%q: an unknown size must not be reported", version)
		}
	}
	for _, version := range []string{"", "1.0\r\nDisplayName", strings.Repeat("9", 65)} {
		if _, _, err := programEntry(testProgramPaths, version, 1); err == nil {
			t.Errorf("%q was accepted as a display version", version)
		}
	}
}

func TestRegisterProgramCreatesThenRefreshesKeepingInstallDate(t *testing.T) {
	f := &fakePrograms{}
	first := time.Date(2026, 12, 13, 12, 0, 0, 0, time.Local)
	if err := registerProgram(f.registry(), testProgramPaths, "0.1.20", 2048, first); err != nil {
		t.Fatal(err)
	}
	k := f.key
	if k.values["InstallDate"] != "20261213" || k.values["DisplayVersion"] != "0.1.20" || k.dwords["EstimatedSize"] != 2 {
		t.Fatalf("unexpected entry %v %v", k.values, k.dwords)
	}
	if k.written[len(k.written)-1] != "DisplayName" || k.closed != 1 {
		t.Fatalf("write order %v, closed %d", k.written, k.closed)
	}
	if err := registerProgram(f.registry(), testProgramPaths, "0.1.21", 4096, first.AddDate(0, 1, 0)); err != nil {
		t.Fatal(err)
	}
	if k.values["InstallDate"] != "20261213" || k.values["DisplayVersion"] != "0.1.21" || k.dwords["EstimatedSize"] != 4 {
		t.Fatalf("refresh did not keep the date or update the version: %v %v", k.values, k.dwords)
	}
}

func TestRegisterProgramRefusesAnotherProgramsEntry(t *testing.T) {
	for name, set := range map[string]func(*fakeProgramKey){
		"service image": func(k *fakeProgramKey) {
			k.values["UninstallString"], k.kinds["UninstallString"] = `"`+testProgramPaths.executable()+`" uninstall-interactive`, registry.SZ
		},
		"other command": func(k *fakeProgramKey) {
			k.values["UninstallString"], k.kinds["UninstallString"] = `"C:\Other\remove.exe"`, registry.SZ
		},
		"expandable": func(k *fakeProgramKey) {
			k.values["UninstallString"] = programUninstallCommand(testProgramPaths)
			k.kinds["UninstallString"] = registry.EXPAND_SZ
		},
	} {
		t.Run(name, func(t *testing.T) {
			k := newFakeProgramKey()
			set(k)
			f := &fakePrograms{key: k}
			if err := registerProgram(f.registry(), testProgramPaths, "0.1.21", 1, testEntryTime); err == nil {
				t.Fatal("a foreign entry was overwritten")
			}
			if len(k.written) != 0 {
				t.Fatalf("wrote %v into a foreign entry", k.written)
			}
			if err := unregisterProgram(f.registry(), testProgramPaths); err == nil || f.removed != 0 {
				t.Fatalf("a foreign entry was removed (err %v)", err)
			}
		})
	}
}

func TestRegisterProgramReportsWriteFailure(t *testing.T) {
	k := newFakeProgramKey()
	k.failOn = "DisplayVersion"
	f := &fakePrograms{key: k}
	if err := registerProgram(f.registry(), testProgramPaths, "0.1.21", 1, testEntryTime); err == nil {
		t.Fatal("a failed write was not reported")
	}
	if _, ok := k.values["DisplayName"]; ok {
		t.Fatal("a partly written entry became visible")
	}
}

func TestUnregisterProgramRemovesOnlyOwnEntry(t *testing.T) {
	f := &fakePrograms{}
	if err := unregisterProgram(f.registry(), testProgramPaths); err != nil || f.removed != 0 {
		t.Fatalf("missing entry: err %v, removed %d", err, f.removed)
	}
	if err := registerProgram(f.registry(), testProgramPaths, "0.1.21", 1, testEntryTime); err != nil {
		t.Fatal(err)
	}
	if err := unregisterProgram(f.registry(), testProgramPaths); err != nil || f.removed != 1 {
		t.Fatalf("own entry: err %v, removed %d", err, f.removed)
	}
	// A half-written key without an UninstallString is still ours to remove.
	f.key = newFakeProgramKey()
	f.key.values["DisplayVersion"] = "0.1.21"
	if err := unregisterProgram(f.registry(), testProgramPaths); err != nil || f.removed != 2 {
		t.Fatalf("partial entry: err %v, removed %d", err, f.removed)
	}
}

func TestProgramIconIsAValidMultiSizeIcon(t *testing.T) {
	raw, err := programIconImage()
	if err != nil {
		t.Fatal(err)
	}
	again, err := programIconImage()
	if err != nil || !bytes.Equal(raw, again) {
		t.Fatal("the icon is not deterministic, so install would rewrite it every time")
	}
	if len(raw) > programIconLimit {
		t.Fatalf("icon of %d bytes exceeds its read limit", len(raw))
	}
	var header [3]uint16
	if err := binary.Read(bytes.NewReader(raw), binary.LittleEndian, &header); err != nil || header != [3]uint16{0, 1, 6} {
		t.Fatalf("header %v, %v", header, err)
	}
	for i, size := range []int{16, 24, 32, 48, 64, 256} {
		entry := raw[6+16*i : 6+16*(i+1)]
		if int(entry[0]) != size%256 || int(entry[1]) != size%256 {
			t.Fatalf("entry %d is %dx%d", i, entry[0], entry[1])
		}
		length := binary.LittleEndian.Uint32(entry[8:])
		offset := binary.LittleEndian.Uint32(entry[12:])
		img, err := png.Decode(bytes.NewReader(raw[offset : offset+length]))
		if err != nil {
			t.Fatalf("entry %d: %v", i, err)
		}
		if img.Bounds().Dx() != size {
			t.Fatalf("entry %d is %d wide", i, img.Bounds().Dx())
		}
		if _, _, _, a := img.At(0, 0).RGBA(); a >= 0x8000 {
			t.Fatalf("%d: rounded corner is not transparent", size)
		}
		// The top centre lies above the mark. Without the badge the lower
		// right, where the tray draws its status, is the same tile colour.
		tile := img.At(size/2, 0)
		if _, _, _, a := tile.RGBA(); a != 0xffff {
			t.Fatalf("%d: tile is not opaque", size)
		}
		if size >= 32 && img.At(size*13/16, size*13/16) != tile {
			t.Fatalf("%d: a status badge is drawn in the app icon", size)
		}
		// Like the installer icon, the tile fills the canvas on every side.
		for _, edge := range [][2]int{{0, size / 2}, {size - 1, size / 2}, {size / 2, size - 1}} {
			if _, _, _, a := img.At(edge[0], edge[1]).RGBA(); a != 0xffff {
				t.Fatalf("%d: tile does not reach the edge at %v", size, edge)
			}
		}
	}
}

type disposalLog struct {
	d     *fileDisposal
	calls []string
	inUse map[string]bool
	full  map[string]bool
	gone  map[string]bool
	n     int
}

func newDisposalLog() *disposalLog {
	l := &disposalLog{inUse: map[string]bool{}, full: map[string]bool{}, gone: map[string]bool{}}
	l.d = &fileDisposal{
		ancestors: func(path string) error { l.calls = append(l.calls, "ancestors "+path); return nil },
		check: func(path string, directory, interactive bool) error {
			if l.gone[path] {
				return windows.ERROR_FILE_NOT_FOUND
			}
			return nil
		},
		remove: func(path string) error {
			l.calls = append(l.calls, "remove "+path)
			switch {
			case l.inUse[path]:
				return &os.PathError{Op: "remove", Path: path, Err: windows.ERROR_ACCESS_DENIED}
			case l.full[path]:
				return &os.PathError{Op: "remove", Path: path, Err: windows.ERROR_DIR_NOT_EMPTY}
			}
			return nil
		},
		reserve: func(dir string) (string, error) {
			l.n++
			return filepath.Join(dir, ".vernimp-removed-"+string(rune('0'+l.n))+".tmp"), nil
		},
		rename: func(from, to string) error { l.calls = append(l.calls, "rename "+from+" -> "+to); return nil },
		removeAtReboot: func(path string) error {
			l.calls = append(l.calls, "at restart "+path)
			return nil
		},
	}
	return l
}

func TestRemoveProgramFilesInOrder(t *testing.T) {
	l := newDisposalLog()
	p := testProgramPaths
	state := false
	if err := removeProgramFiles(p, l.d, func() error { state = true; l.calls = append(l.calls, "state"); return nil }, func() error { l.calls = append(l.calls, "unregister"); return nil }); err != nil {
		t.Fatal(err)
	}
	want := []string{
		"state", "ancestors " + p.program,
		"remove " + p.programIcon(), "remove " + p.executable(), "unregister", "remove " + p.trayExecutable(),
		"remove " + p.trayDir(), "remove " + p.updateDir(), "remove " + p.program,
	}
	if !state || !slices.Equal(l.calls, want) || len(l.d.pending) != 0 {
		t.Fatalf("calls %q pending %q", l.calls, l.d.pending)
	}
}

func TestRemoveProgramFilesMovesRunningImagesAside(t *testing.T) {
	l := newDisposalLog()
	p := testProgramPaths
	// Installed apps runs the installed image; a user's tray holds its copy.
	l.inUse[p.executable()], l.inUse[p.trayExecutable()] = true, true
	l.full[p.trayDir()], l.full[p.program] = true, true
	if err := removeProgramFiles(p, l.d, func() error { return nil }, func() error { return nil }); err != nil {
		t.Fatal(err)
	}
	trayAside := filepath.Join(p.trayDir(), ".vernimp-removed-2.tmp")
	exeAside := filepath.Join(p.program, ".vernimp-removed-1.tmp")
	want := []string{exeAside, trayAside, p.trayDir(), p.program}
	if !slices.Equal(l.d.pending, want) {
		t.Fatalf("pending %q, want %q (calls %q)", l.d.pending, want, l.calls)
	}
	if !slices.Contains(l.calls, "rename "+p.executable()+" -> "+exeAside) {
		t.Fatalf("running image was not moved aside: %q", l.calls)
	}
	for i, call := range l.calls {
		if call == "at restart "+p.program && !slices.Contains(l.calls[:i], "at restart "+exeAside) {
			t.Fatal("the folder was queued before its file")
		}
	}
}

func TestRemoveProgramFilesLeavesUnknownContent(t *testing.T) {
	l := newDisposalLog()
	p := testProgramPaths
	l.full[p.updateDir()], l.full[p.program] = true, true
	if err := removeProgramFiles(p, l.d, func() error { return nil }, func() error { return nil }); err != nil {
		t.Fatal(err)
	}
	if len(l.d.pending) != 0 || slices.ContainsFunc(l.calls, func(c string) bool { return strings.HasPrefix(c, "at restart") }) {
		t.Fatalf("a folder with other content was queued for deletion: %q", l.calls)
	}
}

func TestRemoveProgramFilesStopsOnFailures(t *testing.T) {
	p := testProgramPaths
	t.Run("missing program folder still lets the entry go", func(t *testing.T) {
		l := newDisposalLog()
		l.gone[p.program], l.gone[p.trayDir()] = true, true
		if err := removeProgramFiles(p, l.d, func() error { return nil }, func() error { return nil }); err != nil {
			t.Fatal(err)
		}
		if slices.Contains(l.calls, "remove "+p.executable()) {
			t.Fatal("removed a file in a missing folder")
		}
	})
	t.Run("unsafe folder", func(t *testing.T) {
		l := newDisposalLog()
		l.d.check = func(path string, directory, interactive bool) error {
			if path == p.program {
				return errors.New("agent path grants access to an unexpected account")
			}
			return nil
		}
		if err := removeProgramFiles(p, l.d, func() error { return nil }, func() error { return nil }); err == nil || slices.Contains(l.calls, "remove "+p.executable()) {
			t.Fatalf("err %v calls %q", err, l.calls)
		}
	})
	t.Run("registry unavailable", func(t *testing.T) {
		l := newDisposalLog()
		err := removeProgramFiles(p, l.d, func() error { return nil }, func() error { return errors.New("busy") })
		if err == nil || slices.Contains(l.calls, "remove "+p.trayExecutable()) {
			t.Fatalf("lost the registered uninstall command after registry failure: %v %q", err, l.calls)
		}
	})
	t.Run("state removal failure", func(t *testing.T) {
		l := newDisposalLog()
		if err := removeProgramFiles(p, l.d, func() error { return errors.New("locked") }, func() error { return nil }); err == nil || slices.Contains(l.calls, "remove "+p.executable()) {
			t.Fatalf("err %v calls %q", err, l.calls)
		}
	})
	t.Run("rename refused", func(t *testing.T) {
		l := newDisposalLog()
		l.inUse[p.executable()] = true
		l.d.rename = func(from, to string) error { return windows.ERROR_ACCESS_DENIED }
		err := removeProgramFiles(p, l.d, func() error { return nil }, func() error { return nil })
		if err == nil || !strings.Contains(err.Error(), "separate administrator process") {
			t.Fatalf("err %v", err)
		}
		if slices.Contains(l.calls, "remove "+p.program) {
			t.Fatal("continued after the image stayed")
		}
	})
	t.Run("other remove error", func(t *testing.T) {
		l := newDisposalLog()
		l.d.remove = func(path string) error { return windows.ERROR_WRITE_PROTECT }
		if err := removeProgramFiles(p, l.d, func() error { return nil }, func() error { return nil }); err == nil || l.n != 0 {
			t.Fatalf("err %v, moved aside %d", err, l.n)
		}
	})
}

func TestFileDisposalOnDisk(t *testing.T) {
	dir := t.TempDir()
	d := newFileDisposal()
	d.check = func(path string, directory, interactive bool) error {
		_, err := os.Lstat(path)
		return err
	}
	d.removeAtReboot = func(path string) error { return nil }
	file := filepath.Join(dir, "vernimp-agent.ico")
	if err := os.WriteFile(file, []byte("icon"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := d.file(file, true); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(file); !os.IsNotExist(err) {
		t.Fatal("file was not removed")
	}
	if err := d.file(file, true); err != nil {
		t.Fatal("a missing file must not fail uninstall")
	}
	// An open file cannot be deleted while another handle lacks delete
	// sharing. It is renamed beside itself instead.
	held := filepath.Join(dir, "held.exe")
	if err := os.WriteFile(held, []byte("image"), 0o600); err != nil {
		t.Fatal(err)
	}
	name, _ := windows.UTF16PtrFromString(held)
	h, err := windows.CreateFile(name, windows.GENERIC_READ, windows.FILE_SHARE_READ|windows.FILE_SHARE_DELETE, nil, windows.OPEN_EXISTING, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer windows.CloseHandle(h)
	removeCalls := 0
	d.remove = func(path string) error {
		removeCalls++
		return &os.PathError{Op: "remove", Path: path, Err: windows.ERROR_ACCESS_DENIED}
	}
	if err := d.file(held, true); err != nil {
		t.Fatal(err)
	}
	if len(d.pending) != 1 || filepath.Dir(d.pending[0]) != dir || !strings.HasPrefix(filepath.Base(d.pending[0]), ".vernimp-removed-") {
		t.Fatalf("pending %q", d.pending)
	}
	if _, err := os.Lstat(held); !os.IsNotExist(err) {
		t.Fatal("the original name is still taken, so a reinstall would see the old image")
	}
	if raw, err := os.ReadFile(d.pending[0]); err != nil || string(raw) != "image" {
		t.Fatalf("moved file: %q %v", raw, err)
	}
}

func TestKeepProgramEntryOnlyForInstalledImage(t *testing.T) {
	c := clock.NewFake(time.Date(2026, 12, 13, 0, 0, 0, 0, time.UTC))
	p := agentPaths{state: t.TempDir(), program: testProgramPaths.program}
	calls := 0
	refresh := func(agentPaths, string, time.Time) error { calls++; return nil }
	keepProgramEntry(context.Background(), c, p, "0.1.21", func() (string, error) { return `C:\VERNIMP Setup {x}\vernimp-agent.exe`, nil }, refresh)
	if calls != 0 {
		t.Fatal("a setup copy refreshed the entry")
	}
	keepProgramEntry(context.Background(), c, p, "0.1.21", func() (string, error) { return "", errors.New("unknown") }, refresh)
	if calls != 0 {
		t.Fatal("an unknown image refreshed the entry")
	}
	keepProgramEntry(context.Background(), c, p, "0.1.21", func() (string, error) { return strings.ToUpper(p.executable()), nil }, refresh)
	if calls != 1 {
		t.Fatalf("installed image refreshed %d times", calls)
	}
}

// waitRecorder is a clock whose Sleep advances the fake time at once and
// records the wait, so retry schedules are checked without goroutines.
type waitRecorder struct {
	*clock.Fake
	waits []time.Duration
}

func (w *waitRecorder) Sleep(ctx context.Context, d time.Duration) error {
	w.waits = append(w.waits, d)
	w.Advance(d)
	return ctx.Err()
}

func TestKeepProgramEntryRetriesThenRecordsDeferral(t *testing.T) {
	c := &waitRecorder{Fake: clock.NewFake(time.Date(2026, 12, 13, 0, 0, 0, 0, time.UTC))}
	p := agentPaths{state: t.TempDir(), program: testProgramPaths.program}
	var versions []string
	keepProgramEntry(context.Background(), c, p, "0.1.21", func() (string, error) { return p.executable(), nil },
		func(_ agentPaths, version string, _ time.Time) error {
			versions = append(versions, version)
			return errors.New("lock busy")
		})
	if !slices.Equal(versions, []string{"0.1.21", "0.1.21", "0.1.21", "0.1.21"}) {
		t.Fatalf("tried %q", versions)
	}
	if !slices.Equal(c.waits, []time.Duration{0, time.Minute, 5 * time.Minute, 15 * time.Minute}) {
		t.Fatalf("waits %v", c.waits)
	}
	raw, err := os.ReadFile(filepath.Join(p.state, "agent-install.log"))
	if err != nil || !strings.Contains(string(raw), "program_entry program_entry_deferred") {
		t.Fatalf("log %q %v", raw, err)
	}
}

func TestKeepProgramEntryStopsWithService(t *testing.T) {
	c := clock.NewFake(time.Date(2026, 12, 13, 0, 0, 0, 0, time.UTC))
	p := agentPaths{state: t.TempDir(), program: testProgramPaths.program}
	ctx, cancel := context.WithCancel(context.Background())
	calls := 0
	keepProgramEntry(ctx, c, p, "0.1.21", func() (string, error) { return p.executable(), nil },
		func(agentPaths, string, time.Time) error { calls++; cancel(); return errors.New("busy") })
	if calls != 1 {
		t.Fatalf("refreshed %d times after stop", calls)
	}
	if _, err := os.Stat(filepath.Join(p.state, "agent-install.log")); !os.IsNotExist(err) {
		t.Fatal("a stopped service recorded a deferral")
	}
}

func TestTrayLeavesOnlyAfterUninstall(t *testing.T) {
	dir := t.TempDir()
	p := agentPaths{program: dir}
	if err := os.MkdirAll(p.trayDir(), 0o700); err != nil {
		t.Fatal(err)
	}
	r := trayReload{paths: p}
	asked := 0
	gone := func() bool { asked++; return true }
	if err := os.WriteFile(p.trayExecutable(), []byte("tray"), 0o600); err != nil {
		t.Fatal(err)
	}
	if r.removed(gone) || asked != 0 {
		t.Fatal("left while the tray image is installed")
	}
	if err := os.Remove(p.trayExecutable()); err != nil {
		t.Fatal(err)
	}
	if r.removed(func() bool { return false }) {
		t.Fatal("left while the service exists, as during an update")
	}
	if !r.removed(gone) {
		t.Fatal("stayed after uninstall")
	}
	if (&trayReload{}).removed(gone) {
		t.Fatal("a tray not started from the installed copy left")
	}
}

func TestUninstallPromptFlow(t *testing.T) {
	type outcome struct {
		code      int
		asked     bool
		uninstall bool
		message   string
		failed    bool
	}
	run := func(elevated bool, relaunch func() (uint32, error), yes bool, result UninstallResult, err error) outcome {
		var o outcome
		o.code = uninstallPrompt{
			elevated: func() bool { return elevated },
			relaunch: relaunch,
			confirm: func(text string) bool {
				o.asked = true
				if !strings.Contains(text, "host identity") || !strings.Contains(text, "revoke") {
					t.Errorf("confirmation does not say what is kept: %q", text)
				}
				return yes
			},
			inform:    func(text string, failed bool) { o.message, o.failed = text, failed },
			uninstall: func() (UninstallResult, error) { o.uninstall = true; return result, err },
		}.run()
		return o
	}
	noRelaunch := func() (uint32, error) { t.Fatal("relaunched while elevated"); return 0, nil }

	if o := run(true, noRelaunch, false, UninstallResult{}, nil); o.code != 1602 || !o.asked || o.uninstall || o.message != "" {
		t.Fatalf("declined: %+v", o)
	}
	if o := run(true, noRelaunch, true, UninstallResult{}, nil); o.code != 0 || !o.uninstall || o.failed || strings.Contains(o.message, "restart") {
		t.Fatalf("success: %+v", o)
	}
	if o := run(true, noRelaunch, true, UninstallResult{RestartPending: true}, nil); o.code != 0 || !strings.Contains(o.message, "next restart") {
		t.Fatalf("restart pending: %+v", o)
	}
	if o := run(true, noRelaunch, true, UninstallResult{}, errors.New("an agent software update is still being reconciled")); o.code != 1 || !o.failed ||
		!strings.Contains(o.message, "still being reconciled") || !strings.Contains(o.message, "uninstall again") {
		t.Fatalf("failure: %+v", o)
	}
	if o := run(false, func() (uint32, error) { return 1602, nil }, true, UninstallResult{}, nil); o.code != 1602 || o.asked || o.uninstall {
		t.Fatalf("relaunched child's code was not passed through: %+v", o)
	}
	if o := run(false, func() (uint32, error) { return 0, windows.ERROR_CANCELLED }, true, UninstallResult{}, nil); o.code != 1602 || o.message != "" {
		t.Fatalf("UAC cancelled: %+v", o)
	}
	if o := run(false, func() (uint32, error) { return 0, windows.ERROR_FILE_NOT_FOUND }, true, UninstallResult{}, nil); o.code != 1 || !o.failed || o.uninstall {
		t.Fatalf("relaunch failed: %+v", o)
	}
}

func TestShellExecuteInfoLayout(t *testing.T) {
	// SHELLEXECUTEINFOW is 112 bytes on x64, with hProcess last.
	if runtime.GOARCH == "amd64" {
		var info shellExecuteInfo
		if size := unsafe.Sizeof(info); size != 112 {
			t.Fatalf("SHELLEXECUTEINFOW size %d", size)
		}
	}
}

func TestRequestPipeDescriptorDeniesNetworkAndAllowsInteractiveRead(t *testing.T) {
	sd, err := windows.SecurityDescriptorFromString(requestPipeSDDL)
	if err != nil {
		t.Fatal(err)
	}
	owner, _, err := sd.Owner()
	if err != nil || owner.String() != "S-1-5-18" {
		t.Fatalf("request pipe owner = %v, %v", owner, err)
	}
	dacl, _, err := sd.DACL()
	if err != nil || dacl == nil || dacl.AceCount != 3 {
		t.Fatalf("request pipe DACL = %v, %v", dacl, err)
	}
	want := []struct {
		kind byte
		sid  string
		mask windows.ACCESS_MASK
	}{
		{windows.ACCESS_DENIED_ACE_TYPE, "S-1-5-2", windows.GENERIC_ALL},
		{windows.ACCESS_ALLOWED_ACE_TYPE, "S-1-5-18", windows.GENERIC_ALL},
		{windows.ACCESS_ALLOWED_ACE_TYPE, "S-1-5-4", windows.GENERIC_READ},
	}
	for i, w := range want {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(dacl, uint32(i), &ace); err != nil {
			t.Fatal(err)
		}
		sid := (*windows.SID)(unsafe.Pointer(&ace.SidStart)).String()
		if ace.Header.AceType != w.kind || sid != w.sid || ace.Mask != w.mask {
			t.Errorf("ACE %d = type %d %s %#x", i, ace.Header.AceType, sid, ace.Mask)
		}
	}
	if requestPipeName == statusPipeName || strings.Contains(statusPipeName, "request") {
		t.Fatal("the request code must not share the status pipe")
	}
}

func testRequestPipe(t *testing.T, suffix string) (*uint16, windows.Handle, string) {
	t.Helper()
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	sid := user.User.Sid.String()
	dir := t.TempDir()
	name, err := windows.UTF16PtrFromString(`\\.\pipe\vernimp-request-` + suffix + "-" + filepath.Base(filepath.Dir(dir)) + "-" + filepath.Base(dir))
	if err != nil {
		t.Fatal(err)
	}
	sd, err := windows.SecurityDescriptorFromString("O:" + sid + "D:P(A;;GR;;;" + sid + ")")
	if err != nil {
		t.Fatal(err)
	}
	h, err := newStatusPipe(name, sd)
	if err != nil {
		t.Fatal(err)
	}
	return name, h, sid
}

func TestRequestPipeServesTheCodeOnlyToAnAllowedClient(t *testing.T) {
	now := time.Date(2026, 12, 11, 0, 0, 0, 0, time.UTC)
	current := func() (string, time.Time) { return "ABCDEFGHJK", now.Add(9 * time.Minute) }
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	var session uint32
	if err := windows.ProcessIdToSessionId(uint32(os.Getpid()), &session); err != nil {
		t.Fatal(err)
	}
	for _, allowed := range []bool{true, false} {
		name, h, sid := testRequestPipe(t, map[bool]string{true: "allowed", false: "refused"}[allowed])
		ctx, cancel := clock.WithTimeout(t.Context(), 5*time.Second)
		var seen requestClient
		var inspectErr error
		served := make(chan error, 1)
		go func() {
			if err := connectStatus(ctx, h); err != nil {
				served <- err
				return
			}
			served <- serveRequestCode(ctx, h, func(h windows.Handle) error {
				seen, inspectErr = inspectRequestClient(h)
				if !allowed {
					return errRequestClient
				}
				return nil
			}, current)
			_ = windows.CloseHandle(h)
		}()
		code, expires, err := readRequestCode(ctx, name, sid, now)
		if serveErr := <-served; serveErr != nil {
			t.Fatal(serveErr)
		}
		cancel()
		if allowed && (err != nil || code != "ABCDEFGHJK" || !expires.Equal(now.Add(9*time.Minute))) {
			t.Fatalf("allowed client: %q %v %v", code, expires, err)
		}
		if !allowed && (err == nil || code != "") {
			t.Fatalf("refused client received %q, %v", code, err)
		}
		// What Windows records about the client, not what it says. Windows reports
		// the image by its resolved path, while os.Executable keeps the path the
		// process was started from (a junction or mount point in TEMP differs),
		// so compare the file itself.
		if inspectErr != nil || seen.pid != uint32(os.Getpid()) || !sameTestFile(t, seen.image, exe) ||
			seen.session != session || seen.tokenSession != session || seen.user != sid {
			t.Fatal("pipe inspection did not match the current process")
		}
		if seen.allowed(`C:\Program Files\VERNIMP Agent\tray\vernimp-agent.exe`) {
			t.Fatal("a process other than the installed tray was accepted")
		}
	}
}

func TestRequestClientMustBeTheInteractiveTray(t *testing.T) {
	tray := `C:\Program Files\VERNIMP Agent\tray\vernimp-agent.exe`
	ok := requestClient{pid: 42, session: 1, tokenSession: 1, image: `c:\program files\vernimp agent\TRAY\vernimp-agent.exe`, user: "S-1-5-21-1-2-3-1001", interactive: true}
	if !ok.allowed(tray) {
		t.Fatal("the interactive tray was refused")
	}
	for name, change := range map[string]func(*requestClient){
		"session 0 service":        func(r *requestClient) { r.session, r.tokenSession = 0, 0 },
		"token from another login": func(r *requestClient) { r.tokenSession = 2 },
		"not interactive":          func(r *requestClient) { r.interactive = false },
		"network logon":            func(r *requestClient) { r.network = true },
		"SYSTEM":                   func(r *requestClient) { r.user = systemSID },
		"LocalService":             func(r *requestClient) { r.user = "S-1-5-19" },
		"NetworkService":           func(r *requestClient) { r.user = "S-1-5-20" },
		"service image":            func(r *requestClient) { r.image = `C:\Program Files\VERNIMP Agent\vernimp-agent.exe` },
		"other image":              func(r *requestClient) { r.image = `C:\Temp\VERNIMP\vernimp-agent.exe` },
		"unknown process":          func(r *requestClient) { r.pid = 0 },
	} {
		r := ok
		change(&r)
		if r.allowed(tray) {
			t.Errorf("%s was accepted", name)
		}
	}
	if ok.allowed("") {
		t.Fatal("an unknown tray path accepted any client")
	}
}

// The previous message server can still be closing when the next case starts.
func TestRequestPipeCasesHaveSeparateNames(t *testing.T) {
	_, first, _ := testRequestPipe(t, "message")
	defer windows.CloseHandle(first)
	_, second, _ := testRequestPipe(t, "message")
	defer windows.CloseHandle(second)
}

func TestRequestCodeReaderRefusesStaleOrMalformedMessages(t *testing.T) {
	now := time.Date(2026, 12, 11, 0, 0, 0, 0, time.UTC)
	for _, tt := range []struct {
		body string
		ok   bool
	}{
		{`{"code":"ABCDEFGHJK","expires":"2026-12-11T00:09:00Z"}`, true},
		{`{}`, false}, // no code: an older server or a used code
		{`{"code":"ABCDEFGHJK","expires":"2026-12-11T00:00:00Z"}`, false},
		{`{"code":"ABCDEFGHJK","expires":"2026-12-11T00:10:01Z"}`, false},
		{`{"code":"abcdefghjk","expires":"2026-12-11T00:09:00Z"}`, false},
		{`{"code":"ABCDEFGHJK"}`, false},
		{`not json`, false},
	} {
		name, h, sid := testRequestPipe(t, "message")
		ctx, cancel := clock.WithTimeout(t.Context(), 5*time.Second)
		closed := make(chan struct{})
		go func() {
			defer close(closed)
			if connectStatus(ctx, h) == nil {
				_ = serveStatus(ctx, h, []byte(tt.body))
			}
			_ = windows.CloseHandle(h)
		}()
		code, _, _ := readRequestCode(ctx, name, sid, now)
		cancel()
		<-closed
		if (code != "") != tt.ok {
			t.Errorf("%s: code %q", tt.body, code)
		}
	}
	name, h, _ := testRequestPipe(t, "owner")
	ctx, cancel := clock.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	go func() {
		if connectStatus(ctx, h) == nil {
			_ = serveStatus(ctx, h, []byte(`{"code":"ABCDEFGHJK","expires":"2026-12-11T00:09:00Z"}`))
		}
		_ = windows.CloseHandle(h)
	}()
	if code, _, err := readRequestCode(ctx, name, systemSID, now); code != "" || !errors.Is(err, errPipeOwner) {
		t.Fatalf("read a code from a pipe that SYSTEM does not own: %q %v", code, err)
	}
}

func TestRequestCodeIsAbsentWithoutTheServicePipe(t *testing.T) {
	// No service on this test host serves the installed tray's pipe to a test
	// binary: an older agent, a stopped service and a refused client all read
	// as no code, so the browser link alone remains.
	c := clock.NewFake(time.Date(2026, 12, 11, 0, 0, 0, 0, time.UTC))
	if code, expires := ReadRequestCode(t.Context(), c); code != "" || !expires.IsZero() {
		t.Fatalf("unexpected request code %q", code)
	}
}

func TestBridgeReplyRequestCodeMustBeWellFormed(t *testing.T) {
	if !validReply(Reply{Status: 204, RequestCode: "ABCDEFGHJK"}) || !validReply(Reply{Status: 204}) {
		t.Fatal("valid bridge reply refused")
	}
	for _, code := range []string{"abcdefghjk", "ABCDEFGHJ", "ABCDE FGHJK", strings.Repeat("A", 4000)} {
		if validReply(Reply{Status: 204, RequestCode: code}) {
			t.Fatalf("bridge reply with request code %q accepted", code)
		}
	}
}

const allTrayDestinations = "auto,windows_store,windows_ldaps,iis,rdp_listener,rdgw,winrm_https,sstp,rds_role"

func TestTrayRequestStatusRequiresARecentPollAndInstalledTray(t *testing.T) {
	for _, status := range []string{"none", "pending", "approved", "declined"} {
		for _, code := range []string{"200", "204"} {
			var reply Reply
			line := `{"status":` + code + `,"request_status":"` + status + `"}`
			if !decodeBridgeReply([]byte(line), &reply) || reply.RequestStatus != status {
				t.Fatal("valid status was dropped when requests were paused")
			}
		}
	}
	for _, line := range []string{
		`{"status":204}`, `{"status":204,"request_status":"checking"}`,
		`{"status":204,"request_status":"approved extra"}`,
		`{"status":204,"request_status":"Pending"}`,
		`{"status":202,"request_status":"approved"}`,
		`{"status":401,"request_status":"pending"}`,
		`{"status":204,"failure":"transport","request_status":"approved"}`,
	} {
		var reply Reply
		if !decodeBridgeReply([]byte(line), &reply) || reply.RequestStatus != "" {
			t.Fatal("unexpected status escaped or broke a poll")
		}
	}
	l, c := testLoop(t,
		replyStep{"poll", Reply{Status: 204, RequestStatus: "pending"}, 0},
		replyStep{"poll", Reply{Status: 503, RequestStatus: "approved"}, 0},
		replyStep{"poll", Reply{Status: 204, RequestStatus: "declined"}, 0},
		replyStep{"poll", Reply{Status: 204}, 0},
	)
	l.publish(func(s *Status) { s.DirectRequests = true })
	ordinary := func(windows.Handle) (requestClient, error) { return requestClient{}, nil }
	refused := func(windows.Handle) (requestClient, error) { return requestClient{admin: true}, errRequestClient }
	for _, want := range []string{"pending", "", "declined", ""} {
		if _, err := l.cycle(t.Context()); err != nil {
			t.Fatal(err)
		}
		s := l.Status()
		if got := trayStatus(s, c.Now(), 0, ordinary); got.RequestStatus != want {
			t.Fatalf("installed tray got %q; want %q", got.RequestStatus, want)
		}
		if strings.Contains(string(trayStatus(s, c.Now(), 0, refused).JSON()), "request_status") {
			t.Fatal("ordinary status reader received tray-only details")
		}
		if trayStatus(s, c.Now().Add(time.Minute+1), 0, ordinary).RequestStatus != "" {
			t.Fatal("stale host status escaped")
		}
	}
}

func TestTrayRequestDestinationsRequireCanonicalOffer(t *testing.T) {
	for _, offer := range []string{"auto,iis", "auto,windows_store,rdgw,rds_role", allTrayDestinations} {
		for _, status := range []string{"200", "204"} {
			var reply Reply
			line := `{"status":` + status + `,"request_code":"ABCDEFGHJK","request_destinations":"` + offer + `"}`
			if !decodeBridgeReply([]byte(line), &reply) || reply.RequestDestinations != offer {
				t.Fatal("valid offer was unavailable")
			}
		}
	}
	for _, raw := range []string{"", "auto", "iis", "auto,iis,", "auto, iis", "auto,IIS", "auto,rdgw,iis", "auto,iis,iis",
		"auto,,iis", "auto,auto", "auto,files", "auto,C:/file", "auto,unknown", "auto,iis,auto,rdgw"} {
		var reply Reply
		line := `{"status":204,"request_code":"ABCDEFGHJK","request_destinations":"` + raw + `"}`
		if !decodeBridgeReply([]byte(line), &reply) || reply.RequestDestinations != "" {
			t.Errorf("unsafe hint %q changed the poll or enabled selection", raw)
		}
	}
	for _, line := range []string{
		`{"status":204,"request_destinations":"auto,iis"}`,
		`{"status":409,"request_code":"ABCDEFGHJK","request_destinations":"auto,iis"}`,
		`{"status":204,"failure":"transport","request_code":"ABCDEFGHJK","request_destinations":"auto,iis"}`,
	} {
		var reply Reply
		if !decodeBridgeReply([]byte(line), &reply) || reply.RequestDestinations != "" {
			t.Fatal("offer survived missing proof, refusal or failure")
		}
	}
}

func TestTrayRequestChoicesRequireLocalAdministrator(t *testing.T) {
	admin, err := windows.CreateWellKnownSid(windows.WinBuiltinAdministratorsSid)
	if err != nil {
		t.Fatal(err)
	}
	ordinary, err := windows.CreateWellKnownSid(windows.WinBuiltinUsersSid)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		sid   *windows.SID
		flags uint32
		want  bool
	}{
		{admin, windows.SE_GROUP_ENABLED, true},
		{admin, 0, false},
		{admin, windows.SE_GROUP_USE_FOR_DENY_ONLY, false},
		{admin, windows.SE_GROUP_USE_FOR_DENY_ONLY | windows.SE_GROUP_ENABLED, false},
		{ordinary, windows.SE_GROUP_ENABLED, false},
	} {
		groups := []windows.SIDAndAttributes{{Sid: tc.sid, Attributes: tc.flags}}
		if enabledAdministratorsGroup(groups) != tc.want {
			t.Error("only an enabled Administrators membership can expose the choices")
		}
	}
	now := time.Unix(100, 0)
	s := Status{Hostname: "win.lab.example", LastContact: now, Condition: "connected", DirectRequests: true, RequestDestinations: "auto,iis"}
	for _, tc := range []struct {
		admin   bool
		err     error
		elapsed time.Duration
		want    string
	}{
		{true, nil, time.Minute, "auto,iis"},
		{true, nil, time.Minute + 1, ""},
		{true, nil, -time.Second, ""},
		{true, errRequestClient, 0, ""},
		{false, nil, 0, ""},
	} {
		got := trayStatus(s, now.Add(tc.elapsed), 0, func(windows.Handle) (requestClient, error) { return requestClient{admin: tc.admin}, tc.err })
		if got.RequestDestinations != tc.want || !got.DirectRequests {
			t.Fatal("status disclosed a restricted choice or removed administrator selection")
		}
	}
}

func TestTrayRequestChecksLastOfferBeforeExchange(t *testing.T) {
	for _, tc := range []struct {
		offer, choice string
		want          sendResult
	}{
		{"auto,iis", "iis", sendAccepted},
		{allTrayDestinations, "rdp_listener", sendAccepted},
		{"auto,windows_store", "iis", sendConflict},
		{"auto", "windows_store", sendConflict},
		{"", "windows_store", sendConflict},
		{"auto,files", "files", sendConflict},
		{"auto,iis", "ii", sendConflict},
	} {
		c := clock.NewFake(time.Unix(100, 0))
		calls := 0
		loop := NewLoop(c, func(req Request, timeout time.Duration) (Reply, error) {
			switch req.Action {
			case "poll":
				return Reply{Status: 204, RequestCode: "ABCDEFGHJK", RequestDestinations: tc.offer}, nil
			case "request_certificate":
				calls++
				if tc.want != sendAccepted || req != (Request{Action: "request_certificate", Destination: tc.choice, BudgetMS: 10000}) {
					t.Fatal("unoffered or altered selection reached bridge")
				}
				return Reply{Status: 202}, nil
			}
			t.Fatal("unexpected action")
			return Reply{}, nil
		}, "test", Reply{Hostname: "win.lab.example", Expiry: c.Now().Add(60 * 24 * time.Hour)})
		loop.publish(func(s *Status) { s.DirectRequests = true })
		q := make(traySubmissions, 1)
		ch := make(chan sendResult, 1)
		q <- traySubmission{destination: tc.choice, answer: ch}
		loop.idle = q.idleWait(loop)
		if _, err := loop.cycle(t.Context()); err != nil || len(ch) != 1 || <-ch != tc.want || (calls == 1) != (tc.want == sendAccepted) {
			t.Fatalf("offer %q / choice %q was handled incorrectly", tc.offer, tc.choice)
		}
		if strings.Contains(string(loop.Status().JSON()), "ABCDEFGHJK") {
			t.Fatal("status carried the request code")
		}
	}
}

// The server lists "auto" alone only when this computer may not suggest. The
// service turns that into a reason for the installed tray, and into nothing
// for anyone else, a failed poll, an old check-in or a server without offers.
func TestTrayLearnsWhyNothingIsOffered(t *testing.T) {
	for _, tc := range []struct {
		line string
		off  bool
	}{
		{`{"status":204,"request_code":"ABCDEFGHJK","request_destinations":"auto"}`, true},
		{`{"status":200,"request_code":"ABCDEFGHJK","request_destinations":"auto"}`, true},
		{`{"status":204,"request_code":"ABCDEFGHJK"}`, false},
		{`{"status":204,"request_code":"ABCDEFGHJK","request_destinations":"auto,windows_store"}`, false},
		{`{"status":204,"request_code":"ABCDEFGHJK","request_destinations":"auto,files"}`, false},
		{`{"status":204,"request_destinations":"auto"}`, false},
		{`{"status":409,"request_code":"ABCDEFGHJK","request_destinations":"auto"}`, false},
		{`{"status":204,"failure":"transport","request_code":"ABCDEFGHJK","request_destinations":"auto"}`, false},
	} {
		var reply Reply
		if !decodeBridgeReply([]byte(tc.line), &reply) || reply.SuggestionsOff != tc.off {
			t.Errorf("%s: off %t", tc.line, reply.SuggestionsOff)
		}
	}
	off := Reply{Status: 204, RequestCode: "ABCDEFGHJK", SuggestionsOff: true}
	for _, next := range []Reply{{Status: 503}, {Status: 401}, {Status: 204}, {Status: 204, RequestCode: "ABCDEFGHJK", RequestDestinations: "auto,iis"}} {
		l, c := testLoop(t, replyStep{"poll", off, 0}, replyStep{"poll", next, 0})
		l.publish(func(s *Status) { s.DirectRequests = true })
		if _, err := l.cycle(t.Context()); err != nil || l.Status().RequestOffer != offerOff {
			t.Fatal("the reason never reached the status", err)
		}
		s := l.Status()
		client := func(admin bool, err error) trayAuthorization {
			return func(windows.Handle) (requestClient, error) { return requestClient{admin: admin}, err }
		}
		for _, admin := range []bool{true, false} {
			if got := trayStatus(s, c.Now(), 0, client(admin, nil)); destinationGap(got, c.Now()) != gapOff || got.RequestDestinations != "" {
				t.Fatalf("administrator %t: %+v", admin, got)
			}
		}
		if strings.Contains(string(trayStatus(s, c.Now(), 0, client(true, errRequestClient)).JSON()), "request_offer") {
			t.Fatal("an ordinary status reader received the reason")
		}
		if _, err := l.cycle(t.Context()); err != nil || l.Status().RequestOffer != "" {
			t.Fatalf("the reason survived HTTP %d", next.Status)
		}
	}
	now := time.Unix(100, 0)
	s := Status{Hostname: "win.lab.example", LastContact: now, Condition: "connected", DirectRequests: true, RequestDestinations: "auto,iis"}
	ordinary := trayStatus(s, now, 0, func(windows.Handle) (requestClient, error) { return requestClient{}, nil })
	if ordinary.RequestDestinations != "" || destinationGap(ordinary, now) != gapAccount {
		t.Fatalf("an ordinary account got %+v", ordinary)
	}
	var older Status
	if err := json.Unmarshal([]byte(`{"hostname":"win.lab.example","condition":"connected","direct_requests":true,"last_contact":"1970-01-01T00:01:40Z"}`), &older); err != nil || destinationGap(older, now) != gapUnexplained {
		t.Fatalf("an older service got %d, %v", destinationGap(older, now), err)
	}
}

func TestTrayRequestWithdrawsOfferOnPollFailureAndProofExpiry(t *testing.T) {
	first := Reply{Status: 204, RequestCode: "ABCDEFGHJK", RequestDestinations: "auto,iis"}
	for _, status := range []int{204, 401, 403, 409, 429, 503} {
		steps := []replyStep{{"poll", first, 0}, {"poll", Reply{Status: status}, 0}}
		l, _ := testLoop(t, steps...)
		if _, err := l.cycle(t.Context()); err != nil || l.Status().RequestDestinations != first.RequestDestinations {
			t.Fatal("first poll did not expose the offer")
		}
		if _, err := l.cycle(t.Context()); err != nil || l.Status().RequestDestinations != "" {
			t.Fatalf("offer survived HTTP %d without a current list", status)
		}
	}
	l, c := testLoop(t, replyStep{"poll", first, 0}, replyStep{"poll", first, requestCodeLifetime - time.Second})
	for range 2 {
		if _, err := l.cycle(t.Context()); err != nil || l.Status().RequestDestinations == "" {
			t.Fatal("current offer was dropped early")
		}
	}
	c.Advance(time.Second)
	if l.Status().RequestDestinations != "" {
		t.Fatal("offer outlived its proof even with a recent poll")
	}
}

func TestTrayRequestPageShowsTheCodeUntilItExpires(t *testing.T) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	now := time.Date(2026, 12, 11, 0, 0, 0, 0, time.UTC)
	c := clock.NewFake(now)
	w := &trayWindow{clock: c, status: Status{Hostname: "win.lab.example", ConsoleURL: "https://console.lab.example", Condition: "connected", Mode: "inspect", LastContact: now}}
	module, _, _ := getTrayModule.Call(0)
	name := windows.StringToUTF16Ptr("VERNIMPAgentTrayWindow")
	class := trayClass{proc: windows.NewCallback(w.windowProc), module: windows.Handle(module), className: name}
	class.size = uint32(unsafe.Sizeof(class))
	if ok, _, err := registerTrayClass.Call(uintptr(unsafe.Pointer(&class))); ok == 0 {
		t.Fatal(err)
	}
	defer func() { unregisterTrayClass.Call(uintptr(unsafe.Pointer(name)), module) }()
	defer w.closeStatus()
	read := func(h uintptr) string {
		var b [512]uint16
		user32.NewProc("GetWindowTextW").Call(h, uintptr(unsafe.Pointer(&b[0])), uintptr(len(b)))
		return windows.UTF16ToString(b[:])
	}
	// Only the explicit browser fallback needs the code.
	if w.buildStatus() == 0 {
		t.Fatal("could not create request window")
	}
	w.panel.browser = true
	w.panel.selectPage(statusRequests)
	w.code, w.codeExpires, w.codeRead = "ABCDEFGHJK", now.Add(requestCodeLifetime), now
	w.codeArrived()
	if w.panel.hwnd == 0 || w.panel.page != statusRequests {
		t.Fatal("Request certificate with a code did not open the Requests page")
	}
	if read(w.panel.labels[1]) != "Request code" || read(w.panel.values[1]) != "ABCDE FGHJK" || read(w.panel.values[2]) != "Up to 10 minutes, one use" ||
		read(w.panel.labels[3]) != "Already sent?" || read(w.panel.values[3]) != "Ask an administrator" ||
		!strings.Contains(read(w.panel.summary), "shows this host") || read(w.panel.values[0]) != "win.lab.example" {
		t.Fatalf("request page: %q %q %q", read(w.panel.labels[1]), read(w.panel.values[1]), read(w.panel.values[2]))
	}
	testTrayPainting(t, &w.panel)
	w.panel.selectPage(statusRequests)
	// Each 5-second refresh reads the pipe again while the page is open.
	refresh := func(step time.Duration, code string) {
		c.Advance(step)
		w.stateMu.Lock()
		w.code, w.codeRead = code, c.Now()
		w.stateMu.Unlock()
		w.updateStatus()
	}
	for range 54 {
		refresh(5*time.Second, "ABCDEFGHJK")
	}
	if read(w.panel.values[2]) != "Up to 6 minutes, one use" {
		t.Fatalf("validity did not count down: %q", read(w.panel.values[2]))
	}
	// A window left open: once the pipe stops serving the code (withdrawn by a
	// poll answer without it or after 401/403/409, service restarted or
	// stopped, or a read that stalls), it leaves the screen within the
	// freshness bound. That bound covers only the local pipe contact: a code
	// used or dropped by a server restart stays served until the next poll.
	c.Advance(requestCodeFresh)
	w.updateStatus()
	if read(w.panel.values[1]) != "ABCDE FGHJK" {
		t.Fatal("a code confirmed within the bound disappeared")
	}
	c.Advance(time.Second)
	w.updateStatus()
	if read(w.panel.values[1]) != "Your VERNIMP account" || w.code != "" || !strings.Contains(read(w.panel.summary), "No request code") {
		t.Fatal("a code the service no longer confirms is still shown")
	}
	// A read after a withdrawal returns no code: the page says so at once.
	w.stateMu.Lock()
	w.code, w.codeExpires, w.codeRead = "ABCDEFGHJK", c.Now().Add(time.Minute), c.Now()
	w.stateMu.Unlock()
	w.updateStatus()
	refresh(5*time.Second, "")
	if read(w.panel.values[1]) != "Your VERNIMP account" {
		t.Fatal("a withdrawn code is still shown")
	}
	// The local expiry wins even while the service still serves the code.
	w.stateMu.Lock()
	w.code, w.codeExpires, w.codeRead = "ABCDEFGHJK", c.Now().Add(4*time.Second), c.Now()
	w.stateMu.Unlock()
	refresh(5*time.Second, "ABCDEFGHJK")
	if read(w.panel.values[1]) != "Your VERNIMP account" || w.code != "" {
		t.Fatal("expired code is still shown")
	}
	// A server without request codes: the page offers sign-in.
	w.codeArrived()
	if read(w.panel.values[1]) != "Your VERNIMP account" {
		t.Fatal("no code changed the request page")
	}
	// Leaving the Requests page drops the code from tray memory.
	w.stateMu.Lock()
	w.code, w.codeExpires, w.codeRead = "ABCDEFGHJK", c.Now().Add(time.Minute), c.Now()
	w.stateMu.Unlock()
	w.updateStatus()
	traySend.Call(w.panel.hwnd, 0x111, statusNav+statusOverview, 0)
	if w.panel.page != statusOverview || w.code != "" || w.panel.code != "" {
		t.Fatal("the code stayed in memory after leaving the Requests page")
	}
	// A read that finishes after the person left the page is dropped.
	w.stateMu.Lock()
	w.code, w.codeExpires, w.codeRead = "ABCDEFGHJK", c.Now().Add(time.Minute), c.Now()
	w.stateMu.Unlock()
	w.codeArrived()
	if w.code != "" || w.panel.code != "" {
		t.Fatal("a late read kept the code off the Requests page")
	}
	w.panel.selectPage(statusRequests)
	w.code, w.codeExpires, w.codeRead = "ABCDEFGHJK", c.Now().Add(time.Minute), c.Now()
	w.closeStatus()
	if w.code != "" {
		t.Fatal("closing the status window kept the code in tray memory")
	}
	// A code that arrives for a closed window is dropped, not shown.
	w.code, w.codeExpires, w.codeRead = "ABCDEFGHJK", c.Now().Add(time.Minute), c.Now()
	w.codeArrived()
	if w.panel.hwnd != 0 || w.code != "" {
		t.Fatal("a background code fetch opened the window or kept the code")
	}
}

// The Requests page copy must fit the native controls at both layouts: the
// summary in its two lines, each label and value on its line.
func TestTrayRequestPageCopyFitsTheWindow(t *testing.T) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	now := time.Date(2026, 12, 11, 0, 0, 0, 0, time.UTC)
	w := &trayWindow{clock: clock.NewFake(now), status: Status{Hostname: "win-app-01.lab.example", ConsoleURL: "https://console.lab.example", Condition: "connected", Mode: "inspect", LastContact: now}}
	module, _, _ := getTrayModule.Call(0)
	name := windows.StringToUTF16Ptr("VERNIMPAgentTrayWindow")
	class := trayClass{proc: windows.NewCallback(w.windowProc), module: windows.Handle(module), className: name}
	class.size = uint32(unsafe.Sizeof(class))
	if ok, _, err := registerTrayClass.Call(uintptr(unsafe.Pointer(&class))); ok == 0 {
		t.Fatal(err)
	}
	defer func() { unregisterTrayClass.Call(uintptr(unsafe.Pointer(name)), module) }()
	defer w.closeStatus()
	drawText := user32.NewProc("DrawTextW")
	getDC, releaseDC := user32.NewProc("GetDC"), user32.NewProc("ReleaseDC")
	selectObject := gdi32.NewProc("SelectObject")
	// measure returns the height DrawText needs for text wrapped at the
	// control's width, in the control's own font.
	measure := func(h uintptr, text string) (int32, int32) {
		t.Helper()
		var bounds trayRect
		user32.NewProc("GetClientRect").Call(h, uintptr(unsafe.Pointer(&bounds)))
		font, _, _ := traySend.Call(h, 0x31, 0, 0) // WM_GETFONT
		dc, _, _ := getDC.Call(h)
		defer releaseDC.Call(h, dc)
		old, _, _ := selectObject.Call(dc, font)
		defer selectObject.Call(dc, old)
		r := trayRect{right: bounds.right}
		text16, _ := windows.UTF16FromString(text)
		drawText.Call(dc, uintptr(unsafe.Pointer(&text16[0])), ^uintptr(0), uintptr(unsafe.Pointer(&r)), 0x410|0x800) // DT_CALCRECT|DT_WORDBREAK|DT_NOPREFIX
		var line trayRect
		one, _ := windows.UTF16FromString("Ag")
		drawText.Call(dc, uintptr(unsafe.Pointer(&one[0])), ^uintptr(0), uintptr(unsafe.Pointer(&line)), 0x400|0x800)
		return r.bottom, line.bottom
	}
	for _, width := range []int32{statusWidth, statusWidth - 1} {
		if w.buildStatusForArea(trayRect{right: width, bottom: statusHeight}) == 0 {
			t.Fatal("could not create native status controls")
		}
		for _, option := range trayDestinations {
			if height, line := measure(w.panel.values[1], option.label); height > line {
				t.Errorf("width %d, destination label %q wraps", width, option.label)
			}
		}
		for _, expired := range []bool{false, true} {
			form := statusWindow{review: draftReview{draft: inventoryDraft(0x56afffff)}, reviewExpired: expired, choice: "iis", offer: "auto,iis"}
			content := form.directContent()
			var bounds trayRect
			user32.NewProc("GetClientRect").Call(w.panel.heading, uintptr(unsafe.Pointer(&bounds)))
			if h, line := measure(w.panel.heading, content.title); h > line || h > bounds.bottom {
				t.Errorf("width %d, proposal heading wraps %d/%d: %s", width, h, line, content.title)
			}
			if h, line := measure(w.panel.summary, content.summary); h > 48 || h > 2*line {
				t.Errorf("width %d, proposal summary wraps: %s", width, content.summary)
			}
		}
		for _, offer := range []string{allTrayDestinations, "auto,iis"} {
			w.panel.offer, w.panel.choice = offer, "rdgw"
			w.panel.outcome, w.panel.availability = sendReady, sendReady
			summary := w.panel.directContent().summary
			if height, line := measure(w.panel.summary, summary); height > 48 || height > 2*line {
				t.Errorf("width %d, picker summary needs %d px: %q", width, height, summary)
			}
		}
		w.panel.offer, w.panel.choice = "", ""
		for _, latest := range []string{"none", "pending", "approved", "declined", "checking"} {
			for _, outcome := range []sendResult{sendReady, sendUnknown, sendAccepted} {
				w.panel.latest, w.panel.outcome, w.panel.availability = latest, outcome, sendReady
				content := w.panel.directContent()
				if h, line := measure(w.panel.summary, content.summary); h > 48 || h > 2*line {
					t.Errorf("width %d, status needs %d px: %q", width, h, content.summary)
				}
				if h, line := measure(w.panel.values[0], content.rows[3][1]); h > line {
					t.Errorf("width %d wraps host status %q", width, content.rows[3][1])
				}
			}
		}
		w.panel.latest = ""
		for _, state := range []string{"pending", "approved", "declined", "unknown", "", "issuing", "defined", "issued", "paired", "sending", "bound", "readback", "verified", "changed", "blocked"} {
			a := trayAttempt{number: 999, at: now, decision: state, receipt: sendUnknown}
			if state == "" {
				a.receipt = sendAccepted
			}
			_, summary := a.guidance()
			form := statusWindow{historyReady: true, availability: sendReady}
			form.history.entries[0] = a
			for _, text := range []string{summary, form.directContent().summary} {
				if h, line := measure(w.panel.summary, text); h > 48 || h > 2*line {
					t.Errorf("width %d, tracking summary wraps: %s", width, text)
				}
			}
			if h, line := measure(w.panel.values[0], a.label()+"    "); h > line {
				t.Errorf("width %d, tracking entry wraps: %s", width, a.label())
			}
		}
		for state := sendReady; state <= sendOlder; state++ {
			w.panel.outcome, w.panel.availability = state, sendReady
			w.panel.selectPage(statusRequests)
			content := w.panel.directContent()
			if height, line := measure(w.panel.summary, content.summary); height > 48 || height > 2*line {
				t.Errorf("width %d, summary needs %d px: %q", width, height, content.summary)
			}
			for i, row := range content.rows {
				if h, line := measure(w.panel.labels[i], row[0]); h > line {
					t.Errorf("width %d, label %q wraps", width, row[0])
				}
				if h, line := measure(w.panel.values[i], row[1]); h > line {
					t.Errorf("width %d, value %q wraps", width, row[1])
				}
			}
		}
		for _, code := range []string{"", "ABCDEFGHJK"} {
			w.panel.browser = true
			w.stateMu.Lock()
			w.code, w.codeExpires, w.codeRead = code, now.Add(requestCodeLifetime), now
			w.stateMu.Unlock()
			w.updateStatus()
			w.panel.selectPage(statusRequests)
			c := w.panel.last.contentWithCode(statusRequests, w.panel.origin, w.panel.canRequest, w.panel.code, w.panel.validity)
			var box trayRect
			user32.NewProc("GetClientRect").Call(w.panel.summary, uintptr(unsafe.Pointer(&box)))
			// The measurement must be able to fail.
			if height, line := measure(w.panel.summary, strings.Repeat(c.summary+" ", 2)); height <= 2*line || line < 10 {
				t.Fatalf("text measurement is not sensitive: %d px for 4 lines, line %d px", height, line)
			}
			if height, line := measure(w.panel.values[0], strings.Repeat("long-value ", 6)); height <= line {
				t.Fatal("text measurement does not detect a wrapping value")
			}
			if height, line := measure(w.panel.summary, c.summary); height > box.bottom || height > 2*line {
				t.Errorf("width %d, code %q: summary needs %d px, has %d: %q", width, code, height, box.bottom, c.summary)
			}
			for i, row := range c.rows {
				for _, cell := range []struct {
					h    uintptr
					text string
				}{{w.panel.labels[i], row[0]}, {w.panel.values[i], row[1]}} {
					if height, line := measure(cell.h, cell.text); height > line {
						t.Errorf("width %d, code %q: %q wraps", width, code, cell.text)
					}
				}
			}
		}
		w.closeStatus()
	}
}

// The confirmation names an open setup; nothing else about the uninstall
// changes, because the state directory with the record is kept.
func TestUninstallConfirmationNamesAnOpenLdapsSetup(t *testing.T) {
	var asked string
	code := uninstallPrompt{
		elevated:  func() bool { return true },
		relaunch:  func() (uint32, error) { t.Fatal("relaunch"); return 0, nil },
		confirm:   func(text string) bool { asked = text; return false },
		inform:    func(string, bool) {},
		uninstall: func() (UninstallResult, error) { t.Fatal("uninstalled without consent"); return UninstallResult{}, nil },
		notice:    func() string { return "\n\nA first LDAPS setup is unfinished." },
	}.run()
	if code != uninstallExitCancelled || !strings.HasPrefix(asked, uninstallConfirm) || !strings.HasSuffix(asked, "A first LDAPS setup is unfinished.") {
		t.Fatalf("%d %q", code, asked)
	}
}

func TestBridgeReplyAcceptsOnlyRecordedLdapsPhases(t *testing.T) {
	for phase, ok := range map[string]bool{"": true, "intent": true, "written": true, "recovering": true, "done": false, "Intent": false} {
		if validReply(Reply{LdapsInitialize: phase}) != ok {
			t.Errorf("%q", phase)
		}
		var reply Reply
		if !decodeBridgeReply([]byte(`{"status":204,"ldaps_initialize":"`+phase+`"}`), &reply) ||
			reply.Status != 204 || reply.LdapsInitialize != ldapsSetupPhase(phase) {
			t.Errorf("bridge did not preserve the reply with phase %q", phase)
		}
	}
	var invalid Reply
	if decodeBridgeReply([]byte(`{"status":700,"ldaps_initialize":"later"}`), &invalid) {
		t.Fatal("an unknown phase must not mask an invalid response")
	}
}

// sameTestFile reports whether an absolute path names the given file, by
// file identity rather than by spelling.
func sameTestFile(t *testing.T, path, want string) bool {
	t.Helper()
	if !filepath.IsAbs(path) {
		return false
	}
	got, err := os.Stat(path)
	if err != nil {
		t.Logf("client image %q: %v", path, err)
		return false
	}
	exe, err := os.Stat(want)
	if err != nil {
		t.Fatal(err)
	}
	return os.SameFile(got, exe)
}

func TestSubmitPipeDescriptor(t *testing.T) {
	sd, err := windows.SecurityDescriptorFromString(submitPipeSDDL)
	if err != nil {
		t.Fatal(err)
	}
	owner, _, err := sd.Owner()
	if err != nil || owner.String() != systemSID || submitPipeName == statusPipeName || submitPipeName == requestPipeName {
		t.Fatal("send needs a separate SYSTEM-owned pipe")
	}
	dacl, _, err := sd.DACL()
	if err != nil || dacl == nil || dacl.AceCount != 3 {
		t.Fatalf("DACL: %v %v", dacl, err)
	}
	for i, want := range []struct {
		kind byte
		sid  string
		mask windows.ACCESS_MASK
	}{
		{windows.ACCESS_DENIED_ACE_TYPE, "S-1-5-2", windows.GENERIC_ALL},
		{windows.ACCESS_ALLOWED_ACE_TYPE, systemSID, windows.GENERIC_ALL},
		{windows.ACCESS_ALLOWED_ACE_TYPE, "S-1-5-4", windows.GENERIC_READ | windows.FILE_WRITE_DATA},
	} {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(dacl, uint32(i), &ace); err != nil {
			t.Fatal(err)
		}
		if ace.Header.AceType != want.kind || (*windows.SID)(unsafe.Pointer(&ace.SidStart)).String() != want.sid || ace.Mask != want.mask {
			t.Fatalf("unexpected rights on entry %d", i)
		}
	}
}

// Use a disposable pipe and the current account in place of SYSTEM. The
// client gets exactly the rights the production pipe grants to IU.
func testSubmitPipe(t *testing.T) (*uint16, windows.Handle, string) {
	t.Helper()
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	sid := user.User.Sid.String()
	name := windows.StringToUTF16Ptr(`\\.\pipe\vernimp-test-send-` + filepath.Base(filepath.Dir(t.TempDir())))
	sd, err := windows.SecurityDescriptorFromString("O:" + sid + "D:P(A;;0x80000002;;;" + sid + ")")
	if err != nil {
		t.Fatal(err)
	}
	h, err := createSubmitInstance(name, sd, true)
	if err != nil {
		t.Fatal(err)
	}
	return name, h, sid
}

func TestSubmitPipeNeedsExactlyOneExplicitCommandFromAllowedTray(t *testing.T) {
	for _, test := range []string{"send", "selected", "ordinary", "busy", "connect only", "wrong owner", "wrong client", "short", "wrong", "oversize", "lost reply", "unknown", "path", "extra", "auto", "empty"} {
		t.Run(test, func(t *testing.T) {
			ctx, cancel := clock.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			name, h, owner := testSubmitPipe(t)
			q := make(traySubmissions, 1) // Observe even an unexpected send.
			allow := func(windows.Handle) (requestClient, error) {
				return requestClient{admin: test != "ordinary" && test != "send"}, nil
			}
			if test == "busy" {
				q = make(traySubmissions)
			}
			if test == "wrong client" {
				allow = allowRequestClient(filepath.Join(t.TempDir(), "other.exe"))
			}
			done := make(chan error, 1)
			connected := make(chan struct{})
			go func() {
				defer windows.CloseHandle(h)
				if err := connectStatus(ctx, h); err != nil {
					if test == "wrong owner" && errors.Is(err, windows.ERROR_NO_DATA) {
						err = nil // The client closed as soon as the owner check failed.
					}
					done <- err
					return
				}
				close(connected)
				done <- q.serveOne(ctx, h, allow, nil, nil)
			}()
			switch test {
			case "send", "lost reply", "selected":
				destination := ""
				if test == "selected" {
					destination = "windows_store"
				}
				result := make(chan sendResult, 1)
				go func() { result <- sendFromTray(ctx, name, owner, destination, "") }()
				want := sendAccepted
				select {
				case submission := <-q:
					if test == "lost reply" {
						cancel()
						want = sendUnknown
					} else {
						if submission.destination != destination {
							t.Fatal("destination changed in transit")
						}
						submission.answer <- sendAccepted
					}
				case <-ctx.Done():
					t.Fatal("explicit send never reached the service")
				}
				if got := <-result; got != want {
					t.Fatalf("result %d, want %d", got, want)
				}
			case "ordinary":
				if got := sendFromTray(ctx, name, owner, "iis", ""); got != sendRefused {
					t.Fatalf("ordinary tray received %d for an explicit choice", got)
				}
			case "busy":
				if got := sendFromTray(ctx, name, owner, "", ""); got != sendBusy {
					t.Fatalf("busy service returned %d", got)
				}
			case "wrong owner":
				if got := sendFromTray(ctx, name, "S-1-5-0", "", ""); got != sendUnavailable {
					t.Fatalf("untrusted owner returned %d", got)
				}
			case "wrong client":
				if got := sendFromTray(ctx, name, owner, "", ""); got == sendAccepted {
					t.Fatal("untrusted tray accepted")
				}
			default:
				client, err := openServicePipe(name, owner, windows.GENERIC_READ|windows.FILE_WRITE_DATA)
				if err != nil {
					t.Fatal(err)
				}
				select {
				case <-connected:
				case <-ctx.Done():
					t.Fatal("pipe did not connect")
				}
				data := map[string]string{
					"short": "sen", "wrong": "poll", "oversize": "send:windows_store!", "unknown": "send:nginx",
					"path": "send:C:/file", "extra": "send:iis,rdgw", "auto": "send:auto", "empty": "send:",
				}[test]
				if data != "" {
					_, err = pipeIO(ctx, client, func(op *windows.Overlapped, n *uint32) error {
						return windows.WriteFile(client, []byte(data), n, op)
					})
				}
				_ = windows.CloseHandle(client)
				// Closing on ERROR_MORE_DATA can interrupt the oversized write.
				if err != nil && !(test == "oversize" && errors.Is(err, windows.ERROR_BROKEN_PIPE)) {
					t.Fatal(err)
				}
			}
			if err := <-done; err != nil && !(test == "lost reply" && errors.Is(err, context.Canceled)) {
				t.Fatal(err)
			}
			if len(q) != 0 {
				t.Fatal("a command was queued or repeated")
			}
		})
	}
}

func TestTrayRequestDuringIdlePreservesPollAndNeverRetries(t *testing.T) {
	for _, status := range []int{202, 409, 403, 429, 503, 0} {
		c := clock.NewFake(time.Unix(100, 0))
		var actions []string
		q := make(traySubmissions)
		loop := NewLoop(c, func(req Request, timeout time.Duration) (Reply, error) {
			actions = append(actions, req.Action)
			switch req.Action {
			case "poll":
				return Reply{Status: 204, Mode: "inspect", RequestCode: "ABCDEFGHJK"}, nil
			case "request_certificate":
				if req != (Request{Action: "request_certificate", BudgetMS: 10000}) || timeout != 15*time.Second {
					t.Errorf("unexpected command or budget: %+v %v", req, timeout)
				}
				c.Advance(3 * time.Second)
				return Reply{Status: status}, nil
			default:
				t.Errorf("unexpected command %s", req.Action)
				return Reply{}, errors.New("unexpected command")
			}
		}, "test", Reply{Expiry: c.Now().Add(60 * 24 * time.Hour)})
		loop.idle = q.idleWait(loop)
		ctx, cancel := clock.WithTimeout(t.Context(), 3*time.Second)
		result := make(chan sendResult, 1)
		go func() {
			select {
			case q <- traySubmission{answer: result}:
			case <-ctx.Done():
			}
		}()
		delay, err := loop.cycle(ctx)
		cancel()
		if err != nil || delay < 27*time.Second || delay > 32*time.Second || len(result) != 1 || <-result != sendOutcome(Reply{Status: status}) {
			t.Fatalf("status %d yielded delay %v or wrong result: %v", status, delay, err)
		}
		if strings.Join(actions, ",") != "poll,request_certificate" || loop.Status().Condition != "connected" || strings.Contains(string(loop.Status().JSON()), "ABCDEFGHJK") {
			t.Fatalf("unexpected exchange history or poll state for status %d: %v", status, actions)
		}
	}
}

func TestTraySubmissionClearsEarlierDecisionForEverySession(t *testing.T) {
	for _, tc := range []struct {
		name        string
		reply       Reply
		exchangeErr error
		want        sendResult
		prior       string
	}{
		{"accepted", Reply{Status: 202}, nil, sendAccepted, ""},
		{"unknown", Reply{Failure: "transport"}, nil, sendUnknown, ""},
		{"bridge stopped", Reply{}, errors.New("bridge stopped"), sendUnknown, ""},
		{"refused", Reply{Status: 403}, nil, sendRefused, "approved"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := clock.NewFake(time.Unix(100, 0))
			initial := c.Now()
			const offer = "auto,windows_store"
			decision := "approved"
			loop := NewLoop(c, func(req Request, _ time.Duration) (Reply, error) {
				switch req.Action {
				case "poll":
					return Reply{Status: 204, RequestStatus: decision, RequestDestinations: offer, RequestCode: "ABCDEFGHJK"}, nil
				case "request_certificate":
					c.Advance(time.Second)
					return tc.reply, tc.exchangeErr
				default:
					t.Fatalf("unexpected operation %s", req.Action)
					return Reply{}, nil
				}
			}, "test", Reply{Hostname: "win.lab.example", Expiry: c.Now().Add(60 * 24 * time.Hour)})
			loop.publish(func(s *Status) { s.DirectRequests = true })
			q := make(traySubmissions, 1)
			result := make(chan sendResult, 1)
			q <- traySubmission{answer: result}
			loop.idle = q.idleWait(loop)
			_, err := loop.cycle(t.Context())
			if !errors.Is(err, tc.exchangeErr) || len(result) != 1 || <-result != tc.want {
				t.Fatalf("unexpected send outcome: %v", err)
			}
			read := func() Status {
				return trayStatus(loop.Status(), c.Now(), 0, func(windows.Handle) (requestClient, error) { return requestClient{admin: true}, nil })
			}
			// A second tray has no local submission time and sees only service state.
			s := read()
			if s.RequestStatus != tc.prior || s.RequestDestinations != offer || !s.LastContact.Equal(initial) {
				t.Fatalf("status %q, interface or last contact changed unexpectedly", s.RequestStatus)
			}
			loop.idle = nil
			decision = "pending"
			if _, err := loop.cycle(t.Context()); err != nil || read().RequestStatus != decision {
				t.Fatal("next poll did not publish the new decision")
			}
		})
	}
}

func TestTrayRequestKeepsNextPollDeadline(t *testing.T) {
	loop, _ := testLoop(t) // No exchange can fit with less than six seconds left.
	q := make(traySubmissions, 1)
	result := make(chan sendResult, 1)
	q <- traySubmission{answer: result}
	delay, err := q.idleWait(loop)(t.Context(), 5900*time.Millisecond)
	if err != nil || delay != 5900*time.Millisecond || len(result) != 1 || <-result != sendBusy {
		t.Fatal("late request delayed the poll or did not return busy")
	}
	p := statusWindow{outcome: sendBusy}
	if text := p.directContent().summary; !strings.Contains(text, "Nothing was sent") || !strings.Contains(text, "Back and Send request") {
		t.Fatal("busy feedback needs an explicit way to send later")
	}
}

func TestTrayRequestsStayOutOfLeaseUpdateAndBackoff(t *testing.T) {
	for _, step := range []string{"lease", "update", "backoff", "pending"} {
		var steps []replyStep
		switch step {
		case "lease":
			steps = []replyStep{{"poll", Reply{Status: 200, LeaseSeconds: 60}, 0}, {"execute", Reply{HasReport: true}, 0}, {"report", Reply{Status: 204}, 0}, {"finish", Reply{}, 0}}
		case "backoff":
			steps = []replyStep{{"poll", Reply{Status: 429, RetryAfter: 30}, 0}}
		case "pending":
			steps = []replyStep{{"claim", Reply{Status: 202}, 0}}
		}
		l, _ := testLoop(t, steps...)
		if step == "update" {
			l.updater = &testUpdater{pending: updatePoll{Paused: true}}
		}
		if step == "pending" {
			l.expiry = time.Time{}
		}
		l.idle = func(context.Context, time.Duration) (time.Duration, error) {
			t.Fatalf("accepted tray work during %s", step)
			return 0, nil
		}
		if _, err := l.cycle(t.Context()); err != nil {
			t.Fatal(err)
		}
	}
}

func TestSendOutcome(t *testing.T) {
	for status, want := range map[int]sendResult{202: sendAccepted, 200: sendUnknown, 204: sendUnknown, 0: sendUnknown,
		401: sendIdentity, 400: sendRefused, 403: sendRefused, 404: sendUnsupported, 405: sendUnsupported, 501: sendUnsupported,
		409: sendConflict, 429: sendLimited, 500: sendUnknown, 503: sendUnknown} {
		if got := sendOutcome(Reply{Status: status}); got != want {
			t.Errorf("%d returned %d", status, got)
		}
	}
	if sendOutcome(Reply{Status: 202, Failure: "transport"}) != sendUnknown || sendOutcome(Reply{Failure: "local_maintenance"}) != sendUnavailable {
		t.Fatal("a failed request was reported as sent")
	}
	if got := sendFromTray(t.Context(), windows.StringToUTF16Ptr(`\\.\pipe\vernimp-no-service-`+filepath.Base(filepath.Dir(t.TempDir()))), systemSID, "", ""); got != sendUnavailable {
		t.Fatal("an older service appeared to accept requests")
	}
}

func TestDirectTrayRequiresSendButton(t *testing.T) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	now := time.Unix(100, 0)
	w := &trayWindow{clock: clock.NewFake(now), status: Status{Hostname: "win.lab.example", Condition: "connected", Mode: "inspect", LastContact: now, DirectRequests: true}}
	calls, release := make(chan struct{}, 2), make(chan sendResult, 1)
	w.submit = func(destination, _, _ string) sendResult {
		if destination != "" {
			t.Error("legacy request carried a destination")
		}
		calls <- struct{}{}
		return <-release
	}
	module, _, _ := getTrayModule.Call(0)
	name := windows.StringToUTF16Ptr("VERNIMPAgentTrayWindow")
	class := trayClass{proc: windows.NewCallback(w.windowProc), module: windows.Handle(module), className: name}
	class.size = uint32(unsafe.Sizeof(class))
	if ok, _, err := registerTrayClass.Call(uintptr(unsafe.Pointer(&class))); ok == 0 {
		t.Fatal(err)
	}
	defer func() { unregisterTrayClass.Call(uintptr(unsafe.Pointer(name)), module) }()
	defer w.closeStatus()
	if w.buildStatus() == 0 {
		t.Fatal("could not create request window")
	}
	p := &w.panel
	click := func(button uintptr) { traySend.Call(button, 0xf5, 0, 0) }
	enabled := func(h uintptr) bool { ok, _, _ := user32.NewProc("IsWindowEnabled").Call(h); return ok != 0 }
	w.launch(trayRequest)
	if enabled(p.send) || p.choice != "" || p.directContent().hint != "To send, choose “An administrator chooses” first." {
		t.Fatal("a request without a choice must not be ready, and the page must say why")
	}
	chooseTray(t, p, "auto")
	if p.page != statusRequests || !enabled(p.send) || enabled(p.browserButton) || p.browser || w.codeFetching {
		t.Fatal("direct request needs neither a console address nor a code")
	}
	click(p.nav[statusOverview])
	click(p.nav[statusRequests])
	w.updateStatus()
	traySend.Call(p.hwnd, 0x111, traySendRequest, 0)
	traySend.Call(p.hwnd, 0x111, 5<<16|traySendRequest, p.send)
	if p.outcome != sendReady || len(calls) != 0 || w.codeFetching {
		t.Fatal("navigation or an unrelated message sent a request")
	}
	w.status.ConsoleURL = "https://console.lab.example"
	w.status.DirectRequests = false
	w.updateStatus()
	if enabled(p.send) || !enabled(p.browserButton) || p.availability != sendOlder {
		t.Fatal("older service fallback")
	}
	w.status.DirectRequests = true
	w.status.Condition = "disconnected"
	w.updateStatus()
	if enabled(p.send) || !enabled(p.browserButton) || p.availability != sendOffline {
		t.Fatal("disconnected service offered Send")
	}
	w.status.Condition = "connected"
	w.updateStatus()
	if !enabled(p.send) || !enabled(p.browserButton) {
		t.Fatal("missing request choices")
	}
	click(p.send)
	ctx, cancel := clock.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	select {
	case <-calls:
	case <-ctx.Done():
		t.Fatal("button did not send")
	}
	click(p.send)
	click(p.nav[statusSystem])
	click(p.nav[statusRequests])
	if p.outcome != sendPending || enabled(p.send) || enabled(p.browserButton) || len(calls) != 0 {
		t.Fatal("duplicate send possible while pending")
	}
	w.closeStatus()
	release <- sendAccepted
	for {
		w.stateMu.Lock()
		outcome := w.outcome
		w.stateMu.Unlock()
		if outcome == sendAccepted {
			break
		}
		if ctx.Err() != nil {
			t.Fatal("result was lost when the page closed")
		}
		runtime.Gosched()
	}
	if w.buildStatus() == 0 {
		t.Fatal("could not reopen request window")
	}
	w.launch(trayRequest)
	if enabled(p.send) || !enabled(p.back) || p.outcome != sendAccepted || len(calls) != 0 || w.codeFetching {
		t.Fatal("result did not survive closing and reopening")
	}
	click(p.back)
	if enabled(p.send) || p.choice != "" || p.outcome != sendReady || len(calls) != 0 {
		t.Fatal("returning to the request page sent a request or kept a choice")
	}
}

func TestDirectTrayDestinationPicker(t *testing.T) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	now := time.Unix(100, 0)
	w := &trayWindow{clock: clock.NewFake(now), status: Status{
		Hostname: "win.lab.example", Condition: "connected", DirectRequests: true, LastContact: now,
	}}
	module, _, _ := getTrayModule.Call(0)
	name := windows.StringToUTF16Ptr("VERNIMPAgentTrayWindow")
	class := trayClass{proc: windows.NewCallback(w.windowProc), module: windows.Handle(module), className: name}
	class.size = uint32(unsafe.Sizeof(class))
	if ok, _, err := registerTrayClass.Call(uintptr(unsafe.Pointer(&class))); ok == 0 {
		t.Fatal(err)
	}
	defer func() { unregisterTrayClass.Call(uintptr(unsafe.Pointer(name)), module) }()
	defer w.closeStatus()
	p := &w.panel
	click := func(h uintptr) { traySend.Call(h, 0xf5, 0, 0) }
	enabled := func(h uintptr) bool { ok, _, _ := user32.NewProc("IsWindowEnabled").Call(h); return ok != 0 }
	text := func(h uintptr) string {
		var b [512]uint16
		user32.NewProc("GetWindowTextW").Call(h, uintptr(unsafe.Pointer(&b[0])), uintptr(len(b)))
		return windows.UTF16ToString(b[:])
	}
	choose := func(i uintptr) {
		t.Helper()
		if got, _, _ := traySend.Call(p.picker, 0x14e, i, 0); got != i {
			t.Fatal("picker rejected choice")
		}
		traySend.Call(p.hwnd, 0x111, 1<<16|trayDestination, p.picker)
	}
	sent := make(chan string, 2)
	w.submit = func(destination, _, _ string) sendResult {
		sent <- destination
		return sendAccepted
	}
	for _, width := range []int32{statusWidth, statusWidth - 1} {
		w.status.RequestDestinations = ""
		if w.buildStatusForArea(trayRect{right: width, bottom: statusHeight}) == 0 {
			t.Fatal("could not create native status controls")
		}
		click(p.nav[statusRequests])
		if !enabled(p.picker) || enabled(p.send) || text(p.picker) != destinationChoiceLabel("") {
			t.Fatal("without an offer, nothing may be chosen in advance")
		}
		if count, _, _ := traySend.Call(p.picker, 0x146, 0, 0); count != 2 {
			t.Fatal("without an offer, only an administrator can choose")
		}
		w.status.RequestDestinations = allTrayDestinations
		w.updateStatus()
		style, _, _ := user32.NewProc("GetWindowLongW").Call(p.picker, ^uintptr(15))
		if !enabled(p.picker) || enabled(p.values[1]) || style&0x10010003 != 0x10010003 || enabled(p.send) || enabled(p.browserButton) {
			t.Fatal("destination list must be visible, noneditable and keyboard-accessible without a console")
		}
		var before, picker, next trayRect
		user32.NewProc("GetWindowRect").Call(p.values[0], uintptr(unsafe.Pointer(&before)))
		user32.NewProc("GetWindowRect").Call(p.picker, uintptr(unsafe.Pointer(&picker)))
		user32.NewProc("GetWindowRect").Call(p.values[2], uintptr(unsafe.Pointer(&next)))
		if before.bottom > picker.top || picker.bottom > next.top || picker.bottom-picker.top < 20 {
			t.Fatalf("width %d: picker %+v does not fit between adjacent rows %+v and %+v", width, picker, before, next)
		}
		if count, _, _ := traySend.Call(p.picker, 0x146, 0, 0); count != uintptr(len(trayDestinations)+1) {
			t.Fatal("picker does not match server choices")
		}
		for i, key := range []string{"windows_ldaps", "iis", "rdp_listener", "rdgw", "winrm_https", "sstp", "rds_role", "windows_store", "auto"} {
			choose(uintptr(i + 1))
			label := destinationLabel(key)
			if i < 7 {
				label += " · found here"
			}
			if p.choice != key || text(p.picker) != label || p.directContent().rows[1][1] != destinationLabel(key) || !enabled(p.send) {
				t.Fatalf("selection %d did not match the visible label", i)
			}
		}
		choose(0)
		if p.choice != "" || enabled(p.send) {
			t.Fatal("the placeholder counts as a choice")
		}
		traySend.Call(p.hwnd, 0x111, traySendRequest, p.send) // Not even a posted command sends without a choice.
		if len(sent) != 0 || p.outcome != sendReady {
			t.Fatal("a request without a choice was sent")
		}
		chooseTray(t, p, "rds_role")
		user32.NewProc("SetFocus").Call(p.picker)
		traySend.Call(p.hwnd, 0x111, 1, 0) // Enter on a selection never sends a request.
		testTrayPainting(t, p)
		click(p.nav[statusRequests])
		w.status.RequestDestinations = "auto,iis,rds_role"
		w.updateStatus()
		if p.choice != "rds_role" || text(p.picker) != destinationChoiceLabel("rds_role") {
			t.Fatal("refresh changed the selection when earlier choices disappeared")
		}
		w.status.RequestDestinations = "auto,iis"
		traySend.Call(p.hwnd, 0x111, traySendRequest, p.send)
		if enabled(p.send) || enabled(p.picker) || !enabled(p.back) || !strings.Contains(text(p.heading), "no longer offered") || len(sent) != 0 || w.codeFetching {
			t.Fatalf("withdrawal silently changed or submitted the request, summary %q, choice %q", text(p.summary), p.choice)
		}
		click(p.back)
		if enabled(p.send) || !enabled(p.picker) || text(p.picker) != destinationChoiceLabel("") {
			t.Fatal("Back must return to an open choice")
		}
		choose(1)
		w.stateMu.Lock()
		w.outcome, w.submittedDestination = sendBusy, "iis"
		w.stateMu.Unlock()
		w.updateStatus()
		click(p.back)
		if !enabled(p.send) || p.choice != "iis" || text(p.picker) != destinationChoiceLabel("iis") || len(sent) != 0 {
			t.Fatal("Back after a busy service lost the requested destination or sent it automatically")
		}
		click(p.send)
		ctx, cancel := clock.WithTimeout(t.Context(), 2*time.Second)
		select {
		case destination := <-sent:
			if destination != "iis" {
				t.Fatalf("sent %q", destination)
			}
		case <-ctx.Done():
			t.Fatal("explicit choice never sent")
		}
		for {
			w.stateMu.Lock()
			result := w.outcome
			w.stateMu.Unlock()
			if result == sendAccepted {
				break
			}
			if ctx.Err() != nil {
				t.Fatal("request did not finish")
			}
			runtime.Gosched()
		}
		cancel()
		w.closeStatus()
		w.status.RequestDestinations = ""
		if w.buildStatusForArea(trayRect{right: width, bottom: statusHeight}) == 0 {
			t.Fatal("could not reopen window")
		}
		click(p.nav[statusRequests])
		if text(p.values[1]) != "IIS website (HTTPS)" || text(p.heading) != "Sent for review" || enabled(p.send) || enabled(p.picker) || len(sent) != 0 {
			t.Fatal("result did not retain the requested destination and submission status")
		}
		click(p.back)
		w.closeStatus()
	}
}

func TestDirectTrayRequestStatusSeparatesLatestHostDecisionFromReceipt(t *testing.T) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	c := clock.NewFake(time.Unix(100, 0))
	w := &trayWindow{clock: c, status: Status{
		Hostname: "win.lab.example", Condition: "connected", DirectRequests: true, LastContact: c.Now(), RequestStatus: "approved",
	}}
	module, _, _ := getTrayModule.Call(0)
	name := windows.StringToUTF16Ptr("VERNIMPAgentTrayWindow")
	class := trayClass{proc: windows.NewCallback(w.windowProc), module: windows.Handle(module), className: name}
	class.size = uint32(unsafe.Sizeof(class))
	if ok, _, err := registerTrayClass.Call(uintptr(unsafe.Pointer(&class))); ok == 0 {
		t.Fatal(err)
	}
	defer func() { unregisterTrayClass.Call(uintptr(unsafe.Pointer(name)), module) }()
	defer w.closeStatus()
	p := &w.panel
	click := func(h uintptr) { traySend.Call(h, 0xf5, 0, 0) }
	text := func(h uintptr) string {
		var b [512]uint16
		user32.NewProc("GetWindowTextW").Call(h, uintptr(unsafe.Pointer(&b[0])), uintptr(len(b)))
		return windows.UTF16ToString(b[:])
	}
	open := func() {
		if w.buildStatus() == 0 {
			t.Fatal("hidden tray window failed")
		}
		click(p.nav[statusRequests])
	}
	poll := func(status string) {
		c.Advance(30 * time.Second)
		w.status.LastContact, w.status.RequestStatus = c.Now(), status
		w.updateStatus()
	}
	open()
	if text(p.labels[3]) != "Latest on host" || text(p.values[3]) != "Approved" || !strings.Contains(text(p.summary), "installs nothing") {
		t.Fatal("prior decision missing or implies installation")
	}
	for _, result := range []sendResult{sendUnknown, sendAccepted} {
		calls := make(chan struct{}, 2)
		w.submit = func(string, string, string) sendResult { calls <- struct{}{}; return result }
		chooseTray(t, p, "auto")
		click(p.send)
		ctx, cancel := clock.WithTimeout(t.Context(), 2*time.Second)
		for {
			w.stateMu.Lock()
			got := w.outcome
			w.stateMu.Unlock()
			if got == result {
				break
			}
			if ctx.Err() != nil {
				t.Fatal("send did not return")
			}
			runtime.Gosched()
		}
		cancel()
		w.closeStatus()
		open()
		if text(p.values[3]) != "Awaiting check-in" {
			t.Fatal("old host decision used as a new receipt")
		}
		for _, status := range []string{"approved", "pending", "declined"} {
			poll(status)
			if text(p.values[3]) != requestStatusLabel(status) || len(calls) != 1 {
				t.Fatal("fresh decision lost or send repeated")
			}
			if result == sendUnknown && (text(p.heading) != "The result is unknown" || !strings.Contains(text(p.summary), "earlier")) {
				t.Fatal("host status falsely confirmed a lost submission")
			}
			if result == sendAccepted && text(p.heading) != "Sent for review" {
				t.Fatal("receipt lost")
			}
		}
		click(p.back)
		if text(p.values[3]) != "Declined" || len(calls) != 1 {
			t.Fatal("Back lost status or repeated the submission")
		}
	}
	poll("")
	if text(p.labels[3]) != "Approval" || text(p.values[3]) != "VERNIMP administrator" {
		t.Fatal("old server retained a decision")
	}
}

func TestTrackedSubmissionReconcilesOnlyByTag(t *testing.T) {
	c := clock.NewFake(time.Unix(100, 0))
	a, b := newTrayTag(), newTrayTag()
	query := a + "," + b
	polls, sends := 0, 0
	var observed Reply
	l := NewLoop(c, func(req Request, _ time.Duration) (Reply, error) {
		switch req.Action {
		case "poll":
			polls++
			if polls == 1 {
				return Reply{Status: 204, RequestStatus: "approved"}, nil
			}
			if req.RequestTags != query {
				t.Fatal("wrong query")
			}
			return observed, nil
		case "request_certificate":
			sends++
			if req.RequestTags != b {
				t.Fatal("missing tag before the write")
			}
			return Reply{Failure: "transport"}, nil
		default:
			t.Fatal("unexpected action")
		}
		return Reply{}, nil
	}, "test", Reply{Hostname: "win.lab.example", Expiry: c.Now().Add(60 * 24 * time.Hour)})
	q := make(traySubmissions, 1)
	result := make(chan sendResult, 1)
	q <- traySubmission{tag: b, answer: result}
	l.idle = q.idleWait(l)
	if _, err := l.cycle(t.Context()); err != nil || len(result) != 1 || <-result != sendUnknown {
		t.Fatal("missing unknown outcome", err)
	}
	l.idle = nil
	read := func(want string) {
		t.Helper()
		states := requesttrack.Decisions(query, l.tracking.read(query, c.Now()))
		if states[b] != want || sends != 1 {
			t.Fatalf("expected %s, got %v after %d writes", want, states, sends)
		}
		if strings.Contains(string(l.Status().JSON()), b) {
			t.Fatal("tag in ordinary status")
		}
	}
	read("unknown")
	for _, tc := range []struct {
		reply Reply
		want  string
	}{
		{Reply{Status: 204, RequestStatus: "approved"}, "unknown"},
		{Reply{Status: 204, RequestDecisions: a + "=approved"}, "unknown"},
		{Reply{Status: 204, RequestDecisions: a + "=approved," + a + "=approved"}, "unknown"},
		{Reply{Status: 204, RequestDecisions: b + "=approved," + a + "=declined"}, "unknown"},
		{Reply{Status: 204, RequestDecisions: a + "=approved," + b + "=pending", RequestStatus: "declined"}, "pending"},
		{Reply{Status: 503, RequestDecisions: a + "=approved," + b + "=approved"}, "unknown"},
		{Reply{Status: 204, RequestDecisions: a + "=approved," + b + "=declined", RequestStatus: "approved"}, "declined"},
	} {
		observed = tc.reply
		if _, err := l.cycle(t.Context()); err != nil {
			t.Fatal(err)
		}
		read(tc.want)
	}
	c.Advance(time.Minute + 1)
	if l.tracking.query(c.Now()) != "" {
		t.Fatal("abandoned registrations did not expire")
	}
	read("unknown")
}

func TestTrackedPipeSeparatesReadFromSend(t *testing.T) {
	for _, test := range []string{"send", "read", "refused", "no admin", "lost reply", "invalid"} {
		t.Run(test, func(t *testing.T) {
			ctx, cancel := clock.WithTimeout(t.Context(), 4*time.Second)
			defer cancel()
			name, h, owner := testSubmitPipe(t)
			q := make(traySubmissions, 1)
			tag := newTrayTag()
			client := requestClient{user: "account", logon: "first", session: 1, admin: test != "no admin"}
			history := serviceHistory{clock: clock.NewFake(time.Unix(100, 0))}
			done := make(chan error, 1)
			go func() {
				defer windows.CloseHandle(h)
				if err := connectStatus(ctx, h); err != nil {
					done <- err
					return
				}
				done <- q.serveOne(ctx, h, func(windows.Handle) (requestClient, error) {
					if test == "refused" {
						return requestClient{}, errRequestClient
					}
					return client, nil
				}, func(query string) string {
					if test != "read" || query != tag {
						t.Error("unexpected read")
					}
					return tag + "=pending"
				}, &history)
			}()
			switch test {
			case "send", "lost reply":
				result := make(chan sendResult, 1)
				go func() { result <- sendFromTray(ctx, name, owner, "iis", tag) }()
				select {
				case s := <-q:
					if s.destination != "iis" || s.tag != tag {
						t.Fatal("lost destination or tag")
					}
					if test == "lost reply" {
						cancel()
					} else {
						s.answer <- sendAccepted
					}
				case <-ctx.Done():
					t.Fatal("no send")
				}
				if got := <-result; test == "send" && got != sendAccepted || test == "lost reply" && got != sendUnknown {
					t.Fatalf("result %d", got)
				}
			case "no admin":
				if sendFromTray(ctx, name, owner, "iis", tag) != sendRefused {
					t.Fatal("destination check bypassed")
				}
			case "invalid":
				var reply [2]byte
				_, _ = trayExchange(ctx, name, owner, []byte("track:"+tag+"!:send"), reply[:])
			default:
				got := checkFromTray(ctx, name, owner, tag)
				if test == "read" && got[tag] != "pending" || test == "refused" && got != nil {
					t.Fatal("wrong read authorization")
				}
			}
			if err := <-done; err != nil && !(test == "lost reply" && errors.Is(err, context.Canceled)) {
				t.Fatal(err)
			}
			if test == "send" || test == "lost reply" {
				want := sendAccepted
				if test == "lost reply" {
					want = sendUnknown
				}
				got, ok := decodeHistory(history.read(client.historyOwner()), Status{RequestTracking: true})
				if !ok || got.entries[0].tag != tag || got.entries[0].receipt != want {
					t.Fatal("receipt missing or overstated after handoff")
				}
			} else if len(history.recent) != 0 {
				t.Fatal("read or refused send recorded as a submission")
			}
			if len(q) != 0 {
				t.Fatal("unexpected write")
			}
		})
	}
}

func TestTrackedTraySelectsOnlyOwnDecision(t *testing.T) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	c := clock.NewFake(time.Unix(100, 0))
	w := &trayWindow{clock: c, status: Status{Hostname: "win.lab.example", Server: "server", Condition: "connected", DirectRequests: true, RequestTracking: true, LastContact: c.Now(), RequestStatus: "approved"}}
	module, _, _ := getTrayModule.Call(0)
	name := windows.StringToUTF16Ptr("VERNIMPAgentTrayWindow")
	class := trayClass{proc: windows.NewCallback(w.windowProc), module: windows.Handle(module), className: name}
	class.size = uint32(unsafe.Sizeof(class))
	if ok, _, err := registerTrayClass.Call(uintptr(unsafe.Pointer(&class))); ok == 0 {
		t.Fatal(err)
	}
	defer func() { unregisterTrayClass.Call(uintptr(unsafe.Pointer(name)), module) }()
	defer w.closeStatus()
	calls := make(chan string, 3)
	w.submit = func(_ string, tag string, _ string) sendResult { calls <- tag; return sendUnknown }
	p := &w.panel
	open := func() {
		if w.buildStatus() == 0 {
			t.Fatal("hidden tray window failed")
		}
		p.selectPage(statusRequests)
	}
	open()
	click := func(h uintptr) { traySend.Call(h, 0xf5, 0, 0) }
	send := func() {
		chooseTray(t, p, "auto")
		click(p.send)
		ctx, cancel := clock.WithTimeout(t.Context(), 2*time.Second)
		defer cancel()
		for {
			w.stateMu.Lock()
			completed := w.outcome == sendUnknown
			w.stateMu.Unlock()
			if completed {
				break
			}
			if ctx.Err() != nil {
				t.Fatal("send did not return")
			}
			runtime.Gosched()
		}
		w.updateStatus()
	}
	check := func(want string) {
		t.Helper()
		w.updateStatus()
		var b [160]uint16
		user32.NewProc("GetWindowTextW").Call(p.heading, uintptr(unsafe.Pointer(&b[0])), uintptr(len(b)))
		if got := windows.UTF16ToString(b[:]); got != want || !p.historyReady || p.directContent().summary == "" {
			t.Fatalf("got %q, want %q", got, want)
		}
	}
	send()
	check("Decision unknown")
	w.history.entries[0].decision = "approved"
	check("Approved")
	click(p.back)
	send()
	check("Decision unknown")
	if len(calls) != 2 {
		t.Fatal("unexpected send count")
	}
	a, b := <-calls, <-calls
	if a == b || !requesttrack.Valid(a) || !requesttrack.Valid(b) {
		t.Fatal("attempt keys reused")
	}
	w.history.entries[0].decision = "pending"
	check("Waiting for review")
	w.history.entries[0].decision = "declined"
	w.closeStatus()
	open()
	check("Declined")
	selectAttempt := func(index uintptr) {
		traySend.Call(p.historyPicker, 0x14e, index, 0)
		traySend.Call(p.hwnd, 0x111, 1<<16|trayHistoryPicker, p.historyPicker)
	}
	selectAttempt(1) // Second item in the detail view.
	check("Approved")
	w.history.entries[1].decision = "readback"
	check("Read back only")
	w.history.entries[1].decision = "verified"
	w.closeStatus()
	open()
	check("Verified live")
	click(p.back)
	selectAttempt(1) // First request after the placeholder in the form.
	check("Declined")
	c.Advance(time.Minute + 1)
	check("Decision unknown")
	next := w.status
	next.Server = "other"
	next.LastContact = c.Now()
	w.refreshHistory(t.Context(), next, nil, "")
	w.updateStatus()
	if p.historyReady || p.history.selected != 0 || p.outcome != sendReady || p.latest != "approved" || p.directContent().rows[3] != p.latestRow() {
		t.Fatal("previous server receipt obscured the new host status")
	}
	if len(calls) != 0 {
		t.Fatal("navigation replayed a submission")
	}
	release := make(chan struct{})
	w.submit = func(_, tag, _ string) sendResult {
		calls <- tag
		<-release
		return sendAccepted
	}
	chooseTray(t, p, "auto")
	click(p.send)
	next.Hostname = "other.lab"
	next.RequestHistory = true
	w.refreshHistory(t.Context(), next, nil, "")
	w.updateStatus()
	if p.outcome != sendPending || w.historyLoaded {
		t.Error("scope change interrupted or restored over an active send")
	}
	close(release)
	ctx, cancel := clock.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	for {
		w.updateStatus()
		if p.outcome != sendPending {
			break
		}
		if ctx.Err() != nil {
			t.Fatal("late submission never finished")
		}
		runtime.Gosched()
	}
	if p.outcome != sendReady || p.historyReady || w.history.query(next) != "" || len(calls) != 1 {
		t.Fatal("late reply populated the new context or caused another submission")
	}
}

func inventorySample(t *testing.T) (localInventory, Status) {
	t.Helper()
	raw := `{"certificates":[{"fingerprint":"aa"},{"fingerprint":"bb"}],"bindings":[],"discovery":{"coverage":{"personal_store":"read","iis":"read","rdgw":"read","ldaps":"partial"},"uses":[{"provider":"iis","place":"Web *:443:shop.lab","fingerprint":"bb"},{"provider":"rdgw","place":"HTTPS 443","fingerprint":"aa"},{"provider":"ldaps","place":"Local TLS test.lab:636","fingerprint":"bb"}]}}`
	r, err := decodeInventory([]byte(strings.NewReplacer("\"aa\"", "\""+strings.Repeat("a", 64)+"\"", "\"bb\"", "\""+strings.Repeat("b", 64)+"\"").Replace(raw)))
	if err != nil {
		t.Fatal(err)
	}
	return r, Status{Hostname: "win.lab", Server: "server", Condition: "connected", LastContact: time.Unix(100, 0), DirectRequests: true, RequestTracking: true, RequestScope: strings.Repeat("c", 64), RequestDestinations: "auto,windows_ldaps,iis,rdgw"}
}

func TestInventoryRequestRequiresOneLocalLeafAndService(t *testing.T) {
	r, s := inventorySample(t)
	choices := r.requestChoices(s, s.LastContact)
	if len(choices) != 3 || choices[0].number != 2 || choices[0].destination != "iis" || choices[1].number != 1 || choices[2].destination != "windows_ldaps" {
		t.Fatalf("wrong mappings: %+v", choices)
	}
	for name, change := range map[string]func(*localInventory){
		"shared":       func(r *localInventory) { r.Discovery.Uses[0].Shared = true },
		"missing leaf": func(r *localInventory) { r.Discovery.Uses[0].Fingerprint = strings.Repeat("c", 64) },
		"bad digest": func(r *localInventory) {
			r.Discovery.Uses[0].Fingerprint = "bad"
			r.Certificates[1].Fingerprint = "bad"
		},
		"duplicate leaf": func(r *localInventory) { r.Certificates = append(r.Certificates, r.Certificates[1]) },
		"ambiguous location": func(r *localInventory) {
			u := r.Discovery.Uses[0]
			u.Place = strings.ToLower(u.Place)
			u.Fingerprint = strings.Repeat("a", 64)
			r.Discovery.Uses = append(r.Discovery.Uses, u)
		},
		"line break":       func(r *localInventory) { r.Discovery.Uses[0].Place = "Web\nSent" },
		"partial":          func(r *localInventory) { r.Discovery.Coverage["iis"] = "partial" },
		"store unreadable": func(r *localInventory) { r.Discovery.Coverage["personal_store"] = "unavailable" },
		"not a service": func(r *localInventory) {
			r.Discovery.Uses[0].Provider = "windows_store"
			r.Discovery.Coverage["windows_store"] = "read"
		},
		"candidate": func(r *localInventory) {
			r.Discovery.Uses[0].Provider = "ldaps"
			r.Discovery.Uses[0].Place = "NTDS candidate"
		},
		"unrecognized TLS observation": func(r *localInventory) {
			r.Discovery.Uses[0].Provider = "ldaps"
			r.Discovery.Uses[0].Place = "Local TLS server:443"
		},
	} {
		r, s := inventorySample(t)
		s.RequestDestinations = allTrayDestinations
		r.Discovery.Uses = r.Discovery.Uses[:1]
		change(&r)
		if len(r.requestChoices(s, s.LastContact)) != 0 {
			t.Errorf("%s offered", name)
		}
	}
	for _, offer := range []string{"", "auto", "auto,windows_store", "auto,iis,iis", "auto,rdgw,iis"} {
		s.RequestDestinations = offer
		if len(r.requestChoices(s, s.LastContact)) != 0 {
			t.Errorf("offer %q produced a choice", offer)
		}
	}
}

func TestInventoryRequestSelectionAndGuards(t *testing.T) {
	r, s := inventorySample(t)
	for _, service := range trayDestinations {
		for _, adopt := range []bool{false, true} {
			d := newInventoryDraft(service.key, adopt)
			if service.key == "auto" || service.key == "windows_store" {
				if d != 0 {
					t.Fatal("non-service accepted")
				}
			} else if d.destination() != service.key || strings.Contains(d.label(), "Adoption") != adopt {
				t.Fatal("draft lost service or purpose")
			}
		}
	}
	for _, d := range []inventoryDraft{0, 1, 259, 0xc0000005, 0x56000001, 0xffffffff} {
		if d.destination() != "" {
			t.Fatal("unexpected process exit created a draft")
		}
	}
	review := draftReview{draft: newInventoryDraft("iis", true), host: s.Hostname, server: s.Server, opened: s.LastContact, scope: s.RequestScope, selection: strings.Repeat("d", 64)}
	if !review.available(s, s.LastContact) {
		t.Fatal("current service not offered")
	}
	for _, change := range []func(*Status){
		func(s *Status) { s.Hostname = "other.lab" },
		func(s *Status) { s.RequestScope = "" },
		func(s *Status) { s.RequestScope = strings.Repeat("e", 64) },
		func(s *Status) { s.Server = "other" },
		func(s *Status) { s.RequestTracking = false },
		func(s *Status) { s.DirectRequests = false },
		func(s *Status) { s.RequestStatus = "pending" },
		func(s *Status) { s.Condition = "authentication_refused" },
		func(s *Status) { s.RequestDestinations = "auto,rdgw" },
		func(s *Status) { s.LastContact = s.LastContact.Add(-time.Minute - time.Second) },
		func(s *Status) { s.LastContact = s.LastContact.Add(time.Second) },
	} {
		changed := s
		change(&changed)
		if review.available(changed, s.LastContact) {
			t.Errorf("changed status allowed: %+v", changed)
		}
	}
	s.LastContact = s.LastContact.Add(draftLifetime + time.Second)
	if review.available(s, s.LastContact) {
		t.Fatal("old inspection still accepted after a fresh poll")
	}
	s.RequestTracking = false
	if len(r.requestChoices(s, s.LastContact)) > 0 {
		t.Fatal("untracked fallback")
	}
}

func TestInventoryRequestNativeReview(t *testing.T) {
	r, s := inventorySample(t)
	view := inventoryView{inventory: r, status: s, choices: r.requestChoices(s, s.LastContact)}
	var selection draftReview
	err := runInventoryWindow(func() inventoryView { return view }, &selection, func(p *inventoryControls) {
		for _, width := range []int32{380, 800} {
			p.layout(trayRect{right: width, bottom: 480})
			for _, h := range []uintptr{p.binding, p.purpose, p.review} {
				var rect trayRect
				user32.NewProc("GetClientRect").Call(h, uintptr(unsafe.Pointer(&rect)))
				if rect.right < 140 || rect.bottom < 20 {
					t.Errorf("control clipped at width %d: %+v", width, rect)
				}
			}
		}
		click := func() { traySend.Call(p.review, 0xf5, 0, 0) }
		chooseEntry(p, p.binding, 1)
		click()
		if selection.draft != 0 || p.canReview() {
			t.Error("empty purpose accepted")
		}
		chooseEntry(p, p.purpose, 1)
		if !strings.Contains(p.draft.label(), "Renewal") {
			t.Error("renewal not offered")
		}
		chooseEntry(p, p.purpose, 2)
		note := inventoryDetails(p)
		if sel, _, _ := traySend.Call(inventoryField(p, "SHA-256"), 0xb0, 0, 0); sel != 0 {
			t.Error("unexpected clipboard selection")
		}
		for _, want := range []string{"Adoption", "not sent", s.Hostname, "Web *:443:shop.lab", strings.Repeat("b", 64), "digest"} {
			if !strings.Contains(note, want) {
				t.Errorf("preview lacks %s", want)
			}
		}
		traySend.Call(p.binding, 0x14e, 2, 0)
		click()
		if selection.draft != 0 {
			t.Error("accepted a selection different from the preview")
		}
		chooseEntry(p, p.binding, 2)
		click()
	})
	if err != nil || selection.draft.destination() != "rdgw" || !strings.Contains(selection.draft.label(), "Adoption") || selection.selection != requesttrack.Selection(s.RequestScope, "rdgw", strings.Repeat("a", 64), "HTTPS 443") {
		t.Fatalf("native choice: %v %v", selection, err)
	}
}

func TestInventoryRequestTrayReviewAndHistory(t *testing.T) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	_, s := inventorySample(t)
	c := clock.NewFake(s.LastContact)
	calls := make(chan string, 4)
	w := &trayWindow{clock: c, status: s, submit: func(destination, tag, proposal string) sendResult {
		if proposal != "renewal:"+strings.Repeat("d", 64) {
			t.Error("lost purpose or digest")
		}
		if destination != "iis" || !requesttrack.Valid(tag) {
			t.Error("invalid tracked service request")
		}
		calls <- tag
		return sendUnknown
	}}
	module, _, _ := getTrayModule.Call(0)
	name := windows.StringToUTF16Ptr("VERNIMPAgentTrayWindow")
	class := trayClass{proc: windows.NewCallback(w.windowProc), module: windows.Handle(module), className: name}
	class.size = uint32(unsafe.Sizeof(class))
	if ok, _, err := registerTrayClass.Call(uintptr(unsafe.Pointer(&class))); ok == 0 {
		t.Fatal(err)
	}
	defer func() { unregisterTrayClass.Call(uintptr(unsafe.Pointer(name)), module) }()
	defer w.closeStatus()
	if w.buildStatus() == 0 {
		t.Fatal("hidden tray unavailable")
	}
	p := &w.panel
	review := draftReview{draft: newInventoryDraft("iis", false), host: s.Hostname, server: s.Server, opened: c.Now(), scope: s.RequestScope, selection: strings.Repeat("d", 64)}
	click := func(h uintptr) { traySend.Call(h, 0xf5, 0, 0) }
	// A window message cannot carry an elevated result.
	w.windowProc(0, trayInspectionReady, uintptr(review.draft), 1)
	if p.review.draft != 0 {
		t.Fatal("untrusted message selected a service")
	}
	if !w.reviewInventory(review) || p.readDestination() || p.choice != "iis" || !strings.Contains(p.directContent().summary, "Nothing was sent yet") || !strings.Contains(p.directContent().summary, "digest") || p.directContent().rows[2] != [2]string{"Proposal", review.draft.label()} {
		t.Fatal("missing explicit local review")
	}
	click(p.back)
	if p.choice != "" || p.review.draft != 0 || len(calls) != 0 {
		t.Fatal("Back sent or kept a draft")
	}
	for _, change := range []func(*Status){
		func(s *Status) { s.RequestDestinations = "auto,rdgw" },
		func(s *Status) { s.RequestTracking = false },
		func(s *Status) { s.Server = "other" },
		func(s *Status) { s.Hostname = "other.lab" },
	} {
		if !w.reviewInventory(review) {
			t.Fatal("could not reopen review")
		}
		change(&w.status)
		click(p.send)
		w.status = s
		w.updateStatus()
		click(p.send)
		if !p.withdrawn() || len(calls) != 0 || w.outcome != sendReady {
			t.Fatal("withdrawal fell back to another request")
		}
		click(p.back)
	}
	submit := func(result sendResult) {
		t.Helper()
		if !w.reviewInventory(review) {
			t.Fatal("missing final review")
		}
		click(p.send)
		click(p.send)
		ctx, cancel := clock.WithTimeout(t.Context(), 2*time.Second)
		defer cancel()
		for {
			w.stateMu.Lock()
			completed := w.outcome == result
			w.stateMu.Unlock()
			if completed {
				break
			}
			if ctx.Err() != nil {
				t.Fatal("no outcome")
			}
			runtime.Gosched()
		}
		w.updateStatus()
	}
	submit(sendUnknown)
	if len(calls) != 1 || w.history.query(s) != <-calls || w.history.entries[0].draft != review.draft {
		t.Fatal("lost correlation or repeated submission")
	}
	if p.directContent().title != "Decision unknown" || p.directContent().tone != toneUnknown || p.directContent().rows[2][1] != review.draft.label() {
		t.Fatal("unconfirmed delivery shown as success or incorrect reference")
	}
	w.history.entries[0].decision = "approved"
	w.updateStatus()
	if p.directContent().title != "Approved" || p.directContent().tone == toneSuccess || !strings.Contains(p.directContent().summary, "decision only") {
		t.Fatal("approval overstates effects")
	}
	click(p.back)
	traySend.Call(p.historyPicker, 0x14e, 1, 0)
	traySend.Call(p.hwnd, 0x111, 1<<16|trayHistoryPicker, p.historyPicker)
	if p.history.selected != 1 || p.directContent().rows[2][1] != review.draft.label() || len(calls) != 0 {
		t.Fatal("history did not restore local reference")
	}
	click(p.back)
	previous := w.history
	if w.reviewInventory(review) {
		t.Fatal("duplicate local reference accepted")
	}
	review.draft = newInventoryDraft("iis", true)
	w.submit = func(string, string, string) sendResult { return sendBusy }
	submit(sendProposalBusy)
	if !strings.Contains(p.directContent().summary, "inspect") {
		t.Fatal("busy proposal suggested generic retry")
	}
	click(p.back)
	if p.choice != "" || w.history != previous {
		t.Fatal("busy proposal downgraded or tracked")
	}
	w.submit = func(string, string, string) sendResult { return sendRefused }
	submit(sendRefused)
	if w.history != previous || !strings.Contains(p.directContent().summary, "No request was added") {
		t.Fatal("refusal created a receipt")
	}
	click(p.back)
	w.submit = func(_, _, proposal string) sendResult {
		if proposal != "adoption:"+strings.Repeat("d", 64) {
			t.Error("wrong adoption")
		}
		return sendAccepted
	}
	submit(sendAccepted)
	if w.history.entries[0].draft != review.draft || w.history.entries[1] != previous.entries[0] || p.directContent().title != "Decision unknown" {
		t.Fatal("accepted request lost local context or inherited an old decision")
	}
}

// Inspect the real tray pipe separately. A service running these tests is
// neither an interactive user nor necessarily LocalSystem.
func TestProposalReturnChannelAccess(t *testing.T) {
	h, err := createSelectionPipe(newTrayTag())
	if err != nil {
		t.Fatal(err)
	}
	defer windows.CloseHandle(h)
	sd, err := windows.GetSecurityInfo(h, windows.SE_KERNEL_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		t.Fatal(err)
	}
	dacl, _, err := sd.DACL()
	if err != nil || dacl == nil || dacl.AceCount != 3 {
		t.Fatalf("selection pipe DACL: %v %v", dacl, err)
	}
	// The kernel expands generic file rights when creating a named pipe.
	const fileAllAccess = 0x1f01ff // FILE_ALL_ACCESS
	for i, want := range []struct {
		kind byte
		sid  string
		mask windows.ACCESS_MASK
	}{
		{windows.ACCESS_DENIED_ACE_TYPE, "S-1-5-2", fileAllAccess},
		{windows.ACCESS_ALLOWED_ACE_TYPE, systemSID, fileAllAccess},
		{windows.ACCESS_ALLOWED_ACE_TYPE, "S-1-5-4", windows.FILE_GENERIC_READ | windows.FILE_WRITE_DATA},
	} {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(dacl, uint32(i), &ace); err != nil {
			t.Fatal(err)
		}
		if ace.Header.AceType != want.kind || (*windows.SID)(unsafe.Pointer(&ace.SidStart)).String() != want.sid || ace.Mask != want.mask {
			t.Errorf("unexpected selection pipe rights on entry %d: type %d mask %#x", i, ace.Header.AceType, ace.Mask)
		}
	}
}

// As in testSubmitPipe, grant just the client rights to the test account
// on a disposable instance. The real client and receiver exchange the digest.
func testSelectionPipe(t *testing.T, id string) windows.Handle {
	t.Helper()
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	sid := user.User.Sid.String()
	sd, err := windows.SecurityDescriptorFromString("O:" + sid + "D:P(A;;0x80000002;;;" + sid + ")")
	if err != nil {
		t.Fatal(err)
	}
	sa := windows.SecurityAttributes{SecurityDescriptor: sd}
	sa.Length = uint32(unsafe.Sizeof(sa))
	h, err := windows.CreateNamedPipe(windows.StringToUTF16Ptr(selectionPipe+id),
		windows.PIPE_ACCESS_DUPLEX|windows.FILE_FLAG_FIRST_PIPE_INSTANCE|windows.FILE_FLAG_OVERLAPPED,
		windows.PIPE_TYPE_MESSAGE|windows.PIPE_READMODE_MESSAGE|windows.PIPE_REJECT_REMOTE_CLIENTS, 1, 1, 64, 0, &sa)
	if err != nil {
		t.Fatal(err)
	}
	return h
}

func TestProposalReturnChannel(t *testing.T) {
	id := newTrayTag()
	h := testSelectionPipe(t, id)
	ctx, cancel := clock.WithTimeout(t.Context(), 4*time.Second)
	defer cancel()
	got := make(chan string, 1)
	go func() { got <- receiveSelection(ctx, h, windows.CurrentProcess()) }()
	want := strings.Repeat("a", 64)
	if returnSelection(id, "bad") {
		t.Fatal("accepted a malformed selection")
	}
	if !returnSelection(id, want) {
		t.Fatal("the test client did not receive an acknowledgement")
	}
	if <-got != want {
		t.Fatal("the tray did not receive the selected digest")
	}
	if returnSelection(id, want) {
		t.Fatal("accepted a second submission on the same channel")
	}
	other, err := createSelectionPipe(newTrayTag())
	if err != nil {
		t.Fatal(err)
	}
	if receiveSelection(ctx, other, 0) != "" {
		t.Fatal("unknown process returned a selection")
	}
}

func TestProposalPipeAndPoll(t *testing.T) {
	for _, tc := range []struct {
		name  string
		admin bool
		scope string
		want  sendResult
	}{
		{"allowed", true, strings.Repeat("c", 64), sendAccepted},
		{"nonadmin", false, strings.Repeat("c", 64), sendRefused},
		{"legacy", true, "", sendConflict},
		{"malformed", true, "bad", sendConflict},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := clock.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			name, h, owner := testSubmitPipe(t)
			q := make(traySubmissions, 1)
			done := make(chan error, 1)
			go func() {
				defer windows.CloseHandle(h)
				if err := connectStatus(ctx, h); err != nil {
					done <- err
					return
				}
				done <- q.serveOne(ctx, h, func(windows.Handle) (requestClient, error) { return requestClient{admin: tc.admin}, nil }, nil, nil)
			}()
			tag, proposal := newTrayTag(), "adoption:"+strings.Repeat("e", 64)
			result := make(chan sendResult, 1)
			go func() { result <- sendTrayRequest(ctx, name, owner, "iis", tag, proposal) }()
			if tc.admin {
				var sub traySubmission
				select {
				case sub = <-q:
				case <-ctx.Done():
					t.Fatal("no submission")
				}
				q <- sub
				c := clock.NewFake(time.Unix(100, 0))
				calls := 0
				l := NewLoop(c, func(req Request, _ time.Duration) (Reply, error) {
					if req.Action == "poll" {
						var reply Reply
						if !decodeBridgeReply([]byte(`{"status":204,"request_code":"ABCDEFGHJK","request_destinations":"auto,iis","request_scope":"`+tc.scope+`"}`), &reply) {
							t.Fatal("optional scope broke the poll")
						}
						return reply, nil
					}
					calls++
					if req != (Request{Action: "request_certificate", Destination: "iis", RequestTags: tag, Proposal: proposal, BudgetMS: 10000}) {
						t.Fatal("proposal changed at control boundary")
					}
					return Reply{Status: 202}, nil
				}, "test", Reply{Hostname: "win.lab", Expiry: c.Now().Add(60 * 24 * time.Hour)})
				l.publish(func(s *Status) { s.DirectRequests, s.RequestTracking = true, true })
				l.idle = q.idleWait(l)
				if _, err := l.cycle(ctx); err != nil || (calls == 1) != (tc.want == sendAccepted) {
					t.Fatalf("bridge calls %d, err %v", calls, err)
				}
				s := trayStatus(l.Status(), c.Now(), 0, func(windows.Handle) (requestClient, error) { return requestClient{}, nil })
				if s.RequestScope != "" || s.RequestDestinations != "" {
					t.Fatal("non-admin saw inspection scope")
				}
			}
			if got := <-result; got != tc.want {
				t.Fatalf("got %d want %d", got, tc.want)
			}
			if err := <-done; err != nil || len(q) != 0 {
				t.Fatal("leftover submission", err)
			}
		})
	}
}

func TestProposalHasNoGenericFallback(t *testing.T) {
	r, s := inventorySample(t)
	s.RequestScope = ""
	if len(r.requestChoices(s, s.LastContact)) != 0 || offeredDestinations(s, s.LastContact) == "" {
		t.Fatal("legacy negotiation")
	}
	for _, p := range []string{"renewal:", "adoption:bad", "unknown:" + strings.Repeat("a", 64), "renewal:" + strings.Repeat("a", 64) + "\n"} {
		if sendTrayRequest(t.Context(), nil, "", "iis", newTrayTag(), p) != sendRefused {
			t.Fatal("invalid proposal allowed")
		}
	}
	p := "renewal:" + strings.Repeat("a", 64)
	if sendTrayRequest(t.Context(), nil, "", "iis", "", p) != sendRefused || sendTrayRequest(t.Context(), nil, "", "windows_store", newTrayTag(), p) != sendRefused {
		t.Fatal("missing service or tag")
	}
}

func TestInventoryBrowserKeepsLocalContext(t *testing.T) {
	r, s := inventorySample(t)
	r.Certificates[0].Details.Friendly = "Remote\naccess"
	r.Certificates[1].Details.DNS = []string{"shop.example.test"}
	r.Certificates[1].Details.CN = "arbitrary"
	r.Certificates[1].Details.More = true
	r.Certificates[1].Details.Issuer = "Issuing CA"
	if r.displayName(0) != "Remote access" || r.displayName(1) != "shop.example.test" {
		t.Fatal("unsafe or misleading display label")
	}
	var sel draftReview
	if err := runInventoryWindow(func() inventoryView {
		return inventoryView{inventory: r, status: s, choices: r.requestChoices(s, s.LastContact)}
	}, &sel, func(p *inventoryControls) {
		if windowText(p.title) != "Remote access" || !strings.Contains(inventoryDetails(p), "RD Gateway") || strings.Contains(inventoryDetails(p), "shop.lab") {
			t.Error("wrong initial details")
		}
		traySend.Call(p.list, 0x186, 1, 0)
		traySend.Call(p.hwnd, 0x111, 1<<16|24, p.list)
		for _, want := range []string{"shop.lab", "Local TLS", "Issuing CA", "partial list", strings.Repeat("b", 64)} {
			if !strings.Contains(inventoryDetails(p), want) {
				t.Errorf("missing %s", want)
			}
		}
		traySend.Call(p.binding, 0x14e, 1, 0)
		traySend.Call(p.purpose, 0x14e, 1, 0)
		p.preview()
		if !p.canReview() {
			t.Error("review disabled")
		}
		traySend.Call(p.tabs[1], 0xf5, 0, 0)
		if p.canReview() || p.draft != 0 || windowText(p.title) != "IIS" || !strings.Contains(inventoryDetails(p), "shop.example.test") {
			t.Error("binding details or stale preview")
		}
		traySend.Call(p.tabs[2], 0xf5, 0, 0)
		if !strings.Contains(inventoryDetails(p), "live check") {
			t.Error("inspection coverage missing")
		}
	}); err != nil {
		t.Fatal(err)
	}
	if sel.draft != 0 || sel.selection != "" {
		t.Fatal("browsing resulted in a request")
	}
	r.Certificates = append(r.Certificates, r.Certificates[0])
	if r.certificateIndex(r.Certificates[0].Fingerprint) != -1 || r.certificateIndex("") != -1 {
		t.Fatal("ambiguous inventory match")
	}
}

// inspectionScreen is a domain controller with several certificates of one
// name, as on the computer that showed the old list's weakness.
func inspectionScreen(t *testing.T) inventoryView {
	t.Helper()
	const host = "dc01.ad.lab.example"
	digest := func(n int) string { return strings.Repeat(fmt.Sprintf("%02x3f9ac4d17be852", 0xa0+n), 4) }
	type details struct {
		Name     string   `json:"name"`
		Issuer   string   `json:"issuer"`
		Friendly string   `json:"friendly_name,omitempty"`
		CN       string   `json:"common_name"`
		DNS      []string `json:"dns_names"`
		More     bool     `json:"more_dns_names,omitempty"`
	}
	type certificate struct {
		Fingerprint string    `json:"fingerprint"`
		Expires     time.Time `json:"not_after"`
		Details     details   `json:"details"`
	}
	day := func(y int, m time.Month, d int) time.Time { return time.Date(y, m, d, 12, 9, 0, 0, time.UTC) }
	view := map[string]any{"bindings": []any{}, "certificates": []certificate{
		{digest(1), day(2027, 6, 1), details{Name: host, Issuer: "Lab Issuing CA 01", CN: host, DNS: []string{host, "ad.lab.example"}}},
		{digest(2), day(2031, 4, 19), details{Name: "dc01", Issuer: "dc01", CN: "dc01"}},
		{digest(3), day(2027, 1, 8), details{Name: host, Issuer: "Lab Issuing CA 01", CN: host, DNS: []string{host}}},
		{digest(4), day(2027, 12, 2), details{Name: "lab-device-0004-access-certificate.lab.example", Issuer: "Lab Device Access", CN: "lab-device-0004-access-certificate.lab.example"}},
		{digest(5), day(2026, 11, 30), details{Name: host, Issuer: "R11", CN: host, DNS: []string{host}}},
		{digest(6), day(2027, 3, 15), details{Name: host, Issuer: "YR1", CN: host, DNS: []string{host}}},
		{digest(7), day(2027, 9, 14), details{Name: host, Issuer: "Lab Issuing CA 02", CN: host, DNS: []string{host, "ad.lab.example", "gc.ad.lab.example", "ldaps.ad.lab.example"}, More: true}},
	}, "discovery": map[string]any{
		"coverage": map[string]string{"personal_store": "read", "ldaps": "partial", "iis": "absent", "rdp_listener": "read", "rdgw": "absent", "winrm_https": "unavailable", "sstp": "absent", "rds_role": "unsupported", "http_sys": "read"},
		"uses": []map[string]any{
			{"provider": "ldaps", "place": "Local TLS " + host + ":636", "fingerprint": digest(6)},
			{"provider": "ldaps", "place": "Local TLS " + host + ":3269", "fingerprint": digest(6)},
			{"provider": "ldaps", "place": "NTDS candidate", "fingerprint": digest(6)},
			{"provider": "rdp_listener", "place": "RDP-Tcp", "fingerprint": digest(2)},
		}}}
	raw, err := json.Marshal(view)
	if err != nil {
		t.Fatal(err)
	}
	r, err := decodeInventory(raw)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 16, 22, 36, 33, 0, time.UTC)
	s := trayScreenStatus(now)
	s.Hostname, s.RequestDestinations = host, "auto,windows_store,windows_ldaps,rdp_listener"
	return inventoryView{inventory: r, status: s, choices: r.requestChoices(s, now), at: now}
}

// inventoryScreen is one state of the inspection window with synthetic data.
type inventoryScreen struct {
	name          string
	view          func(*inventoryView)
	after         func(*inventoryControls)
	width, height int32 // logical client size, or the default
	contrast      bool
}

func chooseEntry(p *inventoryControls, h, n uintptr) {
	id := uintptr(11)
	if h == p.purpose {
		id = 12
	}
	traySend.Call(h, 0x14e, n, 0)
	traySend.Call(p.hwnd, 0x111, 1<<16|id, h)
}

func chooseRow(p *inventoryControls, n uintptr) {
	traySend.Call(p.list, 0x186, n, 0)
	traySend.Call(p.hwnd, 0x111, 1<<16|24, p.list)
}

func inventoryScreens() []inventoryScreen {
	row := func(n uintptr) func(*inventoryControls) { return func(p *inventoryControls) { chooseRow(p, n) } }
	section := func(n int) func(*inventoryControls) {
		return func(p *inventoryControls) { traySend.Call(p.tabs[n], 0xf5, 0, 0) }
	}
	request := func(service, purpose uintptr) func(*inventoryControls) {
		return func(p *inventoryControls) {
			chooseEntry(p, p.binding, service)
			chooseEntry(p, p.purpose, purpose)
		}
	}
	keyboard := func(focus func(*inventoryControls) uintptr) func(*inventoryControls) {
		return func(p *inventoryControls) {
			chooseRow(p, 5)
			traySend.Call(p.hwnd, wmChangeUIState, 1<<16|2, 0) // UIS_CLEAR, UISF_HIDEFOCUS
			trayFocus.Call(focus(p))
		}
	}
	unavailable := func(v *inventoryView) {
		*v = inventoryView{text: inventoryFailure(errors.New("cannot verify the installed agent's protected directory"))}
	}
	many := func(v *inventoryView) {
		first := v.inventory.Certificates[5]
		for i := range 30 {
			first.Fingerprint = strings.Repeat(fmt.Sprintf("%02x4e", i), 16)
			first.Details.DNS = append(first.Details.DNS, fmt.Sprintf("alternative-name-%02d.ad.lab.example", i))
			v.inventory.Certificates = append(v.inventory.Certificates, first)
		}
	}
	long := func(v *inventoryView) {
		d := &v.inventory.Certificates[5].Details
		d.CN = "a-very-long-host-name-without-any-break-opportunity-in-it.department.example-corporation.lab.example"
		d.Friendly, d.DNS = "", []string{d.CN}
		d.Issuer = "Example Corporation Enterprise Issuing Certification Authority for Servers 2026 (Vienna)"
	}
	return []inventoryScreen{
		{name: "certificates"},
		{name: "certificate-in-use", after: row(5)},
		{name: "certificate-guid", after: row(3)},
		{name: "certificate-expired", after: row(4)},
		{name: "certificate-long-name", view: long, after: row(5)},
		{name: "many-certificates", view: many, after: row(36)},
		{name: "bindings", after: section(1)},
		{name: "binding-candidate", after: func(p *inventoryControls) { section(1)(p); chooseRow(p, 2) }},
		{name: "inspection", after: section(2)},
		{name: "request-purpose-missing", after: request(2, 0)},
		{name: "request-ready", after: request(2, 1)},
		{name: "pending", view: func(v *inventoryView) { v.status.RequestStatus, v.choices = "pending", nil }},
		{name: "no-service", view: func(v *inventoryView) { v.choices = nil }},
		{name: "suggestions-off", view: func(v *inventoryView) {
			v.status.RequestDestinations, v.status.RequestOffer, v.choices = "", offerOff, nil
		}},
		{name: "no-requests", view: func(v *inventoryView) { v.status.DirectRequests, v.choices = false, nil }},
		{name: "no-certificates", view: func(v *inventoryView) {
			v.inventory.Certificates, v.inventory.Discovery.Uses, v.choices = v.inventory.Certificates[:0], nil, nil
		}},
		{name: "unavailable", view: unavailable},
		{name: "reading", view: unavailable, after: func(p *inventoryControls) { p.loading() }},
		{name: "narrow", width: 420, height: 620, after: row(5)},
		{name: "narrow-request-ready", width: 420, height: 620, after: request(2, 2)},
		{name: "short", width: 944, height: 460, after: row(5)},
		{name: "keyboard-section", after: keyboard(func(p *inventoryControls) uintptr { return p.tabs[0] })},
		{name: "keyboard-list", after: keyboard(func(p *inventoryControls) uintptr { return p.list })},
		{name: "keyboard-fingerprint", after: keyboard(func(p *inventoryControls) uintptr { return inventoryField(p, "SHA-256") })},
		{name: "keyboard-service", after: keyboard(func(p *inventoryControls) uintptr { return p.binding })},
		{name: "contrast", contrast: true, after: row(5)},
		{name: "contrast-request-ready", contrast: true, after: func(p *inventoryControls) {
			request(2, 1)(p)
			traySend.Call(p.hwnd, wmChangeUIState, 1<<16|2, 0)
			trayFocus.Call(p.review)
		}},
	}
}

// inventoryField returns the value next to a label.
func inventoryField(p *inventoryControls, label string) uintptr {
	for i, h := range p.labels {
		if trayVisible(h) && windowText(h) == label {
			return p.values[i]
		}
	}
	return 0
}

// inventoryDetails is all text of the details, as a person reads it.
func inventoryDetails(p *inventoryControls) string {
	out := windowText(p.title) + "\n" + windowText(p.summary)
	for i, h := range p.values {
		if !trayVisible(h) {
			continue
		}
		size, _, _ := traySend.Call(h, 0xe, 0, 0) // WM_GETTEXTLENGTH
		b := make([]uint16, size+1)
		trayGetText.Call(h, uintptr(unsafe.Pointer(&b[0])), uintptr(len(b)))
		out += "\n" + windowText(p.labels[i]) + ": " + windows.UTF16ToString(b)
	}
	return out
}

func openInventoryScreen(t *testing.T, screen inventoryScreen, check func(*inventoryControls, func(dpi int32))) {
	t.Helper()
	view := inspectionScreen(t)
	if screen.view != nil {
		screen.view(&view)
	}
	var review draftReview
	if err := runInventoryWindow(func() inventoryView { return view }, &review, func(p *inventoryControls) {
		traySend.Call(p.hwnd, wmChangeUIState, 1<<16|1, 0) // UIS_SET, UISF_HIDEFOCUS: opened with the mouse
		if screen.contrast {
			p.contrast = true
		}
		check(p, func(dpi int32) {
			if !p.setDPI(dpi) {
				t.Fatal("no fonts")
			}
			width, height := screen.width, screen.height
			if width == 0 {
				width, height = inventoryWidth-16, inventoryHeight-39
			}
			p.offset = 0
			p.layout(trayRect{right: p.px(width), bottom: p.px(height)})
			if screen.after != nil {
				screen.after(p)
				p.layout(trayRect{right: p.width, bottom: p.height})
			}
		})
	}); err != nil {
		t.Fatal(err)
	}
	if review.draft != 0 {
		t.Errorf("%s: looking at the window returned a request", screen.name)
	}
}

// The pictures are for a person to look at, as in TestTrayScreens.
func TestInventoryScreens(t *testing.T) {
	for _, screen := range inventoryScreens() {
		openInventoryScreen(t, screen, func(p *inventoryControls, show func(int32)) {
			for _, scale := range []int32{100, 150, 200} {
				show(96 * scale / 100)
				saveTrayScreen(t, fmt.Sprintf("%s@%d", screen.name, scale), renderWindow(t, p.hwnd, p.width, p.height))
			}
		})
	}
}

// Every state has to fit at every scale: inside the window, no overlap, and
// no text larger than its control.
func TestInventoryLayout(t *testing.T) {
	for _, screen := range inventoryScreens() {
		openInventoryScreen(t, screen, func(p *inventoryControls, show func(int32)) {
			for _, dpi := range []int32{96, 120, 144, 192} {
				show(dpi)
				name := fmt.Sprintf("%s at %d dpi", screen.name, dpi)
				area := trayRect{right: p.width, bottom: p.height}
				checkInventoryControls(t, name, p, p.hwnd, area, []uintptr{p.heading, p.host, p.tabs[0], p.tabs[1], p.tabs[2], p.list, p.detail,
					p.caption, p.bindingLabel, p.binding, p.purposeLabel, p.purpose, p.review})
				details := p.within(p.hwnd, p.detail)
				if p.offset != 0 {
					t.Errorf("%s: the details don’t start at the top", name)
				}
				checkInventoryControls(t, name, p, p.detail, trayRect{right: details.right - details.left, bottom: p.content},
					append(append([]uintptr{p.title, p.summary}, p.labels[:]...), p.values[:]...))
				if details.bottom-details.top < 4*p.px(20) {
					t.Errorf("%s: only %d px for the details", name, details.bottom-details.top)
				}
				for _, h := range append([]uintptr{p.title}, p.values[:]...) {
					if !trayVisible(h) {
						continue
					}
					// Windows would scroll a field that is too low for its text.
					lines, _, _ := traySend.Call(h, 0xba, 0, 0)
					_, line := p.measure("Ag", p.texts[h], 0)
					if r := p.within(p.detail, h); int32(lines)*line > r.bottom-r.top {
						t.Errorf("%s: %q needs %d lines, has %d px", name, windowText(h), lines, r.bottom-r.top)
					}
				}
				if p.content > details.bottom-details.top {
					if _, _, ok := p.scrollBar(p.detail); !ok {
						t.Errorf("%s: the details continue without a scroll bar", name)
					}
				}
			}
		})
	}
}

func checkInventoryControls(t *testing.T, name string, p *inventoryControls, window uintptr, area trayRect, controls []uintptr) {
	t.Helper()
	var seen []uintptr
	for _, h := range controls {
		if !trayVisible(h) {
			continue
		}
		r, text := p.within(window, h), windowText(h)
		if r.left < area.left || r.top < area.top || r.right > area.right || r.bottom > area.bottom || r.right <= r.left || r.bottom <= r.top {
			t.Errorf("%s: %q at %v leaves %v", name, text, r, area)
		}
		for _, other := range seen {
			if o := p.within(window, other); r.left < o.right && o.left < r.right && r.top < o.bottom && o.top < r.bottom {
				t.Errorf("%s: %q at %v covers %q at %v", name, text, r, windowText(other), o)
			}
		}
		seen = append(seen, h)
		if window != p.hwnd || h == p.list || h == p.detail {
			continue
		}
		if wide, _, _ := traySend.Call(h, 0x15f, 0, 0); h == p.binding && int32(wide) > r.right-r.left { // CB_GETDROPPEDWIDTH
			r.right = r.left + int32(wide) // The open list has the whole text, and so has the preview.
		}
		wrap := int32(0)
		if h == p.caption {
			wrap = r.right - r.left
		}
		if width, height := p.measure(text, p.texts[h], wrap); width > r.right-r.left || height > r.bottom-r.top {
			t.Errorf("%s: %q needs %dx%d, has %v", name, text, width, height, r)
		}
	}
}

// A certificate that a service has replaced is not one that it uses.
func TestInventoryReplacedCertificateIsNotInUse(t *testing.T) {
	fp := strings.Repeat("a", 64)
	for place, used := range map[string]bool{"Replaced certificate": false, "Connector certificate": true} {
		r, err := decodeInventory([]byte(`{"certificates":[{"fingerprint":"` + fp + `"}],"bindings":[],"discovery":{"coverage":{"personal_store":"read"},"uses":[],"services":[{"service":"entra_connector","state":"read","uses":[{"place":"` + place + `","fingerprint":"` + fp + `"}]}]}}`))
		if err != nil {
			t.Fatal(err)
		}
		if got := r.usedBy(0); used != strings.HasPrefix(got, "Used by ") {
			t.Errorf("%s: %q", place, got)
		}
	}
}

// Two certificates of one name must look different in the list, for the eye
// and for a screen reader.
func TestInventoryRowsTellCertificatesApart(t *testing.T) {
	openInventoryScreen(t, inventoryScreen{name: "rows"}, func(p *inventoryControls, show func(int32)) {
		show(96)
		if _, _, ok := p.scrollBar(p.list); ok || p.listTop != 0 {
			t.Error("seven certificates don’t fit the window as it opens")
		}
		seen := map[inventoryRow]bool{}
		for i, row := range p.rows {
			if seen[row] {
				t.Errorf("row %d looks like another one: %+v", i, row)
			}
			seen[row] = true
			var b [512]uint16
			traySend.Call(p.list, 0x189, uintptr(i), uintptr(unsafe.Pointer(&b[0]))) // LB_GETTEXT
			spoken := windows.UTF16ToString(b[:])
			for _, part := range []string{row.name, row.use, row.note, row.expired} {
				if !strings.Contains(spoken, part) {
					t.Errorf("row %d is read as %q without %q", i, spoken, part)
				}
			}
		}
		if r := p.rows[5]; r.use != "Used by LDAPS" || !strings.Contains(r.note, "15 Mar 2027") || !strings.Contains(r.note, "YR1") {
			t.Errorf("wrong facts: %+v", r)
		}
		if r := p.rows[4]; !strings.HasPrefix(r.expired, "Expired 30 Nov 2026") || strings.Contains(r.note, "Expires") || r.use != "" {
			t.Errorf("expired certificate is not marked: %+v", r)
		}
		long := p.rows[3].name
		if short := p.elide(long, fontStrong, 120); short == long || !strings.HasPrefix(short, "lab-") || !strings.HasSuffix(short, "le") || !strings.Contains(short, "…") {
			t.Errorf("a long name loses its end: %q", short)
		}
		chooseRow(p, 3)
		if windowText(p.title) != long {
			t.Error("the details don’t have the full name")
		}
		// Only the NTDS store holds it: no service was seen with it.
		p.view.inventory.Discovery.Uses = []requesttrack.Use{{Provider: "ldaps", Place: "NTDS candidate", Fingerprint: p.view.inventory.Certificates[0].Fingerprint}}
		p.changeSection(0)
		if p.rows[0].use != "" || !strings.Contains(inventoryDetails(p), "use not confirmed") {
			t.Error("a candidate is presented as in use")
		}
	})
}

func TestInventoryRequestHintNamesWhatIsMissing(t *testing.T) {
	openInventoryScreen(t, inventoryScreen{name: "hint"}, func(p *inventoryControls, show func(int32)) {
		show(96)
		for _, step := range []struct {
			h, n  uintptr
			hint  string
			ready bool
		}{
			{p.binding, 0, "choose a service and a purpose", false},
			{p.binding, 1, "choose a purpose", false},
			{p.purpose, 1, "Ready to review", true},
			{p.binding, 0, "choose a service.", false},
			{p.binding, 3, "Ready to review", true},
			{p.purpose, 0, "choose a purpose", false},
		} {
			chooseEntry(p, step.h, step.n)
			enabled, _, _ := user32.NewProc("IsWindowEnabled").Call(p.review)
			if text := windowText(p.caption); !strings.Contains(text, step.hint) || (enabled != 0) != step.ready || p.canReview() != step.ready {
				t.Errorf("after %+v: %q, enabled %d", step, text, enabled)
			}
		}
		chooseEntry(p, p.purpose, 2)
		chooseRow(p, 0) // Looking at another certificate drops the request.
		if p.canReview() || !strings.Contains(windowText(p.caption), "choose a service and a purpose") {
			t.Error("hint kept an old choice")
		}
	})
	for _, tt := range []struct{ offer, reason, want string }{
		{"", offerOff, "Suggestions are off"},
		{"", "", "aren’t available"},
		{"auto,windows_store", "", "matches exactly one service"},
		{"auto,iis", "", "matches exactly one service"},
	} {
		openInventoryScreen(t, inventoryScreen{name: "no choice", view: func(v *inventoryView) {
			v.choices, v.status.RequestDestinations, v.status.RequestOffer = nil, tt.offer, tt.reason
		}}, func(p *inventoryControls, _ func(int32)) {
			if text := windowText(p.caption); !strings.Contains(text, tt.want) || trayVisible(p.review) {
				t.Errorf("%+v: %q", tt, text)
			}
		})
	}
}

// Pointing at an entry of an open list is no choice yet, as in the tray.
func TestInventoryOpenListShowsTheChoiceThatCounts(t *testing.T) {
	const at = 40<<16 | 20 // inside the second entry of the list
	openInventoryScreen(t, inventoryScreen{name: "open list"}, func(p *inventoryControls, show func(int32)) {
		show(96)
		if p.dropped() || p.lists[0] == 0 || p.lists[1] == 0 {
			t.Fatal("no lists")
		}
		trayFocus.Call(p.binding)
		traySend.Call(p.binding, 0x14f, 1, 0)   // CB_SHOWDROPDOWN
		traySend.Call(p.lists[0], 0x200, 0, at) // WM_MOUSEMOVE
		if !p.dropped() || p.chosenEntry(p.binding) != "Choose a service" || !strings.Contains(windowText(p.caption), "a service and a purpose") {
			t.Errorf("pointing counts as a choice: %q, %q", p.chosenEntry(p.binding), windowText(p.caption))
		}
		var r trayRect
		trayClientRect.Call(p.lists[0], uintptr(unsafe.Pointer(&r)))
		saveTrayScreen(t, "open-list@100", renderWindow(t, p.lists[0], r.right, r.bottom))
		traySend.Call(p.binding, 0x100, 27, 0)
		if p.dropped() || p.chosenEntry(p.binding) != "Choose a service" || p.canReview() {
			t.Error("Escape kept the entry under the pointer")
		}
		traySend.Call(p.binding, 0x14f, 1, 0)
		traySend.Call(p.lists[0], 0x200, 0, at)
		traySend.Call(p.lists[0], 0x201, 1, at)
		traySend.Call(p.lists[0], 0x202, 0, at)
		if label := p.view.choices[0].label(); p.dropped() || p.chosenEntry(p.binding) != label || !strings.Contains(windowText(p.caption), "choose a purpose") {
			t.Errorf("a click shows %q, %q", p.chosenEntry(p.binding), windowText(p.caption))
		}
	})
}

// Tab follows the order on screen, and focus is always shown.
func TestInventoryKeyboard(t *testing.T) {
	openInventoryScreen(t, inventoryScreen{name: "keyboard"}, func(p *inventoryControls, show func(int32)) {
		show(96)
		chooseEntry(p, p.binding, 2)
		chooseEntry(p, p.purpose, 1)
		next := user32.NewProc("GetNextDlgTabItem")
		trayShow.Call(p.hwnd, 0)
		order := []uintptr{p.tabs[0], p.list}
		for _, h := range p.values {
			if trayVisible(h) {
				order = append(order, h)
			}
		}
		order = append(order, p.binding, p.purpose, p.review, p.tabs[0])
		for i := range order[1:] {
			if h, _, _ := next.Call(p.hwnd, order[i], 0); h != order[i+1] {
				t.Errorf("Tab from %q reaches %q, not %q", windowText(order[i]), windowText(h), windowText(order[i+1]))
			}
		}
		press := func(key uintptr) uintptr {
			focus, _, _ := trayFocused.Call()
			m := trayMessage{hwnd: windows.Handle(focus), message: 0x100, wParam: key, lParam: 1}
			if !p.handleKeys(&m) {
				dispatchTrayMessage.Call(uintptr(unsafe.Pointer(&m)))
			}
			focus, _, _ = trayFocused.Call()
			return focus
		}
		trayFocus.Call(order[0])
		for i := range order[1:] {
			if h := press(9); h != order[i+1] {
				t.Fatalf("the Tab key at %q reaches %q, not %q", windowText(order[i]), windowText(h), windowText(order[i+1]))
			}
			if sel, _, _ := traySend.Call(order[i+1], 0xb0, 0, 0); windowText(order[i+1]) == p.view.inventory.Certificates[5].Fingerprint && sel != 64<<16 {
				t.Errorf("the Tab key selects %x of the digest", sel)
			}
		}
		last := order[len(order)-5] // a field in the details
		if trayFocus.Call(last); !p.leaveField(last, true) {
			t.Error("Shift+Tab stays in a field")
		} else if focus, _, _ := trayFocused.Call(); focus != order[len(order)-6] {
			t.Errorf("Shift+Tab from %q reaches %q", windowText(last), windowText(focus))
		}
		draw := func() []byte { return renderWindow(t, p.hwnd, p.width, p.height).Pix }
		traySend.Call(p.hwnd, wmChangeUIState, 1<<16|2, 0)
		trayFocus.Call(p.hwnd)
		plain := draw()
		for _, h := range order[1:] {
			trayFocus.Call(h)
			if focus, _, _ := trayFocused.Call(); focus != h {
				t.Fatalf("%q can’t take the focus", windowText(h))
			}
			if bytes.Equal(plain, draw()) {
				t.Errorf("focus on %q can’t be seen", windowText(h))
			}
		}
		trayFocus.Call(p.tabs[0])
		if press(0x27); p.mode != 1 { // Right
			t.Error("an arrow key doesn’t change the section")
		}
		trayFocus.Call(p.list)
		if press(0x28); windowText(p.title) != "LDAPS" || !strings.Contains(inventoryDetails(p), ":3269") {
			t.Errorf("an arrow key in the list shows %q", inventoryDetails(p))
		}
		if press(0x23); !strings.Contains(inventoryDetails(p), "RDP-Tcp") { // End
			t.Error("End doesn’t reach the last entry")
		}
	})
}

// The digest can be copied, and long details scroll to a field in focus.
func TestInventoryDetailsScrollAndSelect(t *testing.T) {
	screens := inventoryScreens()
	at := slices.IndexFunc(screens, func(s inventoryScreen) bool { return s.name == "many-certificates" })
	openInventoryScreen(t, screens[at], func(p *inventoryControls, show func(int32)) {
		show(96)
		h := inventoryField(p, "SHA-256")
		if text := windowText(h); text != p.view.inventory.Certificates[36].Fingerprint {
			t.Fatalf("SHA-256 shows %q", text)
		}
		traySend.Call(h, 0xb1, 0, ^uintptr(0)) // EM_SETSEL
		if sel, _, _ := traySend.Call(h, 0xb0, 0, 0); sel != 64<<16 {
			t.Errorf("selected %x, not the whole digest", sel)
		}
		top, page, total := p.scrollExtent(p.list)
		if top == 0 || total != 37 || page < 3 {
			t.Errorf("the list didn’t follow its selection: %d %d %d", top, page, total)
		}
		p.scrollTo(p.list, 0)
		if top, _, _ := p.scrollExtent(p.list); top != 0 {
			t.Error("the list doesn’t scroll back")
		}
		_, thumb, ok := p.scrollBar(p.detail)
		if !ok {
			t.Fatal("long details without a scroll bar")
		}
		middle := trayPoint{(thumb.left + thumb.right) / 2, (thumb.top + thumb.bottom) / 2}
		p.dragScroll(0x201, middle)
		p.dragScroll(0x200, trayPoint{middle.x, p.height})
		if _, page, total := p.scrollExtent(p.detail); p.offset != total-page || p.offset == 0 {
			t.Errorf("dragging to the end stops at %d", p.offset)
		}
		p.dragScroll(0x202, middle)
		p.dragScroll(0x215, trayPoint{})
		p.dragScroll(0x200, middle)
		if _, page, total := p.scrollExtent(p.detail); p.offset != total-page || p.dragging != 0 {
			t.Error("the pointer still scrolls after the button came up")
		}
		p.reveal(p.values[0])
		if r := p.within(p.detail, p.values[0]); r.top < 0 {
			t.Errorf("a field in focus stays out of view: %v", r)
		}
		if !p.scrollKey(p.values[0], 0x22, false) || p.offset == 0 || p.scrollKey(p.values[0], 0x28, true) || p.scrollKey(p.list, 0x22, false) {
			t.Error("Page Down doesn’t scroll the details only")
		}
	})
}

func TestInventoryPendingKeepsReportOnly(t *testing.T) {
	r, s := inventorySample(t)
	s.RequestStatus = "pending"
	view := inventoryView{inventory: r, status: s, choices: r.requestChoices(s, s.LastContact)}
	if len(view.choices) != 0 {
		t.Error("pending host offered another proposal")
	}
	var review draftReview
	err := runInventoryWindow(func() inventoryView { return view }, &review, func(p *inventoryControls) {
		var b [128]uint16
		user32.NewProc("GetWindowTextW").Call(p.caption, uintptr(unsafe.Pointer(&b[0])), uintptr(len(b)))
		if text := windows.UTF16ToString(b[:]); !strings.Contains(text, "pending") || !strings.Contains(text, "Requests") {
			t.Errorf("missing pending guidance: %q", text)
		}
		for _, h := range []uintptr{p.binding, p.purpose, p.review} {
			if enabled, _, _ := user32.NewProc("IsWindowEnabled").Call(h); enabled != 0 {
				t.Error("enabled request control")
			}
		}
		traySend.Call(p.tabs[1], 0xf5, 0, 0)
		if p.mode != 1 || p.canReview() {
			t.Error("pending request prevented browsing or allowed review")
		}
	})
	if err != nil || review.draft != 0 {
		t.Fatal("unexpected inspection outcome", err)
	}
	s.RequestStatus = "declined"
	if len(r.requestChoices(s, s.LastContact)) == 0 {
		t.Fatal("previous decision blocked a new proposal")
	}
}

func TestInventoryResizePreservesPreview(t *testing.T) {
	r, s := inventorySample(t)
	view := inventoryView{inventory: r, status: s, choices: r.requestChoices(s, s.LastContact)}
	var review draftReview
	err := runInventoryWindow(func() inventoryView { return view }, &review, func(p *inventoryControls) {
		traySend.Call(p.binding, 0x14e, 1, 0)
		traySend.Call(p.purpose, 0x14e, 1, 0)
		p.preview()
		draft := p.draft
		rect := func(h uintptr, method string) trayRect {
			var b trayRect
			user32.NewProc(method).Call(h, uintptr(unsafe.Pointer(&b)))
			return b
		}
		for _, size := range [][2]uintptr{{468, 430}, {280, 320}, {960, 654}} {
			if ok, _, err := user32.NewProc("SetWindowPos").Call(p.hwnd, 0, 0, 0, size[0], size[1], 0x16); ok == 0 {
				t.Error("could not resize window", err)
			}
			client := rect(p.hwnd, "GetClientRect")
			if client.right < 420 || client.bottom < 540 || (size[0] == 960) != (client.right >= 660) {
				t.Errorf("wrong layout at %v: %+v", size, client)
			}
			edit := rect(p.detail, "GetClientRect")
			if edit.bottom < 90 || edit.right < 300 {
				t.Errorf("preview clipped at %v: %+v", size, edit)
			}
			if rect(p.detail, "GetWindowRect").bottom > rect(p.caption, "GetWindowRect").top {
				t.Error("caption overlaps preview")
			}
			if !p.canReview() || p.draft != draft {
				t.Error("resizing changed the selected proposal")
			}
		}
	})
	if err != nil || review.draft != 0 {
		t.Fatal("unexpected inspection outcome", err)
	}
}

// A separate test process owns the original submission. Once it exits,
// the only remaining state is the fake service and its disposable local pipe.
func TestTrayHistoryAfterProcessExit(t *testing.T) {
	ctx, cancel := clock.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	if len(os.Args) == 4 && os.Args[2] == "--" {
		name := os.Args[3]
		if !strings.HasPrefix(name, `\\.\pipe\vernimp-test-send-`) {
			t.Fatal("unexpected test pipe")
		}
		user, err := windows.GetCurrentProcessToken().GetTokenUser()
		if err != nil {
			t.Fatal(err)
		}
		if sendFromTray(ctx, windows.StringToUTF16Ptr(name), user.User.Sid.String(), "", newTrayTag()) != sendAccepted {
			t.Fatal("test send failed")
		}
		return
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	q := make(traySubmissions, 1)
	var tracking requestLookups
	c := clock.NewFake(time.Unix(100, 0))
	s := Status{Hostname: "win.lab", Server: "server", RequestTracking: true, DirectRequests: true, Condition: "connected", LastContact: c.Now(), RequestStatus: "approved"}
	client := requestClient{user: "account", logon: "sign-in", session: 1}
	var authErr error
	allow := func(windows.Handle) (requestClient, error) { return client, authErr }
	s = trayStatus(s, c.Now(), 0, allow)
	history := serviceHistory{clock: c, scope: historyScope(s)}
	var inspected []requestClient
	inspect := func(h windows.Handle) (requestClient, error) {
		seen, err := inspectRequestClient(h)
		if err != nil {
			return requestClient{}, err
		}
		inspected = append(inspected, seen)
		// Use both real process identities on interactive Windows. Service
		// runners have no interactive sign-in, so model one there.
		if seen.interactive {
			return seen, nil
		}
		return client, nil
	}
	var authorize trayAuthorization = inspect
	serve := func(action func(*uint16, string)) {
		t.Helper()
		name, h, owner := testSubmitPipe(t)
		done := make(chan error, 1)
		go func() {
			err := connectStatus(ctx, h)
			if err == nil {
				err = q.serveOne(ctx, h, authorize, func(query string) string { return tracking.read(query, c.Now()) }, &history)
			}
			windows.CloseHandle(h)
			done <- err
		}()
		action(name, owner)
		if err := <-done; err != nil {
			t.Fatal(err)
		}
	}
	var sent string
	serve(func(name *uint16, _ string) {
		cmd := exec.CommandContext(ctx, exe, "-test.run=^TestTrayHistoryAfterProcessExit$", "--", windows.UTF16PtrToString(name))
		cmd.Env = []string{}
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		select {
		case s := <-q:
			sent = s.tag
			s.answer <- sendAccepted
		case <-ctx.Done():
			_ = cmd.Wait()
			t.Fatal("no submission")
		}
		if err := cmd.Wait(); err != nil {
			t.Fatal(err)
		}
	})
	w := trayWindow{clock: c}
	serve(func(name *uint16, owner string) {
		w.restoreHistory(ctx, s, name, owner)
	})
	if sent == "" || w.history.query(s) != sent || len(q) != 0 || w.history.selected != 0 || w.history.entries[0].decision != "" || w.outcome != sendReady {
		t.Fatal("fresh tray cannot recover its own tracked submission after process exit")
	}
	child, parent := inspected[0], inspected[1]
	if child.pid == parent.pid || parent.pid != uint32(os.Getpid()) || child.historyOwner() != parent.historyOwner() {
		t.Fatal("Windows pipe inspections did not match across processes")
	}
	// Service runners can lack an interactive sign-in. Verify both the real
	// token and the synthetic authorization cases on every runner.
	groups, err := windows.GetCurrentProcessToken().GetTokenGroups()
	if err != nil {
		t.Fatal(err)
	}
	var expected string
	for _, g := range groups.AllGroups() {
		if g.Attributes&windows.SE_GROUP_LOGON_ID == windows.SE_GROUP_LOGON_ID && g.Attributes&windows.SE_GROUP_ENABLED != 0 && g.Attributes&windows.SE_GROUP_USE_FOR_DENY_ONLY == 0 {
			expected = g.Sid.String()
		}
	}
	if parent.logon != expected || (parent.interactive && !parent.historyOwner().valid()) {
		t.Fatal("logon identity missing or inconsistent with the process token")
	}
	t.Logf("interactive pipe clients: %t, verified logon group: %t", parent.interactive, expected != "")
	if parent.interactive {
		client = parent
	}
	original := client
	authorize = allow
	if strings.Contains(string(s.JSON()), sent) || tracking.query(c.Now()) != "" {
		t.Fatal("history leaked into status or registered a poll")
	}
	serve(func(name *uint16, owner string) {
		w.refreshHistory(ctx, s, name, owner)
		if w.history.entries[0].decision != "unknown" {
			t.Fatal("host decision applied to recovered submission")
		}
	})
	tracking.observe(tracking.query(c.Now()), Reply{Status: 204, RequestDecisions: sent + "=verified"}, c.Now())
	serve(func(name *uint16, owner string) {
		w.refreshHistory(ctx, s, name, owner)
		if w.history.entries[0].decision != "verified" || len(q) != 0 {
			t.Fatal("lost progress or resubmitted")
		}
	})
	c.Advance(time.Minute + time.Second)
	serve(func(name *uint16, owner string) { w.refreshHistory(ctx, s, name, owner) })
	if w.history.entries[0].decision != "unknown" {
		t.Fatal("stale live result kept after recovery")
	}
	for _, change := range []func(*Status){
		func(s *Status) { s.Server = "different" },
		func(s *Status) { s.Hostname = "other.lab" },
		func(*Status) { authErr = errRequestClient },
		func(*Status) { client.logon = "" },
	} {
		other := s
		change(&other)
		if (authErr != nil || client.logon == "") && trayStatus(s, c.Now(), 0, allow).RequestHistory {
			t.Fatal("recovery advertised without an authorized sign-in")
		}
		fresh := trayWindow{clock: c}
		serve(func(name *uint16, owner string) { fresh.restoreHistory(ctx, other, name, owner) })
		if fresh.historyLoaded || fresh.history != (trayHistory{}) || len(q) != 0 {
			t.Fatal("wrong scope or refused identity recovered a history")
		}
		authErr = nil
		client = original
	}
	client.logon = "second"
	otherSignIn := trayWindow{clock: c}
	serve(func(name *uint16, owner string) { otherSignIn.restoreHistory(ctx, s, name, owner) })
	if !otherSignIn.historyLoaded || otherSignIn.history.query(s) != "" {
		t.Fatal("second sign-in inherited the first sign-in's receipts")
	}
	client = original
	client.admin = !client.admin
	fresh := trayWindow{clock: c}
	serve(func(name *uint16, owner string) { fresh.restoreHistory(ctx, s, name, owner) })
	if !fresh.historyLoaded || fresh.history.query(s) != "" {
		t.Fatal("changed administrator membership inherited another access context")
	}
	for range requesttrack.Limit + 2 {
		history.remember(client.historyOwner(), c.Now(), newTrayTag(), "rdp_listener", "adoption:"+strings.Repeat("a", 64), sendUnknown)
	}
	restarted := trayWindow{clock: c}
	serve(func(name *uint16, owner string) { restarted.restoreHistory(ctx, s, name, owner) })
	if got := requesttrack.Tags(restarted.history.query(s)); len(got) != requesttrack.Limit || slices.Contains(got, sent) || len(q) != 0 {
		t.Fatal("full recovery reply truncated or crossed users")
	}
	a := restarted.history.entries[0]
	if a.receipt != sendUnknown || a.draft != 0 || a.number != requesttrack.Limit+2 || a.purpose != "adoption" || a.destination != "rdp_listener" {
		t.Fatal("proposal receipt lost its identity")
	}
	form := statusWindow{history: restarted.history, choice: a.destination, outcome: a.receipt}
	form.history.selected = 1
	if content := form.directContent(); content.title != "Decision unknown" || content.rows[2] != [2]string{"Proposal", "Adoption"} {
		t.Fatal("restored proposal implied a decision or fabricated a reference")
	}
}

func TestTrayHistoryRetryAfterLocalSend(t *testing.T) {
	c := clock.NewFake(time.Unix(100, 0))
	s := Status{Hostname: "win.lab", Server: "server", RequestTracking: true, RequestHistory: true, DirectRequests: true, Condition: "connected", LastContact: c.Now()}
	w := trayWindow{clock: c, status: s}
	client := requestClient{user: "account", logon: "first", session: 1, admin: true}
	h := serviceHistory{clock: c, scope: historyScope(s)}
	old := newTrayTag()
	h.remember(client.historyOwner(), c.Now(), old, "", "", sendAccepted)
	q := make(traySubmissions, 1)
	var authErr error
	allow := func(windows.Handle) (requestClient, error) { return client, authErr }
	serve := func(action func(context.Context, *uint16, string)) {
		t.Helper()
		ctx, cancel := clock.WithTimeout(t.Context(), 3*time.Second)
		defer cancel()
		name, pipe, owner := testSubmitPipe(t)
		done := make(chan error, 1)
		go func() {
			err := connectStatus(ctx, pipe)
			if err == nil {
				err = q.serveOne(ctx, pipe, allow, nil, &h)
			}
			windows.CloseHandle(pipe)
			done <- err
		}()
		action(ctx, name, owner)
		if err := <-done; err != nil {
			t.Fatal("expected a local pipe exchange", err)
		}
	}
	read := func(ctx context.Context, name *uint16, owner string) { w.restoreHistory(ctx, s, name, owner) }
	authErr = errRequestClient
	serve(read)
	if w.historyLoaded || w.history.query(s) != "" {
		t.Fatal("failed initial read should remain retryable")
	}
	authErr = nil
	c.Advance(time.Second)
	tag := newTrayTag()
	draft := newInventoryDraft("iis", false)
	serve(func(ctx context.Context, name *uint16, owner string) {
		result := make(chan sendResult, 1)
		go func() { result <- sendTrayRequest(ctx, name, owner, "iis", tag, "renewal:"+strings.Repeat("a", 64)) }()
		select {
		case sub := <-q:
			if sub.tag != tag {
				t.Fatal("unexpected submission")
			}
			sub.answer <- sendAccepted
		case <-ctx.Done():
			t.Fatal("missing local submission")
		}
		if <-result != sendAccepted {
			t.Fatal("local submission failed")
		}
	})
	w.history.add(s.Hostname, s.Server, trayAttempt{tag: tag, at: c.Now(), receipt: sendAccepted, destination: "iis", draft: draft})
	w.outcome, w.submittedDestination = sendAccepted, "iis"
	serve(read)
	if !w.historyLoaded || w.history.query(s) != tag+","+old || w.history.selected != 1 || w.history.entries[0].draft != draft ||
		w.history.entries[0].number != 2 || w.history.entries[1].number != 1 || w.outcome != sendAccepted || len(q) != 0 {
		t.Fatal("retry must restore the older receipt once without replacing the local selection or resending")
	}
	w.history.entries[0].decision = "pending"
	offline := s
	offline.Condition = "status_unavailable"
	w.refreshHistory(t.Context(), offline, nil, "")
	if w.history.query(s) != tag+","+old || w.history.selected != 1 || !w.historyLoaded || w.history.entries[0].decision != "" {
		t.Fatal("temporary outage lost receipts or kept stale progress")
	}
	// A new scope must reload even if the previous one had an empty list.
	s.Hostname = "other.lab"
	h = serviceHistory{clock: c, scope: historyScope(s)}
	serve(func(ctx context.Context, name *uint16, owner string) { w.refreshHistory(ctx, s, name, owner) })
	if !w.historyLoaded || w.history.entries[0].tag != "" || w.history.selected != 0 || w.outcome != sendReady || w.submittedDestination != "" {
		t.Fatal("new host inherited the earlier selection")
	}
	s.Server = "other"
	h.scope = historyScope(s)
	next := newTrayTag()
	h.remember(client.historyOwner(), c.Now(), next, "", "", sendUnknown)
	serve(func(ctx context.Context, name *uint16, owner string) { w.refreshHistory(ctx, s, name, owner) })
	if !w.historyLoaded || w.history.query(s) != next || len(q) != 0 {
		t.Fatal("empty list prevented loading the new server's receipts")
	}
}

func TestTrayHistoryLogonGroups(t *testing.T) {
	sid, err := windows.StringToSid("S-1-5-5-1234-5678")
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		name  string
		flags uint32
		want  bool
	}{
		{"enabled", windows.SE_GROUP_LOGON_ID | windows.SE_GROUP_ENABLED, true},
		{"disabled", windows.SE_GROUP_LOGON_ID, false},
		{"deny only", windows.SE_GROUP_LOGON_ID | windows.SE_GROUP_ENABLED | windows.SE_GROUP_USE_FOR_DENY_ONLY, false},
		{"ordinary group", windows.SE_GROUP_ENABLED, false},
		{"partial flag", windows.SE_GROUP_ENABLED | 1<<31, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			client := requestClient{user: "account", session: 1}
			client.inspectGroups([]windows.SIDAndAttributes{{Sid: sid, Attributes: test.flags}})
			if client.historyOwner().valid() != test.want || (test.want && client.logon != sid.String()) {
				t.Fatal("incorrect logon group classification")
			}
		})
	}
}

func TestTrayHistoryMergeBound(t *testing.T) {
	s := Status{Hostname: "win.lab", Server: "server", RequestTracking: true}
	local := trayHistory{host: s.Hostname, server: s.Server}
	remote := local
	for range requesttrack.Limit {
		remote.add(s.Hostname, s.Server, trayAttempt{tag: newTrayTag()})
	}
	local.add(s.Hostname, s.Server, trayAttempt{tag: remote.entries[0].tag, decision: "pending"})
	local.add(s.Hostname, s.Server, trayAttempt{tag: newTrayTag(), receipt: sendUnknown})
	local.selected = 2
	before := local.entries
	local.mergeOlder(remote)
	if len(requesttrack.Tags(local.query(s))) != requesttrack.Limit || local.selected != 2 || local.entries[0].tag != before[0].tag ||
		local.entries[1].tag != before[1].tag || local.entries[1].decision != "pending" || local.entries[2].tag != remote.entries[1].tag {
		t.Fatal("merge lost local metadata, duplicated tags or exceeded limit")
	}
}

func TestTrayHistorySignInIsolation(t *testing.T) {
	s := Status{Hostname: "win.lab", Server: "server", RequestTracking: true}
	owner := historyOwner{user: "account", logon: "first", session: 1, admin: true}
	var h serviceHistory
	now := time.Unix(100, 0)
	for _, result := range []sendResult{sendBusy, sendUnavailable, sendRefused, sendIdentity, sendConflict, sendLimited, sendUnsupported} {
		h.remember(owner, now, newTrayTag(), "", "", result)
	}
	h.remember(owner, now, "", "", "", sendAccepted)
	h.remember(historyOwner{}, now, newTrayTag(), "", "", sendAccepted)
	if len(h.recent) != 0 {
		t.Fatal("untracked, refused or anonymous send archived")
	}
	a, b := newTrayTag(), newTrayTag()
	selection := strings.Repeat("b", 64)
	h.remember(owner, now, a, "iis", "renewal:"+selection, sendUnknown)
	h.remember(owner, now, b, "", "", sendAccepted)
	raw := h.read(owner)
	if bytes.Contains(raw, []byte(selection)) || bytes.Contains(raw, []byte(owner.user)) || bytes.Contains(raw, []byte(owner.logon)) {
		t.Fatal("history exposed identity or selection")
	}
	got, ok := decodeHistory(raw, s)
	if !ok || got.query(s) != b+","+a || got.entries[1].purpose != "renewal" {
		t.Fatal("wrong order or purpose")
	}
	for _, change := range []func(*historyOwner){
		func(o *historyOwner) { o.user = "other" },
		func(o *historyOwner) { o.logon = "second" },
		func(o *historyOwner) { o.session++ },
		func(o *historyOwner) { o.admin = false },
	} {
		other := owner
		change(&other)
		if string(h.read(other)) != "[]" {
			t.Fatal("history crossed sign-ins")
		}
	}
	for i := range historySignIns {
		other := owner
		other.session = uint32(i + 2)
		h.remember(other, now, newTrayTag(), "", "", sendAccepted)
	}
	if len(h.recent) != historySignIns || string(h.read(owner)) != "[]" {
		t.Fatal("oldest inactive sign-in retained")
	}
}

func TestTrayHistoryRejectsMalformedReply(t *testing.T) {
	s := Status{Hostname: "win.lab", Server: "server", RequestTracking: true}
	good := historyReceipt{Tag: newTrayTag(), At: 100, Number: 2, Result: sendAccepted}
	for _, change := range []func(*historyReceipt){
		func(r *historyReceipt) { r.Tag = good.Tag },
		func(r *historyReceipt) { r.Tag = "bad" },
		func(r *historyReceipt) { r.Result = sendBusy },
		func(r *historyReceipt) { r.Number = good.Number },
		func(r *historyReceipt) { r.Purpose = "renewal" },
		func(r *historyReceipt) { r.Destination = "unknown" },
		func(r *historyReceipt) { r.At = 0 },
	} {
		bad := historyReceipt{Tag: newTrayTag(), At: 90, Number: 1, Result: sendAccepted}
		change(&bad)
		body, err := json.Marshal([]historyReceipt{good, bad})
		if err != nil {
			t.Fatal(err)
		}
		if got, ok := decodeHistory(body, s); ok || got != (trayHistory{}) {
			t.Fatal("retained a partial reply")
		}
	}
	for _, body := range []string{"", "null", "[", `[{"extra":true}]`, strings.Repeat(" ", statusLimit+1)} {
		if _, ok := decodeHistory([]byte(body), s); ok {
			t.Fatal("accepted malformed history")
		}
	}
}

func trayText(h uintptr) string {
	var b [512]uint16
	user32.NewProc("GetWindowTextW").Call(h, uintptr(unsafe.Pointer(&b[0])), uintptr(len(b)))
	return windows.UTF16ToString(b[:])
}

func trayUsable(h uintptr) bool {
	ok, _, _ := user32.NewProc("IsWindowEnabled").Call(h)
	return ok != 0
}

func trayClick(h uintptr) { traySend.Call(h, 0xf5, 0, 0) } // BM_CLICK

// testInstalledTray returns a tray that was started from a file at the
// installed path of a disposable program directory.
func testInstalledTray(t *testing.T) trayReload {
	t.Helper()
	p := agentPaths{program: t.TempDir()}
	if err := os.Mkdir(p.trayDir(), 0700); err != nil {
		t.Fatal(err)
	}
	if err := writeUpdateFile(p.trayExecutable(), []byte("first")); err != nil {
		t.Fatal(err)
	}
	r := trayReload{paths: p, running: trayImageInfo(p.trayExecutable())}
	if r.running == nil {
		t.Fatal("no baseline")
	}
	return r
}

func replaceTestTray(t *testing.T, r trayReload) {
	t.Helper()
	if err := os.Rename(r.paths.trayExecutable(), filepath.Join(r.paths.trayDir(), "previous.exe")); err != nil {
		t.Fatal(err)
	}
	if err := writeUpdateFile(r.paths.trayExecutable(), []byte("second")); err != nil {
		t.Fatal(err)
	}
}

func TestTrayImageStates(t *testing.T) {
	r := testInstalledTray(t)
	if got := r.image(); got != trayImageInstalled {
		t.Fatalf("installed tray = %d", got)
	}
	if got := (&trayReload{}).image(); got != trayImageForeign {
		t.Fatalf("tray from another path = %d", got)
	}
	if got := (&trayReload{paths: r.paths}).image(); got != trayImageUnknown {
		t.Fatalf("no baseline = %d", got)
	}
	replaceTestTray(t, r)
	if got := r.image(); got != trayImageReplaced {
		t.Fatalf("tray after an update = %d", got)
	}
	if err := os.Remove(r.paths.trayExecutable()); err != nil {
		t.Fatal(err)
	}
	if got := r.image(); got != trayImageUnknown {
		t.Fatalf("missing image = %d", got)
	}
}

// Each cause has its own text in the window, and only the installed image
// with the fixed command ever reaches the elevated start.
func TestInspectionNamesTheCause(t *testing.T) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	now := time.Unix(100, 0)
	starts := 0
	var refuse error
	var process windows.Handle
	w := &trayWindow{clock: clock.NewFake(now), status: Status{Hostname: "win.lab.example", Condition: "connected", Mode: "deliver", LastContact: now, ConsoleURL: "https://console.lab.example", DirectRequests: true}}
	w.reload = testInstalledTray(t)
	w.elevate = func(_ windows.Handle, exe, args, directory string) (windows.Handle, error) {
		starts++
		id, fixed := strings.CutPrefix(args, "diagnostics-window ")
		if exe != w.reload.paths.trayExecutable() || directory != w.reload.paths.trayDir() || !fixed || !requesttrack.Valid(id) {
			t.Errorf("elevated start of %q with %q in %q", exe, args, directory)
		}
		return process, refuse
	}
	w.submit = func(string, string, string) sendResult {
		t.Error("an inspection outcome sent a request")
		return sendRefused
	}
	openTestTray(t, w)
	if w.buildStatus() == 0 {
		t.Fatal("could not create status window")
	}
	p := &w.panel
	seen := map[string]string{}
	check := func(cause, title string, retry bool, facts ...string) {
		t.Helper()
		if got := trayText(p.heading); got != title {
			t.Fatalf("%s: title %q, want %q", cause, got, title)
		}
		text := trayText(p.summary)
		for _, fact := range facts {
			if !strings.Contains(text, fact) {
				t.Errorf("%s: %q does not say %q", cause, text, fact)
			}
		}
		if other := seen[text]; other != "" {
			t.Errorf("%s reads the same as %s", cause, other)
		}
		seen[text] = cause
		if !trayUsable(p.back) || trayUsable(p.open) || trayUsable(p.request) || trayUsable(p.diagnostics) != retry {
			t.Errorf("%s: unexpected actions", cause)
		}
		if p.outcome != sendReady || len(w.history.entries[0].tag) != 0 || p.review.draft != 0 {
			t.Errorf("%s: an inspection that did not open left something to send", cause)
		}
		if retry && trayText(p.diagnostics) != statusRetry {
			t.Errorf("%s: retry is called %q", cause, trayText(p.diagnostics))
		}
		// A refresh from the service keeps the result on screen.
		w.status.LastContact = w.status.LastContact.Add(time.Second)
		w.updateStatus()
		if trayText(p.heading) != title {
			t.Errorf("%s: a refresh removed the result", cause)
		}
	}
	installed := w.reload

	w.reload = trayReload{}
	trayClick(p.diagnostics)
	check("another copy", "This isn’t the installed tray", false, nothingInspected, "next Windows sign-in")
	trayClick(p.back)
	if trayText(p.heading) != "Connected" || trayText(p.diagnostics) != statusDiagnostics {
		t.Fatal("Back did not return to the status")
	}

	w.reload = trayReload{paths: installed.paths}
	trayClick(p.diagnostics)
	check("unreadable image", "The installed tray can’t be checked", true, nothingInspected, "updating", "next Windows sign-in")
	if starts != 0 {
		t.Fatal("an unchecked image was started with administrator access")
	}

	w.reload = installed
	refuse = windows.ERROR_CANCELLED
	trayClick(p.diagnostics)
	check("declined prompt", "Administrator access wasn’t allowed", true, nothingInspected, "Try again", "declined")

	refuse = windows.ERROR_ACCESS_DENIED
	trayClick(p.diagnostics)
	check("Windows error", "Windows didn’t start the inspection", true, nothingInspected, "Windows error 5")
	if strings.Contains(trayText(p.summary), "policy") {
		t.Error("only Windows can say that a policy blocked the start")
	}

	refuse = windows.ERROR_ACCESS_DISABLED_BY_POLICY
	trayClick(p.diagnostics)
	check("policy", "Windows didn’t start the inspection", false, nothingInspected, "policy blocked it", "Windows error 1260")
	if strings.Contains(trayText(p.summary), "declined") {
		t.Error("a policy failure must not claim that the person declined")
	}

	refuse = errors.New("no process")
	trayClick(p.back)
	trayClick(p.diagnostics)
	check("no reason", "Windows didn’t start the inspection", true, nothingInspected, "no reason")
	if starts != 4 || w.inspection != nil {
		t.Fatalf("%d elevated starts, inspection %v", starts, w.inspection)
	}

	// A real start clears the earlier result. This process exits at once.
	cmd := exec.Command(os.Args[0], "-test.run=^$")
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	h, err := windows.OpenProcess(windows.SYNCHRONIZE|windows.PROCESS_QUERY_LIMITED_INFORMATION, false, uint32(cmd.Process.Pid))
	if err != nil {
		t.Fatal(err)
	}
	process, refuse = h, nil
	trayClick(p.diagnostics)
	if trayText(p.heading) != "Connected" || w.inspection == nil {
		t.Fatal("a started inspection left the old failure on screen")
	}
	trayClick(p.diagnostics)
	check("already open", "An inspection is already open", false, "Close")
	if starts != 5 {
		t.Fatal("a second elevated window was started")
	}
	if review := <-w.inspection; review.draft != 0 {
		t.Fatal("a closed window returned a selection")
	}
	_ = cmd.Wait()
	w.inspection = nil
	trayClick(p.back)

	replaceTestTray(t, installed)
	trayClick(p.diagnostics)
	check("replaced image", "The agent was updated", false, nothingInspected, "starts again as the installed version")
	if starts != 5 || !w.reloadAsked {
		t.Fatal("the previous tray version must hand over, never start the new image elevated")
	}
	trayClick(p.nav[statusSystem])
	trayClick(p.nav[statusOverview])
	if p.notice.title != "" || trayText(p.heading) != "Connected" {
		t.Fatal("changing the page kept the result")
	}
}

// A click replaces the old tray even after its automatic attempts ran out,
// and a failed switch is reported in the window.
func TestTraySwitchOnRequest(t *testing.T) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	now := time.Unix(100, 0)
	c := clock.NewFake(now)
	w := &trayWindow{clock: steppingAgentClock{c}, trayVersion: "old", status: Status{Hostname: "win.lab.example", Condition: "connected", LastContact: now}}
	w.reload = testInstalledTray(t)
	openTestTray(t, w)
	if w.buildStatus() == 0 {
		t.Fatal("could not create status window")
	}
	i := &trayInstance{name: fmt.Sprintf(`Local\VERNIMPTraySwitch-%d`, os.Getpid())}
	if err := i.claim(); err != nil {
		t.Fatal(err)
	}
	defer i.release()
	starts := 0
	blocked := func() error { starts++; return os.ErrPermission }
	if w.switchTray(t.Context(), i, "old", blocked) || starts != 0 {
		t.Fatal("an unchanged tray restarted")
	}
	w.reloadAsked = true
	if w.switchTray(t.Context(), i, "old", blocked) || starts != 0 || !w.switchFailed {
		t.Fatal("a request without a replaced file must not start anything")
	}
	w.switchFailed = false
	replaceTestTray(t, w.reload)
	w.reload.retries, w.reload.tried = 4, trayImageInfo(w.reload.paths.trayExecutable())
	if w.switchTray(t.Context(), i, "new", blocked) || starts != 0 || w.switchFailed {
		t.Fatal("automatic attempts are not bounded")
	}
	w.reloadAsked = true
	if w.switchTray(t.Context(), i, "", blocked) || starts != 1 || !w.switchFailed || w.reloadAsked || i.handle == 0 {
		t.Fatal("a requested switch was not tried once, or lost the working tray")
	}
	w.windowProc(uintptr(w.hwnd), trayNoticeReady, 0, 0)
	if trayText(w.panel.heading) != "The updated tray didn’t start" || w.switchFailed || !trayUsable(w.panel.diagnostics) {
		t.Fatalf("the failed switch was not reported: %q", trayText(w.panel.heading))
	}
	w.reloadAsked = true
	if !w.switchTray(t.Context(), i, "", func() error {
		starts++
		h, err := windows.CreateMutex(nil, false, windows.StringToUTF16Ptr(i.name))
		if err == nil {
			t.Cleanup(func() { windows.CloseHandle(h) })
		}
		return err
	}) || starts != 2 || w.switchFailed {
		t.Fatal("the installed tray did not take over")
	}
}

// chooseTray selects a destination the way a person does in the list.
func chooseTray(t *testing.T, p *statusWindow, key string) {
	t.Helper()
	i := slices.Index(p.choices, key)
	if i < 0 {
		t.Fatalf("destination %q is not in the list %q", key, p.choices)
	}
	traySend.Call(p.picker, 0x14e, uintptr(i), 0)
	traySend.Call(p.hwnd, 0x111, 1<<16|trayDestination, p.picker)
}

// The list starts without a choice, puts what the last inspection found
// first and the administrator last. The offer's wire order is unchanged.
func TestDestinationChoiceOrder(t *testing.T) {
	for offer, want := range map[string]string{
		"":                            ",auto",
		"auto,iis":                    ",iis,auto",
		"auto,windows_store":          ",windows_store,auto",
		"auto,windows_store,iis,rdgw": ",iis,rdgw,windows_store,auto",
		allTrayDestinations:           ",windows_ldaps,iis,rdp_listener,rdgw,winrm_https,sstp,rds_role,windows_store,auto",
	} {
		if got := strings.Join(destinationChoices(offer), ","); got != want {
			t.Errorf("%q lists %q, want %q", offer, got, want)
		}
	}
	for _, d := range trayDestinations {
		label := destinationChoiceLabel(d.key)
		found := d.key != "auto" && d.key != "windows_store"
		if !strings.HasPrefix(label, d.label) || strings.Contains(label, "found here") != found {
			t.Errorf("%s is shown as %q", d.key, label)
		}
	}
	if destinationOffer("auto,windows_store,iis") == "" || destinationOffer("windows_store,iis,auto") != "" {
		t.Error("the order on the wire changed")
	}
}

// The tray names the reason for a short list. It claims a cause only if the
// service reported it, and an older service gets a text with both.
func TestDestinationGapIsExplained(t *testing.T) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	w := &trayWindow{}
	openTestTray(t, w)
	for name, tc := range map[string]struct {
		offer, reason string
		age           time.Duration
		gap           offerGap
		want          []string
	}{
		"services offered":    {screenOffer, "", 0, gapNone, []string{"Choose what the certificate is for"}},
		"only the store":      {"auto,windows_store", "", 0, gapServices, []string{"list no service here", "Inspect now"}},
		"suggestions off":     {"", offerOff, 0, gapOff, []string{"suggestions are off", "turn them on"}},
		"not administrator":   {"", offerAccount, 0, gapAccount, []string{"local Windows administrator", "Sign in"}},
		"old check-in":        {screenOffer, "", 2 * time.Minute, gapStale, []string{"too old", "next one"}},
		"old check-in wins":   {"", offerOff, 2 * time.Minute, gapStale, []string{"too old"}},
		"clock set back":      {screenOffer, "", -time.Minute, gapStale, []string{"too old"}},
		"older service":       {"", "", 0, gapUnexplained, []string{"may be off", "nothing was inspected yet"}},
		"unknown new reason":  {"", "later", 0, gapUnexplained, []string{"may be off", "nothing was inspected yet"}},
		"offer beside reason": {screenOffer, offerOff, 0, gapNone, []string{"Choose what the certificate is for"}},
	} {
		for _, latest := range []string{"none", "declined"} {
			p := openTrayScreen(t, w, trayScreen{setup: func(w *trayWindow) {
				w.panel.page, w.status.RequestDestinations, w.status.RequestOffer = statusRequests, tc.offer, tc.reason
				w.status.RequestStatus, w.status.LastContact = latest, w.clock.Now().Add(-tc.age)
			}}, 96, trayRect{right: 1920, bottom: 1040})
			if p.gap != tc.gap || trayUsable(p.send) {
				t.Fatalf("%s: gap %d, want %d", name, p.gap, tc.gap)
			}
			if row, _ := p.gapText(); latest == "declined" && tc.gap != gapStale {
				// The earlier decision leads, and the reason stays visible.
				if !strings.Contains(windowText(p.summary), "declined") || windowText(p.labels[2]) != row[0] || windowText(p.values[2]) != row[1] {
					t.Errorf("%s: %q with %q %q", name, windowText(p.summary), windowText(p.labels[2]), windowText(p.values[2]))
				}
				continue
			}
			for _, want := range tc.want {
				if !strings.Contains(windowText(p.summary), want) {
					t.Errorf("%s: %q lacks %q", name, windowText(p.summary), want)
				}
			}
			chooseTray(t, p, "auto") // Always possible, whatever the reason.
			if !trayUsable(p.send) || windowText(p.hint) != "" {
				t.Errorf("%s: an administrator's choice can't be sent, hint %q", name, windowText(p.hint))
			}
		}
	}
}

// A choice counts once the list gives it back: by click, Enter or arrow key.
// Pointing at an entry chooses nothing, and the field must not claim it.
func TestAdministratorChoiceEnablesSendOnceCommitted(t *testing.T) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	w := &trayWindow{}
	openTestTray(t, w)
	const at = 40<<16 | 20 // inside the second entry of the list
	type step struct {
		list         bool // sent to the open list, else to the field
		msg, w, l    uintptr
		field        string
		choice, sent bool
	}
	const open, chosen = "Choose a destination…", "An administrator chooses"
	point := step{true, 0x200, 0, at, open, false, false} // WM_MOUSEMOVE
	for name, steps := range map[string][]step{
		"click":                {point, {true, 0x201, 1, at, open, false, false}, {true, 0x202, 0, at, chosen, true, true}},
		"Enter":                {point, {false, 0x100, 13, 0, chosen, true, true}},
		"arrow key and Enter":  {{false, 0x100, 0x28, 0, chosen, true, true}, {false, 0x100, 13, 0, chosen, true, true}},
		"arrow key and Escape": {{false, 0x100, 0x28, 0, chosen, true, true}, {false, 0x100, 27, 0, chosen, true, true}},
		"pointed, then Escape": {point, {false, 0x100, 27, 0, open, false, false}},
		"pointed, then closed": {point, {false, 0x14f, 0, 0, open, false, false}},
	} {
		p := openTrayScreen(t, w, trayScreen{setup: func(w *trayWindow) {
			w.panel.page, w.status.RequestOffer = statusRequests, offerOff
		}}, 96, trayRect{right: 1920, bottom: 1040})
		trayFocus.Call(p.picker)
		var info struct {
			size             uint32
			field, button    trayRect
			state            uint32
			combo, text, box uintptr
		}
		info.size = uint32(unsafe.Sizeof(info))
		if ok, _, err := user32.NewProc("GetComboBoxInfo").Call(p.picker, uintptr(unsafe.Pointer(&info))); ok == 0 {
			t.Fatal(err)
		}
		traySend.Call(p.picker, 0x14f, 1, 0) // CB_SHOWDROPDOWN
		for i, s := range steps {
			h := p.picker
			if s.list {
				h = info.box
			}
			traySend.Call(h, s.msg, s.w, s.l)
			if got := p.chosenText(p.picker); got != s.field || (p.choice == "auto") != s.choice || trayUsable(p.send) != s.sent || (windowText(p.hint) == "") != s.sent {
				t.Errorf("%s, step %d: field %q, choice %q, send %t, hint %q", name, i, got, p.choice, trayUsable(p.send), windowText(p.hint))
			}
		}
	}
}

// What the person chooses maps to the same values on the local pipe as
// before: an administrator's choice has no destination, a service its key.
func TestDestinationWireValues(t *testing.T) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	now := time.Unix(100, 0)
	sent := make(chan string, 1)
	w := &trayWindow{clock: clock.NewFake(now), status: Status{Hostname: "win.lab.example", Condition: "connected", LastContact: now, DirectRequests: true, RequestDestinations: allTrayDestinations}}
	w.submit = func(destination, _, _ string) sendResult { sent <- destination; return sendRefused }
	openTestTray(t, w)
	if w.buildStatus() == 0 {
		t.Fatal("could not create status window")
	}
	p := &w.panel
	trayClick(p.nav[statusRequests])
	if p.choice != "" || trayUsable(p.send) || trayText(p.picker) != "Choose a destination…" {
		t.Fatal("a destination was chosen in advance")
	}
	for _, d := range trayDestinations {
		chooseTray(t, p, d.key)
		trayClick(p.send)
		ctx, cancel := clock.WithTimeout(t.Context(), 2*time.Second)
		want := d.key
		if want == "auto" {
			want = ""
		}
		select {
		case got := <-sent:
			if got != want {
				t.Errorf("%s was sent as %q", d.key, got)
			}
		case <-ctx.Done():
			t.Fatalf("%s was not sent", d.key)
		}
		for w.updateStatus(); p.outcome != sendRefused; w.updateStatus() {
			if ctx.Err() != nil {
				t.Fatal("no outcome")
			}
			runtime.Gosched()
		}
		cancel()
		if got := p.directContent().rows[1][1]; got != d.label {
			t.Errorf("%s is reported as %q", d.key, got)
		}
		trayClick(p.back)
		if p.choice != "" || trayUsable(p.send) {
			t.Fatal("Back kept the last choice")
		}
	}
	// A refusal because the agent was busy sent nothing, so the choice stays,
	// also when it was the administrator.
	chooseTray(t, p, "auto")
	w.submit = func(string, string, string) sendResult { return sendBusy }
	trayClick(p.send)
	ctx, cancel := clock.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	for w.updateStatus(); p.outcome != sendBusy; w.updateStatus() {
		if ctx.Err() != nil {
			t.Fatal("no outcome")
		}
		runtime.Gosched()
	}
	trayClick(p.back)
	if p.choice != "auto" || !trayUsable(p.send) || trayText(p.picker) != "An administrator chooses" {
		t.Fatal("Back after a busy service lost the administrator choice")
	}
}

// Each result says what happened, whether anything reached VERNIMP and, only
// when the tray has seen it, why.
func TestRequestOutcomeTexts(t *testing.T) {
	at := time.Date(2026, 12, 15, 9, 2, 0, 0, time.UTC)
	own := func(decision string) trayHistory {
		var h trayHistory
		h.entries[1] = trayAttempt{tag: newTrayTag(), at: at, decision: decision, receipt: sendAccepted, number: 1}
		h.entries[0] = trayAttempt{tag: newTrayTag(), at: at.Add(time.Hour), decision: "declined", receipt: sendAccepted, number: 2}
		return h
	}
	form := func(outcome sendResult, latest, choice, offer string) statusWindow {
		return statusWindow{outcome: outcome, availability: sendReady, latest: latest, choice: choice, offer: offer}
	}
	waiting := form(sendConflict, "pending", "iis", "auto,iis")
	waiting.history = own("pending")
	offline := form(sendUnavailable, "", "auto", "")
	offline.availability = sendOffline
	browser := form(sendUnsupported, "", "auto", "")
	browser.canRequest = true
	for _, tc := range []struct {
		name  string
		form  statusWindow
		tone  trayTone
		title string
		facts []string
		since string
	}{
		{"conflict with a known request", waiting, toneWaiting, "A request is already waiting", []string{"administrator’s review", "Nothing new was sent"}, "15 Dec 2026, 09:02 UTC"},
		{"conflict with another request", form(sendConflict, "pending", "iis", "auto,iis"), toneWaiting, "A request is already waiting", []string{"administrator’s review", "Nothing new was sent"}, "Not known on this computer"},
		{"conflict for a withdrawn destination", form(sendConflict, "none", "iis", "auto,rdgw"), toneRefused, "This destination is no longer offered", []string{"No request was added", "Back"}, ""},
		{"conflict without a cause", form(sendConflict, "none", "iis", "auto,iis"), toneRefused, "No request was added", []string{"may already be waiting", "may be paused"}, ""},
		{"conflict before the next check-in", form(sendConflict, "checking", "iis", ""), toneRefused, "No request was added", []string{"next check-in"}, ""},
		{"conflict for an administrator's choice", form(sendConflict, "declined", "auto", ""), toneRefused, "No request was added", []string{"may be paused"}, ""},
		{"sending", form(sendPending, "", "iis", ""), toneWaiting, "Sending the request", []string{"The result is kept"}, ""},
		{"accepted", form(sendAccepted, "", "iis", ""), toneWaiting, "Sent for review", []string{"Nothing is installed yet"}, ""},
		{"accepted with another status", form(sendAccepted, "declined", "iis", ""), toneWaiting, "Sent for review", []string{"may belong to another request"}, ""},
		{"busy", form(sendBusy, "", "iis", ""), toneRefused, "The agent is busy", []string{"Nothing was sent", "Back and Send request"}, ""},
		{"busy proposal", form(sendProposalBusy, "", "iis", ""), toneRefused, "The agent is busy", []string{"Nothing was sent", "inspect"}, ""},
		{"service without status", offline, toneOffline, "The agent service isn’t available", []string{"Nothing was sent", "VERNIMP Agent service"}, ""},
		{"service with status", form(sendUnavailable, "", "auto", ""), toneRefused, "The agent service couldn’t send", []string{"Nothing was sent", "is running"}, ""},
		{"identity", form(sendIdentity, "", "iis", ""), toneRefused, "VERNIMP didn’t accept this computer", []string{"No request was added", "enrollment"}, ""},
		{"refused", form(sendRefused, "", "iis", ""), toneRefused, "Requests aren’t allowed here", []string{"No request was added", "turned off"}, ""},
		{"unsupported", form(sendUnsupported, "", "auto", ""), toneRefused, "This server can’t take direct requests", []string{"No request was added", "server update"}, ""},
		{"unsupported with a browser", browser, toneRefused, "This server can’t take direct requests", []string{"Open in browser"}, ""},
		{"limited", form(sendLimited, "", "iis", ""), toneRefused, "Too many requests", []string{"No request was added", "Wait a few minutes"}, ""},
		{"unknown", form(sendUnknown, "", "iis", ""), toneUnknown, "The result is unknown", []string{"may have received"}, ""},
		{"unknown, not on file", form(sendUnknown, "none", "iis", ""), toneUnknown, "The result is unknown", []string{"No request was on file"}, ""},
		{"unknown, other status", form(sendUnknown, "pending", "iis", ""), toneUnknown, "The result is unknown", []string{"earlier request"}, ""},
		{"offline", form(sendOffline, "", "", ""), toneOffline, "Not connected to VERNIMP", []string{"Status page"}, ""},
		{"older service", form(sendOlder, "", "", ""), toneRefused, "The agent needs an update", []string{"update"}, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := tc.form.directContent()
			if c.title != tc.title || c.tone != tc.tone {
				t.Errorf("%q with tone %d, want %q with %d", c.title, c.tone, tc.title, tc.tone)
			}
			for _, fact := range tc.facts {
				if !strings.Contains(c.summary, fact) {
					t.Errorf("%q does not say %q", c.summary, fact)
				}
			}
			if since := c.rows[2]; since[1] != tc.since || (tc.since != "") != (since[0] == "Waiting since") {
				t.Errorf("waiting since: %q", since)
			}
		})
	}
	// An answer must never claim a waiting request that no check-in showed.
	for _, latest := range []string{"", "none", "approved", "declined", "checking"} {
		p := form(sendConflict, latest, "iis", "auto,iis")
		p.history = own("approved")
		if c := p.directContent(); strings.Contains(c.title, "already waiting") {
			t.Errorf("latest %q: %q", latest, c.title)
		}
	}
}

// trayScreen is one page or state of the tray window with synthetic data.
type trayScreen struct {
	name    string
	setup   func(*trayWindow)
	after   func(*statusWindow) // once the window shows the state
	compact bool
}

func trayScreenStatus(now time.Time) Status {
	return Status{
		Hostname: "win-app-01.lab.example", Server: "vernimp.lab.example:8444", ConsoleURL: "https://console.lab.example",
		Condition: "connected", Mode: "deliver", LastContact: now, Version: "0.1.35", UpdatePolicy: "automatic",
		DirectRequests: true, RequestTracking: true, RequestStatus: "none", RequestScope: strings.Repeat("c", 64),
	}
}

// openTestTray registers the window class for a hidden tray window. The
// cleanup runs after the caller's own unlock, and only the thread that made
// a window can close it.
func openTestTray(t *testing.T, w *trayWindow) {
	t.Helper()
	runtime.LockOSThread()
	t.Cleanup(runtime.UnlockOSThread)
	module, _, _ := getTrayModule.Call(0)
	name := windows.StringToUTF16Ptr("VERNIMPAgentTrayWindow")
	class := trayClass{proc: windows.NewCallback(w.windowProc), module: windows.Handle(module), className: name}
	class.size = uint32(unsafe.Sizeof(class))
	if ok, _, err := registerTrayClass.Call(uintptr(unsafe.Pointer(&class))); ok == 0 {
		t.Fatal(err)
	}
	t.Cleanup(func() { unregisterTrayClass.Call(uintptr(unsafe.Pointer(name)), module) })
	t.Cleanup(w.closeStatus)
}

// renderTray draws the hidden native window, with its controls, into memory.
func renderTray(t *testing.T, p *statusWindow) *image.RGBA {
	t.Helper()
	return renderWindow(t, p.hwnd, p.width, p.height)
}

// renderWindow draws the client area and every control in it.
func renderWindow(t *testing.T, hwnd uintptr, width, height int32) *image.RGBA {
	t.Helper()
	dc, _, _ := gdi32.NewProc("CreateCompatibleDC").Call(0)
	if dc == 0 {
		t.Fatal("no memory DC")
	}
	defer gdi32.NewProc("DeleteDC").Call(dc)
	header := trayBitmapHeader{width: width, height: -height, planes: 1, bitCount: 32}
	header.size = uint32(unsafe.Sizeof(header))
	var pixels unsafe.Pointer
	bitmap, _, _ := createTrayDIB.Call(0, uintptr(unsafe.Pointer(&header)), 0, uintptr(unsafe.Pointer(&pixels)), 0, 0)
	if bitmap == 0 || pixels == nil {
		t.Fatal("no status bitmap")
	}
	defer deleteTrayBitmap.Call(bitmap)
	old, _, _ := statusSelect.Call(dc, bitmap)
	defer statusSelect.Call(dc, old)
	traySend.Call(hwnd, 0x14, dc, 0)     // WM_ERASEBKGND
	traySend.Call(hwnd, 0x318, dc, 0x1c) // WM_PRINTCLIENT
	var origin trayPoint
	user32.NewProc("ClientToScreen").Call(hwnd, uintptr(unsafe.Pointer(&origin)))
	next := user32.NewProc("GetWindow")
	for h, _, _ := next.Call(hwnd, 5); h != 0; h, _, _ = next.Call(h, 2) { // GW_CHILD, GW_HWNDNEXT
		var r trayRect
		user32.NewProc("GetWindowRect").Call(h, uintptr(unsafe.Pointer(&r)))
		if trayVisible(h) {
			saved, _, _ := gdi32.NewProc("SaveDC").Call(dc)
			gdi32.NewProc("SetViewportOrgEx").Call(dc, uintptr(r.left-origin.x), uintptr(r.top-origin.y), 0)
			gdi32.NewProc("IntersectClipRect").Call(dc, 0, 0, uintptr(r.right-r.left), uintptr(r.bottom-r.top))
			traySend.Call(h, 0x317, dc, 0x1e) // WM_PRINT with children, client, frame and background
			gdi32.NewProc("RestoreDC").Call(dc, saved)
		}
	}
	gdi32.NewProc("GdiFlush").Call()
	out := image.NewRGBA(image.Rect(0, 0, int(width), int(height)))
	for i, c := range unsafe.Slice((*uint32)(pixels), int(width*height)) {
		out.SetRGBA(i%int(width), i/int(width), color.RGBA{uint8(c >> 16), uint8(c >> 8), uint8(c), 255})
	}
	return out
}

// saveTrayScreen keeps a picture for a person to look at. The test writes
// every one. `go test -artifacts -outputdir <dir>` keeps the directory.
func saveTrayScreen(t *testing.T, name string, img image.Image) {
	t.Helper()
	f, err := os.Create(filepath.Join(t.ArtifactDir(), name+".png"))
	if err != nil {
		t.Fatal(err)
	}
	if err := png.Encode(f, img); err != nil {
		t.Error(err)
	}
	if err := f.Close(); err != nil {
		t.Error(err)
	}
}

func traySent(result sendResult, latest, destination string) func(*trayWindow) {
	return func(w *trayWindow) {
		w.panel.page = statusRequests
		w.status.RequestStatus = latest
		w.outcome, w.submittedDestination = result, destination
	}
}

func trayTracked(decision string, receipt sendResult) func(*trayWindow) {
	return func(w *trayWindow) {
		w.panel.page = statusRequests
		at := w.clock.Now().Add(-40 * time.Minute)
		w.history.host, w.history.server = w.status.Hostname, w.status.Server
		w.history.entries[1] = trayAttempt{tag: newTrayTag(), destination: "rdgw", at: at.Add(-time.Hour), receipt: sendAccepted, decision: "verified", number: 1}
		w.history.entries[0] = trayAttempt{tag: newTrayTag(), destination: "iis", at: at, receipt: receipt, decision: decision, number: 2}
		w.history.selected = 1
		w.outcome, w.submittedDestination = receipt, "iis"
	}
}

const screenOffer = "auto,windows_store,iis,rdgw,winrm_https"

func trayScreens() []trayScreen {
	page := func(n int) func(*trayWindow) { return func(w *trayWindow) { w.panel.page = n } }
	form := func(offer string) func(*trayWindow) {
		return func(w *trayWindow) { w.panel.page, w.status.RequestDestinations = statusRequests, offer }
	}
	gap := func(offer, reason string) func(*trayWindow) {
		return func(w *trayWindow) { form(offer)(w); w.status.RequestOffer = reason }
	}
	screens := []trayScreen{
		{name: "status-connected", setup: page(statusOverview)},
		{name: "status-inspect-only", setup: func(w *trayWindow) { w.status.Mode = "inspect" }},
		{name: "status-attention", setup: func(w *trayWindow) { w.status.Condition = "operation_refused" }},
		{name: "status-offline", setup: func(w *trayWindow) { w.status.LastContact = w.clock.Now().Add(-2 * time.Hour) }},
		{name: "status-service-stopped", setup: func(w *trayWindow) { w.status = Status{Hostname: w.status.Hostname, Condition: "status_unavailable"} }},
		{name: "status-no-console", setup: func(w *trayWindow) { w.status.ConsoleURL = "" }},
		{name: "connection-connected", setup: page(statusConnection)},
		{name: "connection-offline", setup: func(w *trayWindow) {
			w.panel.page, w.status.LastContact = statusConnection, w.clock.Now().Add(-2*time.Hour)
		}},
		{name: "connection-no-console", setup: func(w *trayWindow) { w.panel.page, w.status.ConsoleURL = statusConnection, "" }},
		{name: "system", setup: page(statusSystem)},
		{name: "system-versions-differ", setup: func(w *trayWindow) { w.panel.page, w.trayVersion = statusSystem, "0.1.34" }},
		{name: "requests-form-no-offer", setup: form("")},
		{name: "requests-form-suggestions-off", setup: gap("", offerOff)},
		{name: "requests-form-not-administrator", setup: gap("", offerAccount)},
		{name: "requests-form-old-check-in", setup: func(w *trayWindow) {
			gap(screenOffer, "")(w)
			w.status.LastContact = w.clock.Now().Add(-3 * time.Minute)
		}},
		{name: "requests-form-no-service", setup: gap("auto,windows_store", "")},
		{name: "requests-form-declined-and-off", setup: func(w *trayWindow) { gap("", offerOff)(w); w.status.RequestStatus = "declined" }},
		{name: "requests-form-nothing-chosen", setup: form(screenOffer)},
		{name: "requests-form-pending", setup: func(w *trayWindow) { form(screenOffer)(w); w.status.RequestStatus = "pending" }},
		{name: "requests-form-history", setup: func(w *trayWindow) {
			trayTracked("pending", sendAccepted)(w)
			w.status.RequestDestinations = screenOffer
			w.history.selected, w.outcome, w.submittedDestination = 0, sendReady, ""
		}},
		{name: "requests-sending", setup: traySent(sendPending, "none", "iis")},
		{name: "requests-sent", setup: traySent(sendAccepted, "pending", "iis")},
		{name: "requests-conflict-waiting", setup: traySent(sendConflict, "pending", "")},
		{name: "requests-conflict-unexplained", setup: traySent(sendConflict, "none", "iis")},
		{name: "requests-busy", setup: traySent(sendBusy, "none", "iis")},
		{name: "requests-service-unavailable", setup: traySent(sendUnavailable, "none", "iis")},
		{name: "requests-identity", setup: traySent(sendIdentity, "none", "iis")},
		{name: "requests-refused", setup: traySent(sendRefused, "none", "iis")},
		{name: "requests-unsupported", setup: traySent(sendUnsupported, "", "")},
		{name: "requests-limited", setup: traySent(sendLimited, "none", "iis")},
		{name: "requests-unknown", setup: traySent(sendUnknown, "none", "iis")},
		{name: "requests-offline", setup: func(w *trayWindow) { w.panel.page, w.status.Condition = statusRequests, "disconnected" }},
		{name: "requests-older-service", setup: func(w *trayWindow) { w.panel.page, w.status.DirectRequests = statusRequests, false }},
		{name: "requests-withdrawn", setup: func(w *trayWindow) { form("auto,windows_store,iis")(w); w.panel.choice = "rdgw" }},
		{name: "requests-tracked-pending", setup: trayTracked("pending", sendAccepted)},
		{name: "requests-tracked-verified", setup: trayTracked("verified", sendAccepted)},
		{name: "requests-tracked-declined", setup: trayTracked("declined", sendAccepted)},
		{name: "requests-tracked-unknown", setup: trayTracked("", sendUnknown)},
		{name: "requests-proposal", setup: func(w *trayWindow) {
			form("auto,iis")(w)
			w.panel.review = draftReview{draft: 0x56212345, host: w.status.Hostname, server: w.status.Server, scope: w.status.RequestScope, selection: strings.Repeat("d", 64), opened: w.clock.Now()}
			w.panel.choice = "iis"
		}},
		{name: "requests-browser-code", setup: func(w *trayWindow) {
			w.panel.page, w.panel.browser = statusRequests, true
			w.code, w.codeExpires, w.codeRead = "ABCDEFGHJK", w.clock.Now().Add(requestCodeLifetime), w.clock.Now()
		}},
		{name: "requests-browser-no-code", setup: func(w *trayWindow) { w.panel.page, w.panel.browser = statusRequests, true }},
	}
	// Without a counterpart in the old design.
	notice := func(n trayNotice) func(*trayWindow) {
		return func(w *trayWindow) { w.panel.page, w.panel.notice = n.page, n }
	}
	keyboard := func(focus func(*statusWindow) uintptr) func(*statusWindow) {
		return func(p *statusWindow) {
			traySend.Call(p.hwnd, wmChangeUIState, 1<<16|2, 0) // UIS_CLEAR, UISF_HIDEFOCUS
			trayFocus.Call(focus(p))
		}
	}
	contrast := func(p *statusWindow) { p.contrast = true; p.selectPage(p.page) }
	chosen := func(w *trayWindow) { form(screenOffer)(w); w.panel.choice = "iis" }
	return append(screens, []trayScreen{
		{name: "requests-form-chosen", setup: chosen},
		{name: "notice-foreign-tray", setup: notice(noticeForeignTray)},
		{name: "notice-unreadable-tray", setup: notice(noticeUnreadableTray)},
		{name: "notice-agent-updated", setup: notice(noticeReplacedTray)},
		{name: "notice-updated-tray-stuck", setup: notice(noticeStuckTray)},
		{name: "notice-inspection-open", setup: notice(noticeOpenInspection)},
		{name: "notice-access-declined", setup: notice(noticeDeclined)},
		{name: "notice-windows-error", setup: notice(inspectionRefused(windows.ERROR_ACCESS_DENIED))},
		{name: "notice-policy-blocked", setup: notice(inspectionRefused(windows.ERROR_ACCESS_DISABLED_BY_POLICY))},
		{name: "notice-selection-lost", setup: notice(noticeLostDraft)},
		{name: "status-keyboard-sidebar", setup: page(statusOverview), after: keyboard(func(p *statusWindow) uintptr { return p.nav[statusOverview] })},
		{name: "status-keyboard-button", setup: page(statusOverview), after: keyboard(func(p *statusWindow) uintptr { return p.diagnostics })},
		{name: "requests-keyboard-list", setup: chosen, after: keyboard(func(p *statusWindow) uintptr { return p.picker })},
		{name: "status-pointer-over-button", setup: page(statusOverview), after: func(p *statusWindow) { p.hot = p.open }},
		{name: "status-high-contrast", setup: page(statusOverview), after: contrast},
		{name: "requests-high-contrast", setup: chosen, after: contrast},
		{name: "requests-declined-high-contrast", setup: trayTracked("declined", sendAccepted), after: contrast},
		{name: "status-compact", setup: page(statusOverview), compact: true},
		{name: "requests-compact", setup: form(screenOffer), compact: true},
		{name: "requests-waiting-compact", setup: traySent(sendConflict, "pending", ""), compact: true},
	}...)
}

// openTrayScreen shows one screen in a hidden window of its own.
func openTrayScreen(t *testing.T, w *trayWindow, screen trayScreen, dpi int32, area trayRect) *statusWindow {
	t.Helper()
	w.closeStatus()
	now := time.Date(2026, 12, 15, 9, 42, 0, 0, time.UTC)
	w.clock, w.trayVersion, w.status = clock.NewFake(now), "0.1.35", trayScreenStatus(now)
	w.history, w.outcome, w.submittedDestination = trayHistory{}, sendReady, ""
	w.testDPI = dpi
	if w.buildStatusForArea(area) == 0 {
		t.Fatal("could not create native status controls")
	}
	screen.setup(w)
	w.panel.drawn = false
	w.updateStatus()
	trayFocus.Call(w.panel.nav[w.panel.page])
	traySend.Call(w.panel.hwnd, wmChangeUIState, 1<<16|1, 0) // UIS_SET, UISF_HIDEFOCUS: opened with the mouse
	if screen.after != nil {
		screen.after(&w.panel)
	}
	return &w.panel
}

func TestTrayScreens(t *testing.T) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	w := &trayWindow{}
	openTestTray(t, w)
	for _, screen := range trayScreens() {
		for _, scale := range []int32{100, 150} {
			area := trayRect{right: 3840, bottom: 2080}
			if screen.compact {
				area = trayRect{right: compactWidth * scale / 100, bottom: compactHeight * scale / 100}
			}
			p := openTrayScreen(t, w, screen, 96*scale/100, area)
			saveTrayScreen(t, fmt.Sprintf("%s@%d", screen.name, scale), renderTray(t, p))
		}
	}
}

// trayBounds returns a control's place inside its window.
func trayBounds(p *statusWindow, h uintptr) trayRect {
	var outer, r trayRect
	get := user32.NewProc("GetWindowRect")
	get.Call(p.hwnd, uintptr(unsafe.Pointer(&outer)))
	get.Call(h, uintptr(unsafe.Pointer(&r)))
	return trayRect{r.left - outer.left, r.top - outer.top, r.right - outer.left, r.bottom - outer.top}
}

// The window is never on screen in a test, so read the control's own style.
func trayStyle(h uintptr, flag uintptr) bool {
	style, _, _ := user32.NewProc("GetWindowLongW").Call(h, ^uintptr(15)) // GWL_STYLE
	return style&flag != 0
}

// Every page and state has to fit at every scale, in both layouts.
func TestTrayLayout(t *testing.T) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	w := &trayWindow{}
	openTestTray(t, w)
	for _, screen := range trayScreens() {
		p := openTrayScreen(t, w, screen, 96, trayRect{right: 3840, bottom: 2080})
		for _, dpi := range []int32{96, 120, 144, 192} {
			for _, compact := range []bool{false, true} {
				if compact && dpi == 120 {
					continue // The same numbers as at 100 %, between two tested scales.
				}
				area := trayRect{right: 3840, bottom: 2080}
				if compact {
					area = trayRect{right: compactWidth * dpi / 96, bottom: compactHeight * dpi / 96}
				}
				// One window per screen. It refits as on a move between displays.
				p.dpi = dpi
				if !p.fit(area) {
					t.Fatal("no fonts")
				}
				w.updateStatus()
				if screen.after != nil {
					screen.after(p)
				}
				checkTrayLayout(t, fmt.Sprintf("%s at %d dpi, compact %t", screen.name, dpi, compact), p, compact)
			}
		}
	}
}

func checkTrayLayout(t *testing.T, name string, p *statusWindow, compact bool) {
	t.Helper()
	if p.compact != compact {
		t.Fatalf("%s: wrong layout", name)
	}
	if outer := trayBounds(p, p.hwnd); outer.right != p.px(p.metrics.width) || outer.bottom != p.px(p.metrics.height) {
		t.Fatalf("%s: window is %v", name, outer)
	}
	var shown []uintptr
	for h := range p.texts {
		if trayStyle(h, 0x10000000) {
			shown = append(shown, h)
		}
	}
	for i, h := range shown {
		r := trayBounds(p, h)
		if r.left < 0 || r.top < 0 || r.right > p.width || r.bottom > p.height || r.right <= r.left || r.bottom <= r.top {
			t.Errorf("%s: %q leaves the window: %v", name, windowText(h), r)
		}
		for _, other := range shown[i+1:] {
			if o := trayBounds(p, other); r.left < o.right && o.left < r.right && r.top < o.bottom && o.top < r.bottom {
				t.Errorf("%s: %q %v covers %q %v", name, windowText(h), r, windowText(other), o)
			}
		}
		text, font := windowText(h), p.texts[h]
		width, height := p.measure(text, font, 0)
		if h == p.summary {
			if _, height = p.measure(text, font, r.right-r.left); height > 3*p.px(21) {
				t.Errorf("%s: the explanation is too long: %q", name, text)
			}
			width = 0
		}
		room := r.right - r.left
		switch {
		case slices.Contains(p.nav[:], h):
			text, _, _ = strings.Cut(text, ",")
			width, _ = p.measure(text, font, 0)
			room -= p.px(46 + 4)
		case slices.Contains(p.actionButtons(), h):
			room -= p.px(2 * 8)
			if r.bottom-r.top != p.px(statusControl) {
				t.Errorf("%s: button %q has its own height", name, text)
			}
		case h == p.picker || h == p.historyPicker:
			room -= p.px(12 + 14 + 12 + 6)
		case h == p.close:
			width = 0
		}
		if width > room || height > r.bottom-r.top {
			t.Errorf("%s: %q needs %dx%d, has %dx%d", name, text, width, height, room, r.bottom-r.top)
		}
	}
	actions, primary := p.pageActions()
	for _, h := range p.actionButtons() {
		if trayStyle(h, 0x10000000) != slices.Contains(actions, h) {
			t.Errorf("%s: %q does not match the actions of the page", name, windowText(h))
		}
	}
	if primary != 0 && (!slices.Contains(actions, primary) || primary == p.back) {
		t.Errorf("%s: %q can’t be the main action", name, windowText(primary))
	}
	if windowText(p.heading) == "" || windowText(p.summary) == "" {
		t.Errorf("%s: a page needs an outcome and an explanation", name)
	}
}

// The sidebar is one stop for Tab. The arrow keys move inside it.
func TestTraySidebarKeys(t *testing.T) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	w := &trayWindow{}
	openTestTray(t, w)
	p := openTrayScreen(t, w, trayScreens()[0], 96, trayRect{right: 1920, bottom: 1040})
	const left, up, right, down, end, home = 0x25, 0x26, 0x27, 0x28, 0x23, 0x24
	for i, step := range []struct {
		key  uintptr
		page int
	}{{down, 1}, {right, 2}, {up, 1}, {left, 0}, {up, 0}, {end, 3}, {down, 3}, {home, 0}} {
		if !p.navigate(step.key) {
			t.Fatalf("step %d: the sidebar ignored the key", i)
		}
		focus, _, _ := trayFocused.Call()
		if p.page != step.page || focus != p.nav[step.page] || windowText(focus) != statusPages[step.page]+", selected" {
			t.Fatalf("step %d: page %d, focus on %q", i, p.page, windowText(focus))
		}
		for n, h := range p.nav {
			if trayStyle(h, 0x10000) != (n == step.page) { // WS_TABSTOP
				t.Fatalf("step %d: Tab must stop at the open page only", i)
			}
		}
	}
	if p.navigate(0x41) || p.navigate(0x0d) {
		t.Fatal("the sidebar took a key that isn’t its own")
	}
	trayFocus.Call(p.diagnostics)
	if p.navigate(down) || p.page != statusOverview {
		t.Fatal("an arrow key on a button changed the page")
	}
}

// Opened or used with the mouse, the window shows one selection and no second
// frame. The first navigation key brings the focus ring.
func TestTrayFocusRingFollowsTheKeyboard(t *testing.T) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	w := &trayWindow{}
	openTestTray(t, w)
	p := openTrayScreen(t, w, trayScreens()[0], 96, trayRect{right: 1920, bottom: 1040})
	ring := func(h uintptr) bool {
		t.Helper()
		r := trayBounds(p, h)
		c := renderTray(t, p).RGBAAt(int(r.left+r.right)/2, int(r.top))
		return uint32(c.R)<<16|uint32(c.G)<<8|uint32(c.B) == statusColors(p.contrast).ink
	}
	if ring(p.nav[statusOverview]) {
		t.Fatal("the selected page shows a focus ring at rest")
	}
	p.navigate(0x28)
	if !ring(p.nav[statusConnection]) || ring(p.nav[statusOverview]) {
		t.Fatal("the keyboard focus isn’t visible on the page that has it")
	}
	for _, h := range []uintptr{p.open, p.close} {
		trayFocus.Call(h)
		if !ring(h) || ring(p.nav[statusConnection]) {
			t.Fatalf("the keyboard focus isn’t visible on %q", windowText(h))
		}
	}
	w.status.RequestDestinations = screenOffer
	p.selectPage(statusRequests)
	w.updateStatus()
	trayFocus.Call(p.picker)
	if !ring(p.picker) {
		t.Fatal("the keyboard focus isn’t visible on the list")
	}
}

// Windows gives an open list's field the full height it is placed with.
func TestTrayListKeepsItsFieldWhileOpen(t *testing.T) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	w := &trayWindow{}
	openTestTray(t, w)
	history := trayTracked("pending", sendAccepted)
	for _, setup := range []func(*trayWindow){
		func(w *trayWindow) { w.panel.page, w.status.RequestDestinations = statusRequests, screenOffer },
		func(w *trayWindow) {
			history(w)
			w.status.RequestDestinations = screenOffer
			w.history.selected, w.outcome, w.submittedDestination = 0, sendReady, ""
		},
	} {
		p := openTrayScreen(t, w, trayScreen{setup: setup}, 96, trayRect{right: 1920, bottom: 1040})
		picker := p.picker
		if trayStyle(p.historyPicker, 0x10000000) {
			picker = p.historyPicker
		}
		for _, open := range []uintptr{1, 0} {
			traySend.Call(picker, 0x14f, open, 0)     // CB_SHOWDROPDOWN
			traySend.Call(picker, 0x100, 0x28, 0)     // WM_KEYDOWN, VK_DOWN
			traySend.Call(picker, 0x101, 0x28, 1<<30) // WM_KEYUP
			if r := trayBounds(p, picker); r.bottom-r.top > p.px(statusPicker)+2 {
				t.Fatalf("open %d: the field is %d px high", open, r.bottom-r.top)
			}
		}
		checkTrayLayout(t, "after a choice from the keyboard", p, false)
	}
}

func TestTrayFollowsTheDisplayScale(t *testing.T) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	w := &trayWindow{}
	openTestTray(t, w)
	p := openTrayScreen(t, w, trayScreens()[0], 96, trayRect{right: 3840, bottom: 2080})
	var screen trayRect
	traySystemParams.Call(0x30, 0, uintptr(unsafe.Pointer(&screen)), 0) // SPI_GETWORKAREA
	for _, dpi := range []int32{144, 96} {
		w.testDPI = dpi
		traySend.Call(p.hwnd, 0x2e0, uintptr(dpi)<<16|uintptr(dpi), 0) // WM_DPICHANGED
		compact := screen.right-screen.left < statusWidth*dpi/96 || screen.bottom-screen.top < statusHeight*dpi/96
		if p.dpi != dpi {
			t.Fatalf("the window kept %d dpi", p.dpi)
		}
		checkTrayLayout(t, fmt.Sprintf("moved to %d dpi", dpi), p, compact)
	}
}

// Another process can send the window's private messages. They carry no
// pointers, and a handle counts only if it is one of the window's controls.
func TestTrayIgnoresForeignControls(t *testing.T) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	w := &trayWindow{}
	openTestTray(t, w)
	p := openTrayScreen(t, w, trayScreens()[0], 96, trayRect{right: 1920, bottom: 1040})
	for _, h := range []uintptr{0, 1, p.hwnd} {
		traySend.Call(p.hwnd, trayHover, h, 1)
		traySend.Call(p.hwnd, trayPaintPicker, h, 1)
		if p.hot != 0 {
			t.Fatalf("handle %d counts as a control", h)
		}
	}
	traySend.Call(p.open, 0x200, 0, 0) // WM_MOUSEMOVE
	if p.hot != p.open {
		t.Fatal("no feedback under the pointer")
	}
	traySend.Call(p.open, 0x2a3, 0, 0) // WM_MOUSELEAVE
	if p.hot != 0 {
		t.Fatal("feedback stayed after the pointer left")
	}
}

func trayContrastRatio(a, b uint32) float64 {
	light := func(c uint32) float64 {
		var sum float64
		for i, weight := range []float64{0.0722, 0.7152, 0.2126} {
			v := float64(c>>(8*i)&255) / 255
			if v <= 0.04045 {
				v /= 12.92
			} else {
				v = math.Pow((v+0.055)/1.055, 2.4)
			}
			sum += weight * v
		}
		return sum
	}
	x, y := light(a), light(b)
	return (max(x, y) + 0.05) / (min(x, y) + 0.05)
}

func TestTrayColoursAreReadable(t *testing.T) {
	t.Parallel()
	c := statusColors(false)
	hot := func(fill uint32) uint32 { return statusBlend(fill, c.ink, 0.1) }
	for _, pair := range []struct {
		name    string
		a, b    uint32
		minimum float64
	}{
		{"text", c.ink, c.canvas, 4.5},
		{"label", c.muted, c.canvas, 4.5},
		{"sidebar", c.muted, c.rail, 4.5},
		{"selected page", c.ink, c.secondary, 4.5},
		{"secondary button", c.ink, c.secondary, 4.5},
		{"secondary button under the pointer", c.ink, hot(c.secondary), 4.5},
		{"main button", c.onAccent, c.accent, 4.5},
		{"pressed button", c.canvas, c.muted, 4.5},
		{"disabled button", c.disabled, c.rail, 4.5},
		{"focus ring", c.ink, c.canvas, 3},
		{"success", toneColor(toneSuccess, false), c.canvas, 3},
		{"waiting", toneColor(toneWaiting, false), c.canvas, 3},
		{"refused", toneColor(toneRefused, false), c.canvas, 3},
		{"offline", toneColor(toneOffline, false), c.canvas, 3},
	} {
		if got := trayContrastRatio(pair.a, pair.b); got < pair.minimum {
			t.Errorf("%s: contrast %.2f, want %.1f", pair.name, got, pair.minimum)
		}
	}
}

// Colour is never the only difference between two outcomes.
func TestTrayToneSymbolsDifferInShape(t *testing.T) {
	t.Parallel()
	var seen [][]uint32
	for tone := toneSuccess; tone <= toneUnknown; tone++ {
		for _, size := range []int{28, 42, 56} {
			pixels := toneSymbol(tone, size, 0, 0xffffff)
			if len(pixels) != size*size {
				t.Fatalf("tone %d has no symbol at %d px", tone, size)
			}
			for _, other := range seen {
				if slices.Equal(other, pixels) {
					t.Fatalf("tone %d looks like another tone at %d px", tone, size)
				}
			}
			seen = append(seen, pixels)
		}
	}
}

// Drawn controls are still native ones, with a role and a name.
func TestTrayListNames(t *testing.T) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	w := &trayWindow{}
	openTestTray(t, w)
	p := openTrayScreen(t, w, trayScreens()[0], 96, trayRect{right: 1920, bottom: 1040})
	previous := user32.NewProc("GetWindow")
	for picker, label := range map[uintptr]uintptr{p.picker: p.labels[1], p.historyPicker: p.labels[3]} {
		if h, _, _ := previous.Call(picker, 3); h != label { // GW_HWNDPREV
			t.Fatal("a screen reader takes a list’s name from the text right before it")
		}
	}
	for _, h := range append(p.actionButtons(), append(p.nav[:], p.close)...) {
		var class [32]uint16
		user32.NewProc("GetClassNameW").Call(h, uintptr(unsafe.Pointer(&class[0])), uintptr(len(class)))
		if windowText(h) == "" || windows.UTF16ToString(class[:]) != "Button" {
			t.Fatalf("control %q needs a native role and a name", windowText(h))
		}
	}
}

// historyHost models one Windows computer whose agent service restarts.
type historyHost struct {
	t      *testing.T
	clock  *clock.Fake
	status Status
	uptime time.Duration
	state  string
	logs   []string
}

func newHistoryHost(t *testing.T) *historyHost {
	c := clock.NewFake(time.Unix(1_800_000_000, 0))
	return &historyHost{t: t, clock: c, uptime: time.Hour, state: t.TempDir(),
		status: Status{Hostname: "win.lab", Server: "server", RequestTracking: true, RequestHistory: true, DirectRequests: true, Condition: "connected", LastContact: c.Now()}}
}

func (h *historyHost) paths() agentPaths { return agentPaths{state: h.state} }

// start is a new service process with nothing but the state directory.
func (h *historyHost) start() *serviceHistory {
	store := newHistoryStore(h.paths(), func(code string) { h.logs = append(h.logs, code) })
	// A test process cannot own files as SYSTEM or Administrators.
	store.check = func(path string, directory, protected, interactive, ancestor bool) error {
		if directory || protected || interactive || ancestor || path != h.paths().requestHistory() {
			h.t.Errorf("wrong path check for %s", path)
		}
		_, err := os.Lstat(path)
		return err
	}
	store.uptime = func() time.Duration { return h.uptime }
	return newServiceHistory(h.clock, historyScope(h.status), store)
}

func (h *historyHost) advance(d time.Duration) {
	h.clock.Advance(d)
	h.uptime += d
}

func (h *historyHost) file() []byte {
	h.t.Helper()
	raw, err := os.ReadFile(h.paths().requestHistory())
	if err != nil {
		h.t.Fatal(err)
	}
	return raw
}

func (h *historyHost) write(raw []byte) {
	h.t.Helper()
	if err := os.WriteFile(h.paths().requestHistory(), raw, 0o600); err != nil {
		h.t.Fatal(err)
	}
}

var storedOwner = historyOwner{user: "S-1-5-21-1-2-3-1001", logon: "S-1-5-5-0-4242", session: 2, admin: true}

func TestTrayHistorySurvivesServiceRestart(t *testing.T) {
	t.Parallel()
	h := newHistoryHost(t)
	service := h.start()
	if _, err := os.Stat(h.paths().requestHistory()); !os.IsNotExist(err) || len(h.logs) != 0 {
		t.Fatal("a first start wrote or logged something")
	}
	a, b := newTrayTag(), newTrayTag()
	service.remember(storedOwner, h.clock.Now(), a, "iis", "renewal:"+strings.Repeat("c", 64), sendUnknown)
	h.advance(time.Minute)
	service.remember(storedOwner, h.clock.Now(), b, "", "", sendAccepted)
	want := service.read(storedOwner)

	before := h.file()
	h.advance(2 * time.Hour)
	restarted := h.start()
	if got := restarted.read(storedOwner); !bytes.Equal(got, want) {
		t.Fatalf("receipts lost in a service restart: %s", got)
	}
	got, ok := decodeHistory(restarted.read(storedOwner), h.status)
	if !ok || got.query(h.status) != b+","+a || got.entries[1].purpose != "renewal" || got.entries[1].receipt != sendUnknown {
		t.Fatal("restored receipts changed")
	}
	if !bytes.Equal(h.file(), before) {
		t.Fatal("starting or reading rewrote an unchanged history")
	}
	for name, change := range map[string]func(*historyOwner){
		"account":       func(o *historyOwner) { o.user = "S-1-5-21-1-2-3-1002" },
		"logon SID":     func(o *historyOwner) { o.logon = "S-1-5-5-0-4243" },
		"session":       func(o *historyOwner) { o.session++ },
		"administrator": func(o *historyOwner) { o.admin = false },
	} {
		other := storedOwner
		change(&other)
		if string(restarted.read(other)) != "[]" {
			t.Errorf("a different %s received the restored receipts", name)
		}
	}
	// Numbering continues, and a second restart keeps both generations.
	restarted.remember(storedOwner, h.clock.Now(), newTrayTag(), "", "", sendAccepted)
	if again := h.start(); again.recent[0].receipts[0].Number != 3 || len(again.recent[0].receipts) != 3 {
		t.Fatal("restored history was not continued")
	}
	if len(h.logs) != 0 {
		t.Fatalf("unexpected log codes %v", h.logs)
	}
}

// The same account can get the same logon SID and session number again after
// Windows restarts, because Windows counts them from the start.
func TestTrayHistoryEndsWithWindowsRestart(t *testing.T) {
	t.Parallel()
	for _, test := range []struct {
		name         string
		wall, uptime time.Duration // since the submission, one hour after boot
		want         bool
	}{
		{"service restart", time.Minute, 61 * time.Minute, true},
		{"weeks later", 20 * 24 * time.Hour, 20*24*time.Hour + time.Hour, true},
		{"clock drift", 10 * 24 * time.Hour, 10*24*time.Hour + time.Hour + time.Minute, true},
		{"restart, shorter uptime", 5 * time.Minute, 2 * time.Minute, false},
		{"restart, longer uptime", 3 * time.Hour, 2 * time.Hour, false},
		{"restart, uptime just passed", 61 * time.Minute, time.Hour, false},
		{"restart, clock set back", 3 * time.Minute, 2 * time.Hour, false},
		{"restart, clock set back half an hour", 31 * time.Minute, 61 * time.Minute, false},
		{"restart, clock set back past the submission", -6 * time.Minute, 50 * time.Minute, false},
		{"clock set forward", 3 * time.Hour, 61 * time.Minute, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			h := newHistoryHost(t)
			h.start().remember(storedOwner, h.clock.Now(), newTrayTag(), "", "", sendAccepted)
			h.clock.Advance(test.wall)
			h.uptime = test.uptime
			if got := len(h.start().recent) == 1; got != test.want || len(h.logs) != 0 {
				t.Fatalf("restored = %t, want %t, logs %v", got, test.want, h.logs)
			}
		})
	}
	// A quick restart soon after boot stays inside the drift allowance.
	h := newHistoryHost(t)
	h.uptime = time.Minute
	h.start().remember(storedOwner, h.clock.Now(), newTrayTag(), "", "", sendAccepted)
	h.clock.Advance(90 * time.Second)
	if h.uptime = 70 * time.Second; len(h.start().recent) != 0 {
		t.Fatal("receipts crossed a quick Windows restart")
	}
}

func TestTrayHistoryIgnoresOtherEnrollment(t *testing.T) {
	t.Parallel()
	for _, change := range []func(*Status){
		func(s *Status) { s.Server = "other" },
		func(s *Status) { s.Hostname = "other.lab" },
		func(s *Status) { s.Server = "" },
	} {
		h := newHistoryHost(t)
		h.start().remember(storedOwner, h.clock.Now(), newTrayTag(), "", "", sendAccepted)
		change(&h.status)
		if service := h.start(); len(service.recent) != 0 || len(h.logs) != 0 {
			t.Fatal("restored another enrollment's receipts")
		}
	}
}

func TestTrayHistoryReplacesUnreadableFile(t *testing.T) {
	t.Parallel()
	seed := newHistoryHost(t)
	service := seed.start()
	service.remember(storedOwner, seed.clock.Now(), newTrayTag(), "", "", sendAccepted)
	service.remember(storedOwner, seed.clock.Now(), newTrayTag(), "iis", "", sendUnknown)
	good := seed.file()
	edit := func(change func(*historyFile)) []byte {
		var f historyFile
		if err := json.Unmarshal(good, &f); err != nil {
			t.Fatal(err)
		}
		change(&f)
		raw, err := json.Marshal(f)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	if f, ok := decodeHistoryFile(edit(func(*historyFile) {})); !ok || len(f.SignIns) != 1 {
		t.Fatal("the unchanged file must be accepted")
	}
	for name, raw := range map[string][]byte{
		"empty":               {},
		"null":                []byte("null"),
		"binary":              {0, 1, 2, 0xff},
		"truncated":           good[:len(good)/2],
		"trailing data":       append(slices.Clone(good), '\n'),
		"oversized":           append(slices.Clone(good), bytes.Repeat([]byte(" "), historyFileLimit)...),
		"oversized but valid": edit(func(f *historyFile) { f.SignIns[0].User = strings.Repeat("9", historyFileLimit) }),
		"extra field":         bytes.Replace(good, []byte(`{"Version"`), []byte(`{"Extra":1,"Version"`), 1),
		"newer version":       edit(func(f *historyFile) { f.Version++ }),
		"no version":          edit(func(f *historyFile) { f.Version = 0 }),
		"negative uptime":     edit(func(f *historyFile) { f.Uptime = -1 }),
		"anonymous sign-in":   edit(func(f *historyFile) { f.SignIns[0].Logon = "" }),
		"service session":     edit(func(f *historyFile) { f.SignIns[0].Session = 0 }),
		"repeated sign-in":    edit(func(f *historyFile) { f.SignIns = append(f.SignIns, f.SignIns[0]) }),
		"empty sign-in":       edit(func(f *historyFile) { f.SignIns[0].Receipts = nil }),
		"refused receipt":     edit(func(f *historyFile) { f.SignIns[0].Receipts[0].Result = sendRefused }),
		"repeated receipt":    edit(func(f *historyFile) { f.SignIns[0].Receipts[0].Tag = f.SignIns[0].Receipts[1].Tag }),
		"bad destination":     edit(func(f *historyFile) { f.SignIns[0].Receipts[0].Destination = "elsewhere" }),
		"too many sign-ins": edit(func(f *historyFile) {
			for i := range historySignIns {
				other := f.SignIns[0]
				other.Session = uint32(100 + i)
				f.SignIns = append(f.SignIns, other)
			}
		}),
		"too many receipts": edit(func(f *historyFile) {
			s := &f.SignIns[0]
			s.Receipts = nil
			for i := range requesttrack.Limit + 1 {
				s.Receipts = append(s.Receipts, historyReceipt{Tag: newTrayTag(), At: 100, Result: sendAccepted, Number: uint64(20 - i)})
			}
		}),
	} {
		t.Run(name, func(t *testing.T) {
			h := newHistoryHost(t)
			h.write(raw)
			service := h.start()
			if len(service.recent) != 0 || string(service.read(storedOwner)) != "[]" {
				t.Fatal("kept part of an unreadable file")
			}
			if !slices.Equal(h.logs, []string{"request_history_unreadable"}) {
				t.Fatalf("logged %q", h.logs)
			}
			if !bytes.Equal(h.file(), raw) {
				t.Fatal("rewrote the file without a new submission")
			}
			service.remember(storedOwner, h.clock.Now(), newTrayTag(), "", "", sendAccepted)
			if again := h.start(); len(again.recent) != 1 || len(h.logs) != 1 {
				t.Fatal("the next write did not replace the unreadable file")
			}
		})
	}
}

func TestTrayHistoryStoreLimits(t *testing.T) {
	t.Parallel()
	h := newHistoryHost(t)
	service := h.start()
	for i := range historySignIns + 3 {
		owner := storedOwner
		owner.session = uint32(i + 1)
		for range requesttrack.Limit + 2 {
			service.remember(owner, h.clock.Now(), newTrayTag(), "rdp_listener", "adoption:"+strings.Repeat("a", 64), sendUnknown)
		}
	}
	restarted := h.start()
	if len(restarted.recent) != historySignIns || restarted.recent[0].owner.session != historySignIns+3 {
		t.Fatal("sign-in limit not kept in the file")
	}
	for _, entry := range restarted.recent {
		if len(entry.receipts) != requesttrack.Limit {
			t.Fatal("receipt limit not kept in the file")
		}
	}
	// The size limit must never reject a file the service can write itself.
	full := historyFile{Version: historyFileVersion, Scope: strings.Repeat("a", 64), Boot: math.MinInt64, Uptime: math.MaxInt64}
	sid := "S-1-" + strings.Repeat("9", 180) // the longest SID string has fewer characters
	for i := range historySignIns {
		s := historyFileSignIn{User: sid, Logon: sid, Session: math.MaxUint32 - uint32(i)}
		for n := range requesttrack.Limit {
			s.Receipts = append(s.Receipts, historyReceipt{Tag: newTrayTag(), Destination: "windows_ldaps", Purpose: "adoption", At: math.MaxInt64, Result: sendUnknown, Number: math.MaxUint64 - uint64(n)})
		}
		full.SignIns = append(full.SignIns, s)
	}
	raw, err := json.Marshal(full)
	if err != nil || len(raw) > historyFileLimit {
		t.Fatalf("largest file has %d bytes, limit %d, %v", len(raw), historyFileLimit, err)
	}
	if _, ok := decodeHistoryFile(raw); !ok {
		t.Fatal("largest file refused")
	}
}

func TestTrayHistoryDropsStaleSignIns(t *testing.T) {
	t.Parallel()
	h := newHistoryHost(t)
	service := h.start()
	recent := storedOwner
	recent.session++
	service.remember(storedOwner, h.clock.Now(), newTrayTag(), "", "", sendAccepted)
	h.advance(time.Hour)
	service.remember(recent, h.clock.Now(), newTrayTag(), "", "", sendAccepted)
	h.advance(historyMaxAge - time.Hour)
	if len(h.start().recent) != 2 {
		t.Fatal("dropped a sign-in at the age limit")
	}
	h.advance(time.Second)
	restarted := h.start()
	if string(restarted.read(storedOwner)) != "[]" || string(restarted.read(recent)) == "[]" {
		t.Fatal("age limit not applied after a restart")
	}
	// The service that never restarted applies the same limit and the next
	// submission removes the stale sign-in from the file.
	service.remember(recent, h.clock.Now(), newTrayTag(), "", "", sendAccepted)
	if string(service.read(storedOwner)) != "[]" || bytes.Contains(h.file(), []byte(`"Session":2,`)) {
		t.Fatal("stale sign-in kept")
	}
	// A time far in the future cannot keep a sign-in alive.
	service.expire(h.clock.Now().Add(-2 * historyMaxAge))
	if len(service.recent) != 0 {
		t.Fatal("kept receipts from the far future")
	}
}

func TestTrayHistoryStoresReceiptFieldsOnly(t *testing.T) {
	t.Parallel()
	h := newHistoryHost(t)
	tag, selection := newTrayTag(), strings.Repeat("d", 64)
	h.start().remember(storedOwner, h.clock.Now(), tag, "iis", "renewal:"+selection, sendAccepted)
	raw := h.file()
	for _, text := range []string{selection, h.status.Hostname, `"` + h.status.Server + `"`} {
		if bytes.Contains(raw, []byte(text)) {
			t.Fatalf("stored %q", text)
		}
	}
	// Compare with literals, so that a new field must be decided here too.
	var f map[string]any
	if err := json.Unmarshal(raw, &f); err != nil {
		t.Fatal(err)
	}
	keys := func(m map[string]any) string {
		var names []string
		for name := range m {
			names = append(names, name)
		}
		slices.Sort(names)
		return strings.Join(names, " ")
	}
	signIn := f["SignIns"].([]any)[0].(map[string]any)
	receipt := signIn["Receipts"].([]any)[0].(map[string]any)
	if keys(f) != "Boot Scope SignIns Uptime Version" || keys(signIn) != "Admin Logon Receipts Session User" ||
		keys(receipt) != "At Destination Number Purpose Result Tag" {
		t.Fatalf("unexpected stored fields: %s", raw)
	}
	if receipt["Tag"] != tag || receipt["Purpose"] != "renewal" || receipt["Destination"] != "iis" {
		t.Fatalf("wrong receipt: %v", receipt)
	}
	entries, err := os.ReadDir(h.state)
	if err != nil || len(entries) != 1 {
		t.Fatalf("temporary files left behind: %v %v", entries, err)
	}
}

// The real pipe handler, with a new service process between the exchanges.
func TestTrayHistoryStoreThroughPipe(t *testing.T) {
	for _, failing := range []bool{false, true} {
		h := newHistoryHost(t)
		if failing {
			// A directory in place of the file makes every replacement fail.
			if err := os.MkdirAll(filepath.Join(h.paths().requestHistory(), "child"), 0o700); err != nil {
				t.Fatal(err)
			}
		}
		client := requestClient{user: storedOwner.user, logon: storedOwner.logon, session: storedOwner.session, admin: true}
		q := make(traySubmissions, 1)
		exchange := func(service *serviceHistory, action func(context.Context, *uint16, string)) {
			t.Helper()
			ctx, cancel := clock.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			name, pipe, owner := testSubmitPipe(t)
			done := make(chan error, 1)
			go func() {
				err := connectStatus(ctx, pipe)
				if err == nil {
					err = q.serveOne(ctx, pipe, func(windows.Handle) (requestClient, error) { return client, nil }, nil, service)
				}
				windows.CloseHandle(pipe)
				done <- err
			}()
			action(ctx, name, owner)
			if err := <-done; err != nil {
				t.Fatal(err)
			}
		}
		send := func(service *serviceHistory) string {
			t.Helper()
			tag := newTrayTag()
			exchange(service, func(ctx context.Context, name *uint16, owner string) {
				result := make(chan sendResult, 1)
				go func() { result <- sendFromTray(ctx, name, owner, "iis", tag) }()
				select {
				case s := <-q:
					s.answer <- sendAccepted
				case <-ctx.Done():
					t.Error("no submission")
				}
				if got := <-result; got != sendAccepted {
					t.Errorf("failing store %t: submission result %d", failing, got)
				}
			})
			return tag
		}
		restore := func(service *serviceHistory) string {
			t.Helper()
			w := trayWindow{clock: h.clock}
			exchange(service, func(ctx context.Context, name *uint16, owner string) { w.restoreHistory(ctx, h.status, name, owner) })
			if !w.historyLoaded || len(q) != 0 {
				t.Fatal("the pipe did not answer the history request, or sent something")
			}
			return w.history.query(h.status)
		}
		service := h.start()
		h.logs = nil // the failing case also reports the directory at start
		first := send(service)
		second := send(service)
		if restore(service) != second+","+first {
			t.Fatal("the running service lost its receipts")
		}
		want, logs := second+","+first, 0
		if failing {
			want, logs = "", 1
		}
		if len(h.logs) != logs || (failing && h.logs[0] != "request_history_write_failed") {
			t.Fatalf("failing store %t: logged %v", failing, h.logs)
		}
		if failing {
			// Recovery writes everything the service still remembers.
			if err := os.RemoveAll(h.paths().requestHistory()); err != nil {
				t.Fatal(err)
			}
			if restore(h.start()) != want {
				t.Fatal("restored receipts that were never written")
			}
			third := send(service)
			want = third + "," + second + "," + first
		}
		if got := restore(h.start()); got != want {
			t.Fatalf("after a service restart: %q, want %q", got, want)
		}
		client.logon = "S-1-5-5-0-4243"
		if restore(h.start()) != "" {
			t.Fatal("a later sign-in received the restored receipts")
		}
	}
}

func TestTrayHistoryFileProtection(t *testing.T) {
	t.Parallel()
	state := t.TempDir()
	p := agentPaths{state: state}
	var logs []string
	store := newHistoryStore(p, func(code string) { logs = append(logs, code) })
	if store.path != filepath.Join(state, "agent-request-history.json") || store.uptime() <= 0 {
		t.Fatal("wrong path or uptime source")
	}
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	me := user.User.Sid.String()
	apply := func(path, sddl string) {
		t.Helper()
		sd, err := windows.SecurityDescriptorFromString(sddl)
		if err != nil {
			t.Fatal(err)
		}
		dacl, _, err := sd.DACL()
		if err != nil {
			t.Fatal(err)
		}
		if err := windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT,
			windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, dacl, nil); err != nil {
			t.Fatal(err)
		}
	}
	// The private directory's access rules, plus the account running the test.
	apply(state, "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;"+me+")")
	c := clock.NewFake(time.Unix(1_800_000_000, 0))
	scope := historyScope(Status{Hostname: "win.lab", Server: "server"})
	newServiceHistory(c, scope, store).remember(storedOwner, c.Now(), newTrayTag(), "", "", sendAccepted)
	sd, err := windows.GetNamedSecurityInfo(store.path, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		t.Fatal(err)
	}
	dacl, _, err := sd.DACL()
	if err != nil || dacl == nil || dacl.AceCount == 0 {
		t.Fatalf("history file without access rules: %v", err)
	}
	// SDDL can abbreviate the current account (for example, LA).
	// Compare the actual SIDs, including the account that ran the test.
	for i := uint16(0); i < dacl.AceCount; i++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(dacl, uint32(i), &ace); err != nil {
			t.Fatal(err)
		}
		if ace.Header.AceType != windows.ACCESS_ALLOWED_ACE_TYPE {
			t.Fatal("unexpected history access rule")
		}
		sid := (*windows.SID)(unsafe.Pointer(&ace.SidStart)).String()
		if sid != systemSID && sid != adminSID && sid != me {
			t.Fatal("the write added access")
		}
	}
	// With the real path check, a file that other users can write is refused.
	apply(store.path, "D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;WD)")
	logs = nil
	if planted := newServiceHistory(c, scope, store); len(planted.recent) != 0 || !slices.Equal(logs, []string{"request_history_unreadable"}) {
		t.Fatalf("accepted a file other users can write, logs %v", logs)
	}
}

func TestUninstallRemovesTrayHistory(t *testing.T) {
	t.Parallel()
	p := agentPaths{state: t.TempDir()}
	identity := filepath.Join(p.state, "identity.json")
	for _, path := range []string{p.active(), p.requestHistory(), identity} {
		if err := os.WriteFile(path, []byte("fixture"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for range 2 { // a repeated uninstall finds nothing left to remove
		if err := removeServiceFiles(p); err != nil {
			t.Fatal(err)
		}
	}
	for _, path := range []string{p.active(), p.requestHistory()} {
		if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("%s kept after removal", filepath.Base(path))
		}
	}
	if _, err := os.Stat(identity); err != nil {
		t.Fatal("removed the host identity")
	}
}

func TestTrayHistoryInterruptedSave(t *testing.T) {
	t.Parallel()
	h := newHistoryHost(t)
	p := h.paths()
	temp := filepath.Join(h.state, "agent-request-history.json.tmp")
	other := temp + ".other"
	legacy := filepath.Join(h.state, ".agent-update-123456")
	for _, path := range []string{other, legacy} {
		if err := os.WriteFile(path, []byte("unrelated"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	// Even a complete, valid file is not a receipt until the rename commits.
	h.start().remember(storedOwner, h.clock.Now(), newTrayTag(), "", "", sendAccepted)
	if err := os.Rename(p.requestHistory(), temp); err != nil {
		t.Fatal(err)
	}
	service := h.start()
	if len(service.recent) != 0 || len(h.logs) != 0 {
		t.Fatal("interpreted an uncommitted history")
	}
	requireGone := func(path string) {
		t.Helper()
		if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("%s was not removed: %v", filepath.Base(path), err)
		}
	}
	requireGone(temp)
	requireGone(p.requestHistory())
	for _, phase := range []string{"save", "uninstall"} {
		if err := os.WriteFile(temp, []byte("partial"), 0o600); err != nil {
			t.Fatal(err)
		}
		if phase == "save" {
			service.remember(storedOwner, h.clock.Now(), newTrayTag(), "", "", sendAccepted)
			if _, ok := decodeHistoryFile(h.file()); !ok || len(h.logs) != 0 {
				t.Fatal("save did not recover")
			}
		} else {
			for range 2 {
				if err := removeServiceFiles(p); err != nil {
					t.Fatal(err)
				}
			}
			requireGone(p.requestHistory())
		}
		requireGone(temp)
		for _, path := range []string{other, legacy} {
			if b, err := os.ReadFile(path); err != nil || string(b) != "unrelated" {
				t.Fatalf("%s changed %s", phase, filepath.Base(path))
			}
		}
	}
}

func TestTrayHistoryFailedCommitCleansTemp(t *testing.T) {
	t.Parallel()
	h := newHistoryHost(t)
	service := h.start()
	service.remember(storedOwner, h.clock.Now(), newTrayTag(), "", "", sendAccepted)
	before := h.file()
	// Hold the destination without delete sharing so the rename fails.
	f, err := os.Open(h.paths().requestHistory())
	if err != nil {
		t.Fatal(err)
	}
	service.remember(storedOwner, h.clock.Now(), newTrayTag(), "", "", sendAccepted)
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(h.file(), before) || !slices.Equal(h.logs, []string{"request_history_write_failed"}) {
		t.Fatalf("expected failed commit without changing history, logs %v", h.logs)
	}
	if entries, err := os.ReadDir(h.state); err != nil || len(entries) != 1 {
		t.Fatalf("failed commit left a temporary file: %v, %v", entries, err)
	}
	service.remember(storedOwner, h.clock.Now(), newTrayTag(), "", "", sendAccepted)
	if !bytes.Equal(service.read(storedOwner), h.start().read(storedOwner)) {
		t.Fatal("next successful save lost a receipt")
	}
}

func TestTrayHistoryRefusesUnsafeTemp(t *testing.T) {
	for _, kind := range []string{"directory", "hard link"} {
		t.Run(kind, func(t *testing.T) {
			t.Parallel()
			h := newHistoryHost(t)
			p := h.paths()
			temp := p.requestHistory() + ".tmp"
			h.start().remember(storedOwner, h.clock.Now(), newTrayTag(), "", "", sendAccepted)
			before := h.file()
			if kind == "directory" {
				if err := os.Mkdir(temp, 0o700); err != nil {
					t.Fatal(err)
				}
			} else if err := os.Link(p.requestHistory(), temp); err != nil {
				t.Fatal(err)
			}
			service := h.start()
			if len(service.recent) != 1 || !slices.Equal(h.logs, []string{"request_history_cleanup_failed"}) {
				t.Fatalf("expected only a cleanup failure, logs %v", h.logs)
			}
			for range 2 {
				service.remember(storedOwner, h.clock.Now(), newTrayTag(), "", "", sendAccepted)
			}
			if !bytes.Equal(before, h.file()) || !slices.Equal(h.logs, []string{"request_history_cleanup_failed", "request_history_write_failed"}) {
				t.Fatalf("unsafe temp did not block writes, logs %v", h.logs)
			}
			if err := removeServiceFiles(p); err == nil {
				t.Fatal("uninstall accepted an unsafe temporary file")
			}
			if _, err := os.Lstat(temp); err != nil || !bytes.Equal(before, h.file()) {
				t.Fatal("uninstall changed the unsafe entry or the saved history")
			}
		})
	}
}

func TestInstalledAgentIsReplacedOrLeftAsItWas(t *testing.T) {
	for name, tc := range map[string]struct {
		fail  string // the step that fails the first time
		steps string
		left  string
		text  string
	}{
		"new agent":                   {"", "stop write:new start", "new", ""},
		"does not stop":               {"stop", "stop start", "old", "stop failed"},
		"image cannot be written":     {"write", "stop write:new start", "old", "write failed"},
		"new agent that cannot start": {"start", "stop write:new start stop write:old start", "old", "the new agent did not start: start failed"},
		// The previous one could not read what it has stored.
		"new agent that starts late": {"late", "stop write:new start stop start", "new", "the new agent did not start: late failed. It has already changed the identity of this host, so it stays installed. Run setup again"},
		// Nothing is known about the program that runs then, so it goes on.
		"new agent that cannot start or stop": {"start stop", "stop write:new start stop start", "new", "the new agent did not start: start failed\nstop failed"},
	} {
		t.Run(name, func(t *testing.T) {
			var steps []string
			image, failed := "old", map[string]bool{}
			step := func(name, note string) error {
				steps = append(steps, note)
				// The stop of "start stop" is the one after the start.
				if slices.Contains(strings.Fields(tc.fail), name) && !failed[name] && (tc.fail != "start stop" || len(steps) > 1) {
					failed[name] = true
					return errors.New(name + " failed")
				}
				return nil
			}
			r := agentReplacement{
				stop: func() error { return step("stop", "stop") },
				start: func() error {
					if tc.fail == "late" {
						return step("late", "start")
					}
					return step("start", "start")
				},
				root: func() string {
					if failed["late"] {
						return "of the tenant"
					}
					return ""
				},
				write: func(next []byte) error {
					err := step("write", "write:"+string(next))
					if err == nil {
						image = string(next)
					}
					return err
				},
			}
			err := r.run([]byte("old"), []byte("new"))
			if got := strings.Join(steps, " "); got != tc.steps || image != tc.left {
				t.Fatalf("steps %q left %q, want %q and %q", got, image, tc.steps, tc.left)
			}
			if tc.text == "" && err != nil || tc.text != "" && (err == nil || err.Error() != tc.text) {
				t.Fatalf("error %v, want %q", err, tc.text)
			}
		})
	}
}

func TestStoredAgentRoot(t *testing.T) {
	p := agentPaths{state: t.TempDir()}
	for text, want := range map[string]string{`{"id":"wrk_1"}`: "", `{"id":"wrk_1","agent_root":"cm9vdA=="}`: "cm9vdA==", `{`: "unreadable"} {
		if err := os.WriteFile(filepath.Join(p.state, "identity.json"), []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		if got := storedAgentRoot(p); got != want {
			t.Errorf("%s: %q, want %q", text, got, want)
		}
	}
}

func TestSetupDoesNotReplaceTheAgentWithAnOlderOne(t *testing.T) {
	f := &fakePrograms{}
	if err := refuseOlderAgent(f.registry(), testProgramPaths, "0.1.21"); err != nil {
		t.Fatalf("an agent without an entry: %v", err)
	}
	if err := registerProgram(f.registry(), testProgramPaths, "0.1.21", 1, testEntryTime); err != nil {
		t.Fatal(err)
	}
	for _, version := range []string{"0.1.21", "0.1.22", "0.2.0"} {
		if err := refuseOlderAgent(f.registry(), testProgramPaths, version); err != nil {
			t.Errorf("setup of %s over 0.1.21: %v", version, err)
		}
	}
	err := refuseOlderAgent(f.registry(), testProgramPaths, "0.1.20")
	if err == nil || !strings.Contains(err.Error(), "0.1.21") || !strings.Contains(err.Error(), "0.1.20") {
		t.Fatalf("the refusal does not name both versions: %v", err)
	}
}

// Without the first word the server never offers the root, and nothing changes.
func TestServiceLoopChangesTheRoot(t *testing.T) {
	c := clock.NewFake(testEntryTime)
	var said []string
	l := newServiceLoop(c, func(req Request, _ time.Duration) (Reply, error) {
		said = append(said, req.Action+":"+req.AgentRoot)
		if req.Action == "root" {
			return Reply{Status: 200, Expiry: c.Now().Add(30 * 24 * time.Hour)}, nil
		}
		return Reply{Status: 204, AgentRoot: "offer"}, nil
	}, "1", Reply{Expiry: c.Now().Add(30 * 24 * time.Hour)})
	if _, err := l.cycle(t.Context()); err != nil {
		t.Fatal(err)
	}
	if want := []string{"poll:ready", "root:offer"}; !slices.Equal(said, want) {
		t.Fatalf("the service sent %q, want %q", said, want)
	}
}

func TestBridgeRepliesCarryTheRootAndTheClock(t *testing.T) {
	// A root of a tenant is far below the limit. The line has to fit the reader.
	offer := strings.Repeat("A", 4096)
	line, err := json.Marshal(map[string]any{"status": 200, "agent_root": offer, "clock_offset": -7200})
	if err != nil {
		t.Fatal(err)
	}
	var reply Reply
	if !decodeBridgeReply(line, &reply) || reply.AgentRoot != offer || reply.ClockOffset != -7200 {
		t.Fatalf("poll reply %+v", reply)
	}
	for _, failure := range []string{"", "connection", "certificate", "clock"} {
		reply = Reply{}
		if !decodeBridgeReply([]byte(`{"status":0,"failure":"clock","root_failure":"`+failure+`"}`), &reply) || reply.RootFailure != failure {
			t.Errorf("root failure %q: %+v", failure, reply)
		}
	}
	for _, bad := range []string{`{"root_failure":"C:\\private"}`, `{"agent_root":"` + offer + `A"}`} {
		if reply = (Reply{}); decodeBridgeReply([]byte(bad), &reply) {
			t.Errorf("accepted %.60s", bad)
		}
	}
	// A duration of the offset must not overflow in the tray.
	for _, offset := range []string{"9223372036854775807", "-9223372036854775808"} {
		reply = Reply{}
		if !decodeBridgeReply([]byte(`{"status":204,"clock_offset":`+offset+`}`), &reply) {
			t.Fatalf("refused offset %s", offset)
		}
		off := Status{ClockOffset: reply.ClockOffset}.ClockOff()
		if (off < 0) != strings.HasPrefix(offset, "-") || off.Abs().Hours() < 24*3650 {
			t.Errorf("offset %s became %s", offset, off)
		}
	}
}
