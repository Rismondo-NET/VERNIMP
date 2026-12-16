package agent

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"image/png"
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
	reply, err := worker.exchange(Request{Action: "unknown"}, 15*time.Second)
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
		if w.buildStatusForArea(trayRect{right: width, bottom: statusHeight}) == 0 || w.panel.icon == 0 || w.panel.font == 0 || w.panel.headline == 0 {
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
		if read(w.panel.summary) != "Delivery allowed" || !enabled(w.panel.open) || !enabled(w.panel.request) || enabled(w.panel.setup) {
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
		for i, title := range []string{"Connected", "Connection", "Certificate requests", "Agent software"} {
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
		user32.NewProc("SetFocus").Call(w.panel.request)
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
	dc, _, _ := gdi32.NewProc("CreateCompatibleDC").Call(0)
	if dc == 0 {
		t.Fatal("no memory DC")
	}
	defer gdi32.NewProc("DeleteDC").Call(dc)
	header := trayBitmapHeader{width: statusWidth, height: -statusHeight, planes: 1, bitCount: 32}
	header.size = uint32(unsafe.Sizeof(header))
	var pixels unsafe.Pointer
	bitmap, _, _ := createTrayDIB.Call(0, uintptr(unsafe.Pointer(&header)), 0, uintptr(unsafe.Pointer(&pixels)), 0, 0)
	if bitmap == 0 || pixels == nil {
		t.Fatal("no status bitmap")
	}
	defer deleteTrayBitmap.Call(bitmap)
	old, _, _ := statusSelect.Call(dc, bitmap)
	defer statusSelect.Call(dc, old)
	original := p.contrast
	for _, contrast := range []bool{false, true} {
		p.contrast = contrast
		p.background = statusArtwork(p.last.glyph, contrast)
		theme := statusColors(contrast)
		for page := range statusPages {
			p.selectPage(page)
			traySend.Call(p.hwnd, 0x317, dc, 0x1e) // WM_PRINT with children, client and background
			gdi32.NewProc("GdiFlush").Call()
			raw := unsafe.Slice((*uint32)(pixels), statusWidth*statusHeight)
			for i := range statusPages {
				want := theme.rail
				if i == page {
					want = theme.accent
					if contrast {
						want = theme.onAccent
					}
				}
				y, _ := p.navBounds(i)
				if got := raw[(int(y)+36)*statusWidth+2] & 0xffffff; got != want {
					t.Fatalf("page %d, contrast %t: navigation %d = %06x, want %06x", page, contrast, i, got, want)
				}
			}
			if raw[245*statusWidth+148]&0xffffff != theme.canvas {
				t.Fatal("missing status background")
			}
		}
	}
	p.contrast = original
	p.background = statusArtwork(p.last.glyph, original)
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

func TestTrayRequestWithdrawsOfferOnPollFailureAndProofExpiry(t *testing.T) {
	first := Reply{Status: 204, RequestCode: "ABCDEFGHJK", RequestDestinations: "auto,iis"}
	for _, status := range []int{204, 401, 403, 409, 429, 503} {
		l, _ := testLoop(t, replyStep{"poll", first, 0}, replyStep{"poll", Reply{Status: status}, 0})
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
				if h, line := measure(w.panel.values[3], content.rows[3][1]); h > line {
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
			if h, line := measure(w.panel.values[3], a.label()); h > line {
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
		for button, text := range map[uintptr]string{w.panel.send: statusSend, w.panel.browserButton: statusBrowser, w.panel.codeHelp: statusCodeHelp} {
			if h, line := measure(button, text); h > line {
				t.Errorf("width %d, button %q wraps", width, text)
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
	if !enabled(p.send) || p.outcome != sendReady || len(calls) != 0 {
		t.Fatal("returning to the request page sent a request")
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
		if enabled(p.picker) || !enabled(p.send) || text(p.values[1]) != "An administrator chooses" {
			t.Fatal("legacy administrator selection was lost")
		}
		w.status.RequestDestinations = allTrayDestinations
		w.updateStatus()
		style, _, _ := user32.NewProc("GetWindowLongW").Call(p.picker, ^uintptr(15))
		if !enabled(p.picker) || enabled(p.values[1]) || style&0x10010003 != 0x10010003 || !enabled(p.send) || enabled(p.browserButton) {
			t.Fatal("destination list must be visible, noneditable and keyboard-accessible without a console")
		}
		var before, picker, next trayRect
		user32.NewProc("GetWindowRect").Call(p.values[0], uintptr(unsafe.Pointer(&before)))
		user32.NewProc("GetWindowRect").Call(p.picker, uintptr(unsafe.Pointer(&picker)))
		user32.NewProc("GetWindowRect").Call(p.values[2], uintptr(unsafe.Pointer(&next)))
		if before.bottom > picker.top || picker.bottom > next.top || picker.bottom-picker.top < 20 {
			t.Fatalf("width %d: picker %+v does not fit between adjacent rows %+v and %+v", width, picker, before, next)
		}
		if count, _, _ := traySend.Call(p.picker, 0x146, 0, 0); count != uintptr(len(trayDestinations)) {
			t.Fatal("picker does not match server choices")
		}
		for i, d := range trayDestinations {
			choose(uintptr(i))
			if text(p.picker) != d.label || p.directContent().rows[1][1] != d.label {
				t.Fatalf("selection %d did not match the visible label", i)
			}
		}
		user32.NewProc("SetFocus").Call(p.picker)
		traySend.Call(p.hwnd, 0x111, 1, 0) // Enter on a selection never sends a request.
		testTrayPainting(t, p)
		click(p.nav[statusRequests])
		w.status.RequestDestinations = "auto,iis,rds_role"
		w.updateStatus()
		if p.choice != "rds_role" || text(p.picker) != destinationLabel("rds_role") {
			t.Fatal("refresh changed the selection when earlier choices disappeared")
		}
		w.status.RequestDestinations = "auto,iis"
		traySend.Call(p.hwnd, 0x111, traySendRequest, p.send)
		if enabled(p.send) || enabled(p.picker) || !enabled(p.back) || !strings.Contains(text(p.summary), "no longer available") || len(sent) != 0 || w.codeFetching {
			t.Fatalf("withdrawal silently changed or submitted the request, summary %q, choice %q", text(p.summary), p.choice)
		}
		click(p.back)
		if !enabled(p.send) || !enabled(p.picker) || text(p.picker) != "An administrator chooses" {
			t.Fatal("Back did not restore an explicit default selection")
		}
		choose(1)
		w.stateMu.Lock()
		w.outcome, w.submittedDestination = sendBusy, "iis"
		w.stateMu.Unlock()
		w.updateStatus()
		click(p.back)
		if !enabled(p.send) || p.choice != "iis" || text(p.picker) != destinationLabel("iis") || len(sent) != 0 {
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
		if text(p.values[1]) != "IIS website (HTTPS)" || text(p.values[2]) != "Sent for review" || enabled(p.send) || enabled(p.picker) || len(sent) != 0 {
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
			if text(p.labels[2]) != "This submission" || text(p.values[3]) != requestStatusLabel(status) || len(calls) != 1 {
				t.Fatal("fresh decision lost or send repeated")
			}
			if result == sendUnknown && (text(p.values[2]) != "Receipt unknown" || !strings.Contains(text(p.summary), "earlier")) {
				t.Fatal("host status falsely confirmed a lost submission")
			}
			if result == sendAccepted && text(p.values[2]) != "Sent for review" {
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
		user32.NewProc("GetWindowTextW").Call(p.values[2], uintptr(unsafe.Pointer(&b[0])), uintptr(len(b)))
		if got := windows.UTF16ToString(b[:]); got != want || !p.historyReady || p.directContent().summary == "" {
			t.Fatalf("got %q, want %q", got, want)
		}
	}
	send()
	check("Unknown")
	w.history.entries[0].decision = "approved"
	check("Approved")
	click(p.back)
	send()
	check("Unknown")
	if len(calls) != 2 {
		t.Fatal("unexpected send count")
	}
	a, b := <-calls, <-calls
	if a == b || !requesttrack.Valid(a) || !requesttrack.Valid(b) {
		t.Fatal("attempt keys reused")
	}
	w.history.entries[0].decision = "pending"
	check("Pending")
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
	check("Unknown")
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
		hwnd, _, _ := user32.NewProc("GetParent").Call(p.edit)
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
		choose := func(h, id, n uintptr) {
			traySend.Call(h, 0x14e, n, 0)
			traySend.Call(hwnd, 0x111, 1<<16|id, h)
		}
		click := func() { traySend.Call(p.review, 0xf5, 0, 0) }
		choose(p.binding, 11, 1)
		click()
		if selection.draft != 0 || p.canReview() {
			t.Error("empty purpose accepted")
		}
		choose(p.purpose, 12, 1)
		if !strings.Contains(p.draft.label(), "Renewal") {
			t.Error("renewal not offered")
		}
		choose(p.purpose, 12, 2)
		var b [2048]uint16
		user32.NewProc("GetWindowTextW").Call(p.edit, uintptr(unsafe.Pointer(&b[0])), uintptr(len(b)))
		note := strings.Split(windows.UTF16ToString(b[:]), "Installed certificates")[0]
		sel, _, _ := traySend.Call(p.edit, 0xb0, 0, 0)
		if sel != 0 {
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
		choose(p.binding, 11, 2)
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
	if !w.reviewInventory(review) || p.readDestination() || p.choice != "iis" || p.directContent().rows[2][1] != "Not sent" || !strings.Contains(p.directContent().summary, "digest") {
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
	if p.directContent().rows[2][1] != "Unknown" || !strings.Contains(p.directContent().title, review.draft.label()) {
		t.Fatal("unconfirmed delivery shown as success or incorrect reference")
	}
	w.history.entries[0].decision = "approved"
	w.updateStatus()
	if p.directContent().rows[2] != [2]string{"Proposal", "Approved"} || !strings.Contains(p.directContent().summary, "decision only") {
		t.Fatal("approval overstates effects")
	}
	click(p.back)
	traySend.Call(p.historyPicker, 0x14e, 1, 0)
	traySend.Call(p.hwnd, 0x111, 1<<16|trayHistoryPicker, p.historyPicker)
	if p.history.selected != 1 || !strings.Contains(p.directContent().title, review.draft.label()) || len(calls) != 0 {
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
	if w.history != previous || p.directContent().rows[2][1] != "Not accepted" {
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
	if w.history.entries[0].draft != review.draft || w.history.entries[1] != previous.entries[0] || p.directContent().rows[2][1] != "Unknown" {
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
		text := func(h uintptr) string {
			var buf [4096]uint16
			user32.NewProc("GetWindowTextW").Call(h, uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)))
			return windows.UTF16ToString(buf[:])
		}
		if text(p.title) != "Remote access" || !strings.Contains(text(p.edit), "RD Gateway") || strings.Contains(text(p.edit), "shop.lab") {
			t.Error("wrong initial details")
		}
		traySend.Call(p.list, 0x186, 1, 0)
		traySend.Call(p.parent, 0x111, 1<<16|24, p.list)
		for _, want := range []string{"shop.lab", "Local TLS", "Issuing CA", "partial list", strings.Repeat("b", 64)} {
			if !strings.Contains(text(p.edit), want) {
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
		if p.canReview() || p.draft != 0 || text(p.title) != "IIS" || !strings.Contains(text(p.edit), "shop.example.test") {
			t.Error("binding details or stale preview")
		}
		traySend.Call(p.tabs[2], 0xf5, 0, 0)
		if !strings.Contains(text(p.edit), "live check") {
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
			if ok, _, err := user32.NewProc("SetWindowPos").Call(p.parent, 0, 0, 0, size[0], size[1], 0x16); ok == 0 {
				t.Error("could not resize window", err)
			}
			client := rect(p.parent, "GetClientRect")
			if client.right < 420 || client.bottom < 540 || (size[0] == 960) != (client.right >= 660) {
				t.Errorf("wrong layout at %v: %+v", size, client)
			}
			edit := rect(p.edit, "GetClientRect")
			if edit.bottom < 90 || edit.right < 300 {
				t.Errorf("preview clipped at %v: %+v", size, edit)
			}
			if rect(p.edit, "GetWindowRect").bottom > rect(p.caption, "GetWindowRect").top {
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
	if content := form.directContent(); content.title != "Proposal · Adoption" || content.rows[2][1] != "Unknown" {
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
