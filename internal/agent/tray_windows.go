//go:build windows

package agent

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"time"
	"unsafe"

	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"golang.org/x/sys/windows"
)

const (
	wmClose             = 0x0010
	wmSettingChange     = 0x001A
	wmContextMenu       = 0x007B
	trayCallback        = 0x8001
	trayRefresh         = 0x8002
	trayCodeReady       = 0x8003
	traySendReady       = 0x8004
	trayInspectionReady = 0x8005
	trayNoticeReady     = 0x8006
	trayConsentReady    = 0x8007
	trayIconID          = 1
	trayOpen            = 101
	trayDetails         = 102
	trayExit            = 103
	trayRequest         = 104
	trayServices        = 105
	trayDiagnostics     = 106
	traySendRequest     = 107
	trayBrowser         = 108
	trayBack            = 109
	trayCodeHelp        = 110
	trayDestination     = 111
	trayList            = 112
	trayLink            = 113
	trayBrand           = 114
	trayCertificates    = 115
	trayRequests        = 116
	trayConsent         = 117
)

var (
	user32               = windows.NewLazySystemDLL("user32.dll")
	shell32              = windows.NewLazySystemDLL("shell32.dll")
	kernel32             = windows.NewLazySystemDLL("kernel32.dll")
	registerTrayClass    = user32.NewProc("RegisterClassExW")
	unregisterTrayClass  = user32.NewProc("UnregisterClassW")
	createTrayWindow     = user32.NewProc("CreateWindowExW")
	destroyTrayWindow    = user32.NewProc("DestroyWindow")
	defTrayWindowProc    = user32.NewProc("DefWindowProcW")
	getTrayMessage       = user32.NewProc("GetMessageW")
	dispatchTrayMessage  = user32.NewProc("DispatchMessageW")
	postTrayMessage      = user32.NewProc("PostMessageW")
	postTrayQuit         = user32.NewProc("PostQuitMessage")
	registerTrayMessage  = user32.NewProc("RegisterWindowMessageW")
	createTrayMenu       = user32.NewProc("CreatePopupMenu")
	appendTrayMenu       = user32.NewProc("AppendMenuW")
	destroyTrayMenu      = user32.NewProc("DestroyMenu")
	trackTrayMenu        = user32.NewProc("TrackPopupMenu")
	foregroundTrayWindow = user32.NewProc("SetForegroundWindow")
	getTrayCursor        = user32.NewProc("GetCursorPos")
	trayMessageBox       = user32.NewProc("MessageBoxW")
	notifyIcon           = shell32.NewProc("Shell_NotifyIconW")
	getNotifyIconRect    = shell32.NewProc("Shell_NotifyIconGetRect")
	openConsoleURL       = shell32.NewProc("ShellExecuteW")
	getTrayModule        = kernel32.NewProc("GetModuleHandleW")
	freeTrayConsole      = kernel32.NewProc("FreeConsole")
)

type trayPoint struct{ x, y int32 }
type trayRect struct{ left, top, right, bottom int32 }

type trayMessage struct {
	hwnd           windows.Handle
	message        uint32
	wParam, lParam uintptr
	time           uint32
	point          trayPoint
	private        uint32
}

type trayClass struct {
	size, style                      uint32
	proc                             uintptr
	classExtra, windowExtra          int32
	module, icon, cursor, background windows.Handle
	menuName, className              *uint16
	smallIcon                        windows.Handle
}

type notifyIconData struct {
	size                uint32
	hwnd                windows.Handle
	id, flags, callback uint32
	icon                windows.Handle
	tip                 [128]uint16
	state, stateMask    uint32
	info                [256]uint16
	version             uint32
	infoTitle           [64]uint16
	infoFlags           uint32
	guid                windows.GUID
	balloonIcon         windows.Handle
}

type notifyIconID struct {
	size uint32
	hwnd windows.Handle
	id   uint32
	guid windows.GUID
}

type trayWindow struct {
	consentDone    <-chan error
	reread         chan struct{}
	menuConsent    string
	inspection     <-chan draftReview
	elevate        func(owner windows.Handle, exe, args, directory string) (windows.Handle, error)
	panel          statusWindow
	trayVersion    string
	clock          clock.Clock
	hwnd           windows.Handle
	taskbarCreated uint32
	stateMu        sync.Mutex
	status         Status
	registered     bool
	icon           windows.Handle
	glyph          trayGlyph
	iconTheme      trayTheme
	lastTip        string
	// Windows holds the addresses of menuNames from openMenu until closeMenu
	// has destroyed the menu. The menu also uses the brush and the fonts.
	menuHandle, menuBrush uintptr
	menuItems             []trayMenuItem
	menuNames             []trayMenuName
	menuSurface           statusSurface
	shell                 func(target string) bool // opens an address or a Windows tool
	systemFolder          func() (string, error)   // where Windows keeps its tools
	// The request code stays in tray memory only while the browser option is
	// open, never past its expiry, and is shown only while the service has
	// confirmed it recently. stateMu guards these fields.
	code                 string
	codeExpires          time.Time
	codeRead             time.Time
	codeFetching         bool
	submit               func(string, string, string) sendResult
	history              trayHistory
	historyLoaded        bool
	submittedDestination string
	submittedAt          time.Time
	outcome              sendResult
	switchFailed         bool
	testDPI              int32    // only tests set a scale
	testLook             trayLook // or an appearance of their own
	// reload keeps the image that this process started from. A fresh look
	// at the installed path would compare the updated file with itself.
	reloadMu    sync.Mutex
	reload      trayReload
	reloadAsked bool
}

// leaveProgramFolder moves the tray's current folder out of the agent's own,
// where setup and updates start it. Windows keeps a program's current folder,
// so an uninstall while the tray runs could not remove it.
func leaveProgramFolder() {
	if system, err := windows.GetSystemDirectory(); err == nil {
		_ = os.Chdir(system)
	}
}

// RunTray runs once per interactive Windows session, on its own message-loop
// thread. Polling the local status pipe never blocks the Windows UI thread.
func RunTray(c clock.Clock, version string) error {
	var session uint32
	if err := windows.ProcessIdToSessionId(uint32(os.Getpid()), &session); err != nil {
		return err
	}
	if session == 0 {
		return errors.New("the VERNIMP tray requires an interactive Windows session")
	}
	if p, err := programPaths(); err == nil {
		if exe, err := os.Executable(); err == nil {
			if cmd := p.trayInstead(exe); cmd != nil {
				if err := cmd.Start(); err != nil {
					return fmt.Errorf("the installed VERNIMP tray did not start: %w. Run the VERNIMP setup again to repair it", err)
				}
				return cmd.Process.Release()
			}
		}
	}
	leaveProgramFolder()
	useTrayDPI() // Before the first window or metric of this process.
	// The same executable also serves console commands. Release its console
	// immediately when the shell starts it at logon.
	freeTrayConsole.Call()
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	host, _ := os.Hostname()
	w := trayWindow{clock: c, trayVersion: version, status: Status{Hostname: host, Condition: conditionReading}, systemFolder: windows.GetSystemDirectory,
		reload: installedTray(), elevate: startElevated, reread: make(chan struct{}, 1)}
	w.submit = func(destination, tag, proposal string) sendResult {
		return sendTrayRequest(context.Background(), windows.StringToUTF16Ptr(submitPipeName), systemSID, destination, tag, proposal)
	}
	callback := windows.NewCallback(w.windowProc)
	module, _, _ := getTrayModule.Call(0)
	className := windows.StringToUTF16Ptr("VERNIMPAgentTrayWindow")
	cursor, _, _ := user32.NewProc("LoadCursorW").Call(0, 32512)
	class := trayClass{proc: callback, module: windows.Handle(module), className: className, cursor: windows.Handle(cursor), background: 16}
	class.size = uint32(unsafe.Sizeof(class))
	if result, _, err := registerTrayClass.Call(uintptr(unsafe.Pointer(&class))); result == 0 {
		return err
	}
	defer func() { unregisterTrayClass.Call(uintptr(unsafe.Pointer(className)), module) }()

	w.shell = func(target string) bool { return openShell(uintptr(w.owner()), target) }
	// A hidden top-level window receives Explorer's TaskbarCreated broadcast.
	hwnd, _, err := createTrayWindow.Call(0x80, uintptr(unsafe.Pointer(className)), 0, 0,
		0, 0, 0, 0, 0, 0, module, 0)
	if hwnd == 0 {
		return err
	}
	w.hwnd = windows.Handle(hwnd)
	defer destroyTrayWindow.Call(hwnd)
	defer w.closeStatus()
	message, _, _ := registerTrayMessage.Call(uintptr(unsafe.Pointer(windows.StringToUTF16Ptr("TaskbarCreated"))))
	w.taskbarCreated = uint32(message)
	// Claim the session only once the hidden window is ready. The outgoing
	// process keeps its icon until a successor has reached this point.
	instance := trayInstance{name: `Local\VERNIMPAgentTray`}
	if err := instance.claim(); errors.Is(err, windows.ERROR_ALREADY_EXISTS) {
		return nil
	} else if err != nil {
		return err
	}
	defer instance.release()
	defer func() {
		w.notify(2, "") // NIM_DELETE
		destroyTrayIcon(w.icon)
	}()
	w.refresh(false)

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		w.poll(ctx, &instance)
	}()
	defer func() { cancel(); <-done }()
	for {
		var m trayMessage
		result, _, err := getTrayMessage.Call(uintptr(unsafe.Pointer(&m)), 0, 0, 0)
		switch int32(result) {
		case -1:
			return err
		case 0:
			return nil
		default:
			if w.panel.hwnd != 0 {
				if w.panel.handleKeys(&m) {
					continue
				}
			}
			dispatchTrayMessage.Call(uintptr(unsafe.Pointer(&m)))
		}
	}
}

func (w *trayWindow) snapshot() Status {
	w.stateMu.Lock()
	defer w.stateMu.Unlock()
	return w.status
}

// switchTray hands the session to the installed tray after an update: by
// itself, or because the person asked for something only that file may do.
func (w *trayWindow) switchTray(ctx context.Context, instance *trayInstance, service string, start func() error) bool {
	w.reloadMu.Lock()
	asked := w.reloadAsked
	w.reloadAsked = false
	ready := w.reload.ready(w.clock.Now(), w.trayVersion, service) || asked && w.reload.again()
	w.reloadMu.Unlock()
	if ready && instance.handoff(ctx, w.clock, start) {
		return true
	}
	if asked && ctx.Err() == nil {
		w.stateMu.Lock()
		w.switchFailed = true
		w.stateMu.Unlock()
		postTrayMessage.Call(uintptr(w.hwnd), trayNoticeReady, 0, 0)
	}
	return false
}

func (w *trayWindow) poll(ctx context.Context, instance *trayInstance) {
	status := w.snapshot()
	for ctx.Err() == nil {
		got, err := ReadStatus(ctx, w.clock)
		if err == nil {
			status = got
		} else {
			status = status.withoutAnswer(serviceState(ServiceName))
			if w.reload.removed(agentServiceRemoved) {
				// Uninstall moved this tray's image aside for deletion at
				// restart. Leave instead of reporting a missing service.
				postTrayMessage.Call(uintptr(w.hwnd), wmClose, 0, 0)
				return
			}
		}
		if w.switchTray(ctx, instance, got.Version, w.reload.start) {
			postTrayMessage.Call(uintptr(w.hwnd), wmClose, 0, 0)
			return
		}
		w.refreshHistory(ctx, status, windows.StringToUTF16Ptr(submitPipeName), systemSID)
		// Also retries adding the icon if Explorer was still starting and
		// refreshes the tooltip when the last-contact time becomes stale.
		postTrayMessage.Call(uintptr(w.hwnd), trayRefresh, 0, 0)
		select {
		case <-ctx.Done():
			return
		case <-w.reread:
		case <-w.clock.After(5 * time.Second):
		}
	}
}

func (w *trayWindow) windowProc(hwnd uintptr, message uint32, wParam, lParam uintptr) uintptr {
	if hwnd != 0 && (hwnd == w.panel.hwnd || hwnd == w.panel.body) {
		return w.panelProc(hwnd, message, wParam, lParam)
	}
	switch message {
	case wmClose:
		postTrayQuit.Call(0)
		return 0
	case trayCodeReady:
		w.codeArrived()
		return 0
	case traySendReady:
		w.updateStatus()
		return 0
	case trayConsentReady:
		select {
		case err := <-w.consentDone:
			w.consentDone = nil
			w.finishConsent(err)
		default:
		}
		return 0
	case trayInspectionReady:
		select {
		case review := <-w.inspection:
			w.inspection = nil
			if review.draft.destination() != "" {
				w.showStatus()
				w.panel.dropKeys() // They belong to the window that just closed.
				if !w.reviewInventory(review) {
					w.showNotice(noticeLostDraft)
				}
			}
		default:
		}
		return 0
	case trayNoticeReady:
		w.stateMu.Lock()
		failed := w.switchFailed
		w.switchFailed = false
		w.stateMu.Unlock()
		if failed {
			w.showNotice(noticeStuckTray)
		}
		return 0
	case 0x2c: // WM_MEASUREITEM
		if lParam != 0 && w.menuItems != nil {
			w.measureMenu(*(**trayMenuMeasure)(unsafe.Pointer(&lParam)))
			return 1
		}
	case 0x2b: // WM_DRAWITEM
		if lParam != 0 && w.menuItems != nil {
			w.drawMenu(*(**statusDrawItem)(unsafe.Pointer(&lParam)))
			return 1
		}
	case 0x120: // WM_MENUCHAR
		if at := w.menuKey(uint16(wParam)); at >= 0 {
			return 3<<16 | uintptr(at) // MNC_SELECT
		}
	case trayRefresh, wmSettingChange:
		if w.menuHandle != 0 && w.staleConsentMenu() {
			// A second session changed the setting. Dismiss stale commands.
			traySend.Call(uintptr(w.hwnd), 0x1f, 0, 0) // WM_CANCELMODE
		}
		if message == wmSettingChange && w.panel.hwnd != 0 {
			w.panel.drawn, w.panel.mark, w.panel.shade = false, nil, nil // A high-contrast palette can change without toggling the mode.
		}
		w.refresh(false)
		if message == trayRefresh && w.panel.browser {
			w.fetchCode()
		}
		w.updateStatus()
		return 0
	case trayCallback:
		switch uint16(lParam) {
		case wmContextMenu:
			w.menu(int32(int16(wParam)), int32(int16(wParam>>16)))
		case 0x400, 0x401: // NIN_SELECT and NIN_KEYSELECT
			w.showStatus()
		}
		return 0
	}
	if w.taskbarCreated != 0 && message == w.taskbarCreated {
		w.refresh(true)
		return 0
	}
	result, _, _ := defTrayWindowProc.Call(hwnd, uintptr(message), wParam, lParam)
	return result
}

func (w *trayWindow) notify(command uintptr, tip string) bool {
	data := notifyIconData{
		hwnd: w.hwnd, id: trayIconID, flags: 1 | 2 | 4 | 0x80, // message, icon, tip and shell tooltip
		callback: trayCallback, icon: w.icon, version: 4,
	}
	data.size = uint32(unsafe.Sizeof(data))
	copy(data.tip[:], windows.StringToUTF16(clipTray(tip, len(data.tip)-1)))
	result, _, _ := notifyIcon.Call(command, uintptr(unsafe.Pointer(&data)))
	return result != 0
}

func (w *trayWindow) refresh(readd bool) {
	view := describeTray(w.snapshot(), w.trayVersion, w.clock.Now())
	theme := taskbarTheme()
	next := w.icon
	if next == 0 || w.glyph != view.glyph || w.iconTheme != theme {
		next = makeTrayIcon(view.glyph, theme)
		if next == 0 {
			return
		}
	}
	previous := w.icon
	if !readd && w.registered && previous == next && w.lastTip == view.tooltip {
		return
	}
	w.icon = next
	if readd || !w.registered {
		w.registered = w.notify(0, view.tooltip) // NIM_ADD
		if w.registered && !w.notify(4, "") {    // NIM_SETVERSION
			w.notify(2, "")
			w.registered = false
		}
	} else {
		w.registered = w.notify(1, view.tooltip) // NIM_MODIFY
	}
	w.glyph, w.iconTheme = view.glyph, theme
	w.lastTip = view.tooltip
	if previous != next {
		destroyTrayIcon(previous)
	}
}

func (w *trayWindow) menuAnchor() (int32, int32) {
	id := notifyIconID{hwnd: w.hwnd, id: trayIconID}
	id.size = uint32(unsafe.Sizeof(id))
	var rect trayRect
	result, _, _ := getNotifyIconRect.Call(uintptr(unsafe.Pointer(&id)), uintptr(unsafe.Pointer(&rect)))
	if int32(result) >= 0 {
		return rect.left, rect.top
	}
	var p trayPoint
	getTrayCursor.Call(uintptr(unsafe.Pointer(&p)))
	return p.x, p.y
}

// owner is the window for what Windows asks. It puts its prompt in front only
// for the window that a person is using; for the hidden one of the icon the
// prompt blinks in the taskbar.
func (w *trayWindow) owner() windows.Handle {
	if w.panel.hwnd != 0 {
		return windows.Handle(w.panel.hwnd)
	}
	return w.hwnd
}

// openShell lets Windows open an address or tool with its usual program.
// A tool can need an administrator.
func openShell(owner uintptr, target string) bool {
	result, _, _ := openConsoleURL.Call(owner, uintptr(unsafe.Pointer(windows.StringToUTF16Ptr("open"))),
		uintptr(unsafe.Pointer(windows.StringToUTF16Ptr(target))), 0, 0, 1)
	return result > 32
}

func (w *trayWindow) launch(action uintptr) {
	p := &w.panel
	open := func(target, title, text string) {
		if target == "" || w.shell == nil || !w.shell(target) {
			w.showNotice(trayNotice{page: p.page, title: title, tone: toneRefused, text: text})
		}
	}
	s := w.snapshot()
	url := consoleOrigin(s.ConsoleURL)
	switch action {
	case trayRequest: // Opens the form. Only Send request there sends.
		w.openPage(statusRequests)
		if p.hwnd != 0 && p.requestView() == requestList && p.canCompose() {
			p.compose, p.choice = true, ""       // Never start with an earlier choice.
			traySend.Call(p.picker, 0x14e, 0, 0) // CB_SETCURSEL
			p.selectPage(statusRequests)
			trayFocus.Call(p.picker)
			p.reveal()
		}
		return
	case trayDiagnostics:
		n := w.showInstalledDiagnostics()
		p.dropKeys() // They were meant for the prompt or came before it.
		if n.title != "" {
			w.showNotice(n)
		} else if p.hwnd != 0 && p.notice.title != "" {
			p.notice = trayNotice{}
			p.selectPage(p.page)
		}
		return
	case trayServices:
		// Without the folder of Windows there is nothing to open. A bare name
		// or the root of the drive could be a file of somebody else.
		var tool string
		if directory, err := w.systemFolder(); err == nil && filepath.IsAbs(directory) {
			tool = filepath.Join(directory, "services.msc")
		}
		open(tool, "Windows services did not open", "Open services.msc yourself and check “VERNIMP Agent”.")
		return
	case trayBrowser:
		var err error
		if url, err = RequestURL(s); err != nil {
			return
		}
		p.browser = true
		p.selectPage(statusRequests)
		w.fetchCode()
	}
	if url != "" {
		open(url, "The browser did not open", "Windows could not open VERNIMP in the default browser. Open "+url+" in a browser yourself.")
	}
}

// openPage shows a page from its start. A click there changes nothing yet.
func (w *trayWindow) openPage(page int) {
	w.showStatus()
	p := &w.panel
	if p.hwnd == 0 {
		return
	}
	p.browser, p.compose, p.notice = false, false, trayNotice{}
	w.forgetRequestCode()
	p.selectPage(page)
	w.updateStatus()
	trayFocus.Call(p.nav[page])
}

// showNotice reports an action in the window the person started it from.
func (w *trayWindow) showNotice(n trayNotice) {
	p := &w.panel
	if p.hwnd != 0 {
		foregroundTrayWindow.Call(p.hwnd) // Keep the focus on the button that was used, if it stays in view.
	} else if w.showStatus(); p.hwnd == 0 {
		w.dialog(n.title + "\r\n\r\n" + n.text)
		return
	}
	if n.page != statusRequests {
		p.browser = false
		w.forgetRequestCode()
	}
	p.notice, p.offset = n, 0 // The reason stands at the top, also when it is the same again.
	p.selectPage(n.page)
	w.updateStatus()
	p.startInView()
}

// Only an explicit button activation can enter this path. Keep the pending
// result on the tray when the panel closes or the person leaves the page.
func (w *trayWindow) beginSend() {
	p := &w.panel
	if p.page != statusRequests || p.browser || p.availability != sendReady || p.outcome != sendReady || p.withdrawn() {
		return
	}
	choice, review := p.choice, p.review
	if choice == "" || review.draft == 0 && (!p.readDestination() || choice != p.choice) {
		return
	}
	destination := wireDestination(choice)
	w.stateMu.Lock()
	if w.outcome != sendReady || sendAvailability(w.status, w.clock.Now()) != sendReady ||
		(review.draft != 0 && (destination != review.draft.destination() || !review.available(w.status, w.clock.Now()))) ||
		p.offer != offeredDestinations(w.status, w.clock.Now()) ||
		p.last.host != w.status.Hostname || p.last.server != trayValue(w.status.Server) {
		w.stateMu.Unlock()
		w.updateStatus()
		return
	}
	var tag string
	if w.status.RequestTracking {
		tag = newTrayTag()
	}
	host, server, at := w.status.Hostname, w.status.Server, w.clock.Now()
	w.history.selected = 0
	w.outcome = sendPending
	w.submittedDestination = destination
	w.stateMu.Unlock()
	p.review = draftReview{}
	w.updateStatus()
	go func() {
		result := w.submit(destination, tag, review.draft.proposal(review.selection))
		// Back after a busy proposal must never preselect a generic service request.
		if result == sendBusy && review.draft != 0 {
			result = sendProposalBusy
		}
		w.stateMu.Lock()
		w.outcome = result
		if host != w.status.Hostname || server != w.status.Server {
			// A late reply cannot become a receipt for a different scope.
			w.outcome = sendReady
			w.submittedDestination = ""
		} else if result == sendAccepted || result == sendUnknown {
			// Until the next successful poll, even a final decision from
			// the service predates this attempt. Keep the fence across Back.
			w.submittedAt = w.clock.Now()
			if tag != "" {
				w.history.add(host, server, trayAttempt{tag: tag, destination: destination, at: at, receipt: result, draft: review.draft})
			}
		}
		w.stateMu.Unlock()
		postTrayMessage.Call(uintptr(w.hwnd), traySendReady, 0, 0)
	}()
}

func sendAvailability(s Status, now time.Time) sendResult {
	if !requestHost.MatchString(s.Hostname) || s.LastContact.IsZero() || now.Sub(s.LastContact) > 15*time.Minute {
		return sendOffline
	}
	switch s.Condition {
	case "connected", "operation_refused", "local_hold", "identity_expiring":
		if !s.DirectRequests {
			return sendOlder
		}
		return sendReady
	default:
		return sendOffline
	}
}

// The manual code belongs only to the browser fallback.
func (w *trayWindow) fetchCode() {
	w.stateMu.Lock()
	if w.codeFetching {
		w.stateMu.Unlock()
		return
	}
	w.codeFetching = true
	w.stateMu.Unlock()
	go func() {
		code, expires := ReadRequestCode(context.Background(), w.clock)
		w.stateMu.Lock()
		w.code, w.codeExpires, w.codeRead, w.codeFetching = code, expires, w.clock.Now(), false
		w.stateMu.Unlock()
		postTrayMessage.Call(uintptr(w.hwnd), trayCodeReady, 0, 0)
	}()
}

// requestCodeFresh bounds how long the tray shows a code without a new read of
// the service's pipe. It is the freshness of the local contact only, not proof
// that the server still accepts the code: the service itself learns that a code
// was used, withdrawn or dropped by a server restart only from its next poll
// answer, and serves the old code until then. The Requests page reads the pipe
// on every 5-second refresh, so a code the service no longer serves (withdrawn
// by a poll answer, or gone with a service restart or stop) disappears within
// one refresh, and a stalled read never leaves a code on screen.
const requestCodeFresh = 15 * time.Second

func (w *trayWindow) requestCodeView() (string, string) {
	w.stateMu.Lock()
	defer w.stateMu.Unlock()
	now := w.clock.Now()
	if w.code == "" || !now.Before(w.codeExpires) || now.Sub(w.codeRead) > requestCodeFresh || now.Before(w.codeRead) {
		w.code, w.codeExpires, w.codeRead = "", time.Time{}, time.Time{}
		return "", ""
	}
	return formatRequestCode(w.code), requestCodeValidity(w.codeExpires, now)
}

func (w *trayWindow) forgetRequestCode() {
	w.stateMu.Lock()
	w.code, w.codeExpires, w.codeRead = "", time.Time{}, time.Time{}
	w.stateMu.Unlock()
}

func (w *trayWindow) codeArrived() {
	if !w.panel.browser {
		// A read that finishes after the person left the Requests page.
		w.forgetRequestCode()
	}
	if w.panel.hwnd != 0 {
		w.updateStatus()
	}
}

// trayNotice is the result of an action without a page of its own. It stays
// in the window until the person goes back, tries again or changes the page.
type trayNotice struct {
	page        int
	title, text string
	tone        trayTone
	retry       bool
}

func (w *trayWindow) updateStatus() {
	p := &w.panel
	if p.hwnd == 0 {
		return
	}
	w.stateMu.Lock()
	s := w.status
	outcome, submitted, submittedAt := w.outcome, w.submittedDestination, w.submittedAt
	history, known := w.history, w.historyLoaded
	w.stateMu.Unlock()
	now := w.clock.Now()
	v := describeTray(s, w.trayVersion, now)
	look, fitted := w.look(), false
	if look != p.look {
		text := p.look.text
		p.look = look
		p.drawn, p.mark, p.shade = false, nil, nil
		if look.text != text {
			if fitted = p.fit(p.area); !fitted {
				p.look.text = text // The next update tries again.
			}
		}
	}
	origin := consoleOrigin(s.ConsoleURL)
	_, err := RequestURL(s)
	if p.history.host != "" && (history.host != p.history.host || history.server != p.history.server) && p.review.draft == 0 {
		p.choice = ""
		p.setOffer("")
	}
	latest := recentRequestStatus(s, now)
	if latest != "" && (outcome == sendPending || !s.LastContact.After(submittedAt)) {
		latest = "checking"
	}
	offer, gap := offeredDestinations(s, now), destinationGap(s, now)
	availability := sendAvailability(s, now)
	if p.review.draft != 0 && !p.reviewExpired && !p.review.available(s, now) {
		p.reviewExpired = true
		p.drawn = false
	}
	if availability != sendReady || now.Before(s.LastContact) || now.Sub(s.LastContact) > time.Minute || history.query(s) == "" {
		for i := range history.entries {
			history.entries[i].decision = ""
		}
	}
	if !p.browser || err != nil {
		p.browser = false
		w.forgetRequestCode()
	}
	code, validity := w.requestCodeView()
	if p.drawn && p.last == v && p.origin == origin && p.canRequest == (err == nil) &&
		p.code == code && p.validity == validity && p.outcome == outcome && p.availability == availability && p.offer == offer && p.gap == gap && p.latest == latest && p.history == history && p.historyKnown == known && p.checks == requestChecks(s, now) {
		return
	}
	if !p.drawn || p.icon == 0 || p.last.glyph != v.glyph {
		if next := makeTrayIcon(v.glyph, taskbarTheme()); next != 0 {
			traySend.Call(p.hwnd, 0x80, 0, uintptr(next))
			traySend.Call(p.hwnd, 0x80, 1, uintptr(next))
			destroyTrayIcon(p.icon)
			p.icon = next
		}
	}
	p.drawn = true
	p.last, p.origin, p.canRequest = v, origin, err == nil
	p.outcome, p.availability = outcome, availability
	p.latest, p.gap, p.historyKnown, p.checks = latest, gap, known, requestChecks(s, now)
	p.setHistory(history, now)
	if _, waiting := p.waitingRequest(); waiting && outcome == sendReady {
		p.compose = false // The list says why no new request is possible.
	}
	if outcome != sendReady {
		p.choice = submittedChoice(submitted)
	}
	if p.offer != offer || p.choices == nil {
		p.setOffer(offer)
	}
	p.code, p.validity = code, validity
	p.selectPage(p.page)
	if fitted {
		p.reveal()
	}
}

// Never silently change an explicit selection when a poll removes the
// destination or contact becomes stale. An administrator can always choose.
func (p *statusWindow) withdrawn() bool {
	if p.review.draft != 0 && (p.reviewExpired || p.choice != p.review.draft.destination()) {
		return true
	}
	return p.outcome == sendReady && p.choice != "" && p.choice != "auto" && !offersDestination(p.offer, p.choice)
}

func (p *statusWindow) setOffer(offer string) {
	traySend.Call(p.picker, 0x14b, 0, 0) // CB_RESETCONTENT
	p.offer, p.choices = "", nil
	choices := destinationChoices(offer)
	var selected uintptr
	for i, key := range choices {
		label := windows.StringToUTF16Ptr(destinationChoiceLabel(key))
		index, _, _ := traySend.Call(p.picker, 0x143, 0, uintptr(unsafe.Pointer(label))) // CB_ADDSTRING
		if index != uintptr(i) {
			return
		}
		if key == p.choice {
			selected = index
		}
	}
	if index, _, _ := traySend.Call(p.picker, 0x14e, selected, 0); index == selected { // CB_SETCURSEL
		p.offer, p.choices = offer, choices
	}
}

func (p *statusWindow) readDestination() bool {
	if p.page != statusRequests || p.requestView() != requestForm || p.availability != sendReady || p.withdrawn() {
		return false
	}
	index, _, _ := traySend.Call(p.picker, 0x147, 0, 0) // CB_GETCURSEL
	if index >= uintptr(len(p.choices)) {
		return false
	}
	p.choice = p.choices[index]
	return true
}

func (w *trayWindow) dialog(text string) {
	foregroundTrayWindow.Call(uintptr(w.hwnd))
	trayMessageBox.Call(uintptr(w.hwnd), uintptr(unsafe.Pointer(windows.StringToUTF16Ptr(text))),
		uintptr(unsafe.Pointer(windows.StringToUTF16Ptr("VERNIMP Agent status"))), 0x10000) // MB_SETFOREGROUND
}
