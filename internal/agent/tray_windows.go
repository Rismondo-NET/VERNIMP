//go:build windows

package agent

import (
	"context"
	"errors"
	"os"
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
	trayIconID          = 1
	trayOpen            = 101
	trayDetails         = 102
	trayExit            = 103
	trayRequest         = 104
	traySetup           = 105
	trayDiagnostics     = 106
	traySendRequest     = 107
	trayBrowser         = 108
	trayBack            = 109
	trayCodeHelp        = 110
	trayDestination     = 111
	trayHistoryPicker   = 112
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
	highContrast   bool
	lastTip        string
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
	testDPI              int32 // only tests set a scale of their own
	// reload keeps the image that this process started from. A fresh look
	// at the installed path would compare the updated file with itself.
	reloadMu    sync.Mutex
	reload      trayReload
	reloadAsked bool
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
	useTrayDPI() // Before the first window or metric of this process.
	// The same executable also serves console commands. Release its console
	// immediately when the shell starts it at logon.
	freeTrayConsole.Call()
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	host, _ := os.Hostname()
	w := trayWindow{clock: c, trayVersion: version, status: Status{Hostname: host, Condition: "status_unavailable"},
		reload: installedTray(), elevate: startElevated}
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
				if m.message == 0x100 && w.panel.navigate(m.wParam) {
					continue
				}
				if used, _, _ := trayDialogMessage.Call(w.panel.hwnd, uintptr(unsafe.Pointer(&m))); used != 0 {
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
			status.Condition = "status_unavailable"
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
		if w.clock.Sleep(ctx, 5*time.Second) != nil {
			return
		}
	}
}

func (w *trayWindow) windowProc(hwnd uintptr, message uint32, wParam, lParam uintptr) uintptr {
	if hwnd == w.panel.hwnd && hwnd != 0 {
		switch message {
		case wmClose:
			w.closeStatus()
			return 0
		case 0x84: // WM_NCHITTEST: drag the header, leaving the close button clickable.
			pt := trayPoint{int32(int16(lParam)), int32(int16(lParam >> 16))}
			user32.NewProc("ScreenToClient").Call(hwnd, uintptr(unsafe.Pointer(&pt)))
			if p := &w.panel; pt.y >= 0 && pt.y < p.px(56) && pt.x >= 0 && pt.x < p.width-p.px(48) {
				return 2
			}
		case 0x2e0: // WM_DPICHANGED: the window moved to a display with another scale.
			w.rescale()
			return 0
		case trayHover:
			if _, own := w.panel.texts[wParam]; own {
				w.panel.hover(wParam, lParam == 1)
			}
			return 0
		case trayPaintPicker:
			if wParam == w.panel.picker || wParam == w.panel.historyPicker {
				w.panel.paintPicker(wParam, lParam)
			}
			return 0
		case 0x14: // WM_ERASEBKGND
			w.panel.paintBackground(wParam)
			return 1
		case 0x134, 0x138: // WM_CTLCOLORLISTBOX, WM_CTLCOLORSTATIC
			return w.panel.staticColors(wParam, lParam)
		case 0x2b: // WM_DRAWITEM
			if lParam != 0 {
				w.panel.drawButton(*(**statusDrawItem)(unsafe.Pointer(&lParam)))
				return 1
			}
		case 0x111: // WM_COMMAND
			if uint16(wParam) == trayHistoryPicker && lParam == w.panel.historyPicker {
				switch wParam >> 16 {
				case 1: // CBN_SELCHANGE
					w.selectHistory()
				case 8: // CBN_CLOSEUP: the list may have kept its field in place.
					w.panel.selectPage(w.panel.page)
				}
				return 0
			}
			if uint16(wParam) == trayDestination && lParam == w.panel.picker {
				switch wParam >> 16 {
				case 1: // CBN_SELCHANGE
					if w.panel.readDestination() {
						w.panel.selectPage(statusRequests) // The send action follows the choice.
					}
				case 8: // CBN_CLOSEUP
					w.panel.selectPage(w.panel.page)
				}
				return 0
			}
			if wParam>>16 != 0 {
				return 0
			} // Ignore double-click and focus notifications.
			id := uint16(wParam)
			if id == 1 { // IsDialogMessage sends IDOK on Enter.
				focus, _, _ := user32.NewProc("GetFocus").Call()
				parent, _, _ := user32.NewProc("GetParent").Call(focus)
				if parent == hwnd && focus != w.panel.picker && focus != w.panel.historyPicker {
					traySend.Call(focus, 0xf5, 0, 0)
				} // BM_CLICK
				return 0
			}
			if id >= statusNav && int(id)-statusNav < len(statusPages) {
				w.panel.notice = trayNotice{}
				w.panel.browser = false
				w.forgetRequestCode()
				w.panel.selectPage(int(id) - statusNav)
				w.updateStatus()
				return 0
			}
			switch id {
			case 2:
				w.closeStatus()
			case trayOpen, trayRequest, trayDiagnostics:
				w.launch(uintptr(uint16(wParam)))
			case traySendRequest:
				if lParam == w.panel.send {
					w.beginSend()
				}
			case trayBrowser:
				if lParam == w.panel.browserButton && w.panel.page == statusRequests && !w.panel.browser && w.panel.outcome == sendReady && w.panel.review.draft == 0 {
					w.launch(trayBrowser)
				}
			case trayCodeHelp:
				if lParam == w.panel.codeHelp && w.panel.browser {
					if code, validity := w.requestCodeView(); code != "" {
						w.dialog(requestCodeDialog(requestHostName(w.snapshot()), code, validity))
					}
				}
			case trayBack:
				if lParam == w.panel.back && w.panel.notice.title != "" {
					w.panel.notice = trayNotice{}
					w.panel.selectPage(w.panel.page)
					w.updateStatus()
				} else if lParam == w.panel.back && w.panel.page == statusRequests && w.panel.outcome != sendPending {
					w.panel.browser = false
					w.panel.review = draftReview{}
					w.forgetRequestCode()
					w.stateMu.Lock()
					w.outcome = sendReady
					w.history.selected = 0
					w.submittedDestination = ""
					w.stateMu.Unlock()
					// Busy sent nothing. Keep an explicit choice on return, even
					// if it has expired, so the withdrawal guard still runs.
					if w.panel.outcome != sendBusy {
						w.panel.choice = ""
						traySend.Call(w.panel.picker, 0x14e, 0, 0) // CB_SETCURSEL
					}
					w.panel.selectPage(statusRequests)
					w.updateStatus()
				}
			case traySetup:
				w.panel.selectPage(statusConnection)
				w.forgetRequestCode()
				w.updateStatus()
			}
			return 0
		}
		result, _, _ := defTrayWindowProc.Call(hwnd, uintptr(message), wParam, lParam)
		return result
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
	case trayInspectionReady:
		select {
		case review := <-w.inspection:
			w.inspection = nil
			if review.draft.destination() != "" {
				w.showStatus()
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
	case trayRefresh, wmSettingChange:
		if message == wmSettingChange && w.panel.hwnd != 0 {
			w.panel.drawn, w.panel.mark = false, nil // A high-contrast palette can change without toggling the mode.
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
	view := describeTray(w.snapshot(), w.clock.Now())
	highContrast := trayHighContrast()
	next := w.icon
	if next == 0 || w.glyph != view.glyph || w.highContrast != highContrast {
		next = makeTrayIcon(view.glyph, highContrast)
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
	w.glyph, w.highContrast = view.glyph, highContrast
	w.lastTip = view.tooltip
	if previous != next {
		destroyTrayIcon(previous)
	}
}

func (w *trayWindow) menu(x, y int32) {
	menu, _, _ := createTrayMenu.Call()
	if menu == 0 {
		return
	}
	defer destroyTrayMenu.Call(menu)
	status := w.snapshot()
	if consoleOrigin(status.ConsoleURL) == "" {
		appendTrayMenu.Call(menu, 0, traySetup, uintptr(unsafe.Pointer(windows.StringToUTF16Ptr(statusSetup+"…"))))
	} else {
		appendTrayMenu.Call(menu, 0, trayOpen, uintptr(unsafe.Pointer(windows.StringToUTF16Ptr("Open VERNIMP console"))))
	}
	appendTrayMenu.Call(menu, 0, trayDiagnostics, uintptr(unsafe.Pointer(windows.StringToUTF16Ptr("Certificates and bindings on this computer…"))))
	appendTrayMenu.Call(menu, 0, trayRequest, uintptr(unsafe.Pointer(windows.StringToUTF16Ptr(statusRequest))))
	appendTrayMenu.Call(menu, 0, trayDetails, uintptr(unsafe.Pointer(windows.StringToUTF16Ptr("Status…"))))
	appendTrayMenu.Call(menu, 0x800, 0, 0) // MF_SEPARATOR
	appendTrayMenu.Call(menu, 0, trayExit, uintptr(unsafe.Pointer(windows.StringToUTF16Ptr("Exit tray"))))
	if x == -1 && y == -1 {
		x, y = w.menuAnchor()
	}
	foregroundTrayWindow.Call(uintptr(w.hwnd))
	action, _, _ := trackTrayMenu.Call(menu, 0x100|0x2, uintptr(x), uintptr(y), 0, uintptr(w.hwnd), 0)
	postTrayMessage.Call(uintptr(w.hwnd), 0, 0, 0)
	switch action {
	case trayOpen, trayRequest, trayDiagnostics:
		w.launch(action)
	case trayDetails:
		w.showStatus()
	case traySetup:
		w.showStatus()
		if w.panel.hwnd != 0 {
			w.panel.selectPage(statusConnection)
			w.forgetRequestCode()
			w.updateStatus()
			user32.NewProc("SetFocus").Call(w.panel.nav[statusConnection])
		}
	case trayExit:
		postTrayQuit.Call(0)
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

func (w *trayWindow) launch(action uintptr) {
	if action == trayRequest {
		w.showStatus()
		if p := &w.panel; p.hwnd != 0 {
			p.browser = false
			p.notice = trayNotice{}
			w.forgetRequestCode()
			p.selectPage(statusRequests)
			w.updateStatus()
			user32.NewProc("SetFocus").Call(p.nav[statusRequests])
		}
		return
	}
	s := w.snapshot()
	url := consoleOrigin(s.ConsoleURL)
	if action == trayDiagnostics {
		if n := w.showInstalledDiagnostics(); n.title != "" {
			w.showNotice(n)
		} else if p := &w.panel; p.hwnd != 0 && p.notice.title != "" {
			p.notice = trayNotice{}
			p.selectPage(p.page)
		}
		return
	}
	if action == trayBrowser {
		var err error
		url, err = RequestURL(s)
		if err != nil {
			return
		}
		w.panel.browser = true
		w.panel.selectPage(statusRequests)
		w.fetchCode()
	}
	if url == "" {
		return
	}
	result, _, _ := openConsoleURL.Call(uintptr(w.hwnd), uintptr(unsafe.Pointer(windows.StringToUTF16Ptr("open"))),
		uintptr(unsafe.Pointer(windows.StringToUTF16Ptr(url))), 0, 0, 1)
	if result <= 32 {
		w.showNotice(trayNotice{page: w.panel.page, title: "The browser didn’t open", tone: toneRefused,
			text: "Windows couldn’t open the VERNIMP console in the default browser. Open " + url + " in a browser yourself."})
	}
}

// showNotice reports an action in the window the person started it from.
func (w *trayWindow) showNotice(n trayNotice) {
	p := &w.panel
	if p.hwnd != 0 {
		foregroundTrayWindow.Call(p.hwnd) // Keep the focus on the button that was used.
	} else if w.showStatus(); p.hwnd == 0 {
		w.dialog(n.title + "\r\n\r\n" + n.text)
		return
	}
	if n.page != statusRequests {
		p.browser = false
		w.forgetRequestCode()
	}
	p.notice = n
	p.selectPage(n.page)
	w.updateStatus()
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
		p.last.rows[0][1] != w.status.Hostname || p.last.rows[1][1] != trayValue(w.status.Server) {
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

func (p *statusWindow) latestRow() [2]string {
	label := requestStatusLabel(p.latest)
	if p.latest == "checking" { // Local only, never accepted on the wire.
		label = "Awaiting check-in"
	}
	return [2]string{"Latest on host", label}
}

// waitingRequest reports a request from this computer that the last
// check-in saw waiting. The time is known only for a request from this tray.
func (p *statusWindow) waitingRequest() (since time.Time, waiting bool) {
	for _, a := range p.history.entries {
		if a.tag != "" && a.decision == "pending" {
			return a.at, true
		}
	}
	return time.Time{}, p.latest == "pending"
}

func (p *statusWindow) directContent() statusContent {
	c := statusContent{title: "Request a certificate", rows: [4][2]string{
		{"This computer", p.last.rows[0][1]},
		{"Destination", "Not chosen"},
		{},
		{"Approval", "VERNIMP administrator"},
	}}
	if p.choice != "" {
		c.rows[1][1] = destinationLabel(p.choice)
	}
	if p.history.selected != 0 {
		return p.trackedContent(c)
	}
	if p.review.draft != 0 {
		c.title = "Review the proposal"
		c.summary = "Sending shares the purpose and a digest that identifies the certificate and service. Nothing was sent yet."
		c.rows[2] = [2]string{"Proposal", p.review.draft.label()}
		if p.withdrawn() {
			c.title, c.tone = "The selection can’t be used", toneRefused
			c.summary = "Nothing was sent. The connection or inspection changed. Choose Back and inspect this computer again."
		}
		return c
	}
	if p.historyReady && p.outcome != sendPending {
		c.rows[3] = [2]string{"Your requests", "View previous requests…"}
	} else if p.latest != "" {
		c.rows[3] = p.latestRow()
	}
	if p.withdrawn() {
		c.title, c.tone = "This destination is no longer offered", toneRefused
		c.summary = "Nothing was sent. Choose Back to see the current destinations."
		return c
	}
	state := p.outcome
	if state == sendReady {
		state = p.availability
	}
	if state == sendReady {
		return p.formContent(c)
	}
	p.outcomeContent(&c, state)
	if p.outcome == sendReady && p.choice == "" {
		// Nothing can be sent from here, so there is nothing to choose or
		// approve. Show the fact behind the reason instead.
		c.rows[1] = p.last.rows[3]
		if state == sendOlder {
			c.rows[1] = [2]string{"Service version", p.last.rows[4][1]}
		}
		if c.rows[3][0] == "Approval" {
			c.rows[3] = [2]string{}
		}
	}
	return c
}

func (p *statusWindow) formContent(c statusContent) statusContent {
	c.summary = "Choose what the certificate is for. Sending a request installs nothing."
	row, why := p.gapText()
	if why != "" {
		c.summary = why
	}
	form := c.summary
	switch p.latest {
	case "pending":
		c.summary = "A request from this computer is waiting for review. A new one can’t be added until it’s decided."
	case "approved":
		c.summary = "An administrator approved the latest request. Approval alone installs nothing."
	case "declined":
		c.summary = "An administrator declined the latest request. Ask why before you send another."
	}
	if p.historyReady {
		switch p.history.entries[0].decision {
		case "pending":
			c.summary = "Your last request is waiting for review. Choose it below to check the destination."
		case "", "unknown":
			c.summary = "Check your last request below. If it’s still unknown, ask an administrator before resending."
		}
	}
	if c.summary != form {
		c.rows[2] = row // The sentence above belongs to the earlier request.
	}
	if p.choice == "" {
		c.hint = "To send, choose a destination first."
		if p.offer == "" {
			c.hint = "To send, choose “An administrator chooses” first."
		}
	}
	return c
}

// gapText says why the list names no service and what helps, as a detail and
// as a sentence. It states a cause only where the service reported one.
func (p *statusWindow) gapText() (row [2]string, text string) {
	switch p.gap {
	case gapServices:
		return [2]string{"Services", "None found by an inspection"},
			"The inspection results in VERNIMP list no service here. To update them, ask a VERNIMP administrator to run Inspect now."
	case gapOff:
		return [2]string{"Suggestions", "Off for this computer"},
			"Windows tray suggestions are off for this computer. To choose a destination, ask a VERNIMP administrator to turn them on."
	case gapAccount:
		return [2]string{"Suggestions", "Only for local administrators"},
			"Only a local Windows administrator can choose a destination here. Sign in to Windows with such an account to choose one."
	case gapStale:
		return [2]string{"Suggestions", "Waiting for the next check-in"},
			"The last check-in is too old to list destinations. They return after the next one, usually within a minute."
	case gapUnexplained:
		return [2]string{"Suggestions", "None offered"},
			"No destinations are offered. Suggestions may be off, or nothing was inspected yet. Ask a VERNIMP administrator."
	}
	return [2]string{}, ""
}

// trackedContent shows one earlier request of this tray.
func (p *statusWindow) trackedContent(c statusContent) statusContent {
	a := p.history.entries[p.history.selected-1]
	c.title, c.summary = a.guidance()
	c.tone = toneWaiting
	switch a.decision {
	case "pending":
		c.title = "Waiting for review"
	case "verified":
		c.tone = toneSuccess
	case "blocked", "changed", "declined":
		c.tone = toneRefused
	case "", "unknown":
		c.title, c.tone = "Decision unknown", toneUnknown
	}
	c.rows[0][1] = p.history.host
	if a.draft != 0 || a.purpose != "" {
		c.rows[2] = [2]string{"Proposal", "Renewal"}
		switch {
		case a.purpose == "adoption":
			c.rows[2][1] = "Adoption"
		case a.purpose == "":
			c.rows[2][1] = a.draft.label()
		}
		if a.decision == "approved" {
			c.summary = "Approval records the decision only. Check with the administrator about next steps."
		}
	}
	c.rows[3] = [2]string{"Your requests", a.label()}
	return c
}

// outcomeContent names the result of the last send first, then what is known
// about its cause, and whether anything reached VERNIMP.
func (p *statusWindow) outcomeContent(c *statusContent, state sendResult) {
	c.tone = toneRefused
	switch state {
	case sendPending:
		c.title, c.tone = "Sending the request", toneWaiting
		c.summary = "Waiting for the answer from VERNIMP. You can close this window. The result is kept."
	case sendAccepted:
		c.title, c.tone = "Sent for review", toneWaiting
		c.summary = "An administrator decides next. Nothing is installed yet. Ask them for the decision."
		if p.latest != "" {
			c.summary = "An administrator decides next. The latest status below may belong to another request."
		}
	case sendProposalBusy:
		c.title = "The agent is busy"
		c.summary = "Nothing was sent. Choose Back and inspect this computer again."
	case sendBusy:
		c.title = "The agent is busy"
		c.summary = "Nothing was sent. Wait a few seconds, then choose Back and Send request."
	case sendUnavailable:
		c.title = "The agent service couldn’t send"
		c.summary = "Nothing was sent, although the service is running. Try again in a minute or ask an administrator."
		if p.availability == sendOffline {
			c.title, c.tone = "The agent service isn’t available", toneOffline
			c.summary = "Nothing was sent. The Status page shows what is wrong. Ask an administrator to check the VERNIMP Agent service."
		}
	case sendIdentity:
		c.title = "VERNIMP didn’t accept this computer"
		c.summary = "No request was added. Ask an administrator to check under Agents whether the enrollment is still valid."
	case sendRefused:
		c.title = "Requests aren’t allowed here"
		c.summary = "No request was added. Requests may be turned off, or this network address isn’t approved. Ask an administrator."
	case sendUnsupported:
		c.title = "This server can’t take direct requests"
		c.summary = "No request was added. Ask an administrator about a server update."
		if p.canRequest {
			c.summary = "No request was added. Choose Back, then Open in browser, or ask about a server update."
		}
	case sendConflict:
		since, waiting := p.waitingRequest()
		switch {
		case waiting:
			c.title, c.tone = "A request is already waiting", toneWaiting
			c.summary = "It’s waiting for an administrator’s review. Nothing new was sent for review, and you don’t need to send it again."
			c.rows[2] = [2]string{"Waiting since", "Not known on this computer"}
			if !since.IsZero() {
				c.rows[2][1] = since.UTC().Format("2 Jan 2006, 15:04 UTC")
			}
		case p.latest != "" && p.latest != "checking" && p.choice != "auto" && !offersDestination(p.offer, p.choice):
			c.title = "This destination is no longer offered"
			c.summary = "No request was added. Choose Back and choose from the current destinations."
		default:
			c.title = "No request was added"
			c.summary = "A request may already be waiting, or the server may be paused. Wait for the next check-in or ask an administrator."
		}
	case sendLimited:
		c.title = "Too many requests"
		c.summary = "No request was added. Wait a few minutes before you send again."
	case sendOffline:
		c.title, c.tone = "Not connected to VERNIMP", toneOffline
		c.summary = "A request needs a connection. The Status page shows what is wrong."
	case sendOlder:
		c.title = "The agent needs an update"
		c.summary = "This agent service can’t send requests itself. Ask an administrator about an update."
		if p.canRequest {
			c.summary = "This agent service can’t send requests itself. Use Open in browser, or ask an administrator about an update."
		}
	default:
		c.title, c.tone = "The result is unknown", toneUnknown
		c.summary = "VERNIMP may have received this request. Ask an administrator before you send another."
		switch p.latest {
		case "checking":
			c.summary = "VERNIMP may have received this request. Wait for the next check-in, then ask before you send another."
		case "none":
			c.summary = "No request was on file at the last check-in. Ask an administrator before you send again."
		case "pending", "approved", "declined":
			c.summary = "The latest status below may belong to an earlier request. Ask an administrator before you send another."
		}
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
	history := w.history
	w.stateMu.Unlock()
	v := describeTray(s, w.clock.Now())
	v.trayVersion = w.trayVersion
	contrast := trayHighContrast()
	origin := consoleOrigin(s.ConsoleURL)
	_, err := RequestURL(s)
	if p.history.host != "" && (history.host != p.history.host || history.server != p.history.server) && p.review.draft == 0 {
		p.choice = ""
		p.setOffer("")
	}
	latest := recentRequestStatus(s, w.clock.Now())
	if latest != "" && (outcome == sendPending || !s.LastContact.After(submittedAt)) {
		latest = "checking"
	}
	offer, gap := offeredDestinations(s, w.clock.Now()), destinationGap(s, w.clock.Now())
	availability := sendAvailability(s, w.clock.Now())
	now := w.clock.Now()
	if p.review.draft != 0 && !p.reviewExpired && !p.review.available(s, now) {
		p.reviewExpired = true
		p.drawn = false
	}
	if availability != sendReady || now.Before(s.LastContact) || now.Sub(s.LastContact) > time.Minute || history.query(s) == "" {
		for i := range history.entries {
			history.entries[i].decision = ""
		}
	}
	if history.entries[0].tag != "" && outcome == sendReady && !p.browser {
		latest = ""
	}
	if !p.browser || err != nil {
		p.browser = false
		w.forgetRequestCode()
	}
	code, validity := w.requestCodeView()
	if p.drawn && p.last == v && p.contrast == contrast && p.origin == origin && p.canRequest == (err == nil) &&
		p.code == code && p.validity == validity && p.outcome == outcome && p.availability == availability && p.offer == offer && p.gap == gap && p.latest == latest && p.history == history {
		return
	}
	if !p.drawn || p.icon == 0 || p.last.glyph != v.glyph || p.contrast != contrast {
		if next := makeTrayIcon(v.glyph, contrast); next != 0 {
			traySend.Call(p.hwnd, 0x80, 0, uintptr(next))
			traySend.Call(p.hwnd, 0x80, 1, uintptr(next))
			destroyTrayIcon(p.icon)
			p.icon = next
		}
	}
	p.drawn = true
	p.last, p.contrast, p.origin, p.canRequest = v, contrast, origin, err == nil
	p.outcome, p.availability = outcome, availability
	p.latest, p.gap = latest, gap
	p.setHistory(history)
	if outcome != sendReady {
		p.choice = submittedChoice(submitted)
	}
	if p.offer != offer || p.choices == nil {
		p.setOffer(offer)
	}
	p.code, p.validity = code, validity
	p.selectPage(p.page)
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
	if p.page != statusRequests || p.browser || p.outcome != sendReady || p.availability != sendReady || p.withdrawn() || p.review.draft != 0 {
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
