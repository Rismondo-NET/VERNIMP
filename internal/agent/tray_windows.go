//go:build windows

package agent

import (
	"context"
	"errors"
	"os"
	"runtime"
	"strings"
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
	// The same executable also serves console commands. Release its console
	// immediately when the shell starts it at logon.
	freeTrayConsole.Call()
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	reload := installedTray()
	host, _ := os.Hostname()
	w := trayWindow{clock: c, trayVersion: version, status: Status{Hostname: host, Condition: "status_unavailable"}}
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
		w.poll(ctx, &instance, reload)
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

func (w *trayWindow) poll(ctx context.Context, instance *trayInstance, reload trayReload) {
	status := w.snapshot()
	for ctx.Err() == nil {
		got, err := ReadStatus(ctx, w.clock)
		if err == nil {
			status = got
			if reload.ready(w.clock.Now(), w.trayVersion, got.Version) &&
				instance.handoff(ctx, w.clock, reload.start) {
				postTrayMessage.Call(uintptr(w.hwnd), wmClose, 0, 0)
				return
			}
		} else {
			status.Condition = "status_unavailable"
			if reload.removed(agentServiceRemoved) {
				// Uninstall moved this tray's image aside for deletion at
				// restart. Leave instead of reporting a missing service.
				postTrayMessage.Call(uintptr(w.hwnd), wmClose, 0, 0)
				return
			}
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
			if pt.y >= 0 && pt.y < 64 && pt.x >= 124 && pt.x < w.panel.width-44 {
				return 2
			}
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
				if wParam>>16 == 1 {
					w.selectHistory()
				}
				return 0
			}
			if uint16(wParam) == trayDestination && lParam == w.panel.picker {
				if wParam>>16 == 1 { // CBN_SELCHANGE
					w.panel.readDestination()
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
				if lParam == w.panel.back && w.panel.page == statusRequests && w.panel.outcome != sendPending {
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
					w.dialog("No request sent. Check for a pending request, choose Back in Requests and inspect this computer again.")
				}
			}
		default:
		}
		return 0
	case trayRefresh, wmSettingChange:
		if message == wmSettingChange && w.panel.hwnd != 0 {
			w.panel.background = nil // A high-contrast palette can change without toggling the mode.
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
		if !w.showInstalledDiagnostics() {
			w.dialog("Local inspection did not start. Use the installed tray and allow Windows administrator access when prompted. No report was sent.")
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
		w.dialog("The default browser could not open the VERNIMP console.")
	}
}

// Only an explicit button activation can enter this path. Keep the pending
// result on the tray when the panel closes or the person leaves the page.
func (w *trayWindow) beginSend() {
	p := &w.panel
	if p.page != statusRequests || p.browser || p.availability != sendReady || p.outcome != sendReady || p.withdrawn() {
		return
	}
	destination := p.choice
	review := p.review
	if review.draft == 0 && p.offer != "" && (!p.readDestination() || destination != p.choice) {
		return
	}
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

func (p *statusWindow) directContent() statusContent {
	destination := trayDestinations[0].label
	if p.choice != "" {
		destination = destinationLabel(p.choice)
	}
	c := statusContent{title: "Certificate requests", rows: [4][2]string{
		{"This computer", p.last.rows[0][1]},
		{"Destination", destination},
		{"This submission", "Not sent"},
		{"Approval", "VERNIMP administrator"},
	}}
	if p.history.selected != 0 {
		a := p.history.entries[p.history.selected-1]
		if a.draft != 0 || a.purpose != "" {
			switch a.purpose {
			case "renewal":
				c.title = "Proposal · Renewal"
			case "adoption":
				c.title = "Proposal · Adoption"
			default:
				c.title = "Proposal · " + a.draft.label()
			}
			c.rows[2][0] = "Proposal"
		} else {
			c.rows[2][0] = "Progress"
		}
		c.rows[0][1] = p.history.host
		c.rows[2][1], c.summary = a.guidance()
		if (a.draft != 0 || a.purpose != "") && a.decision == "approved" {
			c.summary = "Approval records the decision only. Check with the administrator about next steps."
		}
		c.rows[3] = [2]string{"Your requests", a.label()}
		return c
	}
	if p.review.draft != 0 {
		c.title = "Proposal · " + p.review.draft.label()
		c.summary = "Send the purpose and a digest to match the certificate and service for review."
		c.rows[2][1] = "Not sent"
		if p.withdrawn() {
			c.summary = "This selection is no longer available. Go back and inspect this computer again."
		}
		return c
	}
	if p.historyReady && p.outcome != sendPending {
		c.rows[3] = [2]string{"Your requests", "View previous requests…"}
	} else if p.latest != "" {
		c.rows[3] = p.latestRow()
	}
	if p.withdrawn() {
		c.summary = "This destination is no longer available. Choose Back to review the current options."
		return c
	}
	state := p.outcome
	if state == sendReady {
		state = p.availability
	}
	switch state {
	case sendReady:
		c.summary = "Request a certificate without signing in. Sending a request installs nothing."
		if p.offer != "" {
			c.summary = "Suggest a destination or let an administrator choose. Sending a request installs nothing."
		}
		switch p.latest {
		case "pending":
			c.summary = "An administrator needs to review the waiting request. Sending again won’t replace it."
		case "approved":
			c.summary = "An administrator approved the latest request. Approval alone installs nothing."
		case "declined":
			c.summary = "An administrator declined the latest request. Ask why before sending another."
		}
		if p.historyReady {
			switch p.history.entries[0].decision {
			case "pending":
				c.summary = "Your last request is waiting for review. Choose it below to check the destination."
			case "", "unknown":
				c.summary = "Check your last request below. If it’s still unknown, ask an administrator before resending."
			}
		}
		c.rows[2][1] = "Ready to send"
	case sendPending:
		c.summary = "Sending your request…"
		c.rows[2][1] = "Sending…"
	case sendAccepted:
		c.summary = "Ask an administrator for the decision. VERNIMP keeps any matching request already waiting."
		if p.latest != "" {
			c.summary = "Decision unknown. The host status may refer to another request. Ask an administrator."
		}
		c.rows[2][1] = "Sent for review"
	case sendProposalBusy:
		c.summary = "The agent is busy. Nothing was sent. Go back and inspect this computer again."
	case sendBusy:
		c.summary = "The agent is busy. Nothing was sent. Wait a few seconds, then choose Back and Send request."
	case sendUnavailable:
		c.summary = "The service is unavailable. Nothing was sent. Ask an administrator to check the agent."
	case sendIdentity:
		c.rows[2][1] = "Not accepted"
		c.summary = "VERNIMP couldn’t confirm this computer’s identity. Ask an administrator to check enrollment."
	case sendRefused:
		c.rows[2][1] = "Not accepted"
		c.summary = "VERNIMP refused the request. Ask an administrator to check whether requests are allowed."
	case sendUnsupported:
		c.rows[2][1] = "Not supported"
		c.summary = "This server doesn’t support direct requests. Ask an administrator about an update."
	case sendConflict:
		c.rows[2][1] = "No request added"
		c.summary = "Check for a pending request or ask the administrator to refresh the host inspection."
	case sendLimited:
		c.rows[2][1] = "Not accepted"
		c.summary = "Too many requests. Nothing was sent for review. Please wait."
	case sendOffline:
		c.summary = "The agent needs a connection to VERNIMP. Check the Status page."
	case sendOlder:
		c.summary = "Direct requests need a newer agent service. Ask an administrator about an update."
	default:
		c.summary = "VERNIMP may have received this request. Ask an administrator before sending another."
		switch p.latest {
		case "checking":
			c.summary = "Wait for the next check-in. Ask an administrator before sending another request."
		case "none":
			c.summary = "No request was on file at the last check-in. Ask an administrator before sending again."
		case "pending", "approved", "declined":
			c.summary = "The latest request may be an earlier one. Ask an administrator before sending another."
		}
		c.rows[2][1] = "Receipt unknown"
	}
	return c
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

var (
	traySend          = user32.NewProc("SendMessageW")
	trayDialogMessage = user32.NewProc("IsDialogMessageW")
	traySetText       = user32.NewProc("SetWindowTextW")
	trayEnable        = user32.NewProc("EnableWindow")
)

const (
	statusWidth       = 718
	statusHeight      = 390
	statusNav         = 201
	statusOpen        = "Open console"
	statusRequest     = "Request certificate…"
	statusSetup       = "Console setup"
	statusDiagnostics = "Certificates and bindings"
	statusSend        = "Send request"
	statusBrowser     = "Open in browser"
	statusBack        = "Back"
	statusCodeHelp    = "About this code…"
)

type statusWindow struct {
	review                                                    draftReview
	reviewExpired                                             bool
	width, height                                             int32
	compact                                                   bool
	hwnd, heading, summary, setup, open, request, diagnostics uintptr
	send, browserButton, back, codeHelp                       uintptr
	picker, historyPicker                                     uintptr
	history                                                   trayHistory
	historyReady                                              bool
	offer, choice                                             string
	latest                                                    string
	browser                                                   bool
	outcome, availability                                     sendResult
	font, headline, label, brand                              uintptr
	labels, values, nav                                       [4]uintptr
	icon                                                      windows.Handle
	code, validity                                            string
	page                                                      int
	contrast                                                  bool
	last                                                      trayView
	origin                                                    string
	canRequest                                                bool
	background                                                []uint32
}

func (w *trayWindow) closeStatus() {
	p := w.panel
	if p.hwnd == 0 {
		return
	}
	destroyTrayWindow.Call(p.hwnd)
	w.panel = statusWindow{}
	w.forgetRequestCode()
	destroyTrayIcon(p.icon)
	for _, f := range []uintptr{p.font, p.headline, p.label, p.brand} {
		if f != 0 {
			deleteTrayBitmap.Call(f)
		}
	}
}

func statusFont(height int32, weight uintptr) uintptr {
	f, _, _ := gdi32.NewProc("CreateFontW").Call(uintptr(height), 0, 0, 0, weight, 0, 0, 0, 1, 0, 0, 5, 0,
		uintptr(unsafe.Pointer(windows.StringToUTF16Ptr("Segoe UI"))))
	return f
}

// Window and buttons stay on the tray thread. Only the polling goroutine
// reads the service pipe. No network lookups are needed to change pages.
func (w *trayWindow) showStatus() {
	p := &w.panel
	if p.hwnd != 0 {
		foregroundTrayWindow.Call(p.hwnd)
		user32.NewProc("SetFocus").Call(p.nav[p.page])
		return
	}
	if w.buildStatus() == 0 {
		w.dialog(describeTray(w.snapshot(), w.clock.Now()).detail)
		return
	}
	user32.NewProc("ShowWindow").Call(p.hwnd, 5)
	foregroundTrayWindow.Call(p.hwnd)
	user32.NewProc("SetFocus").Call(p.nav[0])
}

func (p *statusWindow) navBounds(i int) (uintptr, uintptr) {
	height := uintptr(p.height-24) / uintptr(len(statusPages))
	return 12 + uintptr(i)*height, height
}

func (w *trayWindow) buildStatus() uintptr {
	var area trayRect
	traySystemParams.Call(0x30, 0, uintptr(unsafe.Pointer(&area)), 0) // SPI_GETWORKAREA
	return w.buildStatusForArea(area)
}

func (w *trayWindow) buildStatusForArea(area trayRect) uintptr {
	p := &w.panel
	module, _, _ := getTrayModule.Call(0)
	create := func(class, text string, style, x, y, width, height, parent, id uintptr) uintptr {
		h, _, _ := createTrayWindow.Call(0, uintptr(unsafe.Pointer(windows.StringToUTF16Ptr(class))),
			uintptr(unsafe.Pointer(windows.StringToUTF16Ptr(text))), style, x, y, width, height, parent, id, module, 0)
		return h
	}
	p.width, p.height = statusWidth, statusHeight
	if area.right > area.left && (area.right-area.left < statusWidth || area.bottom-area.top < statusHeight) {
		p.compact = true
		p.width, p.height = 588, 340
	}
	x, y := area.left+max(0, (area.right-area.left-p.width)/2), area.top+max(0, (area.bottom-area.top-p.height)/2)
	p.hwnd = create("VERNIMPAgentTrayWindow", "VERNIMP Agent", 0x82000000, uintptr(x), uintptr(y), uintptr(p.width), uintptr(p.height), uintptr(w.hwnd), 0)
	if p.hwnd == 0 {
		return 0
	}
	p.font = statusFont(-16, 400)
	p.headline = statusFont(-30, 600)
	p.label = statusFont(-15, 600)
	p.brand = statusFont(-19, 700)
	complete := p.font != 0 && p.headline != 0 && p.label != 0 && p.brand != 0
	control := func(text string, x, y, width, height, font, id uintptr) uintptr {
		class, style := "STATIC", uintptr(0x50000080) // WS_CHILD | WS_VISIBLE | SS_NOPREFIX
		if id != 0 {
			class, style = "BUTTON", 0x5001000b // WS_TABSTOP | BS_OWNERDRAW
		} else if height == 26 {
			style |= 0x4000 // SS_ENDELLIPSIS for long hostnames
		}
		h := create(class, text, style, x, y, width, height, p.hwnd, id)
		if h == 0 {
			complete = false
			return 0
		}
		traySend.Call(h, 0x30, font, 0)
		return h
	}
	for i, title := range statusPages {
		y, h := p.navBounds(i)
		p.nav[i] = control(title, 0, y, 124, h, p.label, statusNav+uintptr(i))
	}
	var shift uintptr
	rowHeight := 34
	if p.compact {
		shift, rowHeight = 10, 29
	}
	control("VERNIMP", 196, 19-shift, 93, 26, p.brand, 0)
	control("Windows agent", 296, 22-shift, 190, 26, p.font, 0)
	p.heading = control("", 154, 58-shift, uintptr(p.width)-184, 42, p.headline, 0)
	p.summary = control("", 154, 101-shift, uintptr(p.width)-184, 48, p.font, 0)
	for i := range p.values {
		y := uintptr(169+i*rowHeight) - shift
		p.labels[i] = control("", 154, y, 135, 26, p.font, 0)
		if i == 1 {
			// A native, keyboard-accessible, non-editable list immediately
			// follows its label. The static value replaces it on other pages.
			p.picker = create("COMBOBOX", "", 0x40210003, 298, y-2, uintptr(p.width)-328, 250, p.hwnd, trayDestination)
			complete = complete && p.picker != 0
			traySend.Call(p.picker, 0x30, p.font, 0)
		}
		if i == 3 {
			p.historyPicker = create("COMBOBOX", "", 0x40210003, 298, y-2, uintptr(p.width)-328, 250, p.hwnd, trayHistoryPicker)
			complete = complete && p.historyPicker != 0
			traySend.Call(p.historyPicker, 0x30, p.font, 0)
		}
		p.values[i] = control("", 298, y, uintptr(p.width)-328, 26, p.font, 0)
	}
	actionY := uintptr(p.height) - 61
	// The overview uses two detail rows. Its host report fills the space
	// reserved for rows three and four on the other pages.
	contentWidth := uintptr(p.width) - 184
	buttonWidth := (contentWidth - 12) / 2
	p.diagnostics = control(statusDiagnostics, 154, actionY-54, contentWidth, 42, p.label, trayDiagnostics)
	p.setup = control(statusSetup, 154, actionY, buttonWidth, 42, p.label, traySetup)
	p.open = control(statusOpen, 154, actionY, buttonWidth, 42, p.label, trayOpen)
	p.request = control(statusRequest, 166+buttonWidth, actionY, buttonWidth, 42, p.label, trayRequest)
	// Keep Send away from the position of Request certificate and Back.
	p.send = control(statusSend, 154, actionY, buttonWidth, 42, p.label, traySendRequest)
	p.browserButton = control(statusBrowser, 166+buttonWidth, actionY, buttonWidth, 42, p.label, trayBrowser)
	p.back = control(statusBack, 166+buttonWidth, actionY, buttonWidth, 42, p.label, trayBack)
	p.codeHelp = control(statusCodeHelp, 154, actionY, buttonWidth, 42, p.label, trayCodeHelp)
	closeButton := control("Close", uintptr(p.width)-44, 4, 40, 40, p.font, 2)
	if !complete {
		w.closeStatus()
		return 0
	}
	w.updateStatus()
	return closeButton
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
	offer := offeredDestinations(s, w.clock.Now())
	availability := sendAvailability(s, w.clock.Now())
	now := w.clock.Now()
	if p.review.draft != 0 && !p.reviewExpired && !p.review.available(s, now) {
		p.reviewExpired = true
		p.background = nil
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
	if p.background != nil && p.last == v && p.contrast == contrast && p.origin == origin && p.canRequest == (err == nil) &&
		p.code == code && p.validity == validity && p.outcome == outcome && p.availability == availability && p.offer == offer && p.latest == latest && p.history == history {
		return
	}
	if p.background == nil || p.icon == 0 || p.last.glyph != v.glyph || p.contrast != contrast {
		if next := makeTrayIcon(v.glyph, contrast); next != 0 {
			traySend.Call(p.hwnd, 0x80, 0, uintptr(next))
			traySend.Call(p.hwnd, 0x80, 1, uintptr(next))
			destroyTrayIcon(p.icon)
			p.icon = next
		}
		p.background = statusArtwork(v.glyph, contrast)
	}
	p.last, p.contrast, p.origin, p.canRequest = v, contrast, origin, err == nil
	p.outcome, p.availability = outcome, availability
	p.latest = latest
	p.setHistory(history)
	if outcome != sendReady {
		p.choice = submitted
	}
	if p.offer != offer {
		p.setOffer(offer)
	}
	p.code, p.validity = code, validity
	p.selectPage(p.page)
}

// Never silently change an explicit selection to administrator-chooses
// when a poll removes the destination or contact becomes stale.
func (p *statusWindow) withdrawn() bool {
	if p.review.draft != 0 && (p.reviewExpired || p.choice != p.review.draft.destination()) {
		return true
	}
	return p.outcome == sendReady && p.choice != "" && !offersDestination(p.offer, p.choice)
}

func (p *statusWindow) setOffer(offer string) {
	traySend.Call(p.picker, 0x14b, 0, 0) // CB_RESETCONTENT
	p.offer = ""
	if offer == "" {
		return
	}
	var selected uintptr
	for i, key := range strings.Split(offer, ",") {
		label := windows.StringToUTF16Ptr(destinationLabel(key))
		index, _, _ := traySend.Call(p.picker, 0x143, 0, uintptr(unsafe.Pointer(label))) // CB_ADDSTRING
		if index != uintptr(i) {
			return
		}
		if key == p.choice {
			selected = index
		}
	}
	if index, _, _ := traySend.Call(p.picker, 0x14e, selected, 0); index == selected { // CB_SETCURSEL
		p.offer = offer
	}
}

func (p *statusWindow) readDestination() bool {
	if p.page != statusRequests || p.browser || p.outcome != sendReady || p.offer == "" || p.withdrawn() || p.review.draft != 0 {
		return false
	}
	index, _, _ := traySend.Call(p.picker, 0x147, 0, 0) // CB_GETCURSEL
	keys := strings.Split(p.offer, ",")
	if index >= uintptr(len(keys)) {
		return false
	}
	p.choice = keys[index]
	if index == 0 {
		p.choice = ""
	}
	return true
}

func (p *statusWindow) selectPage(page int) {
	p.page = page
	c := p.last.contentWithCode(page, p.origin, p.canRequest, p.code, p.validity)
	requests := page == statusRequests
	if requests && !p.browser {
		c = p.directContent()
	} else if requests && p.browser && p.code != "" && p.latest != "" {
		c.rows[3] = p.latestRow()
	}
	set := func(h uintptr, text string) {
		traySetText.Call(h, uintptr(unsafe.Pointer(windows.StringToUTF16Ptr(text))))
	}
	for i, h := range p.nav {
		name := statusPages[i]
		if i == page {
			name += ", selected"
		}
		set(h, name)
	}
	set(p.heading, c.title)
	set(p.summary, c.summary)
	for i, row := range c.rows {
		set(p.labels[i], row[0])
		set(p.values[i], row[1])
	}
	focus, _, _ := user32.NewProc("GetFocus").Call()
	show := func(h uintptr, visible bool) {
		if visible {
			trayEnable.Call(h, 1)
			user32.NewProc("ShowWindow").Call(h, 8) // SW_SHOWNA
			return
		}
		if focus == h {
			user32.NewProc("SetFocus").Call(p.nav[page])
		}
		trayEnable.Call(h, 0)
		user32.NewProc("ShowWindow").Call(h, 0)
	}
	for i := 2; i < len(p.labels); i++ {
		show(p.labels[i], page != statusOverview)
		show(p.values[i], page != statusOverview)
	}
	show(p.diagnostics, page == statusOverview)
	show(p.setup, p.origin == "" && page == statusOverview)
	show(p.open, p.origin != "" && !requests)
	show(p.request, !requests && (p.canRequest || p.availability == sendReady))
	direct := requests && !p.browser && p.outcome == sendReady && !p.withdrawn()
	review := p.review.draft != 0
	pick := direct && p.offer != "" && !review
	show(p.values[1], !pick)
	show(p.picker, pick)
	history := requests && !p.browser && p.historyReady && p.outcome != sendPending && !review
	show(p.historyPicker, history)
	show(p.values[3], page != statusOverview && !history)
	show(p.send, direct && p.availability == sendReady)
	show(p.browserButton, direct && p.canRequest && !review)
	show(p.back, requests && (!direct || review) && p.outcome != sendPending)
	show(p.codeHelp, requests && p.browser && p.code != "")
	user32.NewProc("RedrawWindow").Call(p.hwnd, 0, 0, 0x85) // invalidate, erase and include children
}

// All theme values are RGB, like brand.json. Win32 uses COLORREF (BGR)
// for text and brushes, while a 32-bit top-down DIB uses RGB.
type statusPalette struct {
	canvas, rail, ink, muted, accent, onAccent, secondary, disabled uint32
}

func statusColors(contrast bool) statusPalette {
	if contrast {
		system := func(n uintptr) uint32 { v, _, _ := traySystemColor.Call(n); return trayRGB(v) & 0xffffff }
		return statusPalette{system(5), system(5), system(8), system(8), system(13), system(14), system(5), system(17)}
	}
	return statusPalette{0x11161d, 0x1e252e, 0xf5f7fa, 0xb0bccb, 0xb9474f, 0xffffff, 0x303b49, 0x97a4b5}
}

func statusBGR(rgb uint32) uintptr {
	return uintptr(trayRGB(uintptr(rgb)) & 0xffffff)
}

var (
	statusStock      = gdi32.NewProc("GetStockObject")
	statusBrushColor = gdi32.NewProc("SetDCBrushColor")
	statusTextColor  = gdi32.NewProc("SetTextColor")
	statusBackColor  = gdi32.NewProc("SetBkColor")
	statusText       = user32.NewProc("DrawTextW")
	statusFill       = user32.NewProc("FillRect")
	statusPixels     = gdi32.NewProc("SetDIBitsToDevice")
	statusSelect     = gdi32.NewProc("SelectObject")
)

func statusBrush(dc uintptr, rgb uint32) uintptr {
	brush, _, _ := statusStock.Call(18) // DC_BRUSH, owned by Windows
	statusBrushColor.Call(dc, statusBGR(rgb))
	return brush
}

func statusRect(dc uintptr, area trayRect, color uint32) {
	statusFill.Call(dc, uintptr(unsafe.Pointer(&area)), statusBrush(dc, color))
}

func statusBitmap(dc, x, y, width, height uintptr, pixels []uint32) {
	if len(pixels) == 0 {
		return
	}
	header := trayBitmapHeader{width: int32(width), height: -int32(height), planes: 1, bitCount: 32}
	header.size = uint32(unsafe.Sizeof(header))
	statusPixels.Call(dc, x, y, width, height, 0, 0, 0, height, uintptr(unsafe.Pointer(&pixels[0])), uintptr(unsafe.Pointer(&header)), 0)
}

func (p *statusWindow) paintBackground(dc uintptr) {
	t := statusColors(p.contrast)
	statusRect(dc, trayRect{0, 0, p.width, p.height}, t.canvas)
	statusRect(dc, trayRect{0, 0, 124, p.height}, t.rail)
	var shift int32
	if p.compact {
		shift = 10
	}
	statusRect(dc, trayRect{154, 154 - shift, p.width - 30, 155 - shift}, t.secondary)
	statusBitmap(dc, 154, uintptr(16-shift), statusArtSize, statusArtSize, p.background)
}

func (p *statusWindow) staticColors(dc, h uintptr) uintptr {
	t := statusColors(p.contrast)
	color := t.ink
	switch h {
	case p.labels[0], p.labels[1], p.labels[2], p.labels[3]:
		color = t.muted
	}
	statusTextColor.Call(dc, statusBGR(color))
	statusBackColor.Call(dc, statusBGR(t.canvas))
	return statusBrush(dc, t.canvas)
}

// Mirrors DRAWITEMSTRUCT. Native BUTTON controls retain their real names,
// focus order and disabled states even when the tray supplies the artwork.
type statusDrawItem struct {
	kind, id, item, action, state uint32
	window, dc                    uintptr
	rect                          trayRect
	data                          uintptr
}

func statusAction(dc uintptr, r trayRect, bg, fill uint32) {
	// Keep the corner radius in the same logical pixels as the buttons.
	const radius = 6
	statusRect(dc, trayRect{r.left + radius, r.top, r.right - radius, r.bottom}, fill)
	statusRect(dc, trayRect{r.left, r.top + radius, r.right, r.bottom - radius}, fill)
	var corners [4][radius * radius]uint32
	for y := range radius {
		for x := range radius {
			var n int
			for i := range 4 {
				for j := range 4 {
					dx, dy := x*8+i*2+1, y*8+j*2+1
					if dx*dx+dy*dy <= 64*radius*radius {
						n++
					}
				}
			}
			c := statusBlend(bg, fill, float64(n)/16)
			for k := range corners {
				xx, yy := x, y
				if k&1 == 0 {
					xx = radius - x - 1
				}
				if k&2 == 0 {
					yy = radius - y - 1
				}
				corners[k][yy*radius+xx] = c
			}
		}
	}
	for i, corner := range corners {
		x, y := r.left, r.top
		if i&1 != 0 {
			x = r.right - radius
		}
		if i&2 != 0 {
			y = r.bottom - radius
		}
		statusBitmap(dc, uintptr(x), uintptr(y), radius, radius, corner[:])
	}
}

func (p *statusWindow) drawButton(d *statusDrawItem) {
	t := statusColors(p.contrast)
	dc, r := d.dc, d.rect
	pressed, disabled := d.state&1 != 0, d.state&4 != 0
	bg, ink := t.canvas, t.ink
	text := ""
	label := r
	switch d.id {
	case trayOpen, trayRequest, traySetup, trayDiagnostics, traySendRequest, trayBrowser, trayBack, trayCodeHelp:
		switch d.id {
		case trayOpen:
			text = statusOpen
		case trayRequest:
			text = statusRequest
		case traySetup:
			text = statusSetup
		case trayDiagnostics:
			text = statusDiagnostics
		case traySendRequest:
			text = statusSend
		case trayBrowser:
			text = statusBrowser
		case trayBack:
			text = statusBack
		case trayCodeHelp:
			text = statusCodeHelp
		}
		primary := uint32(trayOpen)
		switch {
		case p.page == statusRequests:
			primary = traySendRequest
			if p.availability != sendReady {
				primary = trayBrowser
			}
		case p.origin == "":
			primary = traySetup
		case p.page == statusOverview:
			primary = trayDiagnostics
		}
		fill := t.secondary
		if d.id == primary {
			fill, ink = t.accent, t.onAccent
		}
		if disabled {
			fill, ink = t.rail, t.disabled
		} else if pressed {
			fill, ink = t.muted, t.canvas
		}
		statusRect(dc, r, bg)
		if p.contrast {
			statusRect(dc, r, ink)
			r.left++
			r.top++
			r.right--
			r.bottom--
		}
		statusAction(dc, r, bg, fill)
	case 2:
		if pressed {
			bg = t.secondary
		}
		statusRect(dc, r, bg)
		statusBitmap(dc, 8, 8, 24, 24, statusGlyph(-1, 24, bg, ink))
	default:
		i := int(d.id) - statusNav
		if i < 0 || i >= len(statusPages) {
			return
		}
		text = statusPages[i]
		active := i == p.page
		bg, ink = t.rail, t.muted
		if active || pressed {
			bg, ink = t.secondary, t.ink
			if p.contrast || pressed {
				bg, ink = t.accent, t.onAccent
			}
		}
		statusRect(dc, r, bg)
		if active {
			stripe := t.accent
			if p.contrast {
				stripe = t.onAccent
			}
			statusRect(dc, trayRect{0, 0, 4, r.bottom}, stripe)
		}
		statusBitmap(dc, 49, uintptr(r.bottom/2-26), 26, 26, statusGlyph(i, 26, bg, ink))
		label.top, label.bottom = r.bottom/2+2, r.bottom/2+26
	}
	if text != "" {
		old, _, _ := statusSelect.Call(dc, p.label)
		mode, _, _ := gdi32.NewProc("SetBkMode").Call(dc, 1)
		color, _, _ := statusTextColor.Call(dc, statusBGR(ink))
		statusText.Call(dc, uintptr(unsafe.Pointer(windows.StringToUTF16Ptr(text))), 0xffffffff, uintptr(unsafe.Pointer(&label)), 0x825) // center, vcenter, single line, no prefix
		statusTextColor.Call(dc, color)
		gdi32.NewProc("SetBkMode").Call(dc, mode)
		statusSelect.Call(dc, old)
	}
	if d.state&0x10 != 0 && d.state&0x200 == 0 { // ODS_FOCUS without ODS_NOFOCUSRECT
		r.left += 5
		r.top += 4
		r.right -= 5
		r.bottom -= 4
		user32.NewProc("DrawFocusRect").Call(dc, uintptr(unsafe.Pointer(&r)))
	}
}

func (w *trayWindow) dialog(text string) {
	foregroundTrayWindow.Call(uintptr(w.hwnd))
	trayMessageBox.Call(uintptr(w.hwnd), uintptr(unsafe.Pointer(windows.StringToUTF16Ptr(text))),
		uintptr(unsafe.Pointer(windows.StringToUTF16Ptr("VERNIMP Agent status"))), 0x10000) // MB_SETFOREGROUND
}
