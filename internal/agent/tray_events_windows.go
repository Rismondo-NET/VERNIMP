package agent

import (
	"slices"
	"unsafe"

	"golang.org/x/sys/windows"
)

// withoutAnswer is the last status with the local reason why the service gives
// none. A service that Windows starts again after it stopped by itself has not
// recovered yet, so its reason stays until Windows says that it runs.
func (s Status) withoutAnswer(state, exit uint32) Status {
	s.ADCSConsent = ""
	if state == windows.SERVICE_START_PENDING && s.Condition == conditionStopped && s.StopExit != 0 {
		return s
	}
	s.Condition, s.StopExit = serviceCondition(state), 0
	if state == windows.SERVICE_STOPPED {
		s.StopExit = exit
	}
	return s
}

// serviceState asks Windows for the state and the exit code that the service
// gave itself. It returns 0 if Windows gives no answer.
func serviceState(name string) (state, exit uint32) {
	m, err := windows.OpenSCManager(nil, nil, windows.SC_MANAGER_CONNECT)
	if err != nil {
		return 0, 0
	}
	defer windows.CloseServiceHandle(m)
	s, err := windows.OpenService(m, windows.StringToUTF16Ptr(name), windows.SERVICE_QUERY_STATUS)
	if err != nil {
		return 0, 0
	}
	defer windows.CloseServiceHandle(s)
	var status windows.SERVICE_STATUS
	if windows.QueryServiceStatus(s, &status) != nil {
		return 0, 0
	}
	if status.Win32ExitCode == uint32(windows.ERROR_SERVICE_SPECIFIC_ERROR) {
		exit = status.ServiceSpecificExitCode
	}
	return status.CurrentState, exit
}

// serviceCondition says that the service runs or is stopped only when Windows
// said so. A service that is starting or stopping is neither.
func serviceCondition(state uint32) string {
	switch state {
	case windows.SERVICE_RUNNING:
		return conditionSilent
	case windows.SERVICE_STOPPED:
		return conditionStopped
	}
	return conditionUnknown
}

// panelProc serves the status window and its body, whose controls report to
// it in the same way.
func (w *trayWindow) panelProc(hwnd uintptr, message uint32, wParam, lParam uintptr) uintptr {
	p := &w.panel
	point := trayPoint{int32(int16(lParam)), int32(int16(lParam >> 16))}
	switch message {
	case 0x14: // WM_ERASEBKGND
		if hwnd == p.body {
			p.paintBody(wParam)
		} else {
			p.paintBackground(wParam)
		}
		return 1
	case 0x134, 0x138: // WM_CTLCOLORLISTBOX, WM_CTLCOLORSTATIC
		return p.staticColors(wParam, lParam)
	case 0x2b: // WM_DRAWITEM
		if lParam != 0 {
			p.drawItem(*(**statusDrawItem)(unsafe.Pointer(&lParam)))
			return 1
		}
	case 0x111: // WM_COMMAND
		w.panelCommand(wParam, lParam)
		return 0
	}
	if hwnd == p.hwnd {
		switch message {
		case wmClose:
			w.closeStatus()
			return 0
		case 0x84: // WM_NCHITTEST: drag the header, leaving the close button clickable.
			user32.NewProc("ScreenToClient").Call(hwnd, uintptr(unsafe.Pointer(&point)))
			if point.y >= 0 && point.y < p.px(48) && point.x >= 0 && point.x < p.width-p.px(48) {
				return 2
			}
		case 0x2e0: // WM_DPICHANGED: the window moved to a display with another scale.
			w.rescale(monitorArea(hwnd))
			return 0
		case 6: // WM_ACTIVATE
			p.activate(wParam&0xffff != 0)
		case 7: // WM_SETFOCUS
			p.resumeFocus()
			return 0
		case 0x200, 0x201, 0x202, 0x215: // pointer moved, button down and up, capture lost
			p.dragScroll(message, point)
			return 0
		case trayHover:
			if _, own := p.texts[wParam]; own {
				p.hover(wParam, p.list, lParam == 1)
			}
			return 0
		case trayPaintPicker:
			p.paintControl(wParam, lParam)
			return 0
		case trayPickRow:
			if row := rowAt(p.list, point); wParam == p.list && row >= 0 {
				if at, _, _ := traySend.Call(p.list, 0x188, 0, 0); int(int32(at)) == row { // LB_GETCURSEL
					w.openRequest(row)
				}
			}
			return 0
		}
	}
	result, _, _ := defTrayWindowProc.Call(hwnd, uintptr(message), wParam, lParam)
	return result
}

// panelCommand follows the controls. A command counts only with the handle of
// the control that it names.
func (w *trayWindow) panelCommand(wParam, lParam uintptr) {
	p := &w.panel
	id, code := uint16(wParam), wParam>>16
	switch {
	case id == trayList && lParam == p.list:
		switch code {
		case 1: // LBN_SELCHANGE
			p.reveal()
		case 2: // LBN_DBLCLK, also how assistive software opens an entry
			at, _, _ := traySend.Call(p.list, 0x188, 0, 0)
			w.openRequest(int(int32(at)))
		}
		return
	case id == trayDestination && lParam == p.picker:
		switch code {
		case 1: // CBN_SELCHANGE
			if p.readDestination() {
				p.selectPage(statusRequests) // The send action follows the choice.
			}
		case 8: // CBN_CLOSEUP: the list may have kept its field in place.
			p.selectPage(p.page)
		}
		return
	case code != 0: // Ignore double-click and focus notifications.
		return
	case id == 1: // IsDialogMessage sends IDOK on Enter.
		focus, _, _ := trayFocused.Call()
		switch {
		case focus == 0 || p.texts[focus] == 0 && focus != p.list && focus != p.picker && !slices.Contains(p.nav[:], focus):
		case focus == p.list:
			at, _, _ := traySend.Call(p.list, 0x188, 0, 0)
			w.openRequest(int(int32(at)))
		case focus != p.picker && usableControl(focus):
			traySend.Call(focus, 0xf5, 0, 0) // BM_CLICK
		}
		return
	case int(id) >= statusNav && int(id)-statusNav < len(statusPages):
		page := int(id) - statusNav
		p.notice, p.browser, p.compose = trayNotice{}, false, false
		w.forgetRequestCode()
		p.selectPage(page)
		w.updateStatus()
		return
	}
	_, parts := p.pageContent()
	offered := func(h uintptr) bool {
		return lParam == h && slices.Contains(parts.actions, h) && usableControl(h)
	}
	switch id {
	case 2:
		w.closeStatus()
	case trayOpen, trayRequest, trayDiagnostics, trayServices:
		if offered(map[uint16]uintptr{trayOpen: p.open, trayRequest: p.request, trayDiagnostics: p.diagnostics, trayServices: p.services}[id]) {
			w.launch(uintptr(id))
		}
	case traySendRequest:
		if offered(p.send) {
			w.beginSend()
		}
	case trayBrowser:
		if offered(p.browserButton) {
			w.launch(trayBrowser)
		}
	case trayLink:
		if lParam == p.link && parts.form && parts.browser && usableControl(p.link) {
			w.launch(trayBrowser)
		}
	case trayCodeHelp:
		if offered(p.codeHelp) {
			if code, validity := w.requestCodeView(); code != "" {
				w.dialog(requestCodeDialog(requestHostName(w.snapshot()), code, validity))
			}
		}
	case trayBack:
		switch {
		case lParam != p.back:
		case p.notice.title != "":
			p.notice = trayNotice{}
			p.selectPage(p.page)
			w.updateStatus()
		case offered(p.back):
			w.leaveRequest()
		}
	}
}

// handleKeys gives the window the keys of a dialog. It reports whether the
// message is done.
func (p *statusWindow) handleKeys(m *trayMessage) bool {
	if p.staleEnter(m) {
		return true
	}
	switch m.message {
	case 0x100: // WM_KEYDOWN
		if m.wParam == 27 { // Esc leaves a step first. A new press closes the window.
			open, _, _ := traySend.Call(p.picker, 0x157, 0, 0) // CB_GETDROPPEDSTATE
			if again := m.lParam&(1<<30) != 0; open == 0 && (again || usableControl(p.back)) {
				if !again {
					traySend.Call(p.back, 0xf5, 0, 0) // BM_CLICK
				}
				return true
			}
		}
		if p.navigate(m.wParam) || p.scrollKey(m.wParam) {
			return true
		}
	case 0x20a: // WM_MOUSEWHEEL
		if open, _, _ := traySend.Call(p.picker, 0x157, 0, 0); open == 0 { // An open list keeps its own wheel.
			p.scrollTo(p.offset - int32(int16(m.wParam>>16))*p.tx(60)/120)
			return true
		}
	}
	used, _, _ := trayDialogMessage.Call(p.hwnd, uintptr(unsafe.Pointer(m)))
	if used != 0 && m.message == 0x100 && m.wParam == 9 { // Tab
		p.reveal()
	}
	return used != 0
}

// usableControl reports whether a person can use a control right now.
func usableControl(h uintptr) bool {
	style, _, _ := user32.NewProc("GetWindowLongW").Call(h, ^uintptr(15)) // GWL_STYLE
	return h != 0 && style&0x18000000 == 0x10000000                       // WS_VISIBLE without WS_DISABLED
}

// staleEnter takes away an Enter that the person did not press anew: Windows
// repeats a held key, and every repetition would use the focused button again.
func (p *statusSurface) staleEnter(m *trayMessage) bool {
	const enter = 13
	switch {
	case m.wParam != enter:
	case m.message == 0x101: // WM_KEYUP
		p.enterHeld = false
	case m.message == 0x100: // WM_KEYDOWN
		return p.enterHeld || m.lParam&(1<<30) != 0 // it was already down
	}
	return false
}

// dropKeys ends what was typed before a prompt was answered or a window came
// to the front. An Enter that is still down counts only once it was released.
func (p *statusSurface) dropKeys() {
	var m trayMessage
	for {
		if ok, _, _ := user32.NewProc("PeekMessageW").Call(uintptr(unsafe.Pointer(&m)), 0, 0x100, 0x109, 1); ok == 0 { // WM_KEYFIRST to WM_KEYLAST, PM_REMOVE
			break
		}
	}
	p.enterHeld = enterDown()
}

func enterDown() bool {
	down, _, _ := user32.NewProc("GetAsyncKeyState").Call(13)
	return down&0x8000 != 0
}

// activate notes what had the focus when another window comes to the front.
// Back in front, an Enter that was released over there is not held any more.
func (p *statusSurface) activate(front bool) {
	if front {
		p.enterHeld = p.enterHeld && enterDown()
		return
	}
	focus, _, _ := trayFocused.Call()
	if own, _, _ := user32.NewProc("IsChild").Call(p.hwnd, focus); own != 0 {
		p.resume = focus
	}
}

// resumeFocus gives the focus back to that control. Windows gives it to the
// window itself, where Enter does nothing.
func (p *statusSurface) resumeFocus() {
	if usableControl(p.resume) {
		trayFocus.Call(p.resume)
	}
}
