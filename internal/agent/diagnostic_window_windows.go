package agent

import (
	"context"
	"errors"
	"fmt"
	"io"
	"runtime"
	"strings"
	"unicode"
	"unicode/utf8"
	"unsafe"

	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/requesttrack"
	"golang.org/x/sys/windows"
)

// Every refusal before the elevated window opens has the same two facts.
const nothingInspected = "Nothing was read and nothing was sent."

var (
	noticeForeignTray = trayNotice{page: statusCertificates, title: "This isn’t the installed tray", tone: toneRefused,
		text: nothingInspected + " Exit this tray. The installed tray starts at the next Windows sign-in."}
	noticeUnreadableTray = trayNotice{page: statusCertificates, title: "The installed tray can’t be checked", tone: toneRefused, retry: true,
		text: nothingInspected + " The agent may be updating. Wait a minute, then try again. If this stays, exit this tray. The installed tray starts at the next Windows sign-in."}
	noticeReplacedTray = trayNotice{page: statusCertificates, title: "The agent was updated", tone: toneWaiting,
		text: nothingInspected + " This older tray closes and starts again as the installed version. Then choose Show certificates… again."}
	noticeStuckTray = trayNotice{page: statusCertificates, title: "The updated tray didn’t start", tone: toneRefused, retry: true,
		text: nothingInspected + " Try again, or exit this older tray. The installed tray starts at the next Windows sign-in."}
	noticeOpenInspection = trayNotice{page: statusCertificates, title: "The window is already open", tone: toneWaiting,
		text: "Use the window Certificates on this computer, or close it before you open another."}
	noticeDeclined = trayNotice{page: statusCertificates, title: "Administrator access wasn’t allowed", tone: toneRefused, retry: true,
		text: nothingInspected + " The Windows prompt was declined, or this account can’t approve it. Choose Try again, or ask an administrator."}
	noticeLostDraft = trayNotice{page: statusRequests, title: "The selection can’t be used", tone: toneRefused,
		text: "Nothing was sent. A request may be waiting, or the selection expired. Check your requests, then show the certificates again."}
)

// Windows reports a declined prompt with its own code. Give every other
// failure its number instead of guessing at a policy.
func inspectionRefused(err error) trayNotice {
	if errors.Is(err, windows.ERROR_CANCELLED) {
		return noticeDeclined
	}
	n := trayNotice{page: statusCertificates, title: "Windows didn’t open the certificates", tone: toneRefused, retry: true,
		text: nothingInspected + " Windows gave no reason. Try again."}
	var code windows.Errno
	if errors.As(err, &code) && code != 0 {
		if code == windows.ERROR_ACCESS_DISABLED_BY_POLICY {
			n.retry = false // Trying again can't change a policy.
			n.text = fmt.Sprintf("%s A Windows policy blocked it. Ask an administrator about Windows error %d.", nothingInspected, uint32(code))
			return n
		}
		n.text = fmt.Sprintf("%s If it keeps failing, give an administrator Windows error %d.", nothingInspected, uint32(code))
	}
	return n
}

// startElevated asks Windows for administrator access. The caller passes
// only the checked installed image and its fixed command.
func startElevated(owner windows.Handle, exe, args, directory string) (windows.Handle, error) {
	info := shellExecuteInfo{
		// SEE_MASK_NOCLOSEPROCESS | SEE_MASK_NOASYNC | SEE_MASK_FLAG_NO_UI.
		// The last one leaves a refusal to this window, which names the cause.
		mask: 0x40 | 0x100 | 0x400,
		hwnd: owner, verb: windows.StringToUTF16Ptr("runas"),
		file: windows.StringToUTF16Ptr(exe), parameters: windows.StringToUTF16Ptr(args),
		directory: windows.StringToUTF16Ptr(directory), show: windows.SW_SHOWNORMAL,
	}
	info.size = uint32(unsafe.Sizeof(info))
	if ok, _, err := shellExecuteEx.Call(uintptr(unsafe.Pointer(&info))); ok == 0 {
		return 0, err
	}
	if info.process == 0 {
		return 0, errors.New("windows returned no process")
	}
	return info.process, nil
}

// Keep the report in the interactive administrator's process. No path, URL,
// certificate name or report data comes from the tray user. An empty notice
// means that the elevated window was started.
func (w *trayWindow) showInstalledDiagnostics() trayNotice {
	w.reloadMu.Lock()
	image, paths := w.reload.image(), w.reload.paths
	if image == trayImageReplaced {
		w.reloadAsked = true // The polling goroutine starts the installed tray.
	}
	w.reloadMu.Unlock()
	switch image {
	case trayImageForeign:
		return noticeForeignTray
	case trayImageUnknown:
		return noticeUnreadableTray
	case trayImageReplaced:
		return noticeReplacedTray
	}
	if w.inspection != nil {
		return noticeOpenInspection
	}
	s := w.snapshot()
	review := draftReview{host: s.Hostname, server: s.Server, scope: s.RequestScope, opened: w.clock.Now()}
	args := "diagnostics-window"
	id := newTrayTag()
	pipe, pipeErr := createSelectionPipe(id)
	if pipeErr == nil {
		args += " " + id
	}
	process, err := w.elevate(w.owner(), paths.trayExecutable(), args, paths.trayDir())
	if err != nil {
		if pipeErr == nil {
			windows.CloseHandle(pipe)
		}
		return inspectionRefused(err)
	}
	// No message parameters can supply a selection. Only this process
	// handle can complete the one outstanding inspection.
	done := make(chan draftReview, 1)
	w.inspection = done
	go func() {
		defer windows.CloseHandle(process)
		ctx, cancel := clock.WithTimeout(context.Background(), draftLifetime)
		returned := make(chan string, 1)
		if pipeErr == nil {
			go func() { returned <- receiveSelection(ctx, pipe, process) }()
		}
		var code uint32
		if event, err := windows.WaitForSingleObject(process, windows.INFINITE); err == nil && event == windows.WAIT_OBJECT_0 && windows.GetExitCodeProcess(process, &code) == nil {
			review.draft = inventoryDraft(code)
		}
		cancel()
		if pipeErr == nil {
			review.selection = <-returned
		}
		done <- review
		postTrayMessage.Call(uintptr(w.hwnd), trayInspectionReady, 0, 0)
	}()
	return trayNotice{}
}

// DiagnosticsWindow never launches a browser or forwards the report to the service.
func DiagnosticsWindow(c clock.Clock, id string) (uint32, error) {
	if !windows.GetCurrentProcessToken().IsElevated() {
		return 0, errors.New("local inspection requires Windows administrator access")
	}
	useTrayDPI() // Before the first window or metric of this process.
	freeTrayConsole.Call()
	var selection draftReview
	err := runInventoryWindow(func() inventoryView {
		var view inventoryView

		if err := readDiagnostics(io.Discard, c, &view); err != nil {
			return inventoryView{text: inventoryFailure(err)}
		}
		view.at = c.Now()
		if !requesttrack.Valid(id) {
			view.choices = nil
		}

		return view
	}, &selection, nil)
	if err == nil && selection.draft != 0 {
		// An empty digest on return makes the tray explain the failed handoff.
		returnSelection(id, selection.selection)
	}
	return uint32(selection.draft), err
}

// inventoryFailure turns the reason into a sentence with a next step.
func inventoryFailure(err error) string {
	reason := err.Error()
	first, size := utf8.DecodeRuneInString(reason)
	reason = string(unicode.ToUpper(first)) + strings.TrimSuffix(reason[size:], ".") + "."
	return reason + "\n\nNothing was sent. Close this window, wait a minute, then choose Show certificates… in the tray again."
}

func runInventoryWindow(read func() inventoryView, selection *draftReview, hidden func(*inventoryControls)) error {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	const ready = 0x8001
	const wmSize = 5
	var controls inventoryControls
	var closed bool
	// The callback never dereferences a message parameter. Only the local
	// inspection goroutine can supply the text for a ready notification.
	result := make(chan inventoryView, 1)
	callback := windows.NewCallback(func(hwnd uintptr, msg uint32, w, l uintptr) uintptr {
		if controls.detail != 0 && hwnd == controls.detail {
			return controls.detailProc(msg, w, l)
		}
		switch msg {
		case 0x14: // WM_ERASEBKGND
			controls.paintBackground(w)
			return 1
		case 0x134, 0x138: // WM_CTLCOLORLISTBOX, WM_CTLCOLORSTATIC
			return controls.colors(w, l)
		case 0x2b: // WM_DRAWITEM: an entry changed. Its control draws itself.
			controls.redrawList(w)
			return 1
		case trayHover:
			if _, own := controls.texts[w]; own {
				controls.hover(w, controls.list, l == 1)
			}
			return 0
		case trayPaintPicker:
			controls.paintControl(w, l)
			return 0
		case 0x1a, 0x15: // settings or system colours changed
			if controls.hwnd != 0 {
				controls.followLook()
			}
		case 7: // WM_SETFOCUS
			controls.resumeFocus()
			return 0
		case 6: // WM_ACTIVATE: a change may have come while another account's desktop was open.
			controls.activate(w&0xffff != 0)
			if controls.hwnd != 0 && controls.currentLook() != controls.look {
				controls.followLook()
			}
		case 0x2e0: // WM_DPICHANGED: the window moved to a display with another scale.
			controls.rescale(windowDPI(hwnd))
			return 0
		case wmSize:
			if w != 1 && controls.hwnd != 0 { // SIZE_MINIMIZED has no usable client area.
				controls.resizePane()
			}
			return 0
		case 0x200, 0x201, 0x202, 0x215: // pointer moved, button down and up, capture lost
			controls.dragScroll(msg, trayPoint{int32(int16(l)), int32(int16(l >> 16))})
			return 0
		case ready:
			select {
			case view := <-result:
				controls.populate(view)
				if hidden != nil {
					hidden(&controls)
					if !closed {
						postTrayMessage.Call(hwnd, wmClose, 0, 0)
					}
				} else if focus, _, _ := trayFocused.Call(); focus == hwnd {
					trayFocus.Call(controls.list)
				}
			default:
			}
			return 0
		case 0x111: // WM_COMMAND
			if at := int(w) - inventoryTab; at >= 0 && at < len(controls.tabs) && l != 0 && l == controls.tabs[at] {
				if at != controls.mode {
					controls.changeSection(at)
				}
				return 0
			}
			if l != 0 && l == controls.list && w>>16 == 1 {
				controls.selectRow()
				return 0
			}
			if w == 1 { // Enter on a focused button only.
				focus, _, _ := trayFocused.Call()
				if usableControl(focus) && (focus == controls.review || focus == controls.request || focus == controls.cancel) {
					traySend.Call(focus, 0xf5, 0, 0)
				}
				return 0
			}
			if l != 0 && (l == controls.binding || l == controls.purpose) {
				controls.pickerCommand(l, w>>16)
				return 0
			}
			if w == inventoryRequest && l == controls.request && usableControl(l) {
				controls.startRequest()
				return 0
			}
			if w == inventoryCancel && l == controls.cancel && usableControl(l) {
				controls.cancelRequest()
				return 0
			}
			if w == inventoryReview && l == controls.review && usableControl(l) && controls.canReview() {
				c := controls.view.choices[controls.selected]
				selection.draft = controls.draft
				selection.selection = requesttrack.Selection(controls.view.status.RequestScope, c.destination, c.fingerprint, c.place)
				destroyTrayWindow.Call(hwnd)
			}
			return 0
		case 2: // WM_DESTROY
			closed = true
			return 0
		}
		v, _, _ := defTrayWindowProc.Call(hwnd, uintptr(msg), w, l)
		return v
	})
	module, _, _ := getTrayModule.Call(0)
	name := windows.StringToUTF16Ptr("VernimpLocalInventory")
	cursor, _, _ := user32.NewProc("LoadCursorW").Call(0, 32512)
	cls := trayClass{proc: callback, module: windows.Handle(module), cursor: windows.Handle(cursor), className: name}
	cls.size = uint32(unsafe.Sizeof(cls))
	if ok, _, err := registerTrayClass.Call(uintptr(unsafe.Pointer(&cls))); ok == 0 {
		return err
	}
	defer func() { unregisterTrayClass.Call(uintptr(unsafe.Pointer(name)), module) }()
	const useDefault = 0x80000000
	hwnd, _, err := createTrayWindow.Call(0, uintptr(unsafe.Pointer(name)), uintptr(unsafe.Pointer(windows.StringToUTF16Ptr("Certificates on this computer"))),
		0x02cf0000, useDefault, 0, inventoryWidth+16, inventoryHeight+39, 0, 0, module, 0)
	if hwnd == 0 {
		return err
	}
	defer controls.freePane() // After the window, whose controls use the fonts.
	defer func() {
		if !closed {
			destroyTrayWindow.Call(hwnd)
		}
	}()
	if !controls.create(hwnd, module) {
		return errors.New("cannot create the local request controls")
	}
	if hidden == nil {
		controls.openingSize()
	}
	controls.loading()
	controls.resizePane()
	if hidden == nil {
		// Windows decides from the last input whether focus starts out visible.
		traySend.Call(hwnd, wmChangeUIState, 3, 0) // UIS_INITIALIZE
		trayShow.Call(hwnd, windows.SW_SHOWNORMAL)
		trayFocus.Call(hwnd) // The list takes over once it has something to show.
		controls.dropKeys()  // An Enter from the Windows prompt is not for this window.
	}
	go func() {
		result <- read()
		postTrayMessage.Call(hwnd, ready, 0, 0)
	}()
	for !closed {
		var m trayMessage
		n, _, err := getTrayMessage.Call(uintptr(unsafe.Pointer(&m)), 0, 0, 0)
		if int32(n) < 0 {
			return err
		}
		if n == 0 {
			break
		}
		if controls.handleKeys(&m) {
			continue
		}
		user32.NewProc("TranslateMessage").Call(uintptr(unsafe.Pointer(&m)))
		dispatchTrayMessage.Call(uintptr(unsafe.Pointer(&m)))
	}
	return nil
}
