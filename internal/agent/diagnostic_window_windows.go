package agent

import (
	"context"
	"errors"
	"io"
	"os"
	"runtime"
	"unsafe"

	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/requesttrack"
	"golang.org/x/sys/windows"
)

// Keep the report in the interactive administrator's process. No path, URL,
// certificate name or report data comes from the tray user.
func (w *trayWindow) showInstalledDiagnostics() bool {
	tray := installedTray()
	if tray.running == nil {
		return false
	}
	exe := tray.paths.trayExecutable()
	if current := trayImageInfo(exe); current == nil || !os.SameFile(tray.running, current) {
		return false
	}
	if w.inspection != nil {
		w.dialog("Close the current inspection before opening another.")
		return true
	}
	s := w.snapshot()
	review := draftReview{host: s.Hostname, server: s.Server, scope: s.RequestScope, opened: w.clock.Now()}
	args := "diagnostics-window"
	id := newTrayTag()
	pipe, pipeErr := createSelectionPipe(id)
	if pipeErr == nil {
		args += " " + id
	}
	info := shellExecuteInfo{
		mask: 0x40 | 0x100, // SEE_MASK_NOCLOSEPROCESS | SEE_MASK_NOASYNC
		hwnd: w.hwnd, verb: windows.StringToUTF16Ptr("runas"),
		file: windows.StringToUTF16Ptr(exe), parameters: windows.StringToUTF16Ptr(args),
		directory: windows.StringToUTF16Ptr(tray.paths.trayDir()), show: windows.SW_SHOWNORMAL,
	}
	info.size = uint32(unsafe.Sizeof(info))
	if ok, _, _ := shellExecuteEx.Call(uintptr(unsafe.Pointer(&info))); ok == 0 || info.process == 0 {
		if pipeErr == nil {
			windows.CloseHandle(pipe)
		}
		return false
	}
	// No message parameters can supply a selection. Only this process
	// handle can complete the one outstanding inspection.
	done := make(chan draftReview, 1)
	w.inspection = done
	go func() {
		defer windows.CloseHandle(info.process)
		ctx, cancel := clock.WithTimeout(context.Background(), draftLifetime)
		returned := make(chan string, 1)
		if pipeErr == nil {
			go func() { returned <- receiveSelection(ctx, pipe, info.process) }()
		}
		var code uint32
		if event, err := windows.WaitForSingleObject(info.process, windows.INFINITE); err == nil && event == windows.WAIT_OBJECT_0 && windows.GetExitCodeProcess(info.process, &code) == nil {
			review.draft = inventoryDraft(code)
		}
		cancel()
		if pipeErr == nil {
			review.selection = <-returned
		}
		done <- review
		postTrayMessage.Call(uintptr(w.hwnd), trayInspectionReady, 0, 0)
	}()
	return true
}

// DiagnosticsWindow never launches a browser or forwards the report to the service.
func DiagnosticsWindow(c clock.Clock, id string) (uint32, error) {
	if !windows.GetCurrentProcessToken().IsElevated() {
		return 0, errors.New("local inspection requires Windows administrator access")
	}
	freeTrayConsole.Call()
	var selection draftReview
	err := runInventoryWindow(func() inventoryView {
		var view inventoryView

		if err := readDiagnostics(io.Discard, c, &view); err != nil {
			return inventoryView{text: "Could not read the local certificates and bindings.\n\n" + err.Error()}
		}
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
		switch msg {
		case 0x14: // WM_ERASEBKGND
			var r trayRect
			user32.NewProc("GetClientRect").Call(hwnd, uintptr(unsafe.Pointer(&r)))
			t := statusColors(controls.contrast)
			statusRect(w, r, t.canvas)
			statusRect(w, trayRect{20, 115, r.right - 20, 116}, t.secondary)
			span := min(int32(196), (r.right-40)/3)
			x := 20 + int32(controls.mode)*span
			statusRect(w, trayRect{x, 113, x + span - 8, 116}, t.accent)
			return 1
		case 0x134, 0x138, 0x133, 0x135: // CTLCOLOR list box, static, edit and radio
			return controls.colors(w, l)
		case 0x1a, 0x15: // settings or system colours changed
			controls.contrast = trayHighContrast()
			user32.NewProc("InvalidateRect").Call(hwnd, 0, 1)
		case wmSize:
			if w != 1 && controls.parent != 0 { // SIZE_MINIMIZED has no usable client area.
				controls.resizePane()
			}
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
				}
			default:
			}
			return 0
		case 0x111: // WM_COMMAND
			if w >= inventoryTab && w < inventoryTab+3 && l != 0 && l == controls.tabs[w-inventoryTab] {
				controls.changeSection(int(w - inventoryTab))
				user32.NewProc("InvalidateRect").Call(hwnd, 0, 1)
				return 0
			}
			if l != 0 && l == controls.list && w>>16 == 1 {
				controls.selectRow()
				return 0
			}
			if w == 1 { // Enter on the focused Review button only.
				focus, _, _ := user32.NewProc("GetFocus").Call()
				if focus != 0 && focus == controls.review {
					traySend.Call(focus, 0xf5, 0, 0)
				}
				return 0
			}
			if w>>16 == 1 && l != 0 && (l == controls.binding || l == controls.purpose) {
				controls.preview()
			}
			if w == inventoryReview && l != 0 && l == controls.review && controls.canReview() {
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
	cls := trayClass{proc: callback, module: windows.Handle(module), cursor: windows.Handle(cursor), className: name, background: 6}
	cls.size = uint32(unsafe.Sizeof(cls))
	if ok, _, err := registerTrayClass.Call(uintptr(unsafe.Pointer(&cls))); ok == 0 {
		return err
	}
	defer func() { unregisterTrayClass.Call(uintptr(unsafe.Pointer(name)), module) }()
	const useDefault = 0x80000000
	hwnd, _, err := createTrayWindow.Call(0, uintptr(unsafe.Pointer(name)), uintptr(unsafe.Pointer(windows.StringToUTF16Ptr("VERNIMP  ·  Certificates and bindings on this computer"))),
		0x02cf0000, useDefault, 0, 960, 654, 0, 0, module, 0)
	if hwnd == 0 {
		return err
	}
	defer func() {
		if !closed {
			destroyTrayWindow.Call(hwnd)
		}
	}()
	// A native read-only edit provides scrolling, selection and screen reader access.
	edit, _, err := createTrayWindow.Call(0, uintptr(unsafe.Pointer(windows.StringToUTF16Ptr("EDIT"))),
		uintptr(unsafe.Pointer(windows.StringToUTF16Ptr("Reading local certificates and service bindings…"))),
		0x50210944, 0, 0, 0, 0, hwnd, 10, module, 0) // ES_NOHIDESEL
	if edit == 0 {
		return err
	}
	traySend.Call(edit, 0xc5, 2<<20, 0) // EM_SETLIMITTEXT
	font := statusFont(-17, 400)
	if font != 0 {
		defer deleteTrayBitmap.Call(font)
		traySend.Call(edit, 0x30, font, 1)
	}
	defer controls.freePane()
	if !controls.create(hwnd, module, edit, font) {
		return errors.New("cannot create the local request controls")
	}
	controls.resizePane()
	if hidden == nil {
		user32.NewProc("ShowWindow").Call(hwnd, windows.SW_SHOWNORMAL)
		user32.NewProc("SetFocus").Call(controls.list)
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
		if m.message == 0x100 && m.wParam == 27 {
			destroyTrayWindow.Call(hwnd)
			continue
		}
		if handled, _, _ := trayDialogMessage.Call(hwnd, uintptr(unsafe.Pointer(&m))); handled != 0 {
			continue
		}
		user32.NewProc("TranslateMessage").Call(uintptr(unsafe.Pointer(&m)))
		dispatchTrayMessage.Call(uintptr(unsafe.Pointer(&m)))
	}
	return nil
}
