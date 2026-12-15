package agent

import (
	"errors"
	"os"
	"runtime"
	"strings"
	"unsafe"

	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"golang.org/x/sys/windows"
)

// Keep the report in the interactive administrator's process. No path, URL,
// certificate name, report data or other input comes from the tray user.
func showInstalledDiagnostics(owner uintptr) bool {
	tray := installedTray()
	if tray.running == nil {
		return false
	}
	exe := tray.paths.trayExecutable()
	if current := trayImageInfo(exe); current == nil || !os.SameFile(tray.running, current) {
		return false
	}
	result, _, _ := openConsoleURL.Call(owner,
		uintptr(unsafe.Pointer(windows.StringToUTF16Ptr("runas"))),
		uintptr(unsafe.Pointer(windows.StringToUTF16Ptr(exe))),
		uintptr(unsafe.Pointer(windows.StringToUTF16Ptr("diagnostics-window"))),
		uintptr(unsafe.Pointer(windows.StringToUTF16Ptr(tray.paths.trayDir()))), windows.SW_SHOWNORMAL)
	return result > 32
}

// DiagnosticsWindow never launches a browser or forwards the report to the service.
func DiagnosticsWindow(c clock.Clock) error {
	if !windows.GetCurrentProcessToken().IsElevated() {
		return errors.New("local inspection requires Windows administrator access")
	}
	freeTrayConsole.Call()
	return runInventoryWindow(func() string {
		var report strings.Builder
		if err := LocalDiagnostics(&report, c); err != nil {
			return "Could not read the local certificates and bindings.\n\n" + err.Error()
		}
		return report.String()
	}, false)
}

func runInventoryWindow(read func() string, hidden bool) error {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	const ready = 0x8001
	const wmSize = 5
	var edit uintptr
	var closed bool
	// The callback never dereferences a message parameter. Only the local
	// inspection goroutine can supply the text for a ready notification.
	result := make(chan string, 1)
	layout := func(hwnd uintptr) {
		if edit == 0 {
			return
		}
		var r trayRect
		user32.NewProc("GetClientRect").Call(hwnd, uintptr(unsafe.Pointer(&r)))
		user32.NewProc("MoveWindow").Call(edit, 16, 14, uintptr(max(1, r.right-32)), uintptr(max(1, r.bottom-28)), 1)
	}
	callback := windows.NewCallback(func(hwnd uintptr, msg uint32, w, l uintptr) uintptr {
		switch msg {
		case wmSize:
			layout(hwnd)
			return 0
		case ready:
			select {
			case text := <-result:
				text = strings.ReplaceAll(strings.ReplaceAll(text, "\r\n", "\n"), "\n", "\r\n")
				user32.NewProc("SetWindowTextW").Call(edit, uintptr(unsafe.Pointer(windows.StringToUTF16Ptr(text))))
				traySend.Call(edit, 0xb1, 0, 0) // EM_SETSEL
				if hidden {
					postTrayMessage.Call(hwnd, wmClose, 0, 0)
				}
			default:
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
		0x00cf0000, useDefault, 0, 820, 620, 0, 0, module, 0)
	if hwnd == 0 {
		return err
	}
	defer func() {
		if !closed {
			destroyTrayWindow.Call(hwnd)
		}
	}()
	// A native read-only edit provides scrolling, selection and screen reader access.
	edit, _, err = createTrayWindow.Call(0, uintptr(unsafe.Pointer(windows.StringToUTF16Ptr("EDIT"))),
		uintptr(unsafe.Pointer(windows.StringToUTF16Ptr("Reading local certificates and service bindings…"))),
		0x503108c4, 0, 0, 0, 0, hwnd, 1, module, 0)
	if edit == 0 {
		return err
	}
	traySend.Call(edit, 0xc5, 2<<20, 0) // EM_SETLIMITTEXT
	font := statusFont(-17, 400)
	if font != 0 {
		defer deleteTrayBitmap.Call(font)
		traySend.Call(edit, 0x30, font, 1)
	}
	layout(hwnd)
	if !hidden {
		user32.NewProc("ShowWindow").Call(hwnd, windows.SW_SHOWNORMAL)
		user32.NewProc("SetFocus").Call(edit)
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
		user32.NewProc("TranslateMessage").Call(uintptr(unsafe.Pointer(&m)))
		dispatchTrayMessage.Call(uintptr(unsafe.Pointer(&m)))
	}
	return nil
}
