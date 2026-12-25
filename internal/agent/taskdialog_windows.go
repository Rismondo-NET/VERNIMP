package agent

import (
	"encoding/binary"
	"errors"
	"path/filepath"
	"runtime"
	"unsafe"

	"golang.org/x/sys/windows"
)

// messageKind picks the picture of a message, so that a warning and a failure
// are not told by their words alone.
type messageKind int

const (
	messagePlain messageKind = iota
	messageWarning
	messageFailure
)

// message is one question or result: what it is about in one line, and what
// follows from it. An action makes it a question with Cancel beside it.
type message struct {
	kind    messageKind
	heading string
	text    string
	action  string
}

const (
	messageWindow = "VERNIMP Agent"
	messageAction = 100 // the button that does what the question asks
	messageCancel = 2   // IDCANCEL: Cancel, Esc and the close box
)

// show reports whether the action was chosen. A question that cannot be shown
// counts as cancelled.
func (m message) show() bool {
	useTrayDPI()
	button, err := m.taskDialog()
	if err != nil {
		return m.messageBox()
	}
	return m.action != "" && button == messageAction
}

// messageBox asks the same where Windows offers no task dialog, as on a server
// without the current common controls. Its buttons cannot name the action.
func (m message) messageBox() bool {
	const okCancel, secondDefault, foreground, ok = 0x1, 0x100, 0x10000, 1
	style := map[messageKind]uintptr{messagePlain: 0x40, messageWarning: 0x30, messageFailure: 0x10}[m.kind] | foreground
	if m.action != "" {
		style |= okCancel | secondDefault
	}
	button, _, _ := trayMessageBox.Call(0, uintptr(unsafe.Pointer(windows.StringToUTF16Ptr(m.heading+"\n\n"+m.text))),
		uintptr(unsafe.Pointer(windows.StringToUTF16Ptr(messageWindow))), style)
	return m.action != "" && button == ok
}

// taskDialog shows the message in the dialog Windows uses itself and returns
// the chosen button.
func (m message) taskDialog() (int32, error) {
	// The activation context below belongs to this thread.
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	leave, err := currentControls()
	if err != nil {
		return 0, err
	}
	defer leave()
	show := windows.NewLazySystemDLL("comctl32.dll").NewProc("TaskDialogIndirect")
	if err := show.Find(); err != nil {
		return 0, err
	}
	var icon windows.Handle
	if m.kind == messagePlain {
		size, _, _ := traySystemMetrics.Call(11) // SM_CXICON
		icon = brandIcon(trayHighContrast(), int(size))
		defer destroyTrayIcon(icon)
	}
	var pins runtime.Pinner
	defer pins.Unpin()
	config := m.config(icon, &pins)
	var button int32
	if result, _, _ := show.Call(uintptr(unsafe.Pointer(&config[0])), uintptr(unsafe.Pointer(&button)), 0, 0); uint32(result) != 0 {
		return 0, windows.Errno(uint32(result))
	}
	return button, nil
}

// config is TASKDIALOGCONFIG. Windows declares it without padding, which a Go
// struct cannot express.
func (m message) config(icon windows.Handle, pins *runtime.Pinner) []byte {
	const (
		useIconHandle = 0x2
		allowCancel   = 0x8
		sizeToContent = 0x01000000
		closeButton   = 0x20
		cancelButton  = 0x8
	)
	var c []byte
	number := func(n uint32) { c = binary.LittleEndian.AppendUint32(c, n) }
	address := func(p uintptr) { c = binary.LittleEndian.AppendUint64(c, uint64(p)) }
	text := func(s string) uintptr {
		p := windows.StringToUTF16Ptr(s)
		pins.Pin(p)
		return uintptr(unsafe.Pointer(p))
	}
	flags, picture := uint32(allowCancel|sizeToContent), uintptr(icon)
	switch {
	case m.kind == messageWarning:
		picture = 0xffff // TD_WARNING_ICON
	case m.kind == messageFailure:
		picture = 0xfffe // TD_ERROR_ICON
	case icon != 0:
		flags |= useIconHandle
	}
	common, count, buttons, first := uint32(closeButton), uint32(0), uintptr(0), uint32(0)
	if m.action != "" {
		list := binary.LittleEndian.AppendUint32(nil, messageAction)
		list = binary.LittleEndian.AppendUint64(list, uint64(text(m.action)))
		pins.Pin(&list[0])
		common, count, buttons, first = cancelButton, 1, uintptr(unsafe.Pointer(&list[0])), messageCancel
	}
	number(0) // the size, below
	address(0)
	address(0)
	number(flags)
	number(common)
	address(text(messageWindow))
	address(picture)
	address(text(m.heading))
	address(text(m.text))
	number(count)
	address(buttons)
	number(first)
	c = append(c, make([]byte, 84)...) // radio buttons, check box, details, footer, callback, width
	binary.LittleEndian.PutUint32(c, uint32(len(c)))
	return c
}

// currentControls gives this thread the controls Windows itself uses. A
// program gets the ones of Windows 2000 unless it asks. The request is the one
// inside shell32.dll, so the service and the tray, which are the same file,
// stay as they are.
func currentControls() (func(), error) {
	system, err := windows.GetSystemDirectory()
	if err != nil {
		return nil, err
	}
	request := struct {
		size, flags  uint32
		source       *uint16
		architecture uint16
		language     uint16
		directory    *uint16
		resource     uintptr
		application  *uint16
		module       windows.Handle
	}{
		flags:     0x4 | 0x8, // the directory and the resource are given
		source:    windows.StringToUTF16Ptr(filepath.Join(system, "shell32.dll")),
		directory: windows.StringToUTF16Ptr(system),
		resource:  124,
	}
	request.size = uint32(unsafe.Sizeof(request))
	context, _, err := kernel32.NewProc("CreateActCtxW").Call(uintptr(unsafe.Pointer(&request)))
	if context == 0 || context == uintptr(windows.InvalidHandle) {
		return nil, errors.Join(errors.New("the current Windows controls are not available"), err)
	}
	release := kernel32.NewProc("ReleaseActCtx")
	var cookie uintptr
	if ok, _, err := kernel32.NewProc("ActivateActCtx").Call(context, uintptr(unsafe.Pointer(&cookie))); ok == 0 {
		release.Call(context)
		return nil, err
	}
	return func() {
		kernel32.NewProc("DeactivateActCtx").Call(0, cookie)
		release.Call(context)
	}, nil
}
