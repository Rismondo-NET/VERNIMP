package agent

import (
	"errors"
	"os"
	"strings"
	"unsafe"

	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"golang.org/x/sys/windows"
)

// Exit codes of the Installed apps uninstall. 1602 is the Windows
// Installer code for a user who cancelled, which deployment tools know.
const (
	uninstallExitFailed    = 1
	uninstallExitCancelled = 1602
)

const (
	uninstallKeeps = "The identity of this computer, the journal and every certificate the agent installed stay. " +
		"If you install the agent again, it continues with them."
	uninstallQuestion = "The agent service, the tray and the program files are removed.\n\n" + uninstallKeeps + "\n\n" +
		"To stop using this computer in VERNIMP, also remove it in the console under Systems, Agents."
	uninstallRestart = "\n\nWindows removes the remaining program files at the next restart."
	uninstallAgain   = "\n\nResolve this, then uninstall again from Installed apps. If the entry is gone, run vernimp-agent.exe uninstall as administrator from a verified copy of the agent package."
)

// uninstallPrompt is the interactive flow with its Windows calls replaced
// in tests.
type uninstallPrompt struct {
	elevated  func() bool
	relaunch  func() (uint32, error)
	show      func(message) bool // reports whether the action was chosen
	uninstall func() (UninstallResult, error)
	// notice adds what the confirmation must also say, "" for nothing.
	notice func() string
}

func (u uninstallPrompt) run() int {
	if !u.elevated() {
		code, err := u.relaunch()
		if errors.Is(err, windows.ERROR_CANCELLED) {
			return uninstallExitCancelled
		}
		if err != nil {
			return u.failed("Windows did not start the uninstall as administrator: " + err.Error())
		}
		return int(code)
	}
	question := message{heading: "Uninstall VERNIMP Agent?", text: uninstallQuestion, action: "Uninstall"}
	// What would be lost comes first: it is the reason to cancel.
	if notice := strings.TrimSpace(u.notice()); notice != "" {
		question.kind, question.text = messageWarning, notice+"\n\n"+question.text
	}
	if !u.show(question) {
		return uninstallExitCancelled
	}
	result, err := u.uninstall()
	if err != nil {
		return u.failed(err.Error())
	}
	done := message{heading: "VERNIMP Agent was uninstalled", text: uninstallKeeps}
	if result.RestartPending {
		done.text += uninstallRestart
	}
	u.show(done)
	return 0
}

func (u uninstallPrompt) failed(cause string) int {
	u.show(message{kind: messageFailure, heading: "VERNIMP Agent was not fully uninstalled", text: cause + uninstallAgain})
	return uninstallExitFailed
}

// UninstallInteractive serves the Installed apps entry: it asks Windows for
// administrator rights, confirms, uninstalls and reports in dialogs. The
// quiet entry runs "uninstall" instead.
func UninstallInteractive(c clock.Clock) int {
	// The shell gives this console program a window. Dialogs replace it.
	freeTrayConsole.Call()
	return uninstallPrompt{
		elevated:  func() bool { return windows.GetCurrentProcessToken().IsElevated() },
		relaunch:  relaunchElevated,
		show:      message.show,
		uninstall: func() (UninstallResult, error) { return Uninstall(c) },
		notice:    UninstallNotice,
	}.run()
}

// UninstallNotice gives both uninstall entry points the same recovery warning.
func UninstallNotice() string {
	p, err := windowsPaths()
	if err != nil || p.state == "" {
		return unreadableSetup()
	}
	return ldapsSetupNotice(p.state) + serviceBindingNotice(p.state)
}

// shellExecuteInfo is SHELLEXECUTEINFOW.
type shellExecuteInfo struct {
	size       uint32
	mask       uint32
	hwnd       windows.Handle
	verb       *uint16
	file       *uint16
	parameters *uint16
	directory  *uint16
	show       int32
	instApp    windows.Handle
	idList     uintptr
	class      *uint16
	keyClass   windows.Handle
	hotKey     uint32
	icon       windows.Handle
	process    windows.Handle
}

var shellExecuteEx = shell32.NewProc("ShellExecuteExW")

// relaunchElevated starts this same image with the same fixed command
// through UAC and returns its exit code. Nothing from the caller's
// command line is forwarded.
func relaunchElevated() (uint32, error) {
	exe, err := os.Executable()
	if err != nil {
		return 0, err
	}
	// noUI keeps the shell from showing its own failure dialog; the
	// caller reports the failure. The UAC prompt is unaffected.
	const noCloseProcess, noAsync, noUI = 0x40, 0x100, 0x400
	info := shellExecuteInfo{
		mask:       noCloseProcess | noAsync | noUI,
		verb:       windows.StringToUTF16Ptr("runas"),
		file:       windows.StringToUTF16Ptr(exe),
		parameters: windows.StringToUTF16Ptr(uninstallInteractiveCommand),
		show:       windows.SW_SHOWNORMAL,
	}
	info.size = uint32(unsafe.Sizeof(info))
	if ok, _, err := shellExecuteEx.Call(uintptr(unsafe.Pointer(&info))); ok == 0 {
		return 0, err
	}
	if info.process == 0 {
		return 0, errors.New("no process handle was returned")
	}
	defer windows.CloseHandle(info.process)
	if _, err := windows.WaitForSingleObject(info.process, windows.INFINITE); err != nil {
		return 0, err
	}
	var code uint32
	if err := windows.GetExitCodeProcess(info.process, &code); err != nil {
		return 0, err
	}
	return code, nil
}
