package agent

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"

	"github.com/Rismondo-NET/VERNIMP/internal/agentrelease"
	"golang.org/x/sys/windows"
)

const (
	consentFallback = "To change this setting, run VERNIMP setup again."
	consentCommand  = "adcs-window"
)

// The service observes only the record that Save-WorkerEnrollmentConsent
// writes. A local list takes precedence and cannot be expressed as yes/no.
// Do not guess from a missing directory, a held file or an unfamiliar record.
// This observation never participates in authorizing an operation.
func readTrayConsent(dir string, check agentPathCheck) string {
	if check(dir, true, true, false, false) != nil {
		return ""
	}
	if _, err := os.Lstat(filepath.Join(dir, "adcs-operations.json")); !errors.Is(err, windows.ERROR_FILE_NOT_FOUND) {
		return ""
	}
	raw, err := openProtectedUpdateFile(filepath.Join(dir, "enrollment-consent.json"), false, 1024, check)
	if errors.Is(err, windows.ERROR_FILE_NOT_FOUND) {
		return "off"
	}
	// Accept only the unambiguous single-kind form, including earlier
	// releases. A permissive JSON decoder could accept duplicate fields.
	version, start := bytes.CutPrefix(raw, []byte(`{"version":"`))
	version, end := bytes.CutSuffix(version, []byte(`","kinds":["adcs"]}`))
	if err != nil || !start || !end || !agentrelease.ValidVersion(string(version)) {
		return ""
	}
	return "on"
}

// The menu and the prompt both check the installed copy. Only a fixed
// page name crosses the boundary, never the apparent choice in the menu.
func (w *trayWindow) installedConsent(start bool) (windows.Handle, error) {
	w.reloadMu.Lock()
	r := w.reload
	w.reloadMu.Unlock()
	if r.running == nil || windows.GetCurrentProcessToken().IsElevated() {
		return 0, errConsentPage
	}
	paths, err := consentPaths()
	if err != nil || paths.program != r.paths.program {
		return 0, errConsentPage
	}
	return w.openConsentImage(paths, r.running, start, checkPath)
}

func (w *trayWindow) openConsentImage(p agentPaths, running os.FileInfo, start bool, check agentPathCheck) (windows.Handle, error) {
	var pins pagePins
	defer pins.close()
	if err := pins.installed(p, check); err != nil {
		return 0, err
	}
	image := trayImageInfo(p.trayExecutable())
	if image == nil || running == nil || !os.SameFile(image, running) {
		return 0, errConsentPage
	}
	if !start {
		return 0, nil
	}
	return w.elevate(w.owner(), p.trayExecutable(), consentCommand, p.trayDir())
}

func (w *trayWindow) startConsent(open func(bool) (windows.Handle, error)) {
	if w.consentDone != nil {
		return
	}
	process, err := open(true)
	if err != nil {
		w.finishConsent(err)
		return
	}
	done := make(chan error, 1)
	w.consentDone = done
	go func() {
		result, err := windows.WaitForSingleObject(process, windows.INFINITE)
		var code uint32
		if err != nil || result != windows.WAIT_OBJECT_0 || windows.GetExitCodeProcess(process, &code) != nil || code != 0 {
			err = errConsentPage
		}
		windows.CloseHandle(process)
		done <- err
		postTrayMessage.Call(uintptr(w.hwnd), trayConsentReady, 0, 0)
	}()
}

// Throw away even a status read already in flight. Only an answer read
// after the page closed can describe the new state, in either session.
func (w *trayWindow) finishConsent(err error) {
	w.stateMu.Lock()
	w.status.ADCSConsent = ""
	select {
	case w.reread <- struct{}{}:
	default:
	}
	w.stateMu.Unlock()
	w.updateStatus()
	if err != nil && !errors.Is(err, windows.ERROR_CANCELLED) {
		w.showNotice(trayNotice{page: statusOverview, title: "Windows couldn’t open the AD CS setting", tone: toneRefused, text: consentFallback})
	}
}
