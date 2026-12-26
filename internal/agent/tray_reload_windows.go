package agent

import (
	"context"
	"errors"
	"os"
	"strings"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"golang.org/x/sys/windows"
)

// The service swaps the protected tray copy only after committing its trial.
// A new version in the status pipe by itself may still be rolled back.
type trayReload struct {
	paths   agentPaths
	running os.FileInfo
	tried   os.FileInfo
	retries int
	next    time.Time
}

func installedTray() trayReload {
	exe, err := os.Executable()
	if err != nil {
		return trayReload{}
	}
	return installedTrayAt(exe)
}

func installedTrayAt(exe string) trayReload {
	p, err := programPaths()
	if err != nil || !strings.EqualFold(exe, p.trayExecutable()) {
		return trayReload{}
	}
	return trayReload{paths: p, running: trayImageInfo(exe)}
}

// trayImage compares the file this process started from with the file that
// is installed now.
type trayImage byte

const (
	trayImageInstalled trayImage = iota
	trayImageForeign             // not started from the installed path
	trayImageUnknown             // one of the two files cannot be read now
	trayImageReplaced            // an update replaced the installed file
)

func (r *trayReload) image() trayImage {
	if r.paths.program == "" {
		return trayImageForeign
	}
	current := trayImageInfo(r.paths.trayExecutable())
	switch {
	case r.running == nil || current == nil:
		return trayImageUnknown
	case !os.SameFile(r.running, current):
		return trayImageReplaced
	}
	return trayImageInstalled
}

// again repeats a switch that the person asked for, after the bounded
// automatic attempts or before the next one is due.
func (r *trayReload) again() bool {
	if r.image() != trayImageReplaced {
		return false
	}
	image := trayImageInfo(r.paths.trayExecutable())
	if image == nil {
		return false
	}
	r.tried = image
	return true
}

func trayImageInfo(path string) os.FileInfo {
	// File.Stat captures the Windows file ID now. A path-based Stat can
	// defer that lookup until SameFile, after the updater replaced the file.
	name, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return nil
	}
	// Let the updater rename a mapped image even during this check.
	h, err := windows.CreateFile(name, windows.FILE_READ_ATTRIBUTES,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
		nil, windows.OPEN_EXISTING, windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		return nil
	}
	f := os.NewFile(uintptr(h), path)
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() {
		return nil
	}
	return info
}

func (r *trayReload) ready(now time.Time, tray, service string) bool {
	if r.paths.program == "" || tray == "" || service == "" {
		return false
	}
	if tray == service {
		// Startup may have overlapped the rename. Establish a missing
		// baseline only while the service still matches this process.
		if r.running == nil {
			r.running = trayImageInfo(r.paths.trayExecutable())
		}
		return false
	}
	if r.running == nil {
		return false
	}
	image := trayImageInfo(r.paths.trayExecutable())
	if image == nil || os.SameFile(r.running, image) {
		return false
	}
	if r.tried == nil || !os.SameFile(r.tried, image) {
		r.tried, r.retries, r.next = image, 0, time.Time{}
	}
	// A policy may prevent the installed binary from starting. Keep the
	// current tray usable and bound attempts for each replacement.
	delays := [...]time.Duration{time.Minute, 5 * time.Minute, 15 * time.Minute, 0}
	if r.retries >= len(delays) || now.Before(r.next) {
		return false
	}
	r.next = now.Add(delays[r.retries])
	r.retries++
	return true
}

// The Local mutex marks one tray per sign-in session. Its existence, not
// ownership by a particular thread, is the signal used by prior releases too.
type trayInstance struct {
	name   string
	handle windows.Handle
}

func (i *trayInstance) claim() error {
	h, err := windows.CreateMutex(nil, false, windows.StringToUTF16Ptr(i.name))
	if err != nil {
		if h != 0 {
			windows.CloseHandle(h)
		}
		return err
	}
	i.handle = h
	return nil
}

func (i *trayInstance) release() {
	if i.handle != 0 {
		windows.CloseHandle(i.handle)
		i.handle = 0
	}
}

func (i *trayInstance) handoff(ctx context.Context, c clock.Clock, start func() error) bool {
	if ctx.Err() != nil {
		return false
	}
	i.release()
	if start() == nil {
		name := windows.StringToUTF16Ptr(i.name)
		for range 100 {
			if h, err := windows.OpenMutex(windows.SYNCHRONIZE, false, name); err == nil {
				windows.CloseHandle(h)
				return true
			}
			if c.Sleep(ctx, 50*time.Millisecond) != nil {
				break
			}
		}
	}
	// A slow child will exit as a duplicate if we reclaimed the slot.
	// If another launch won the race, it is now the session's tray.
	return errors.Is(i.claim(), windows.ERROR_ALREADY_EXISTS)
}

// removed reports an uninstall: the installed tray image is gone from its
// path and SCM no longer knows the service. An update replaces the image
// but keeps the service, and a failed check never counts as removal.
func (r *trayReload) removed(serviceRemoved func() bool) bool {
	if r.paths.program == "" {
		return false
	}
	if _, err := os.Lstat(r.paths.trayExecutable()); !updateMissing(err) {
		return false
	}
	return serviceRemoved()
}

func agentServiceRemoved() bool {
	m, err := windows.OpenSCManager(nil, nil, windows.SC_MANAGER_CONNECT)
	if err != nil {
		return false
	}
	defer windows.CloseServiceHandle(m)
	s, err := windows.OpenService(m, windows.StringToUTF16Ptr(ServiceName), windows.SERVICE_QUERY_STATUS)
	if err == nil {
		windows.CloseServiceHandle(s)
		return false
	}
	return errors.Is(err, windows.ERROR_SERVICE_DOES_NOT_EXIST)
}
