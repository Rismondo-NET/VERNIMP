package agent

import (
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"golang.org/x/sys/windows"
)

// updateTempPrefix is the pattern writeUpdateFile gives os.CreateTemp. Go
// replaces the star with the decimal digits of a 32-bit random number.
const updateTempPrefix = ".agent-update-"

// updateTempName reports whether name is exactly one that writeUpdateFile
// creates: the prefix followed by a uint32 in canonical decimal.
func updateTempName(name string) bool {
	return agentTempName(name, updateTempPrefix)
}

func agentTempName(name, prefix string) bool {
	digits, ok := strings.CutPrefix(name, prefix)
	if !ok {
		return false
	}
	n, err := strconv.ParseUint(digits, 10, 32)
	return err == nil && strconv.FormatUint(n, 10) == digits
}

// removeUpdateTemps deletes what an interrupted writeUpdateFile left in dir:
// a process lost between creating its temporary file and renaming it never
// runs its deferred removal. Only directly listed entries with an exact name
// are considered. Each is opened without sharing, so a file that any other
// process has open, for reading or writing, is left alone, as are directories
// and links. The caller has checked dir and its ancestors and holds the
// install lock. A refused entry stays and the others are still removed.
func removeUpdateTemps(dir string) error {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	var errs []error
	for _, e := range entries {
		if updateTempName(e.Name()) {
			errs = append(errs, removeOwnTemp(filepath.Join(dir, e.Name()), 0))
		}
	}
	return errors.Join(errs...)
}

// installLockName is the lock the updater, the watchdog and setup hold while
// they write in the state directory.
const installLockName = "agent-install.lock"

// startState is the start of the service up to its own work: the state tree
// must pass validation, which stays fail-closed, and only then are the
// leftovers of interrupted writes removed. An invalid tree stops the start
// before any cleanup and without a cleanup event.
func startState(p agentPaths, validate func(agentPaths) error, lock func(path string) (func(), error), log func(code string)) error {
	if err := validate(p); err != nil {
		return err
	}
	cleanStateTemps(p, lock, log)
	return nil
}

// cleanStateTemps removes the leftovers in the validated state directory. It
// tries the install lock once and never waits: whoever holds it may be writing
// a temporary file it has closed but not yet renamed, or waiting for this
// service to report running. A busy lock defers the sweep to the next start.
// A refused entry is logged and does not stop the service either.
func cleanStateTemps(p agentPaths, lock func(path string) (func(), error), log func(code string)) {
	release, err := lock(filepath.Join(p.state, installLockName))
	if err != nil {
		log("update_temp_cleanup_deferred")
		return
	}
	defer release()
	if err := removeUpdateTemps(p.state); err != nil {
		log("update_temp_cleanup_failed")
	}
}

// removeOwnTemp deletes one temporary file the agent wrote, on the handle it
// inspected, so nothing can be swapped in between the check and the delete.
// It opens the entry itself, not what a link points to, and never reads it.
// share is what other handles may do meanwhile: an open handle that conflicts
// with it makes the open fail, and the file stays. Missing is harmless.
func removeOwnTemp(path string, share uint32) error {
	h, err := openRemovalFile(path, share)
	if updateMissing(err) {
		return nil
	}
	if err != nil {
		return err
	}
	defer windows.CloseHandle(h)
	return deleteRemovalFile(h)
}

func openRemovalFile(path string, share uint32) (windows.Handle, error) {
	name, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return 0, err
	}
	h, err := windows.CreateFile(name, windows.DELETE|windows.FILE_READ_ATTRIBUTES,
		share, nil, windows.OPEN_EXISTING, windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		return 0, err
	}
	var info windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(h, &info); err != nil {
		_ = windows.CloseHandle(h)
		return 0, err
	}
	if info.FileAttributes&(windows.FILE_ATTRIBUTE_DIRECTORY|windows.FILE_ATTRIBUTE_REPARSE_POINT|windows.FILE_ATTRIBUTE_READONLY) != 0 || info.NumberOfLinks != 1 {
		_ = windows.CloseHandle(h)
		return 0, errors.New("unexpected file type, link or read-only file")
	}
	return h, nil
}

func deleteRemovalFile(h windows.Handle) error {
	deleteFile := byte(1) // FILE_DISPOSITION_INFO.DeleteFile
	return windows.SetFileInformationByHandle(h, windows.FileDispositionInfo, &deleteFile, 1)
}
