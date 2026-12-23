package instancelock

import (
	"errors"
	"os"

	"golang.org/x/sys/windows"
)

var errBusy = errors.New("busy")

// The server runs on Linux. Here only the check of the opened file applies.
const openPlain = 0

func lockFile(f *os.File) error {
	var ol windows.Overlapped
	err := windows.LockFileEx(windows.Handle(f.Fd()), windows.LOCKFILE_EXCLUSIVE_LOCK|windows.LOCKFILE_FAIL_IMMEDIATELY, 0, 1, 0, &ol)
	if errors.Is(err, windows.ERROR_LOCK_VIOLATION) || errors.Is(err, windows.ERROR_IO_PENDING) {
		return errBusy
	}
	return err
}
