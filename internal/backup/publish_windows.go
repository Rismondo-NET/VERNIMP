package backup

import (
	"os"

	"golang.org/x/sys/windows"
)

// publish moves a finished file to its place and never replaces one.
func publish(from, to string) error {
	a, err := windows.UTF16PtrFromString(from)
	if err != nil {
		return err
	}
	b, err := windows.UTF16PtrFromString(to)
	if err != nil {
		return err
	}
	return windows.MoveFileEx(a, b, windows.MOVEFILE_WRITE_THROUGH)
}

func madeByRestore(os.FileInfo) bool { return true }
