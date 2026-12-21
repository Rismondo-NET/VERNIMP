package app

import (
	"os"
	"path/filepath"

	"golang.org/x/sys/windows"
)

func publishStoppedCopy(root *os.Root, from, to string) bool {
	a, err := windows.UTF16PtrFromString(filepath.Join(root.Name(), from))
	if err != nil {
		return false
	}
	b, err := windows.UTF16PtrFromString(filepath.Join(root.Name(), to))
	return err == nil && windows.MoveFileEx(a, b, windows.MOVEFILE_WRITE_THROUGH) == nil
}
