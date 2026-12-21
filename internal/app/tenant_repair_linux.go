package app

import (
	"os"

	"golang.org/x/sys/unix"
)

// Prefer refusal on filesystems without atomic no-replace semantics.
func publishStoppedCopy(root *os.Root, from, to string) bool {
	d, err := root.Open(".")
	if err != nil {
		return false
	}
	fd := int(d.Fd())
	e := unix.Renameat2(fd, from, fd, to, unix.RENAME_NOREPLACE)
	return d.Close() == nil && e == nil
}
