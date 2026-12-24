package backup

import (
	"errors"
	"os"
	"syscall"

	"golang.org/x/sys/unix"
)

// publish moves a finished file to its place and never replaces one. The file
// has one name at every moment, so a power cut leaves no second one. Only a file
// system that cannot do that gets the new name first and loses the old one next.
func publish(from, to string) error {
	err := unix.Renameat2(unix.AT_FDCWD, from, unix.AT_FDCWD, to, unix.RENAME_NOREPLACE)
	if errors.Is(err, unix.EINVAL) || errors.Is(err, unix.ENOSYS) || errors.Is(err, unix.EOPNOTSUPP) {
		if err = os.Link(from, to); err == nil {
			_ = os.Remove(from) // otherwise it goes with its folder
		}
	}
	return err
}

// madeByRestore: a restore runs as root or as the account of this process.
func madeByRestore(st os.FileInfo) bool {
	owner, ok := st.Sys().(*syscall.Stat_t)
	return ok && (owner.Uid == 0 || int(owner.Uid) == os.Geteuid())
}
