package updater

import (
	"errors"
	"os"
	"syscall"
)

// trustedOwner is uid 0. Only a test assigns it, so that a temporary tree of an
// unprivileged user can stand in for the root-owned host directories.
var trustedOwner uint32

// openNoFollow refuses a link, and does not wait on a FIFO.
const openNoFollow = syscall.O_NOFOLLOW | syscall.O_NONBLOCK

// ownedByRoot reports whether the file's owner is root.
func ownedByRoot(st os.FileInfo) bool {
	s, ok := st.Sys().(*syscall.Stat_t)
	return ok && s.Uid == trustedOwner
}

// trustedDir requires a real directory owned by root that no one else can write.
func trustedDir(name string) error {
	st, err := os.Lstat(name)
	if err != nil || !st.IsDir() || st.Mode().Perm()&0o022 != 0 || !ownedByRoot(st) {
		return errors.New("untrusted host directory")
	}
	return nil
}
