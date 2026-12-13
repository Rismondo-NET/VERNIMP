package updates

import (
	"errors"
	"io/fs"
	"os"

	"golang.org/x/sys/unix"
)

// EnsureRuntime creates dir if it is missing and proves that it is a real
// directory of this account, with no access for anyone else, on memory-backed
// storage. A secret placed in it never reaches a disk.
func EnsureRuntime(dir string) error {
	if err := os.Mkdir(dir, 0o700); err != nil && !errors.Is(err, fs.ErrExist) {
		return errors.New("could not create the update runtime directory")
	}
	fd, err := unix.Open(dir, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return errors.New("unsafe update runtime directory")
	}
	defer unix.Close(fd)
	var st unix.Stat_t
	var fsys unix.Statfs_t
	if unix.Fstat(fd, &st) != nil || int(st.Uid) != os.Getuid() || st.Mode&0o777 != 0o700 || unix.Fstatfs(fd, &fsys) != nil {
		return errors.New("unsafe update runtime directory")
	}
	if fsys.Type != unix.TMPFS_MAGIC && fsys.Type != unix.RAMFS_MAGIC {
		return errors.New("the update runtime directory is not on memory-backed storage")
	}
	return nil
}
