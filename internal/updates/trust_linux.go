package updates

import (
	"errors"
	"io/fs"
	"os"
	"path"

	"golang.org/x/sys/unix"
)

func trustDirectory(parent int, name string) (int, error) {
	dir, err := unix.Openat(parent, name, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return -1, err
	}
	var st unix.Stat_t
	if unix.Fstat(dir, &st) != nil || !trustedOwnership(st.Uid, st.Mode) {
		unix.Close(dir)
		return -1, ErrTrust
	}
	return dir, nil
}

func trustRecord(dir int, name string) ([]byte, error) {
	fd, err := unix.Openat(dir, path.Base(name), unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, ErrTrust
	}
	f := os.NewFile(uintptr(fd), name)
	defer f.Close()
	var st unix.Stat_t
	if unix.Fstat(fd, &st) != nil || !validTrustRecord(st.Uid, st.Mode, uint64(st.Nlink), st.Size, st.Mode&unix.S_IFMT == unix.S_IFREG) {
		return nil, ErrTrust
	}
	return readTrustRecord(f, st.Size)
}

// LoadTrust is shared by the console, the installed updater and the installer.
// The signed release tree is never consulted for local trust.
func LoadTrust() (Trust, error) {
	return loadTrustAt("/etc")
}

func loadTrustAt(etcPath string) (Trust, error) {
	etc, err := trustDirectory(unix.AT_FDCWD, etcPath)
	if err != nil {
		return Trust{}, ErrTrust
	}
	defer unix.Close(etc)
	dir, err := trustDirectory(etc, "vernimp")
	if errors.Is(err, fs.ErrNotExist) {
		return TrustFromRecords(nil, nil)
	}
	if err != nil {
		return Trust{}, ErrTrust
	}
	defer unix.Close(dir)
	pins, err := trustRecord(dir, TrustPath)
	if err != nil {
		return Trust{}, err
	}
	rotation, err := trustRecord(dir, RotationPath)
	if err != nil {
		return Trust{}, err
	}
	return TrustFromRecords(pins, rotation)
}
