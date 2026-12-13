package updater

import (
	"errors"
	"io"
	"io/fs"
	"os"

	"github.com/Rismondo-NET/VERNIMP/internal/updates"
	"golang.org/x/sys/unix"
)

// errAbsent says that the named entry does not exist. It is not a refusal.
var errAbsent = errors.New("service-written file is absent")

func consumePortable(dir string) (*updates.Request, error) { return consume(dir, os.Getuid()) }

// consume reads and removes the one update request from the service-owned
// inbox. The service UID is trusted only as a producer of a canonical request.
func consume(dir string, uid int) (*updates.Request, error) {
	b, err := readOwned(dir, updates.RequestFile, uid, updates.MaxRequest, true)
	if errors.Is(err, errAbsent) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer clear(b)
	r, err := updates.ParseRequest(b)
	if err != nil {
		return nil, err
	}
	return &r, nil
}

// readOwned reads one file that the service account wrote, and that root must
// not trust beyond its bytes. The directory is opened without following a link
// and must belong to uid with no group or other access. The file is opened
// relative to that descriptor without following a link, and must be a regular
// 0600 file with one link, owned by uid, of at most limit bytes. With remove the
// directory entry is unlinked before any byte is read, so nothing the service
// does to the entry afterwards can change what is read through the descriptor.
func readOwned(dir, name string, uid int, limit int64, remove bool) ([]byte, error) {
	return readOwnedBy(dir, name, uid, uid, limit, remove)
}

// readOwnedBy takes the owner of the directory and the owner of the file apart
// so that a test can show that each check refuses on its own.
func readOwnedBy(dir, name string, dirUID, fileUID int, limit int64, remove bool) ([]byte, error) {
	fd, err := unix.Open(dir, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, errAbsent
	}
	if err != nil {
		return nil, errors.New("unsafe service-written directory")
	}
	defer unix.Close(fd)
	var parent unix.Stat_t
	if err := unix.Fstat(fd, &parent); err != nil || int(parent.Uid) != dirUID || parent.Mode&0077 != 0 {
		return nil, errors.New("unsafe service-written directory")
	}
	child, err := unix.Openat(fd, name, unix.O_RDONLY|unix.O_NONBLOCK|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, errAbsent
	}
	if err != nil {
		if remove {
			_ = unix.Unlinkat(fd, name, 0)
		}
		return nil, errors.New("unsafe service-written entry")
	}
	f := os.NewFile(uintptr(child), "service-file")
	defer f.Close()
	var st unix.Stat_t
	valid := unix.Fstat(child, &st) == nil && st.Mode&unix.S_IFMT == unix.S_IFREG && st.Mode&0777 == 0600 && st.Nlink == 1 && int(st.Uid) == fileUID && st.Size <= limit
	if remove {
		if err := unix.Unlinkat(fd, name, 0); err != nil {
			return nil, errors.New("could not consume service-written file")
		}
	}
	if !valid {
		return nil, errors.New("unsafe service-written file")
	}
	b, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil || int64(len(b)) > limit {
		clear(b)
		return nil, errors.New("could not read service-written file")
	}
	return b, nil
}

// removeOwned unlinks name from the service-owned directory without following
// a link, under the same directory conditions as readOwned.
func removeOwned(dir, name string, uid int) error {
	fd, err := unix.Open(dir, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return errors.New("unsafe service-written directory")
	}
	defer unix.Close(fd)
	var parent unix.Stat_t
	if err := unix.Fstat(fd, &parent); err != nil || int(parent.Uid) != uid || parent.Mode&0077 != 0 {
		return errors.New("unsafe service-written directory")
	}
	if err := unix.Unlinkat(fd, name, 0); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return errors.New("could not remove service-written file")
	}
	return nil
}
