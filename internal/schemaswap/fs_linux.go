package schemaswap

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"golang.org/x/sys/unix"
)

func platform() fileSystem { return linuxFS{} }

type linuxFS struct{}

func (linuxFS) supported() error { return nil }

func (linuxFS) checkDir(dir string) error {
	var st unix.Stat_t
	if err := unix.Lstat(dir, &st); err != nil {
		return err
	}
	if st.Mode&unix.S_IFMT != unix.S_IFDIR {
		return errors.New("not a directory")
	}
	real, err := filepath.EvalSymlinks(dir)
	if err != nil {
		return err
	}
	if real != dir {
		return errors.New("reached through a symbolic link")
	}
	return nil
}

func infoOf(st *unix.Stat_t) (fileInfo, error) {
	if st.Mode&unix.S_IFMT != unix.S_IFREG {
		return fileInfo{}, errors.New("not a regular file")
	}
	if st.Mode&^(unix.S_IFMT|0o777) != 0 {
		return fileInfo{}, errors.New("special mode bits are set")
	}
	if st.Mode&0o137 != 0 {
		return fileInfo{}, errors.New("mode allows execution, group write or access by others")
	}
	if int(st.Uid) != os.Geteuid() {
		return fileInfo{}, errors.New("owned by another user")
	}
	return fileInfo{
		dev:   uint64(st.Dev),
		ino:   uint64(st.Ino),
		nlink: uint64(st.Nlink),
		perm:  st.Mode & 0o777,
		uid:   st.Uid,
		gid:   st.Gid,
	}, nil
}

func (linuxFS) stat(path string) (fileInfo, bool, error) {
	var st unix.Stat_t
	if err := unix.Lstat(path, &st); err != nil {
		if errors.Is(err, unix.ENOENT) {
			return fileInfo{}, false, nil
		}
		return fileInfo{}, false, err
	}
	info, err := infoOf(&st)
	return info, true, err
}

// unchanged compares the parts of two fstat results that move when a file is
// written.
func unchanged(a, b *unix.Stat_t) bool {
	return a.Dev == b.Dev && a.Ino == b.Ino && a.Size == b.Size &&
		a.Mtim == b.Mtim && a.Ctim == b.Ctim && a.Nlink == b.Nlink
}

func (linuxFS) hash(path string, flush bool) ([32]byte, fileInfo, error) {
	var sum [32]byte
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC|unix.O_NONBLOCK, 0)
	if err != nil {
		return sum, fileInfo{}, err
	}
	f := os.NewFile(uintptr(fd), path)
	defer f.Close()
	var before, after, named unix.Stat_t
	if err := unix.Fstat(fd, &before); err != nil {
		return sum, fileInfo{}, err
	}
	info, err := infoOf(&before)
	if err != nil {
		return sum, fileInfo{}, err
	}
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return sum, fileInfo{}, err
	}
	if flush {
		if err := unix.Fsync(fd); err != nil {
			return sum, fileInfo{}, err
		}
	}
	if err := unix.Fstat(fd, &after); err != nil {
		return sum, fileInfo{}, err
	}
	if err := unix.Lstat(path, &named); err != nil {
		return sum, fileInfo{}, err
	}
	if !unchanged(&before, &after) || named.Dev != before.Dev || named.Ino != before.Ino {
		return sum, fileInfo{}, errors.New("file changed or was replaced while it was read")
	}
	copy(sum[:], h.Sum(nil))
	return sum, info, nil
}

func syncDir(dir string) error {
	fd, err := unix.Open(dir, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return err
	}
	err = unix.Fsync(fd)
	if cerr := unix.Close(fd); err == nil {
		err = cerr
	}
	return err
}

func (linuxFS) copyNew(src, dst string, perm uint32) (sum [32]byte, err error) {
	sfd, err := unix.Open(src, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC|unix.O_NONBLOCK, 0)
	if err != nil {
		return sum, err
	}
	sf := os.NewFile(uintptr(sfd), src)
	defer sf.Close()
	var sst unix.Stat_t
	if err := unix.Fstat(sfd, &sst); err != nil {
		return sum, err
	}
	if _, err := infoOf(&sst); err != nil {
		return sum, err
	}
	dfd, err := unix.Open(dst, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0o600)
	if err != nil {
		return sum, err
	}
	df := os.NewFile(uintptr(dfd), dst)
	var own unix.Stat_t
	if err := unix.Fstat(dfd, &own); err != nil {
		_ = df.Close()
		return sum, fmt.Errorf("%w (the partial copy at %s was left in place)", err, filepath.Base(dst))
	}
	closed := false
	defer func() {
		if !closed {
			_ = df.Close()
		}
		if err != nil {
			// Remove only the file this call created.
			var now unix.Stat_t
			if unix.Lstat(dst, &now) == nil && now.Dev == own.Dev && now.Ino == own.Ino {
				_ = unix.Unlink(dst)
			}
		}
	}()
	h := sha256.New()
	if _, err = io.Copy(io.MultiWriter(df, h), sf); err != nil {
		return sum, err
	}
	if err = unix.Fchmod(dfd, perm); err != nil {
		return sum, err
	}
	if err = unix.Fsync(dfd); err != nil {
		return sum, err
	}
	closed = true
	if err = df.Close(); err != nil {
		return sum, err
	}
	var safter unix.Stat_t
	if err = unix.Fstat(sfd, &safter); err != nil {
		return sum, err
	}
	if !unchanged(&sst, &safter) {
		err = errors.New("source changed while it was copied")
		return sum, err
	}
	if err = syncDir(filepath.Dir(dst)); err != nil {
		return sum, err
	}
	copy(sum[:], h.Sum(nil))
	return sum, nil
}

func (linuxFS) exchange(dir, a, b string) error {
	fd, err := unix.Open(dir, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	if err := unix.Renameat2(fd, a, fd, b, unix.RENAME_EXCHANGE); err != nil {
		return err
	}
	return unix.Fsync(fd)
}
