package installer

import (
	"errors"
	"fmt"
	"io"
	"os"

	"golang.org/x/sys/unix"
)

// openRuntime opens the runtime directory without following a link and
// describes what was opened, on the descriptor.
func (h linuxHost) openRuntime() (*os.File, runtimeState, error) {
	fd, err := unix.Open(h.runtimeDir, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, runtimeState{}, err
	}
	f := os.NewFile(uintptr(fd), h.runtimeDir)
	info, err := f.Stat()
	var fsys unix.Statfs_t
	if err != nil || unix.Fstatfs(fd, &fsys) != nil {
		f.Close()
		return nil, runtimeState{}, errors.New("cannot inspect the update runtime directory")
	}
	return f, runtimeState{fileState: nativeFileState(info), memory: !h.memoryOnly || memoryBacked(int64(fsys.Type))}, nil
}

// runtimeDirState describes the runtime directory for status. A link or a file
// at its name is described as what it is.
func (h linuxHost) runtimeDirState() (runtimeState, error) {
	f, rs, err := h.openRuntime()
	if err == nil {
		f.Close()
		return rs, nil
	}
	if st, lerr := statFile(h.runtimeDir); lerr == nil && !st.mode.IsDir() {
		return runtimeState{fileState: st}, nil
	}
	return runtimeState{}, err
}

// ensureRuntimeDir creates the runtime directory, or accepts the one that is
// there when it is the service account's (or an unfinished one of root's), and
// sets owner and mode through the descriptor. The directory is created by root
// with mode 0700, so nobody else can act in it between the creation and the
// hand-over. Anything else already standing at the name is refused and left
// untouched.
func (h linuxHost) ensureRuntimeDir(service owner) error {
	if err := unix.Mkdir(h.runtimeDir, 0o700); err != nil && !errors.Is(err, unix.EEXIST) {
		return fmt.Errorf("could not create %s: %w", h.runtimeDir, err)
	}
	f, rs, err := h.openRuntime()
	if err != nil {
		st, lerr := statFile(h.runtimeDir)
		if lerr != nil || st.mode.IsDir() {
			return fmt.Errorf("could not inspect %s: %w", h.runtimeDir, err)
		}
		return runtimeRefusal("is not a real directory")
	}
	defer f.Close()
	verdict, why := judgeRuntime(rs, service, h.ownerUID)
	switch verdict {
	case runtimeIntact:
		return nil
	case runtimeForeign:
		return runtimeRefusal(why)
	}
	if err := f.Chown(service.uid, service.gid); err != nil {
		return err
	}
	return f.Chmod(0o700)
}

// removeRuntimeDir removes the names in the runtime directory and then the
// directory, when it is the service account's. The names are unlinked relative
// to the pinned descriptor, so a link is removed and never followed. Anything
// else is left, and the returned note says why.
func (h linuxHost) removeRuntimeDir(service owner) (string, error) {
	f, rs, err := h.openRuntime()
	if errors.Is(err, unix.ENOENT) {
		return "", nil
	}
	if err != nil {
		if st, lerr := statFile(h.runtimeDir); lerr == nil && !st.mode.IsDir() {
			return "it is not a real directory, and it was not created by the installer", nil
		}
		return "", err
	}
	defer f.Close()
	if !rs.memory || rs.owner.uid != service.uid && rs.owner.uid != h.ownerUID {
		return fmt.Sprintf("it is owned by uid %d, not by the service account, so the installer did not remove it", rs.owner.uid), nil
	}
	names, err := f.Readdirnames(-1)
	if err != nil && !errors.Is(err, io.EOF) {
		return "", err
	}
	for _, name := range names {
		if err := unix.Unlinkat(int(f.Fd()), name, 0); err != nil && !errors.Is(err, unix.ENOENT) {
			return fmt.Sprintf("it holds %q, which is not a file", name), nil
		}
	}
	if err := unix.Rmdir(h.runtimeDir); err != nil && !errors.Is(err, unix.ENOENT) {
		return "", &os.PathError{Op: "rmdir", Path: h.runtimeDir, Err: err}
	}
	return "", nil
}
