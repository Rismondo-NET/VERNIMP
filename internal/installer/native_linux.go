package installer

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"net"
	"os"
	"os/exec"
	"os/user"
	"path"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/app"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/instancelock"
	"github.com/Rismondo-NET/VERNIMP/internal/logging"
	"github.com/Rismondo-NET/VERNIMP/internal/updates"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
	"golang.org/x/sys/unix"
)

type linuxHost struct {
	trustRoot string
	ownerUID  int
	ownerGID  int // group of files this host creates as its trusted owner
	hostTuning
}

func (h linuxHost) tune(f func(*hostTuning)) platformHost {
	f(&h.hostTuning)
	return h
}

func (h linuxHost) tuning() hostTuning { return h.hostTuning }

func newHost() platformHost {
	return linuxHost{trustRoot: "/", ownerUID: 0, hostTuning: hostTuning{runtimeDir: updates.Runtime, memoryOnly: true}}
}

func (h linuxHost) trustPolicy() (string, int) { return h.trustRoot, h.ownerUID }

func (h linuxHost) withTrust(root string, uid int) platformHost {
	h.trustRoot, h.ownerUID, h.ownerGID = root, uid, os.Getegid()
	h.runtimeDir, h.memoryOnly = path.Join(root, "shm"), false
	return h
}

func openReleaseFile(root *os.Root, name string) (*os.File, error) {
	return root.OpenFile(name, os.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
}

func singleLink(file *os.File) bool {
	var s unix.Stat_t
	return unix.Fstat(int(file.Fd()), &s) == nil && s.Nlink == 1
}

// The subprocess boundary is only for known, absolute host-tool paths. No
// shell, user-controlled PATH, child secrets or inherited service variables.
func hostCommand(ctx context.Context, program string, args ...string) (*exec.Cmd, error) {
	env, err := hostCommandEnvironment(program, args)
	if err != nil {
		return nil, err
	}
	cmd := exec.CommandContext(ctx, program, args...)
	cmd.Env = env
	return cmd, nil
}

func nativeCommand(ctx context.Context, program string, args ...string) (string, error) {
	// One limit for every host command. The update helpers are never waited on
	// through a blocking call: the updater starts them without blocking and
	// polls their status under its own configurable limits.
	ctx, cancel := clock.WithTimeout(ctx, time.Minute)
	defer cancel()
	cmd, err := hostCommand(ctx, program, args...)
	if err != nil {
		return "", err
	}
	b, err := cmd.Output()
	if err != nil {
		return strings.TrimSpace(string(b)), fmt.Errorf("%s %s did not complete successfully; inspect host state before retrying", path.Base(program), args[0])
	}
	return strings.TrimSpace(string(b)), nil
}

func (linuxHost) serviceCredential(ctx context.Context) error {
	ctx, cancel := clock.WithTimeout(ctx, time.Minute)
	defer cancel()
	cmd, err := hostCommand(ctx, "/usr/bin/systemd-run", credentialProbeArgs()...)
	if err != nil {
		return err
	}
	return credentialAnswer(cmd.Run())
}

func (linuxHost) info(ctx context.Context) systemInfo {
	i := systemInfo{os: runtime.GOOS, arch: runtime.GOARCH, root: os.Geteuid() == 0}
	if data, err := os.ReadFile("/etc/os-release"); err == nil {
		for _, line := range strings.Split(string(data), "\n") {
			k, v, _ := strings.Cut(line, "=")
			v = strings.Trim(v, "\"'")
			switch k {
			case "ID":
				i.distro = v
			case "VERSION_ID":
				i.distroVersion = v
			}
		}
	}
	if text, err := nativeCommand(ctx, "/usr/bin/systemctl", "show", "--property=Version", "--value"); err == nil {
		_, _ = fmt.Sscanf(text, "%d", &i.managerVersion)
	}
	if comm, err := os.ReadFile("/proc/1/comm"); err == nil {
		i.systemdPID1 = strings.TrimSpace(string(comm)) == "systemd"
	}
	if features, err := nativeCommand(ctx, "/usr/bin/systemctl", "show", "--property=Features", "--value"); err == nil {
		i.seccomp = slices.Contains(strings.Fields(features), "+SECCOMP")
	}
	i.synchronized, _ = nativeCommand(ctx, "/usr/bin/timedatectl", "show", "--property=NTPSynchronized", "--value")
	virt, _ := nativeCommand(ctx, "/usr/bin/systemd-detect-virt", "--")
	if regexp.MustCompile(`^[a-z0-9-]{1,32}$`).MatchString(virt) {
		i.virtualization = virt
	}
	se, aa := "not detected", "not detected"
	if b, err := os.ReadFile("/sys/fs/selinux/enforce"); err == nil {
		if strings.TrimSpace(string(b)) == "1" {
			se = "enforcing"
		} else {
			se = "permissive"
		}
	} else if !errors.Is(err, fs.ErrNotExist) {
		se = "unknown"
	}
	if b, err := os.ReadFile("/sys/module/apparmor/parameters/enabled"); err == nil {
		if strings.TrimSpace(string(b)) == "Y" {
			aa = "enabled"
		} else {
			aa = "disabled"
		}
	} else if !errors.Is(err, fs.ErrNotExist) {
		aa = "unknown"
	}
	i.security = fmt.Sprintf("SELinux is %s; AppArmor is %s.", se, aa)
	return i
}

func (linuxHost) space(name string) (uint64, error) {
	for {
		var stat unix.Statfs_t
		err := unix.Statfs(name, &stat)
		if !errors.Is(err, fs.ErrNotExist) {
			return uint64(stat.Bavail) * uint64(stat.Bsize), err
		}
		name = path.Dir(name)
	}
}

func (linuxHost) port(ctx context.Context, listen string) error {
	l, err := (&net.ListenConfig{}).Listen(ctx, "tcp", listen)
	if err != nil {
		return err
	}
	return l.Close()
}

func statFile(name string) (fileState, error) {
	st, err := os.Lstat(name)
	if err != nil {
		return fileState{}, err
	}
	result := nativeFileState(st)
	if st.Mode()&fs.ModeSymlink != 0 {
		result.target, err = os.Readlink(name)
	}
	return result, err
}

func nativeFileState(st os.FileInfo) fileState {
	n := st.Sys().(*syscall.Stat_t)
	return fileState{mode: st.Mode(), owner: owner{int(n.Uid), int(n.Gid)}, dev: uint64(n.Dev), ino: n.Ino, links: uint64(n.Nlink)}
}

func (linuxHost) inspect(name string) (fileState, error) { return statFile(name) }

func (h linuxHost) openDataDir(dir string, expected fileState) (*os.File, error) {
	if err := h.trustedParent(dir); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(dir, os.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW, 0)
	if err != nil {
		return nil, err
	}
	if st, err := f.Stat(); err == nil {
		d := nativeFileState(st)
		if d.ino == expected.ino && d.dev == expected.dev {
			return f, nil
		}
	}
	f.Close()
	return nil, errDataIdentity
}

func (h linuxHost) readDataMarker(dir string, expected fileState) (string, error) {
	d, err := h.openDataDir(dir, expected)
	if err != nil {
		return "", err
	}
	defer d.Close()
	fd, err := unix.Openat(int(d.Fd()), dataMarker, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		return "", err
	}
	f := os.NewFile(uintptr(fd), dataMarker)
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return "", err
	}
	if !usableMarker(nativeFileState(st), h.ownerUID) {
		return "", errDataIdentity
	}
	b, err := io.ReadAll(io.LimitReader(f, 33))
	if err != nil || !markerPattern.Match(b) {
		return "", errDataIdentity
	}
	return string(b), nil
}

func (h linuxHost) writeDataMarker(dir string, expected fileState, token string) error {
	d, err := h.openDataDir(dir, expected)
	if err != nil {
		return err
	}
	defer d.Close()
	if st, err := d.Stat(); err == nil && nativeFileState(st).owner.uid == h.ownerUID && chmodBits(st.Mode()) == 0o700 {
		if _, err := h.readDataMarker(dir, expected); !errors.Is(err, fs.ErrNotExist) {
			return errDataIdentity
		}
		// Fresh installs write under root-only parents. The standard atomic
		// writer also handles a stale temporary from an interrupted install.
		return h.write(path.Join(dir, dataMarker), []byte(token), 0o600, owner{h.ownerUID, h.ownerGID})
	}
	// The service may already own a legacy data directory. Publish only a
	// fully written inode with a no-clobber link into the pinned directory.
	// Fall back to a scratch file in the pinned directory without O_TMPFILE.
	var f *os.File
	fd, err := unix.Openat(int(d.Fd()), ".", unix.O_TMPFILE|unix.O_RDWR|unix.O_CLOEXEC, 0o600)
	if err == nil {
		f = os.NewFile(uintptr(fd), dataMarker)
	} else if errors.Is(err, unix.EOPNOTSUPP) || errors.Is(err, unix.EINVAL) || errors.Is(err, unix.EISDIR) || errors.Is(err, unix.ENOSYS) {
		return h.writeMarkerViaTemp(d, token)
	} else {
		return fmt.Errorf("could not create the data marker safely: %w", err)
	}
	defer f.Close()
	if _, err := f.WriteString(token); err != nil {
		return err
	}
	if err := f.Chmod(0o600); err != nil {
		return err
	}
	if err := f.Sync(); err != nil {
		return err
	}
	if err := unix.Linkat(unix.AT_FDCWD, fmt.Sprintf("/proc/self/fd/%d", fd), int(d.Fd()), dataMarker, unix.AT_SYMLINK_FOLLOW); err != nil {
		return fmt.Errorf("could not publish the data marker safely: %w", err)
	}
	return d.Sync()
}

func (h linuxHost) trustedParent(name string) error {
	for dir := path.Dir(name); ; dir = path.Dir(dir) {
		st, err := statFile(dir)
		if err != nil {
			return fmt.Errorf("cannot inspect parent %q; its contents cannot be trusted. Restore the root-controlled directory and inspect its contents before retrying: %w", dir, err)
		}
		if !st.mode.IsDir() || st.owner.uid != h.ownerUID || st.mode.Perm()&0o022 != 0 {
			return fmt.Errorf("parent %q is not root-controlled (mode %s/%#o, uid %d, gid %d); its contents can no longer be trusted. Inspect them against trusted copies, then restore root ownership and remove group/other write permissions before retrying", dir, st.mode, st.mode.Perm(), st.owner.uid, st.owner.gid)
		}
		if dir == h.trustRoot {
			return nil
		}
		if dir == path.Dir(dir) {
			return errors.New("path is outside the trusted directory tree")
		}
	}
}

func (h linuxHost) checkEntrypoints(release string) error {
	exe, err := os.Executable()
	if err != nil {
		return errors.New("cannot establish the running executable path")
	}
	if err := protectedEntrypoint(h, exe); err != nil {
		return err
	}
	if exe == removalTool && release == "" {
		return nil // what an uninstall left has no release beside it
	}
	if err := protectedEntrypoint(h, path.Join(path.Dir(exe), "deploy/install.sh")); err != nil {
		return err
	}
	if release != "" {
		root, err := filepath.Abs(release)
		if err != nil {
			return errors.New("cannot establish the release path")
		}
		for _, name := range []string{"vernimp-installer", "deploy/install.sh"} {
			if err := protectedEntrypoint(h, path.Join(root, name)); err != nil {
				return err
			}
		}
	}
	return nil
}

func (h linuxHost) read(name string, limit int64) ([]byte, error) {
	f, err := os.OpenFile(name, os.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() || !singleLink(f) {
		return nil, fmt.Errorf("%s is not a regular single-link file", name)
	}
	return readBounded(f, name, limit)
}

func (h linuxHost) readTrusted(name string, limit int64, accept func(fileState) error) ([]byte, error) {
	f, err := os.OpenFile(name, os.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if errors.Is(err, unix.ELOOP) {
		if err := accept(fileState{mode: fs.ModeSymlink}); err != nil {
			return nil, err
		}
		return nil, fmt.Errorf("%s is a link", name)
	}
	if err != nil {
		return nil, err
	}
	defer f.Close()
	if h.afterFileOpen != nil {
		h.afterFileOpen(name)
	}
	st, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if err := accept(nativeFileState(st)); err != nil {
		return nil, err
	}
	if !st.Mode().IsRegular() {
		return nil, fmt.Errorf("%s is not a regular file", name)
	}
	return readBounded(f, name, limit)
}

func readBounded(f *os.File, name string, limit int64) ([]byte, error) {
	b, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil || int64(len(b)) > limit {
		return nil, fmt.Errorf("could not read bounded file %s", name)
	}
	return b, nil
}

func (h linuxHost) empty(name string) (bool, error) {
	f, err := os.OpenFile(name, os.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW, 0)
	if err != nil {
		return false, err
	}
	defer f.Close()
	names, err := f.Readdirnames(4)
	if err != nil && !errors.Is(err, io.EOF) {
		return false, err
	}
	// An install stopped before it recorded its intent leaves only these.
	leftovers := []string{path.Base(writeTemp(statePath)), path.Base(settingsPath), path.Base(writeTemp(settingsPath))}
	return len(names) == 0 || name == configDir && !slices.ContainsFunc(names, func(n string) bool { return !slices.Contains(leftovers, n) }), nil
}

func (h linuxHost) entries(name string) ([]string, error) {
	if err := h.trustedParent(name); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(name, os.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return f.Readdirnames(-1)
}

func (h linuxHost) removeEmptyDir(name string) error {
	if err := h.trustedParent(name); err != nil {
		return err
	}
	if err := mountedBelow(name); err != nil {
		return err
	}
	if err := unix.Rmdir(name); err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil
		}
		return &os.PathError{Op: "rmdir", Path: name, Err: err}
	}
	return syncDirectory(path.Dir(name))
}

func (h linuxHost) mkdir(name string, mode fs.FileMode, own owner) error {
	if err := h.trustedParent(name); err != nil {
		return err
	}
	if err := os.Mkdir(name, mode); err != nil && !errors.Is(err, fs.ErrExist) {
		return err
	}
	if err := h.setMeta(name, mode, own, true); err != nil {
		return err
	}
	return syncDirectory(path.Dir(name))
}

func (h linuxHost) metadata(name string, mode fs.FileMode, own owner) error {
	if err := h.trustedParent(name); err != nil {
		return err
	}
	return h.setMeta(name, mode, own, false)
}

func (linuxHost) setMeta(name string, mode fs.FileMode, own owner, directory bool) error {
	// The caller proves every parent is root-controlled before opening.
	f, err := os.OpenFile(name, os.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if err != nil {
		return err
	}
	defer f.Close()
	var st unix.Stat_t
	if err := unix.Fstat(int(f.Fd()), &st); err != nil {
		return err
	}
	kind := st.Mode & unix.S_IFMT
	if kind != unix.S_IFDIR && (directory || kind != unix.S_IFREG || st.Nlink != 1) {
		return fmt.Errorf("%s is not the expected file type", name)
	}
	if int(st.Uid) != own.uid || int(st.Gid) != own.gid {
		if err := f.Chown(own.uid, own.gid); err != nil {
			return err
		}
	}
	if st.Mode&0o7777 != uint32(mode.Perm()) {
		if err := f.Chmod(mode); err != nil {
			return err
		}
	}
	return nil
}

func syncDirectory(dir string) error {
	f, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer f.Close()
	return f.Sync()
}

func (h linuxHost) write(name string, data []byte, mode fs.FileMode, own owner) error {
	return h.writeWithRename(name, data, mode, own, os.Rename)
}

func (h linuxHost) writeWithRename(name string, data []byte, mode fs.FileMode, own owner, rename func(string, string) error) error {
	if err := h.trustedParent(name); err != nil {
		return err
	}
	if st, err := h.inspect(name); err == nil && (!st.mode.IsRegular() || st.links != 1) {
		return fmt.Errorf("will not replace a linked or non-regular file at %s", name)
	} else if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	dir := path.Dir(name)
	tmp := writeTemp(name)
	if err := h.remove(tmp, false); err != nil {
		return err
	}
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_EXCL|os.O_WRONLY|unix.O_NOFOLLOW, 0o600)
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	_, err = f.Write(data)
	if err == nil {
		err = f.Chown(own.uid, own.gid)
	}
	if err == nil {
		err = f.Chmod(mode)
	}
	if err == nil {
		err = f.Sync()
	}
	if err := errors.Join(err, f.Close()); err != nil {
		return err
	}
	if err := rename(f.Name(), name); err != nil {
		return err
	}
	return syncDirectory(dir)
}

func (h linuxHost) link(name, target string) error {
	if err := h.trustedParent(name); err != nil {
		return err
	}
	if st, err := h.inspect(name); err == nil {
		if st.mode&fs.ModeSymlink == 0 {
			return fmt.Errorf("will not replace non-link %s", name)
		}
		if st.target == target && st.owner == rootOwner {
			return nil
		}
	} else if !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	tmp := path.Join(path.Dir(name), ".vernimp-current-link")
	if err := h.remove(tmp, false); err != nil {
		return err
	}
	defer os.Remove(tmp)
	if err := os.Symlink(target, tmp); err != nil {
		return err
	}
	if err := os.Rename(tmp, name); err != nil {
		return err
	}
	return syncDirectory(path.Dir(name))
}

func (linuxHost) checkMounts(name string) error { return mountedBelow(name) }

func mountedBelow(name string) error {
	b, err := os.ReadFile("/proc/self/mountinfo")
	if err != nil {
		return errors.New("could not establish mount boundaries before removing a tree")
	}
	for _, line := range strings.Split(string(b), "\n") {
		fields := strings.Fields(line)
		if len(fields) >= 6 && (fields[4] == name || strings.HasPrefix(fields[4], name+"/")) {
			return fmt.Errorf("a mount exists at or below %s; unmount it before removal", name)
		}
	}
	return nil
}

func (h linuxHost) remove(name string, tree bool) error {
	if err := h.trustedParent(name); err != nil {
		return err
	}
	st, err := h.inspect(name)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if tree {
		if !st.mode.IsDir() {
			return fmt.Errorf("will not remove a tree at non-directory %s", name)
		}
		if err := mountedBelow(name); err != nil {
			return err
		}
		r, err := os.OpenRoot(path.Dir(name))
		if err != nil {
			return err
		}
		defer r.Close()
		if err := r.RemoveAll(path.Base(name)); err != nil {
			return err
		}
	} else {
		if st.mode.IsDir() {
			return fmt.Errorf("will not remove a directory at file path %s", name)
		}
		if err := os.Remove(name); err != nil {
			return err
		}
	}
	return syncDirectory(path.Dir(name))
}

func (linuxHost) account(ctx context.Context) (owner, bool, error) {
	u, err := user.Lookup(account)
	if err != nil {
		var missing user.UnknownUserError
		if errors.As(err, &missing) {
			return owner{}, false, nil
		}
		return owner{}, false, errors.New("could not inspect the service account")
	}
	g, err := user.LookupGroup(account)
	if err != nil {
		return owner{}, false, errors.New("could not inspect the service group")
	}
	line, err := nativeCommand(ctx, "/usr/bin/getent", "passwd", account)
	if err != nil {
		return owner{}, false, errors.New("could not confirm the service account in getent passwd")
	}
	own, err := parseAccount(u, g, line)
	return own, err == nil, err
}

func (linuxHost) createAccount(ctx context.Context, dataDir string) error {
	_, err := nativeCommand(ctx, "/usr/sbin/useradd", "--system", "--user-group", "--home-dir", dataDir, "--no-create-home", "--shell", "/usr/sbin/nologin", account)
	return err
}

func (linuxHost) unit(ctx context.Context, name string) (unitState, error) {
	output, err := nativeCommand(ctx, "/usr/bin/systemctl", "show", "--property=LoadState,ActiveState,UnitFileState,FragmentPath", "--", name)
	return parseUnit(output, err)
}

func (linuxHost) unitStatus(ctx context.Context, name string) (UnitStatus, error) {
	output, err := nativeCommand(ctx, "/usr/bin/systemctl", "show", "--property="+unitStatusProperties, "--", name)
	if err != nil {
		return UnitStatus{}, err
	}
	return parseUnitStatus(output)
}

func (linuxHost) startNoBlock(ctx context.Context, name string) error {
	_, err := nativeCommand(ctx, "/usr/bin/systemctl", "start", "--no-block", "--", name)
	return err
}

func (linuxHost) control(ctx context.Context, action, name string) error {
	args := strings.Fields(action)
	if name != "" {
		args = append(args, "--", name)
	}
	_, err := nativeCommand(ctx, "/usr/bin/systemctl", args...)
	return err
}

func (h linuxHost) lock() (io.Closer, error) {
	// /run/lock is group-writable on some hosts; use the root-owned /run itself.
	const name = "/run/vernimp-installer.lock"
	if err := h.trustedParent(name); err != nil {
		return nil, err
	}
	l, err := instancelock.AcquireOffline(name, nil)
	if err != nil {
		return nil, err
	}
	return closerFunc(l.Release), nil
}

type closerFunc func() error

func (f closerFunc) Close() error { return f() }

func (h linuxHost) installedBundle(dir, arch string) (*Bundle, error) {
	return VerifyRelease(dir, arch)
}

func (h linuxHost) moveData(from, to string) error {
	for _, name := range []string{from, to} {
		if err := h.trustedParent(name); err != nil {
			return err
		}
	}
	if err := mountedBelow(from); err != nil {
		return err
	}
	if err := h.renameNoReplace(from, to); err != nil {
		return err
	}
	return errors.Join(syncDirectory(path.Dir(to)), syncDirectory(path.Dir(from)))
}

func noReplaceUnavailable(err error) bool {
	return err == unix.ENOSYS || err == unix.EINVAL || err == unix.EOPNOTSUPP
}

func (h linuxHost) renameNoReplace(from, to string) error {
	err := unix.Renameat2(unix.AT_FDCWD, from, unix.AT_FDCWD, to, unix.RENAME_NOREPLACE)
	if !noReplaceUnavailable(err) {
		return err
	}
	// All writers are root here. Keep the fallback limited to trusted parents;
	// a destination found by lstat (even a broken symlink) must never be replaced.
	if err := h.trustedParent(to); err != nil {
		return err
	}
	if _, err := os.Lstat(to); err == nil {
		return unix.EEXIST
	} else if !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return os.Rename(from, to)
}

func (h linuxHost) clearQuarantine(dir string) error {
	if err := h.trustedParent(dir); err != nil {
		return err
	}
	if err := mountedBelow(dir); err != nil {
		return err
	}
	if err := h.setMeta(dir, 0o700, owner{h.ownerUID, h.ownerGID}, true); err != nil {
		return err
	}
	r, err := os.OpenRoot(dir)
	if err != nil {
		return err
	}
	defer r.Close()
	d, err := r.Open(".")
	if err != nil {
		return err
	}
	defer d.Close()
	names, err := d.Readdirnames(-1)
	if err != nil {
		return err
	}
	for _, name := range names {
		if name != dataMarker {
			if err := r.RemoveAll(name); err != nil {
				return err
			}
		}
	}
	return d.Sync()
}

func (h linuxHost) lockData(dir string) (io.Closer, error) {
	if err := h.trustedParent(dir); err != nil {
		return nil, err
	}
	st, err := h.inspect(dir)
	if errors.Is(err, fs.ErrNotExist) {
		return closerFunc(func() error { return nil }), nil
	}
	if err != nil || !st.mode.IsDir() {
		return nil, errors.New("managed data is not a real directory; refusing purge")
	}
	if err := mountedBelow(dir); err != nil {
		return nil, err
	}
	r, err := os.OpenRoot(dir)
	if err != nil {
		return nil, err
	}
	defer r.Close()
	f, err := r.OpenFile(dbName+".lock", os.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if err != nil {
		return nil, errors.New("the database lock could not be opened safely; refusing purge")
	}
	stat, err := f.Stat()
	if err != nil || !stat.Mode().IsRegular() || !singleLink(f) || unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB) != nil {
		f.Close()
		return nil, errors.New("the database could not be locked exclusively; stop all instances before purging")
	}
	return f, nil
}

func (h linuxHost) prepareInit(cfg app.Config, out io.Writer, clk clock.Clock) error {
	key := cfg.KEKSourceFile
	if err := h.trustedParent(cfg.Database); err != nil {
		return err
	}
	if err := h.trustedParent(key); err != nil {
		return err
	}
	dir := path.Dir(key)
	entries, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	keyStat, keyErr := h.inspect(key)
	if keyErr != nil && !errors.Is(keyErr, fs.ErrNotExist) {
		return keyErr
	}
	stamp := clk.Now().UTC().Format("20060102T150405.000000000Z")
	for _, entry := range entries {
		suffix, ok := strings.CutPrefix(entry.Name(), path.Base(key)+".new-")
		if !ok || len(suffix) != 12 {
			continue
		}
		if _, err := strconv.ParseUint(suffix, 16, 48); err != nil {
			continue
		}
		tmp := path.Join(dir, entry.Name())
		st, err := h.inspect(tmp)
		if err != nil || !st.mode.IsRegular() || st.owner.uid != h.ownerUID || st.mode.Perm() != 0o600 {
			return errors.New("unsafe temporary key file found; inspect the configuration directory")
		}
		if keyErr == nil && st.dev == keyStat.dev && st.ino == keyStat.ino {
			// Drop only an extra name for the live key, never the only copy.
			if err := h.remove(tmp, false); err != nil {
				return err
			}
		} else {
			if st.links != 1 {
				return errors.New("unexpected hard link in temporary key file")
			}
			if err := h.retainKey(tmp, key+".orphan-"+stamp+"-"+suffix, out); err != nil {
				return err
			}
		}
	}
	for _, name := range []string{key, cfg.Database, cfg.Database + ".lock", cfg.Database + ".audit-anchor", cfg.Database + "-wal", cfg.Database + "-shm", cfg.Database + "-journal"} {
		st, err := h.inspect(name)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil || !st.mode.IsRegular() || st.links != 1 {
			return errors.New("unsafe or linked init file; inspect the incomplete installation")
		}
		if name == key && (st.owner.uid != h.ownerUID || st.mode.Perm() != 0o600) {
			return errors.New("init key is not private and root-owned; inspect the incomplete installation")
		}
	}
	// Never move the live key while a database or SQLite sidecar exists.
	if _, err := h.inspect(cfg.Database); errors.Is(err, fs.ErrNotExist) && keyErr == nil {
		for _, suffix := range []string{"-wal", "-shm", "-journal", ".audit-anchor"} {
			if _, err := h.inspect(cfg.Database + suffix); !errors.Is(err, fs.ErrNotExist) {
				return errors.New("found an orphaned init key with database artifacts; inspect before recovering")
			}
		}
		return h.retainKey(key, key+".orphan-"+stamp, out)
	} else if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return nil
}

func (h linuxHost) retainKey(from, to string, out io.Writer) error {
	if err := h.renameNoReplace(from, to); err != nil {
		return fmt.Errorf("could not move %s aside at %s: %w", from, to, err)
	}
	_, reportErr := fmt.Fprintf(out, "Moved an orphaned initialization key aside to %s; keep it with any matching database.\n", to)
	return errors.Join(reportErr, syncDirectory(path.Dir(from)))
}

func (h linuxHost) initialize(ctx context.Context, cfg app.Config, run initRun) (app.InitIdentity, vault.Secret, error) {
	var result app.InitIdentity
	var token vault.Secret
	if err := h.prepareInit(cfg, run.out, run.clk); err != nil {
		return result, token, err
	}
	// Init runs against a private root-owned directory. Ownership is applied
	// only after the identity has been read and before the phase advances.
	err := app.Init(ctx, cfg, app.InitOptions{Stdout: run.details, Token: &token, Log: logging.New(io.Discard, slog.LevelInfo), Clock: run.clk, Version: run.version, Identity: &result, Euid: func() int { return -1 }})
	if err != nil {
		return result, token, initFailure(err)
	}
	return result, token, nil
}

func (h linuxHost) health(ctx context.Context, clk clock.Clock, a Answers, ca []byte, v string) (bool, error) {
	return askConsole(h, a, func(a Answers) (bool, error) { return checkHealth(ctx, clk, a, ca, v) })
}

func (h linuxHost) uncovered(ctx context.Context, clk clock.Clock, a Answers, ca []byte, v string) ([]string, error) {
	result, err := askConsole(h, a, func(a Answers) (healthAnswer, error) { return verifiedHealth(ctx, clk, a, ca, v) })
	return result.ConsoleNamesWithoutCertificate, err
}

// writeMarkerViaTemp publishes the marker on a filesystem without O_TMPFILE. The
// scratch file lives in the pinned data directory itself, so publishing never
// crosses a filesystem (a data directory that is its own mount works) and a crash
// leaves only a name the installer already allows there and removes on the next
// attempt. It is created O_EXCL|O_NOFOLLOW, owned and moded before it is
// published, and published without replacing anything: a file the service
// swapped in is never accepted, because readDataMarker requires the trusted owner.
func (h linuxHost) writeMarkerViaTemp(d *os.File, token string) error {
	tmp := path.Base(writeTemp(dataMarker))
	if err := unix.Unlinkat(int(d.Fd()), tmp, 0); err != nil && !errors.Is(err, unix.ENOENT) {
		return err
	}
	if h.afterScratchUnlink != nil {
		h.afterScratchUnlink(tmp)
	}
	fd, err := unix.Openat(int(d.Fd()), tmp, unix.O_CREAT|unix.O_EXCL|unix.O_WRONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0o600)
	if err != nil {
		return fmt.Errorf("could not create the data marker safely: %w", err)
	}
	f := os.NewFile(uintptr(fd), tmp)
	published := false
	defer func() {
		_ = f.Close()
		if !published {
			_ = unix.Unlinkat(int(d.Fd()), tmp, 0)
		}
	}()
	if _, err := f.WriteString(token); err != nil {
		return err
	}
	if err := f.Chown(h.ownerUID, h.ownerGID); err != nil {
		return err
	}
	if err := f.Chmod(0o600); err != nil {
		return err
	}
	if err := f.Sync(); err != nil {
		return err
	}
	if err := unix.Renameat2(int(d.Fd()), tmp, int(d.Fd()), dataMarker, unix.RENAME_NOREPLACE); err == nil {
		published = true
		return d.Sync()
	} else if !noReplaceUnavailable(err) {
		return fmt.Errorf("could not publish the data marker safely: %w", err)
	}
	// No RENAME_NOREPLACE: link without replacing, then drop the scratch name. A
	// crash between the two leaves a second link, which readDataMarker refuses.
	if err := unix.Linkat(int(d.Fd()), tmp, int(d.Fd()), dataMarker, 0); err != nil {
		return fmt.Errorf("could not publish the data marker safely: %w", err)
	}
	published = true
	if err := unix.Unlinkat(int(d.Fd()), tmp, 0); err != nil {
		return err
	}
	return d.Sync()
}

func (h linuxHost) removeDataMarker(dir string, expected fileState) error {
	d, err := h.openDataDir(dir, expected)
	if err != nil {
		return err
	}
	defer d.Close()
	// unlinkat removes the name itself and never follows it.
	if err := unix.Unlinkat(int(d.Fd()), dataMarker, 0); err != nil && !errors.Is(err, unix.ENOENT) {
		return fmt.Errorf("could not remove the old data marker: %w", err)
	}
	return d.Sync()
}

// databaseInstance reads the instance ID from the database in the pinned data
// directory. The service account owns that directory and can swap any name in it
// at any moment, so SQLite never opens a path the service controls: the file is
// opened through the directory descriptor without following a link, must be a
// regular single-link file (checked on the descriptor before the first read, so
// a FIFO cannot hang root), and its bytes are copied through that same
// descriptor, up to a size cap, into scratch, a root-only private directory. SQLite
// opens that copy read-only and immutable, and the copy is removed on every
// path. Nothing is written to the service's directory (no WAL, shared-memory or
// journal file appears there). A write-ahead log that was never checkpointed is
// not read: the instance row is written once at initialization, so a missing
// row is reported, never guessed.
func (h linuxHost) databaseInstance(ctx context.Context, dir string, expected fileState, scratch string) (id string, people int, err error) {
	d, err := h.openDataDir(dir, expected)
	if err != nil {
		return "", 0, err
	}
	defer d.Close()
	fd, err := unix.Openat(int(d.Fd()), dbName, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		return "", 0, errors.New("no readable database file in the data directory")
	}
	f := os.NewFile(uintptr(fd), dbName)
	defer f.Close()
	var st unix.Stat_t
	if unix.Fstat(int(f.Fd()), &st) != nil || st.Mode&unix.S_IFMT != unix.S_IFREG || st.Nlink != 1 || st.Size == 0 {
		return "", 0, errors.New("the database is not a regular single-link file")
	}
	if st.Size > maxDatabaseCopy {
		return "", 0, fmt.Errorf("the database is larger than the %d byte limit of this check", int64(maxDatabaseCopy))
	}
	if h.afterDatabaseOpen != nil {
		h.afterDatabaseOpen(dir)
	}
	defer func() {
		if rmErr := h.remove(scratch, true); rmErr != nil {
			id, people, err = "", 0, errors.Join(errors.New("the temporary copy of the database could not be removed; remove "+scratch+" as root"), rmErr)
		}
	}()
	copied, err := h.copyDatabase(scratch, f)
	if err != nil {
		return "", 0, err
	}
	return readInstance(ctx, copied)
}

// copyDatabase copies src into a new file in a new private directory and returns
// its path. A leftover directory of an interrupted run is removed first. The
// directory is created by this process under root-controlled parents with mode
// 0700 and the file inside it exclusively, so nobody else can act in it.
func (h linuxHost) copyDatabase(scratch string, src *os.File) (string, error) {
	if err := h.remove(scratch, true); err != nil {
		return "", fmt.Errorf("a leftover %s could not be removed; inspect and remove it as root: %w", scratch, err)
	}
	if err := os.Mkdir(scratch, 0o700); err != nil {
		return "", errors.New("could not create the private directory for reading the database")
	}
	name := path.Join(scratch, dbName)
	fd, err := unix.Open(name, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0o600)
	if err != nil {
		return "", errors.New("could not create the private copy of the database")
	}
	dst := os.NewFile(uintptr(fd), name)
	n, err := io.Copy(dst, io.LimitReader(src, maxDatabaseCopy+1))
	if err = errors.Join(err, dst.Close()); err != nil {
		return "", errors.New("could not copy the database; check the free space next to the data directory")
	}
	if n > maxDatabaseCopy {
		return "", fmt.Errorf("the database is larger than the %d byte limit of this check", int64(maxDatabaseCopy))
	}
	return name, nil
}
