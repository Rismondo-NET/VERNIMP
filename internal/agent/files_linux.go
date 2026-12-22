//go:build linux

package agent

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/Rismondo-NET/VERNIMP/internal/workerchan/linuxbinding"
	"golang.org/x/sys/unix"
)

const linuxFileLimit = 2 << 20

var errLinuxPath = errors.New("path_not_allowed")
var errLinuxOwnership = errors.New("linux_file_owner_not_allowed")

// Directory descriptors are opened without following links from the filesystem
// root down. All subsequent operations are relative to the same parent fd.
type linuxScope struct {
	root  string
	uid   uint32
	paths []string
	rules map[string]linuxPathRule
}

type linuxPathRule struct {
	Recursive bool  `json:"recursive,omitempty"`
	UIDs      []int `json:"uids,omitempty"`
	GIDs      []int `json:"gids,omitempty"`
}

type linuxFile struct {
	parent int
	name   string
}

func (f *linuxFile) close() { _ = unix.Close(f.parent) }

func linuxWithin(path, prefix string) bool { return strings.HasPrefix(path, prefix+"/") }

func linuxClean(path string) bool {
	return len(path) <= 512 && filepath.IsAbs(path) && path != "/" && filepath.Clean(path) == path &&
		!strings.ContainsAny(path, "\x00\r\n\t")
}

func (s linuxScope) open(path string) (*linuxFile, error) {
	if _, ok := s.rule(path); !ok {
		return nil, errLinuxPath
	}
	return s.openLocal(path)
}

func (s linuxScope) rule(path string) (linuxPathRule, bool) {
	if !linuxClean(path) {
		return linuxPathRule{}, false
	}
	best := linuxbinding.ScopeDirectory(s.paths, path)
	rule := s.rules[best]
	return rule, best != "" && (rule.Recursive || filepath.Dir(path) == best)
}

func (s linuxScope) allowOwner(path string, uid, gid int, unit linuxUnit) error {
	rule, ok := s.rule(path)
	if !ok {
		return errLinuxPath
	}
	allowed := func(id, serviceID int, ids []int) bool {
		if len(ids) != 0 {
			return slices.Contains(ids, id)
		}
		return id == 0 || id == serviceID
	}
	if !allowed(uid, unit.UID, rule.UIDs) || !allowed(gid, unit.GID, rule.GIDs) {
		return errLinuxOwnership
	}
	return nil
}

func (s linuxScope) openLocal(path string) (*linuxFile, error) {
	if !linuxClean(path) {
		return nil, errLinuxPath
	}
	f, err := linuxOpenParent(s.root, path, s.safeDir)
	if err != nil {
		return nil, errLinuxPath
	}
	if _, err := f.stat(); !s.safeDir(f.parent) || err != nil {
		f.close()
		return nil, errLinuxPath
	}
	return f, nil
}

// linuxOpenParent opens the directory of an absolute, clean path one component
// at a time and follows no link in any of them.
func linuxOpenParent(root, path string, allowed func(fd int) bool) (*linuxFile, error) {
	fd, err := unix.Open(root, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	parts := strings.Split(strings.TrimPrefix(path, "/"), "/")
	for _, part := range parts[:len(parts)-1] {
		if !allowed(fd) {
			_ = unix.Close(fd)
			return nil, errLinuxPath
		}
		next, err := unix.Openat(fd, part, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		_ = unix.Close(fd)
		if err != nil {
			return nil, err
		}
		fd = next
	}
	return &linuxFile{parent: fd, name: parts[len(parts)-1]}, nil
}

func (s linuxScope) safeDir(fd int) bool {
	var st unix.Stat_t
	return unix.Fstat(fd, &st) == nil && st.Uid == s.uid && st.Mode&0022 == 0
}

func (f *linuxFile) stat() (*unix.Stat_t, error) {
	var st unix.Stat_t
	switch err := unix.Fstatat(f.parent, f.name, &st, unix.AT_SYMLINK_NOFOLLOW); {
	case errors.Is(err, unix.ENOENT):
		return nil, nil
	case err != nil || st.Mode&unix.S_IFMT != unix.S_IFREG || st.Nlink != 1 || st.Mode&07022 != 0:
		return nil, errLinuxPath
	default:
		return &st, nil
	}
}

type linuxSnapshot struct {
	Digest string `json:"sha256,omitempty"`
	Mode   uint32 `json:"mode,omitempty"`
	UID    int    `json:"uid,omitempty"`
	GID    int    `json:"gid,omitempty"`
	Data   []byte `json:"data,omitempty"`
}

func linuxDigest(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func (s linuxSnapshot) valid() bool {
	if s.Digest == "" {
		return len(s.Data) == 0 && s.Mode == 0 && s.UID == 0 && s.GID == 0
	}
	return len(s.Data) <= linuxFileLimit && s.Digest == linuxDigest(s.Data) && s.Mode <= 0777 && s.Mode&0022 == 0 && s.UID >= 0 && s.GID >= 0
}

func (s linuxSnapshot) matches(other linuxSnapshot) bool {
	return s.Digest == other.Digest && s.Mode == other.Mode && s.UID == other.UID && s.GID == other.GID
}

func (f *linuxFile) read() (linuxSnapshot, error) {
	st, err := f.stat()
	if err != nil || st == nil {
		return linuxSnapshot{}, err
	}
	fd, err := unix.Openat(f.parent, f.name, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		return linuxSnapshot{}, errLinuxPath
	}
	file := os.NewFile(uintptr(fd), f.name)
	defer file.Close()
	var actual unix.Stat_t
	if unix.Fstat(fd, &actual) != nil || actual.Ino != st.Ino || actual.Dev != st.Dev || actual.Mode != st.Mode || actual.Nlink != 1 || actual.Size > linuxFileLimit {
		return linuxSnapshot{}, errLinuxPath
	}
	if n, err := unix.Fgetxattr(fd, "system.posix_acl_access", nil); n > 0 || err != nil && !errors.Is(err, unix.ENODATA) && !errors.Is(err, unix.ENOTSUP) {
		return linuxSnapshot{}, errLinuxPath
	}
	data, err := io.ReadAll(io.LimitReader(file, linuxFileLimit+1))
	if err != nil || len(data) > linuxFileLimit {
		clear(data)
		return linuxSnapshot{}, errLinuxPath
	}
	return linuxSnapshot{Digest: linuxDigest(data), Data: data, Mode: actual.Mode & 0777, UID: int(actual.Uid), GID: int(actual.Gid)}, nil
}

func linuxTemp(parent int, mode uint32) (*os.File, error) {
	var random [16]byte
	if _, err := rand.Read(random[:]); err != nil {
		return nil, err
	}
	name := ".vernimp-" + hex.EncodeToString(random[:])
	fd, err := unix.Openat(parent, name, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, mode)
	if err != nil {
		return nil, err
	}
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil || st.Uid != uint32(os.Geteuid()) {
		_ = unix.Close(fd)
		_ = unix.Unlinkat(parent, name, 0)
		return nil, errLinuxPath
	}
	return os.NewFile(uintptr(fd), name), nil
}

var linuxTemporaryName = regexp.MustCompile(`^\.vernimp-[0-9a-f]{32}$`)

func (s linuxScope) cleanDirectory(path string) error {
	f, err := s.open(filepath.Join(path, ".vernimp-cleanup"))
	if err != nil {
		return err
	}
	defer f.close()
	return linuxCleanTempsAt(f.parent)
}

func linuxCleanStateTemps(path string) error {
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	unlock, err := linuxLockStateTemps(fd)
	if err != nil {
		return err
	}
	defer unlock()
	return linuxCleanTempsAt(fd)
}

// Startup may sweep state while the watchdog writes there. Keep their lock
// inside private state. Certificate writes and cleanup already share the
// service lock, and the watchdog serializes installation writes.
func linuxLockStateTemps(parent int) (func(), error) {
	uid := uint32(os.Geteuid())
	var st unix.Stat_t
	if unix.Fstat(parent, &st) != nil || st.Uid != uid || st.Mode != unix.S_IFDIR|0700 {
		return nil, errors.New("agent temporary file lock requires private state")
	}
	fd, err := unix.Openat(parent, "temp.lock", unix.O_RDWR|unix.O_CREAT|unix.O_NOFOLLOW|unix.O_CLOEXEC|unix.O_NONBLOCK, 0600)
	if err != nil {
		return nil, err
	}
	if unix.Fstat(fd, &st) != nil || st.Uid != uid || st.Mode != unix.S_IFREG|0600 || st.Nlink != 1 {
		_ = unix.Close(fd)
		return nil, errors.New("invalid agent temporary file lock")
	}
	if err := unix.Flock(fd, unix.LOCK_EX); err != nil {
		_ = unix.Close(fd)
		return nil, err
	}
	return func() { _ = unix.Close(fd) }, nil
}

func linuxCleanTempsAt(parent int) error {
	fd, err := unix.Openat(parent, ".", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return err
	}
	dir := os.NewFile(uintptr(fd), "scope")
	defer dir.Close()
	removed := false
	for {
		names, err := dir.Readdirnames(128)
		for _, name := range names {
			if !linuxTemporaryName.MatchString(name) {
				continue
			}
			var st unix.Stat_t
			if unix.Fstatat(fd, name, &st, unix.AT_SYMLINK_NOFOLLOW) != nil || st.Mode&unix.S_IFMT != unix.S_IFREG || st.Nlink != 1 {
				continue
			}
			if err := unix.Unlinkat(fd, name, 0); err != nil {
				return err
			}
			removed = true
		}
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return err
		}
	}
	if removed {
		return dir.Sync()
	}
	return nil
}

func (s linuxScope) cleanTemporaryFiles() error {
	for _, prefix := range s.paths {
		if !s.rules[prefix].Recursive {
			if err := s.cleanDirectory(prefix); err != nil {
				return err
			}
			continue
		}
		err := filepath.WalkDir(filepath.Join(s.root, prefix), func(path string, entry fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if !entry.IsDir() {
				return nil
			}
			rel, err := filepath.Rel(s.root, path)
			if err != nil {
				return err
			}
			if err := s.cleanDirectory("/" + rel); errors.Is(err, errLinuxPath) {
				return fs.SkipDir
			} else {
				return err
			}
		})
		if err != nil {
			return err
		}
	}
	return nil
}

func (f *linuxFile) replace(next linuxSnapshot) error {
	if _, err := f.stat(); err != nil {
		return err
	}
	if next.Digest == "" {
		if err := unix.Unlinkat(f.parent, f.name, 0); err != nil && !errors.Is(err, unix.ENOENT) {
			return err
		}
		return unix.Fsync(f.parent)
	}
	tmp, err := linuxTemp(f.parent, 0600)
	if err != nil {
		return err
	}
	defer unix.Unlinkat(f.parent, tmp.Name(), 0)
	if err := unix.Fremovexattr(int(tmp.Fd()), "system.posix_acl_access"); err != nil && !errors.Is(err, unix.ENODATA) && !errors.Is(err, unix.ENOTSUP) {
		_ = tmp.Close()
		return errLinuxPath
	}
	_, writeErr := tmp.Write(next.Data)
	err = errors.Join(writeErr, tmp.Chown(next.UID, next.GID), tmp.Chmod(os.FileMode(next.Mode)), tmp.Sync(), tmp.Close())
	if err != nil {
		return err
	}
	if err := unix.Renameat(f.parent, tmp.Name(), f.parent, f.name); err != nil {
		return err
	}
	return unix.Fsync(f.parent)
}
