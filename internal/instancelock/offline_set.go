package instancelock

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"
)

var errOfflineSet = errors.New("instancelock: invalid or ambiguous offline lock set")

// LockSet holds a platform lock followed by its cell locks. Do not copy it.
type LockSet struct {
	locks []*Lock
}

// AcquireOfflineSet takes the platform first, then at least one cell in native
// lexical order. Supply absolute lock filenames including .lock, not database
// names. Like AcquireOffline, this never waits, and own only sees new files.
// The caller protects the directory tree against replacement and rechecks the
// complete database inventory under the locks before using it.
func AcquireOfflineSet(platformLock string, cellLocks []string, own func(*os.File) error) (*LockSet, error) {
	if len(cellLocks) == 0 {
		return nil, errOfflineSet
	}
	paths := append([]string{platformLock}, cellLocks...)
	seen := make(map[string]bool, len(paths))
	for _, path := range paths {
		key := strings.ToUpper(path)
		if seen[key] || !validOfflinePath(path) {
			return nil, errOfflineSet
		}
		seen[key] = true
	}
	slices.Sort(paths[1:])
	// Reject an invalid tree before creating any lock files. Never remove
	// leftover files: another process may already have opened one of them.
	for _, path := range paths {
		if !offlineParents(path) {
			return nil, errOfflineSet
		}
		st, err := os.Lstat(path)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil || !st.Mode().IsRegular() || !offlinePlain(st) {
			return nil, errOfflineSet
		}
	}
	set := &LockSet{}
	for _, path := range paths {
		lock, err := AcquireOffline(path, own)
		if err != nil {
			return nil, errors.Join(err, set.Release())
		}
		set.locks = append(set.locks, lock)
		// Reject a hard link before a second name for it can look like
		// ordinary contention with a different process.
		if !offlineFileMatches(path, lock.f) {
			return nil, errors.Join(errOfflineSet, set.Release())
		}
	}
	// Check every held descriptor against its name after the last acquisition.
	// A distinct spelling alone does not rule out a link or a replaced file.
	for i, lock := range set.locks {
		path := paths[i]
		if !offlineParents(path) || !offlineFileMatches(path, lock.f) {
			return nil, errors.Join(errOfflineSet, set.Release())
		}
	}
	return set, nil
}

// OfflineFileMatches checks that path still names the caller's open, singly
// linked regular file. The caller keeps the file open and protects the tree
// against replacement while using it.
func OfflineFileMatches(path string, f *os.File) bool {
	return f != nil && validOfflineName(path, "") && offlineParents(path) && offlineFileMatches(path, f)
}

// MatchesOffline checks a held lock against its absolute .lock filename.
func (l *Lock) MatchesOffline(path string) bool {
	return l != nil && l.f != nil && validOfflinePath(path) && offlineParents(path) && offlineFileMatches(path, l.f)
}

func validOfflinePath(path string) bool {
	return validOfflineName(path, ".lock")
}

func validOfflineName(path, suffix string) bool {
	if !utf8.ValidString(path) || strings.IndexFunc(path, unicode.IsControl) >= 0 ||
		!filepath.IsAbs(path) || filepath.Clean(path) != path || !strings.HasSuffix(path, suffix) || filepath.Base(path) == suffix {
		return false
	}
	volume := filepath.VolumeName(path)
	if filepath.Separator == '\\' && (len(volume) != 2 || volume[1] != ':' || volume[0] > unicode.MaxASCII || !unicode.IsLetter(rune(volume[0]))) {
		return false // no device namespaces or UNC paths
	}
	rel := path[len(volume)+1:]
	if !filepath.IsLocal(rel) {
		return false
	}
	for _, part := range strings.Split(strings.TrimSuffix(rel, suffix), string(filepath.Separator)) {
		if strings.TrimSpace(part) != part || strings.HasSuffix(part, ".") || strings.ContainsAny(part, `<>:"|?*\`) {
			return false
		}
		if filepath.Separator == '\\' {
			// Check device names independently of how the host treats an extension.
			stem, _, _ := strings.Cut(part, ".")
			if stem != "" && !filepath.IsLocal(strings.TrimRight(stem, " ")) {
				return false
			}
		}
	}
	return true
}

func offlineParents(path string) bool {
	root := filepath.VolumeName(path) + string(filepath.Separator)
	for i := len(root); i < len(path); i++ {
		if path[i] != filepath.Separator {
			continue
		}
		st, err := os.Lstat(path[:i])
		if err != nil || !st.IsDir() || !offlinePlain(st) {
			return false
		}
	}
	return true
}

func offlineFileMatches(path string, f *os.File) bool {
	st, err := os.Lstat(path)
	if err != nil || !st.Mode().IsRegular() || !offlinePlain(st) {
		return false
	}
	opened, err := f.Stat()
	return err == nil && os.SameFile(st, opened) && offlineSingleLink(f, opened)
}

// Release closes every lock in reverse acquisition order, even on a close
// failure. As for Lock.Release, a zero, nil or already released set is harmless.
func (s *LockSet) Release() error {
	if s == nil {
		return nil
	}
	var failures []error
	for i := len(s.locks) - 1; i >= 0; i-- {
		if err := s.locks[i].Release(); err != nil {
			failures = append(failures, err)
		}
	}
	s.locks = nil
	return errors.Join(failures...)
}
