package linuxservices

import (
	"context"
	"errors"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
)

// Limits of one inspection. A service that reaches one is reported as
// truncated or partial, never as completely read.
const (
	maxConfigBytes = 1 << 20
	maxStoreBytes  = 2 << 20
	maxFiles       = 1024
	maxBytes       = 48 << 20
	maxDirectory   = 2048
	maxMatches     = 256
	maxDepth       = 12
	maxLinks       = 32
	maxSettings    = 65536
	maxCommandLine = 64 << 10
	maxNesting     = 64   // blocks, sections and elements inside each other
	maxName        = 1024 // a setting with the names of the groups around it
)

var (
	errLimit   = errors.New("inspection limit reached")
	errRefused = errors.New("not a regular file")
)

// Reader reads configuration and certificate files below Root. It only opens
// regular files and directories, and it never writes.
type Reader struct {
	Root string // "/" on a host, a fixture directory in tests
	// Open opens a file or a directory by its path below Root. The path no
	// longer contains symbolic links. The agent supplies an open that neither
	// blocks nor follows a link that was swapped in later, in any component.
	Open func(name string, dir bool) (*os.File, error)

	ctx          context.Context // ends every read of the running inspection
	files, bytes int
}

// FileInfo is metadata only. A private key file is never opened for it.
type FileInfo struct {
	Path     string // after resolving links
	Linked   bool   // the configured path contains a symbolic link
	Mode     fs.FileMode
	UID, GID int // -1 where the platform has no numeric owner
	Dir      bool
	size     int64
}

func (i *FileInfo) set(st fs.FileInfo) {
	i.Mode, i.Dir, i.size = st.Mode(), st.IsDir(), st.Size()
	i.UID, i.GID = owner(st)
}

func (r *Reader) stopped() error {
	if r.ctx == nil {
		return nil
	}
	return r.ctx.Err()
}

// kernelPath reports a path whose files are made by the kernel. Reading one
// can block, never end or have an effect. No service keeps a certificate there.
func kernelPath(name string) bool {
	return slices.ContainsFunc([]string{"/proc", "/sys", "/dev"}, func(top string) bool { return name == top || strings.HasPrefix(name, top+"/") })
}

func (r *Reader) local(name string) string { return filepath.Join(r.Root, filepath.FromSlash(name)) }

// resolve follows links inside Root itself, so an absolute link in a fixture
// stays in the fixture and the opened path is the one that was examined.
func (r *Reader) resolve(name string) (FileInfo, error) {
	if !path.IsAbs(name) || len(name) > 4096 || strings.ContainsRune(name, 0) {
		return FileInfo{}, errRefused
	}
	rest := strings.Split(strings.TrimPrefix(path.Clean(name), "/"), "/")
	if err := r.stopped(); err != nil {
		return FileInfo{}, err
	}
	info := FileInfo{Path: "/", UID: -1, GID: -1, Dir: true}
	at, links := "/", 0
	for len(rest) > 0 {
		part := rest[0]
		rest = rest[1:]
		if part == "" || part == "." {
			continue
		}
		if part == ".." {
			at = path.Dir(at)
			continue
		}
		next := path.Join(at, part)
		if kernelPath(next) {
			return FileInfo{}, errRefused
		}
		st, err := os.Lstat(r.local(next))
		if err != nil {
			return FileInfo{}, err
		}
		if st.Mode()&fs.ModeSymlink != 0 {
			if links++; links > maxLinks {
				return FileInfo{}, errRefused
			}
			target, err := os.Readlink(r.local(next))
			if err != nil {
				return FileInfo{}, err
			}
			target = filepath.ToSlash(target)
			info.Linked = true
			if path.IsAbs(target) {
				at = "/"
			}
			rest = append(strings.Split(target, "/"), rest...)
			continue
		}
		at = next
		info.set(st)
		if !st.IsDir() && !st.Mode().IsRegular() {
			return FileInfo{}, errRefused
		}
	}
	info.Path = at
	return info, nil
}

// open checks the opened descriptor again: the path can have changed since it
// was examined.
func (r *Reader) open(info *FileInfo) (*os.File, error) {
	open := r.Open
	if open == nil {
		open = func(name string, _ bool) (*os.File, error) { return os.Open(r.local(name)) }
	}
	f, err := open(info.Path, info.Dir)
	if err != nil {
		return nil, err
	}
	st, err := f.Stat()
	if err != nil || st.IsDir() != info.Dir || !st.IsDir() && !st.Mode().IsRegular() {
		_ = f.Close()
		return nil, errRefused
	}
	info.set(st)
	return f, nil
}

// read returns a whole file of at most limit bytes. A file that is longer than
// its size says is refused. The caller clears the data.
func (r *Reader) read(name string, limit int64) ([]byte, FileInfo, error) {
	if r.files >= maxFiles || r.bytes >= maxBytes {
		return nil, FileInfo{}, errLimit
	}
	info, err := r.resolve(name)
	if err != nil {
		return nil, info, err
	}
	if info.Dir {
		return nil, info, errRefused
	}
	f, err := r.open(&info)
	if err != nil {
		return nil, info, err
	}
	defer f.Close()
	if info.size > min(limit, int64(maxBytes-r.bytes)) {
		return nil, info, errLimit
	}
	r.files++
	data, err := r.take(f, info.size)
	if err == nil && int64(len(data)) > info.size {
		err = errRefused
	}
	if err != nil {
		clear(data)
		return nil, info, err
	}
	return data, info, nil
}

// take reads at most one byte more than size and counts what it really read.
func (r *Reader) take(f io.Reader, size int64) ([]byte, error) {
	if size < 0 {
		return nil, errRefused
	}
	data := make([]byte, size+1)
	n, err := io.ReadFull(f, data)
	r.bytes += n
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
		err = nil
	}
	return data[:n], err
}

// commandLine is the only file of the kernel that an inspection reads.
func (r *Reader) commandLine(pid int) ([]byte, error) {
	if err := r.stopped(); err != nil {
		return nil, err
	}
	f, err := r.open(&FileInfo{Path: "/proc/" + strconv.Itoa(pid) + "/cmdline"})
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := r.take(f, maxCommandLine)
	if err == nil && len(data) > maxCommandLine {
		err = errLimit
	}
	if err != nil {
		clear(data)
		return nil, err
	}
	return data, nil
}

// list returns sorted entry names. more reports that the directory is larger
// than one inspection reads.
func (r *Reader) list(dir string) (names []string, more bool, err error) {
	info, err := r.resolve(dir)
	if err != nil {
		return nil, false, err
	}
	if !info.Dir {
		return nil, false, errRefused
	}
	f, err := r.open(&info)
	if err != nil {
		return nil, false, err
	}
	defer f.Close()
	names, err = f.Readdirnames(maxDirectory + 1)
	if err != nil && !errors.Is(err, io.EOF) {
		return nil, false, err
	}
	if len(names) > maxDirectory {
		names, more = names[:maxDirectory], true
	}
	slices.Sort(names)
	return names, more, nil
}

// glob expands *, ? and [] in any component, like the services do. A pattern
// without a match returns nothing and no error.
func (r *Reader) glob(ctx context.Context, pattern string) (found []string, more bool, err error) {
	if !strings.ContainsAny(pattern, "*?[") {
		if _, err := r.resolve(pattern); err != nil {
			return nil, false, err
		}
		return []string{pattern}, false, nil
	}
	found = []string{"/"}
	for part := range strings.SplitSeq(strings.TrimPrefix(path.Clean(pattern), "/"), "/") {
		var next []string
		for _, dir := range found {
			if ctx.Err() != nil {
				return nil, true, ctx.Err()
			}
			if !strings.ContainsAny(part, "*?[") {
				next = append(next, path.Join(dir, part))
				continue
			}
			names, cut, err := r.list(dir)
			if err != nil {
				if !errors.Is(err, fs.ErrNotExist) && !errors.Is(err, errRefused) {
					more = true
				}
				continue
			}
			more = more || cut
			for _, name := range names {
				if ok, _ := path.Match(part, name); ok && (part[0] == '.' || name[0] != '.') {
					next = append(next, path.Join(dir, name))
				}
			}
		}
		if len(next) > maxMatches {
			next, more = next[:maxMatches], true
		}
		found = next
	}
	return slices.DeleteFunc(found, func(name string) bool {
		_, err := r.resolve(name)
		return missing(err)
	}), more, nil
}

func owner(info fs.FileInfo) (int, int) {
	if uid, gid, ok := numericOwner(info.Sys()); ok {
		return uid, gid
	}
	return -1, -1
}

func missing(err error) bool {
	return errors.Is(err, fs.ErrNotExist) || errors.Is(err, syscall.ENOTDIR)
}
