package installer

import (
	"archive/tar"
	"bufio"
	"compress/gzip"
	"errors"
	"io"
	"io/fs"
	"os"
	"path"
	"strings"
)

// ExtractRelease materializes already SHA-256-checked archive bytes in an
// empty, private staging directory, then uses the same verifier as install.
// The caller retains the staging directory on failure for root-only recovery.
func ExtractRelease(src io.Reader, dir, arch string) (*Bundle, error) {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	entries, err := fs.ReadDir(root.FS(), ".")
	if err != nil || len(entries) != 0 {
		return nil, errors.New("release staging directory must be empty")
	}
	in := bufio.NewReader(src)
	z, err := gzip.NewReader(in)
	if err != nil {
		return nil, errors.New("invalid release compression")
	}
	defer z.Close()
	z.Multistream(false)
	// The cap includes padding and tar headers; it applies before tar parses
	// even metadata that a tar implementation might consume internally.
	limit := &io.LimitedReader{R: z, N: maxBundle + (8 << 20) + 1}
	r := tar.NewReader(limit)
	seen := map[string]bool{}
	for {
		h, err := r.Next()
		if err == io.EOF {
			break
		}
		if err != nil || len(seen) >= 16384 || h.Format != tar.FormatUSTAR || h.Linkname != "" {
			return nil, errors.New("invalid release archive entry")
		}
		full := h.Name
		if h.Typeflag == tar.TypeDir {
			full = strings.TrimSuffix(full, "/")
		}
		if !fs.ValidPath(full) || !portablePath.MatchString(full) || len(full) > 200 || seen[full] {
			return nil, errors.New("unsafe or repeated release archive path")
		}
		seen[full] = true
		if full == archiveRoot && h.Typeflag == tar.TypeDir && h.Size == 0 {
			continue
		}
		name, ok := strings.CutPrefix(full, archiveRoot+"/")
		if !ok || !seen[archiveRoot] || !seen[path.Dir(full)] {
			return nil, errors.New("release entry is outside the archive root or lacks its directory")
		}
		switch h.Typeflag {
		case tar.TypeDir:
			if h.Size != 0 {
				return nil, errors.New("invalid release archive directory")
			}
			if err := root.Mkdir(name, 0755); err != nil {
				return nil, err
			}
			if err := root.Chmod(name, 0755); err != nil {
				return nil, err
			}
		case tar.TypeReg:
			max := int64(maxFile)
			if name == manifestName {
				max = maxManifest
			}
			if h.Size < 0 || h.Size > max || name != manifestName && !releasePath(name) {
				return nil, errors.New("invalid release archive file")
			}
			f, err := root.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, executable(name))
			if err != nil {
				return nil, err
			}
			_, err = io.Copy(f, r)
			if err == nil {
				err = f.Chmod(executable(name))
			}
			if err == nil {
				err = f.Sync()
			}
			if err := errors.Join(err, f.Close()); err != nil {
				return nil, err
			}
		default:
			return nil, errors.New("release archive entry is not a regular file or directory")
		}
	}
	// Consume the EOF to validate gzip CRC and reject further archive members,
	// tar payload, and an EOF manufactured by the decompression limit.
	var end [1]byte
	if n, err := limit.Read(end[:]); n != 0 || err != io.EOF || limit.N <= 0 {
		return nil, errors.New("invalid release archive trailer")
	}
	if _, err := in.Peek(1); err != io.EOF {
		return nil, errors.New("unexpected bytes after the release archive")
	}
	return VerifyRelease(dir, arch)
}
