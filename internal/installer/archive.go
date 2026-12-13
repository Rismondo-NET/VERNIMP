package installer

import (
	"archive/tar"
	"compress/gzip"
	"errors"
	"io"
	"path"
	"slices"
)

const archiveRoot = "vernimp-release"

// Archive makes the portable release archive from a verified directory. Files
// have deterministic modes on both Windows and Linux build hosts.
func (b *Bundle) Archive(out io.Writer) (err error) {
	z := gzip.NewWriter(out)
	defer func() { err = errors.Join(err, z.Close()) }()
	t := tar.NewWriter(z)
	defer func() { err = errors.Join(err, t.Close()) }()
	names := make([]string, 0, len(b.Files)+1)
	for name := range b.Files {
		names = append(names, name)
	}
	names = append(names, manifestName)
	slices.Sort(names)
	dirs := map[string]bool{".": true}
	var directory func(string) error
	directory = func(name string) error {
		if dirs[name] {
			return nil
		}
		if err := directory(path.Dir(name)); err != nil {
			return err
		}
		if err := t.WriteHeader(&tar.Header{Name: name + "/", Mode: 0o755, Typeflag: tar.TypeDir, Format: tar.FormatUSTAR}); err != nil {
			return err
		}
		dirs[name] = true
		return nil
	}
	for _, name := range names {
		entry := path.Join(archiveRoot, name)
		if err := directory(path.Dir(entry)); err != nil {
			return err
		}
		data, err := b.read(name)
		if err != nil {
			return err
		}
		if err := t.WriteHeader(&tar.Header{Name: entry, Mode: int64(executable(name)), Size: int64(len(data)), Typeflag: tar.TypeReg, Format: tar.FormatUSTAR}); err != nil {
			return err
		}
		if _, err := t.Write(data); err != nil {
			return err
		}
	}
	return nil
}
