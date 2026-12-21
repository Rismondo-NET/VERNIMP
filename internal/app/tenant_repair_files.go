package app

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"

	"github.com/Rismondo-NET/VERNIMP/internal/instancelock"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

const stoppedCopyMarker = "stop.sha256"

type stoppedCopyFile struct {
	path, name string
	hash       [32]byte
}

type stoppedCopy struct {
	root   *os.Root
	dir    string
	digest [32]byte
	files  []stoppedCopyFile
	guard  func() bool
}

func (c stoppedCopy) names(count int) bool {
	d, err := c.root.Open(".")
	if err != nil {
		return false
	}
	names, e := d.Readdirnames(count + 1)
	if d.Close() != nil || e != nil && !errors.Is(e, io.EOF) || len(names) != count {
		return false
	}
	if count == 0 {
		return true
	}
	want := map[string]bool{stoppedCopyMarker: true}
	for _, f := range c.files {
		want[f.name] = true
	}
	for _, name := range names {
		if !want[name] {
			return false
		}
		delete(want, name)
	}
	return len(want) == 0
}

func (c stoppedCopy) check(ctx context.Context) bool {
	// The marker prevents accidental mixing. Only the authenticated stop
	// record, obtained independently, can select the files and their digests.
	marker := sha256.Sum256([]byte(hex.EncodeToString(c.digest[:]) + "\n"))
	if !c.guard() || !c.names(len(c.files)+1) ||
		!readStoppedCopy(ctx, filepath.Join(c.dir, stoppedCopyMarker), marker, true, io.Discard) {
		return false
	}
	for _, f := range c.files {
		if !readStoppedCopy(ctx, filepath.Join(c.dir, f.name), f.hash, true, io.Discard) {
			return false
		}
	}
	return c.guard()
}

func (c stoppedCopy) export(ctx context.Context, confirm func() bool) bool {
	if !c.guard() || !c.names(0) {
		return false
	}
	for _, f := range c.files {
		if !c.guard() || !writeStoppedCopy(ctx, c.root, c.dir, f.name, f.path, f.hash, false) {
			return false
		}
	}
	if !syncStopDirectory(c.root) || !confirm() {
		return false
	}
	out, err := c.root.OpenFile(stoppedCopyMarker, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return false
	}
	_, e := io.WriteString(out, hex.EncodeToString(c.digest[:])+"\n")
	return errors.Join(e, out.Sync(), out.Close()) == nil && syncStopDirectory(c.root) && c.check(ctx) && confirm()
}

// Require one missing name, not a damaged or uninspectable existing file.
// All siblings, including the other half of the same pair, must match.
func (c stoppedCopy) gap(ctx context.Context) (stoppedCopyFile, bool) {
	var missing stoppedCopyFile
	for i, f := range c.files {
		if i%2 == 0 && !noStoppedSidecars(f.path) {
			return stoppedCopyFile{}, false
		}
		_, err := os.Lstat(f.path)
		if errors.Is(err, os.ErrNotExist) && missing.path == "" {
			missing = f
			continue
		}
		if err != nil || !readStoppedCopy(ctx, f.path, f.hash, false, io.Discard) {
			return stoppedCopyFile{}, false
		}
	}
	return missing, missing.path != ""
}

func (c stoppedCopy) repair(ctx context.Context, confirmed func() bool) (ok bool) {
	f, valid := c.gap(ctx)
	if !valid || !c.check(ctx) || !confirmed() {
		return false
	}
	dir := filepath.Dir(f.path)
	dst, err := os.OpenRoot(dir)
	if err != nil {
		return false
	}
	defer func() { ok = dst.Close() == nil && ok }()
	tmp := "." + store.NewID("repair")
	if !writeStoppedCopy(ctx, dst, dir, tmp, filepath.Join(c.dir, f.name), f.hash, true) || !confirmed() {
		return false
	}
	// Never remove a partial file or overwrite an intervening destination.
	again, valid := c.gap(ctx)
	if !valid || again != f || !confirmed() || !readStoppedCopy(ctx, filepath.Join(dir, tmp), f.hash, true, io.Discard) {
		return false
	}
	opened, e := dst.Stat(".")
	named, err := os.Lstat(dir)
	return e == nil && err == nil && named.IsDir() && os.SameFile(opened, named) && confirmed() &&
		publishStoppedCopy(dst, tmp, filepath.Base(f.path)) && syncStopDirectory(dst) && confirmed()
}

func writeStoppedCopy(ctx context.Context, root *os.Root, dir, name, src string, want [32]byte, fromExport bool) bool {
	path := filepath.Join(dir, name)
	out, err := root.OpenFile(name, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return false
	}
	ok := instancelock.OfflineFileMatches(path, out) && readStoppedCopy(ctx, src, want, fromExport, out)
	return errors.Join(out.Sync(), out.Close()) == nil && ok && readStoppedCopy(ctx, path, want, true, io.Discard)
}

type stoppedCopyReader struct {
	ctx context.Context
	src io.Reader
}

func (r stoppedCopyReader) Read(b []byte) (int, error) {
	if err := r.ctx.Err(); err != nil {
		return 0, err
	}
	return r.src.Read(b)
}

func readStoppedCopy(ctx context.Context, path string, want [32]byte, private bool, dst io.Writer) bool {
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Size() <= 0 || ctx.Err() != nil ||
		private && !stopFileMode(info.Mode(), runtime.GOOS == "windows") {
		return false
	}
	f, err := os.Open(path)
	if err != nil {
		return false
	}
	opened, e := f.Stat()
	if e != nil || !os.SameFile(info, opened) || !instancelock.OfflineFileMatches(path, f) {
		_ = f.Close()
		return false
	}
	h := sha256.New()
	n, copyErr := io.Copy(io.MultiWriter(dst, h), io.LimitReader(stoppedCopyReader{ctx, f}, info.Size()+1))
	same := instancelock.OfflineFileMatches(path, f)
	if errors.Join(copyErr, f.Close()) != nil || n != info.Size() || !same || ctx.Err() != nil {
		return false
	}
	after, err := os.Lstat(path)
	return err == nil && os.SameFile(info, after) && after.Size() == n && after.ModTime().Equal(info.ModTime()) && [32]byte(h.Sum(nil)) == want
}
