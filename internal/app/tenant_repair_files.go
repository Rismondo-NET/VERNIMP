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
	"slices"

	"github.com/Rismondo-NET/VERNIMP/internal/erasure"
	"github.com/Rismondo-NET/VERNIMP/internal/instancelock"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

const stoppedCopyMarker = "stop.sha256"

type stoppedCopyFile struct {
	path, name string
	hash       [32]byte
	database   string // the database that this file is or belongs to
}

type stoppedCopy struct {
	root   *os.Root
	dir    string
	digest [32]byte
	files  []stoppedCopyFile
	// Databases whose stop records no ledger of deleted keys.
	without []string
	guard   func() bool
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

// A damaged or uninspectable file is never a gap. Check every survivor
// before staging and again before publishing any database or anchor.
func (c stoppedCopy) gaps(ctx context.Context) ([]stoppedCopyFile, bool) {
	var missing []stoppedCopyFile
	for _, path := range c.without {
		if !erasure.Missing(path) {
			return nil, false
		}
	}
	for _, f := range c.files {
		if ctx.Err() != nil || f.path == f.database && !noStoppedSidecars(f.path) {
			return nil, false
		}
		_, err := os.Lstat(f.path)
		if errors.Is(err, os.ErrNotExist) {
			missing = append(missing, f)
			continue
		}
		if err != nil || !readStoppedCopy(ctx, f.path, f.hash, false, io.Discard) {
			return nil, false
		}
	}
	return missing, true
}

type stagedRepair struct {
	file stoppedCopyFile
	dir  os.FileInfo
	tmp  string
}

func (c stoppedCopy) repair(ctx context.Context, confirmed func() bool, all bool) bool {
	missing, valid := c.gaps(ctx)
	if !valid || len(missing) == 0 || !all && len(missing) != 1 || !c.check(ctx) || !confirmed() {
		return false
	}
	staged := make([]stagedRepair, 0, len(missing))
	for _, f := range missing {
		if !confirmed() {
			return false
		}
		dir := filepath.Dir(f.path)
		dst, err := os.OpenRoot(dir)
		if err != nil {
			return false
		}
		info, e := dst.Stat(".")
		tmp := "." + store.NewID("repair")
		ok := e == nil && writeStoppedCopy(ctx, dst, dir, tmp, filepath.Join(c.dir, f.name), f.hash, true)
		if dst.Close() != nil || !ok {
			return false
		}
		staged = append(staged, stagedRepair{f, info, tmp})
	}
	again, valid := c.gaps(ctx)
	if !valid || !slices.Equal(again, missing) || !confirmed() {
		return false
	}
	// The platform is first in the inventory. Publish in reverse so each
	// missing anchor and ledger precedes its database and the platform comes last.
	for i := len(staged) - 1; i >= 0; i-- {
		if !staged[i].publish(ctx, confirmed) {
			return false
		}
	}
	remaining, valid := c.gaps(ctx)
	return valid && len(remaining) == 0 && confirmed()
}

func (r stagedRepair) publish(ctx context.Context, confirmed func() bool) (ok bool) {
	dir := filepath.Dir(r.file.path)
	dst, err := os.OpenRoot(dir)
	if err != nil {
		return false
	}
	defer func() { ok = dst.Close() == nil && ok }()
	opened, e := dst.Stat(".")
	named, err := os.Lstat(dir)
	return e == nil && err == nil && named.IsDir() && os.SameFile(opened, r.dir) && os.SameFile(opened, named) &&
		confirmed() && readStoppedCopy(ctx, filepath.Join(dir, r.tmp), r.file.hash, true, io.Discard) &&
		confirmed() && noStoppedSidecars(r.file.database) &&
		publishStoppedCopy(dst, r.tmp, filepath.Base(r.file.path)) && syncStopDirectory(dst) && confirmed()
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
