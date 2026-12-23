package app

import (
	"context"
	"crypto/sha256"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/Rismondo-NET/VERNIMP/internal/erasure"
	"github.com/Rismondo-NET/VERNIMP/internal/instancelock"
	"github.com/Rismondo-NET/VERNIMP/internal/splitrecovery"
	"github.com/Rismondo-NET/VERNIMP/internal/tenancy"
)

// CopyStoppedTenantSource saves the closed database and its external audit
// anchor after the local login. The offline controller protects the trees
// against replacement, supplies the service config and a fresh private directory,
// and separately authenticates the source before admission. Treat any error
// as a possible partial copy. Never retry or use it without inspection.
func CopyStoppedTenantSource(ctx context.Context, cfg Config, cold string) (err error) {
	return copyStoppedTenantSource(ctx, cfg, cold, nil)
}

func copyStoppedTenantSource(ctx context.Context, cfg Config, cold string, login func(func() bool) error) (err error) {
	var target splitFlipPath
	db, key := cfg.Database, cfg.KEKFile
	if ctx == nil || ctx.Err() != nil || !splitrecovery.ValidEvidenceDirectoryPath(db) ||
		!splitrecovery.ValidEvidenceDirectoryPath(key) || !target.pinDir(cold) ||
		!coldDirectoryCurrent(cold, target.file) || !target.empty() {
		return tenancy.ErrUnavailable
	}
	// With LoadCredential, only the runtime KEK is accessible. Keep the
	// original key's parent separate without opening that second file.
	roots := []string{filepath.Dir(db), filepath.Dir(key)}
	if cfg.KEKSourceFile != "" {
		if !splitrecovery.ValidEvidenceDirectoryPath(cfg.KEKSourceFile) {
			return tenancy.ErrUnavailable
		}
		roots = append(roots, filepath.Dir(cfg.KEKSourceFile))
	}
	for _, suffix := range []string{"", ".audit-anchor", ".lock", "-shm", "-wal", "-journal"} {
		if strings.EqualFold(db+suffix, key) || strings.EqualFold(db+suffix, cfg.KEKSourceFile) {
			return tenancy.ErrUnavailable
		}
	}
	if !separateSplitDirectory(cold, roots...) {
		return tenancy.ErrUnavailable
	}
	var files [3]splitFlipPath
	for i, path := range [...]string{db, db + ".audit-anchor", key} {
		info := coldSourceFile(path)
		if info == nil || info.Size() == 0 {
			return tenancy.ErrUnavailable
		}
		for _, before := range files[:i] {
			if os.SameFile(info, before.file) {
				return tenancy.ErrUnavailable
			}
		}
		files[i] = splitFlipPath{path, info}
	}
	lock, err := instancelock.AcquireOffline(db+".lock", nil)
	if err != nil {
		return tenancy.ErrUnavailable
	}
	defer func() {
		if lock.Release() != nil || ctx.Err() != nil {
			err = tenancy.ErrUnavailable
		}
	}()
	root, err := os.OpenRoot(cold)
	if err != nil {
		return tenancy.ErrUnavailable
	}
	defer func() {
		if root.Close() != nil {
			err = tenancy.ErrUnavailable
		}
	}()
	original, err := stopDirectoryInfo(root)
	if err != nil || !os.SameFile(original, target.file) {
		return tenancy.ErrUnavailable
	}
	if login != nil {
		pinned := func() bool {
			if ctx.Err() != nil || !lock.MatchesOffline(db+".lock") || !coldDirectoryCurrent(cold, original) || !target.empty() {
				return false
			}
			for _, p := range files {
				if now := coldSourceFile(p.path); now == nil || !os.SameFile(now, p.file) {
					return false
				}
			}
			return true
		}
		if !pinned() || !coldSidecars(db) || login(pinned) != nil || !pinned() {
			return tenancy.ErrUnavailable
		}
		// The login committed and the writer closed. The database and
		// anchor may have grown, but neither file may have been replaced.
		for i, p := range files {
			now := coldSourceFile(p.path)
			if now == nil || !os.SameFile(now, p.file) {
				return tenancy.ErrUnavailable
			}
			files[i].file = now
		}
	}
	current := func() bool {
		if ctx.Err() != nil || !lock.MatchesOffline(db+".lock") || !coldDirectoryCurrent(cold, original) ||
			!separateSplitDirectory(cold, roots...) || !coldSidecars(db) {
			return false
		}
		for _, p := range files {
			now := coldSourceFile(p.path)
			if now == nil || !os.SameFile(now, p.file) || now.Size() != p.file.Size() || !now.ModTime().Equal(p.file.ModTime()) {
				return false
			}
		}
		return true
	}
	if !current() || !target.empty() {
		return tenancy.ErrUnavailable
	}
	source, ok := coldSourcePair(files[0], files[1])
	if !ok {
		return tenancy.ErrUnavailable
	}
	ledger, ok := pinSplitLedger(db)
	if !ok {
		return tenancy.ErrUnavailable
	}
	size := files[0].file.Size() + files[1].file.Size()
	if ledger.info != nil {
		size += ledger.info.Size()
	}
	if !splitSpaceFor(cold, size) {
		return tenancy.ErrUnavailable
	}
	// The record of erased keys belongs to every copy of the database.
	if ledger.info != nil && (!current() || coldWriteFile(root, cold, "database"+erasure.Suffix, splitFlipPath{db + erasure.Suffix, ledger.info}) == nil || !syncStopDirectory(root)) {
		return tenancy.ErrUnavailable
	}
	// Publish the anchor first. Keep both new file identities through readback.
	var created [2]splitFlipPath
	for _, i := range [...]int{1, 0} {
		name := "database"
		if i == 1 {
			name += ".audit-anchor"
		}
		if !current() || !source.matches(db) {
			return tenancy.ErrUnavailable
		}
		out := coldWriteFile(root, cold, name, files[i])
		if out == nil || !syncStopDirectory(root) {
			return tenancy.ErrUnavailable
		}
		created[i] = splitFlipPath{filepath.Join(cold, name), out}
	}
	paths := splitPreparationPaths{cold: cold}
	if !current() || !paths.matches(db, source.anchor) || !source.matches(db) || !ledger.same(db) {
		return tenancy.ErrUnavailable
	}
	for i, p := range created {
		if got, e := splitClosedHash(p.path, p.file); e != nil || got != source.pair[i] {
			return tenancy.ErrUnavailable
		}
	}
	if !current() {
		return tenancy.ErrUnavailable
	}
	return nil
}

// Validate each open handle, including the key's identity without reading it.
// Reject links in the parent chain and multiple names for the same file.
func coldSourceFile(path string) os.FileInfo {
	if !splitrecovery.ValidEvidenceDirectoryPath(path) {
		return nil
	}
	before, err := os.Lstat(path)
	if err != nil || !before.Mode().IsRegular() {
		return nil
	}
	f, err := os.Open(path)
	if err != nil {
		return nil
	}
	info, err := f.Stat()
	ok := err == nil && os.SameFile(before, info) && instancelock.OfflineFileMatches(path, f)
	if f.Close() != nil || !ok {
		return nil
	}
	return info
}

func coldDirectoryCurrent(path string, original os.FileInfo) bool {
	for dir := path; ; dir = filepath.Dir(dir) {
		info, err := os.Lstat(dir)
		if err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
			return false
		}
		if dir == path && (!privateFlipDir(info) || !os.SameFile(info, original)) {
			return false
		}
		if filepath.Dir(dir) == dir {
			return true
		}
	}
}

func coldSidecars(path string) bool {
	if splitClosedSidecars(path) != nil {
		return false
	}
	for _, suffix := range []string{"-wal", "-journal", "-shm"} {
		name := path + suffix
		if _, err := os.Lstat(name); !errors.Is(err, os.ErrNotExist) && coldSourceFile(name) == nil {
			return false
		}
	}
	return true
}

func coldSourcePair(db, anchor splitFlipPath) (splitClosedSource, bool) {
	var zero splitClosedSource
	if anchor.file.Size() > splitAnchorLimit {
		return zero, false
	}
	f, err := os.Open(anchor.path)
	if err != nil {
		return zero, false
	}
	info, statErr := f.Stat()
	// The lines are verified against the chain before admission. Here only the
	// bytes count, and that the last line is complete.
	digest, last := sha256.New(), make([]byte, 1)
	size, err := io.Copy(digest, io.LimitReader(f, anchor.file.Size()+1))
	if err == nil && size > 0 {
		_, err = f.ReadAt(last, size-1)
	}
	if errors.Join(statErr, err, f.Close()) != nil || !os.SameFile(info, anchor.file) || size != anchor.file.Size() || last[0] != '\n' {
		return zero, false
	}
	pin := &splitAnchorPin{file: anchor.file, size: size}
	digest.Sum(pin.digest[:0])
	pair, err := splitClosedPair(db.path, db.file, pin)
	return splitClosedSource{main: db.file, anchor: pin, pair: pair}, err == nil
}

// Use the pinned output directory even if a path changes between checks.
func coldWriteFile(root *os.Root, dir, name string, src splitFlipPath) (created os.FileInfo) {
	in, err := os.Open(src.path)
	if err != nil {
		return nil
	}
	defer func() {
		if in.Close() != nil {
			created = nil
		}
	}()
	info, err := in.Stat()
	if err != nil || !os.SameFile(src.file, info) || !instancelock.OfflineFileMatches(src.path, in) {
		return nil
	}
	out, err := root.OpenFile(name, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return nil
	}
	defer func() {
		if out.Close() != nil {
			created = nil
		}
	}()
	target, err := out.Stat()
	if err != nil || !stopFileMode(target.Mode(), runtime.GOOS == "windows") || !instancelock.OfflineFileMatches(filepath.Join(dir, name), out) {
		return nil
	}
	n, err := io.Copy(out, io.LimitReader(in, src.file.Size()+1))
	if err != nil || n != src.file.Size() || out.Sync() != nil {
		return nil
	}
	return target
}
