package app

import (
	"context"
	"database/sql"
	"errors"
	"os"
	"path/filepath"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/authn"
	"github.com/Rismondo-NET/VERNIMP/internal/cellpath"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/instancelock"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// directoryRecovery is supplied by a trusted supervisor, never by a login or
// by discovery from the files being checked. A match cannot release admission.
type directoryRecovery struct {
	base, platformID string
	platformHead     audit.Head
	heads            map[authn.SAMLCellGeneration]audit.Head
	work             []authn.SAMLRevocationWork
	bindings         []store.SplitCellDirectoryBinding
}

func (d directoryRecovery) inspect(ctx context.Context, clk clock.Clock) (result error) {
	if ctx == nil || clk == nil || ctx.Err() != nil || !filepath.IsAbs(d.base) || filepath.Clean(d.base) != d.base || len(d.heads) == 0 || len(d.work) != len(d.bindings) {
		return store.ErrConflict
	}
	platform := filepath.Join(filepath.Dir(d.base), "platform.db")
	paths := make(map[authn.SAMLCellGeneration]string)
	var locks []string
	for _, w := range d.work {
		key := w.Intent.SAMLCellGeneration
		if _, ok := d.heads[key]; !ok || key.PlatformInstanceID != d.platformID || w.Target.SAMLCellGeneration != key || w.Target.State != authn.SAMLTargetActive {
			return store.ErrConflict
		}
		path, err := cellpath.CellPath(d.base, store.Tenant{ID: key.TenantID, Generation: key.Generation, Default: w.Target.Default})
		if err != nil {
			return store.ErrConflict
		}
		if old, ok := paths[key]; ok {
			if old != path {
				return store.ErrConflict
			}
			continue
		}
		paths[key] = path
		locks = append(locks, path+".lock")
	}
	if len(paths) != len(d.heads) {
		return store.ErrConflict
	}
	set, err := instancelock.AcquireOfflineSet(platform+".lock", locks, nil)
	if err != nil {
		return err
	}
	defer func() { result = errors.Join(result, set.Release()) }()
	files := make(map[string]os.FileInfo)
	read := func(path string, head audit.Head, check func(directorySnapshot) error) error {
		info, err := os.Lstat(path)
		if err != nil || !info.Mode().IsRegular() || info.Size() == 0 {
			return store.ErrConflict
		}
		for _, file := range files {
			if os.SameFile(file, info) {
				return store.ErrConflict
			}
		}
		files[path] = info
		db, err := store.OpenReadOnly(ctx, path)
		if err != nil {
			return store.ErrConflict
		}
		return errors.Join(db.Tx(ctx, func(tx *sql.Tx) error { return check(directorySnapshot{tx, head}) }), db.Close())
	}
	err = read(platform, d.platformHead, func(p directorySnapshot) error {
		return verifyDirectoryBatch(ctx, d.base, d.platformID, clk, p, d.work, d.bindings, len(paths), func(key authn.SAMLCellGeneration, path string, check func(directorySnapshot) error) error {
			if paths[key] != path {
				return store.ErrConflict
			}
			return read(path, d.heads[key], check)
		})
	})
	if err != nil {
		return err
	}
	for path, before := range files {
		after, err := os.Lstat(path)
		if err != nil || !os.SameFile(before, after) {
			return store.ErrConflict
		}
	}
	return ctx.Err()
}
