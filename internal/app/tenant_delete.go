package app

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"slices"

	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/cellpath"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/tenancy"
)

// A deletion has two parts. One platform transaction erases the tenant's key,
// its members, routes and networks when the wait is over. Without the key its
// files cannot be read any more. Then the files go, and the platform records
// that they are gone. Each part repeats until it is done, so the service may
// stop anywhere in between.

func (a *App) deletionDue(change store.TenantTransition) bool {
	now := a.now()
	return change.Kind == store.TenantDeleting && !change.Due.IsZero() && !now.Before(change.Due) && !now.Before(a.tenants.steady)
}

// finishDeletion ends the wait of a closed tenant that is due.
func (a *App) finishDeletion(ctx context.Context, id string) error {
	if err := a.Auth.FinishTenantDeletion(ctx, id); err != nil {
		return err
	}
	return a.removeDeletedTenant(ctx, id)
}

// removeDeletedTenant removes the folder of a tenant that the registry erased,
// and nothing outside it. A folder that is already gone is fine. Afterwards
// VERNIMP never looks at this path again.
func (a *App) removeDeletedTenant(ctx context.Context, id string) error {
	// The key was on a page that the write-ahead log may still hold.
	if !checkpointStopped(ctx, a.Platform.DB) {
		return errors.New("the platform database is busy; the files of the deleted tenant are removed later")
	}
	err := a.dropPin(id)
	if err == nil {
		err = removeTenantFolder(filepath.Dir(a.splitBase), id)
	}
	if err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return errors.Join(err, a.Platform.Audit.RaiseAlert(ctx, a.Platform.DB.SQL(), "tenant", id, cause.TenantFilesRemain,
			fmt.Sprintf("Folder: %s. Reason: %s.", filepath.Join(filepath.Dir(a.splitBase), "tenants", id), folderFault(err))))
	}
	if err := a.Platform.Audit.CloseAlert(ctx, a.Platform.DB.SQL(), "tenant", id, cause.TenantFilesRemain); err != nil {
		return err
	}
	return a.Platform.DB.Tx(ctx, func(tx *sql.Tx) error {
		return store.EndTenantTransition(ctx, tx, id, store.TenantErasing)
	})
}

// dropPin lets go of the lock file of a deleted tenant. It lies in the folder.
func (a *App) dropPin(id string) error {
	pair := a.initialPair
	if pair == nil {
		return nil
	}
	var err error
	for path, pin := range pair.pins() {
		if pin.role.TenantID == id {
			pair.setPin(path, nil)
			err = errors.Join(err, pin.lock.Release())
			if pair.live != nil {
				pair.live.touch()
			}
		}
	}
	pair.pending.Range(func(path, raw any) bool {
		if raw.(*reloadCell).role.TenantID == id {
			pair.pending.Delete(path)
		}
		return true
	})
	return err
}

// errForeignEntry is something in a tenant folder that VERNIMP did not put
// there: a link, a junction or a device.
var errForeignEntry = errors.New("the folder contains a link or another special entry, so VERNIMP removed nothing")

func folderFault(err error) string {
	switch {
	case errors.Is(err, errForeignEntry), errors.Is(err, tenancy.ErrUnavailable):
		return errForeignEntry.Error()
	case errors.Is(err, fs.ErrPermission):
		return "the service may not delete the files"
	}
	return "a file could not be deleted"
}

// tenantFolder is tenants/<id> below data after a look at all of it.
type tenantFolder struct {
	id            string
	tenants, root *os.Root
	entries       []string // parents first
}

// removeTenantFolder deletes tenants/<id> below data. It first looks at every
// entry and refuses the whole folder if one of them is not an ordinary file or
// folder.
func removeTenantFolder(data, id string) error {
	folder, err := inspectTenantFolder(data, id)
	if folder == nil {
		return err
	}
	defer folder.tenants.Close()
	return folder.remove()
}

// inspectTenantFolder returns nil without an error if there is no folder.
func inspectTenantFolder(data, id string) (*tenantFolder, error) {
	if !cellpath.ValidID(id) {
		return nil, tenancy.ErrUnavailable
	}
	top, err := os.OpenRoot(data)
	if err != nil {
		return nil, err
	}
	defer top.Close()
	tenants, err := openFolder(top, "tenants")
	if tenants == nil {
		return nil, err
	}
	root, err := openFolder(tenants, id)
	if root == nil {
		return nil, errors.Join(err, tenants.Close())
	}
	f := &tenantFolder{id: id, tenants: tenants, root: root}
	if err := fs.WalkDir(root.FS(), ".", func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if !d.IsDir() && !d.Type().IsRegular() {
			return errForeignEntry
		}
		if path != "." {
			f.entries = append(f.entries, filepath.FromSlash(path))
		}
		return nil
	}); err != nil {
		return nil, errors.Join(err, root.Close(), tenants.Close())
	}
	return f, nil
}

// openFolder opens the folder name in parent, not one that a link leads to. It
// returns nil without an error if there is none.
func openFolder(parent *os.Root, name string) (*os.Root, error) {
	info, err := parent.Lstat(name)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if !info.IsDir() {
		return nil, errForeignEntry
	}
	folder, err := parent.OpenRoot(name)
	if err != nil {
		return nil, err
	}
	if opened, err := folder.Stat("."); err != nil || !os.SameFile(info, opened) {
		return nil, errors.Join(errForeignEntry, folder.Close())
	}
	return folder, nil
}

// remove works through a root at the folder itself. If an entry was replaced
// with a link since the look, that link leads nowhere else, not even to the
// folder of another tenant.
func (f *tenantFolder) remove() error {
	for _, path := range slices.Backward(f.entries) {
		if err := f.root.Remove(path); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return errors.Join(err, f.root.Close())
		}
	}
	if err := f.root.Close(); err != nil {
		return err
	}
	if err := f.tenants.Remove(f.id); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	if runtime.GOOS == "windows" {
		return nil // a directory handle cannot be synced there
	}
	dir, err := f.tenants.Open(".")
	if err != nil {
		return err
	}
	return errors.Join(dir.Sync(), dir.Close())
}
