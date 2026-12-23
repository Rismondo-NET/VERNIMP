package app

import (
	"cmp"
	"context"
	"fmt"
	"os"
	"slices"
	"strings"

	"github.com/Rismondo-NET/VERNIMP/internal/erasure"
	"github.com/Rismondo-NET/VERNIMP/internal/httpapi"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/tenancy"
)

// databaseBytes is what a tenant's own files take on the server.
func databaseBytes(path string) (total int64) {
	for _, suffix := range []string{"", "-wal", ".audit-anchor", erasure.Suffix} {
		if info, err := os.Lstat(path + suffix); err == nil && info.Mode().IsRegular() {
			total += info.Size()
		}
	}
	return total
}

// readTenant reads the database of a tenant, open or not. It fails while the
// tenant is being opened, closed or removed.
func (a *App) readTenant(ctx context.Context, row store.Tenant, read func(store.Querier) error) error {
	readOpen := func() (ok bool, err error) {
		child := a.child(withID(row.ID))
		if child == nil {
			return false, nil
		}
		done, ok := child.useDB()
		if !ok {
			return false, nil
		}
		defer done()
		return true, read(child.DB.SQL())
	}
	if ok, err := readOpen(); ok {
		return err
	}
	lock := a.lifecycle(row.ID)
	if !lock.TryLock() {
		return tenancy.ErrUnavailable
	}
	defer lock.Unlock()
	// It may have opened since the first look.
	if ok, err := readOpen(); ok {
		return err
	}
	return a.readClosedTenant(ctx, row, func(db *store.DB) error { return read(db.SQL()) })
}

// tenantOverview is what the tenant list shows beside the registry. It has
// counts, sizes and times, never a name from inside a tenant.
func (a *App) tenantOverview(ctx context.Context) (map[string]httpapi.TenantStatus, error) {
	q := a.Platform.DB.SQL()
	rows, err := store.ListTenants(ctx, q)
	if err != nil {
		return nil, err
	}
	changes, err := store.ListTenantTransitions(ctx, q)
	if err != nil {
		return nil, err
	}
	archives, err := store.TenantArchives(ctx, q)
	if err != nil {
		return nil, err
	}
	pending := make(map[string]store.TenantTransition, len(changes))
	for _, c := range changes {
		pending[c.TenantID] = c
	}
	now, out := a.now(), make(map[string]httpapi.TenantStatus, len(rows))
	for _, row := range rows {
		if row.State == "deleted" { // only its archives may be left
			out[row.ID] = httpapi.TenantStatus{Archives: archives[row.ID]}
			continue
		}
		child := a.child(withID(row.ID))
		v := httpapi.TenantStatus{Open: child != nil && child.admission.open(), Archives: archives[row.ID], Change: pending[row.ID]}
		if path, err := a.tenantPath(row); err == nil {
			v.Database = databaseBytes(path)
		}
		_ = a.readTenant(ctx, row, func(q store.Querier) error {
			c, err := store.CountTenantCertificates(ctx, q, now)
			if err == nil {
				v.Certificates = &c
			}
			return err
		})
		if v.Change.Kind == store.TenantSuspending {
			v.WorkEnds = v.Change.Started.Add(suspendLimit)
			if child != nil {
				v.Requests, v.Jobs = child.admission.count(), child.Engine.Running()
			}
		}
		out[row.ID] = v
	}
	return out, nil
}

// largestTenants names up to three tenants that use the most space, for a
// person who has to free some.
func (a *App) largestTenants(ctx context.Context) string {
	if a.cells() == nil {
		return ""
	}
	q := a.Platform.DB.SQL()
	rows, err := store.ListTenants(ctx, q)
	if err != nil {
		return ""
	}
	archives, err := store.TenantArchives(ctx, q)
	if err != nil {
		return ""
	}
	rows = liveTenants(rows)
	database := make(map[string]int64, len(rows))
	for _, row := range rows {
		if path, err := a.tenantPath(row); err == nil {
			database[row.ID] = databaseBytes(path)
		}
	}
	size := func(row store.Tenant) int64 { return database[row.ID] + archives[row.ID].Bytes }
	slices.SortStableFunc(rows, func(x, y store.Tenant) int { return cmp.Compare(size(y), size(x)) })
	var names []string
	for _, row := range rows[:min(3, len(rows))] {
		names = append(names, fmt.Sprintf("%s (database %s, backups %s)", row.Name, mebibytes(database[row.ID]), mebibytes(archives[row.ID].Bytes)))
	}
	return "Largest tenants: " + strings.Join(names, ", ") + "."
}

// tenantContents counts what a deletion takes away and what waits for a
// reactivation.
func (a *App) tenantContents(ctx context.Context, id string) (out httpapi.TenantContents, err error) {
	row, err := store.GetTenant(ctx, a.Platform.DB.SQL(), id)
	if err != nil {
		return out, err
	}
	if row.State == "deleted" {
		return out, store.ErrNotFound
	}
	return out, a.readTenant(ctx, row, func(q store.Querier) (err error) {
		if out.Certificates, err = store.CountTenantCertificates(ctx, q, a.now()); err != nil {
			return err
		}
		if out.Work, err = store.CountTenantWork(ctx, q); err != nil {
			return err
		}
		out.TenantObjects, err = store.CountTenantObjects(ctx, q)
		return err
	})
}
