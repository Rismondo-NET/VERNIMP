package authn

import (
	"context"
	"database/sql"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// Synthetic platform rows only: no runtime cells, journals or directory.
func samlTargetFixture(t *testing.T) (*sql.Tx, string, int, time.Time) {
	t.Helper()
	db, clk := newServiceDB(t), newServiceClock()
	ctx := t.Context()
	tx, err := db.SQL().BeginTx(ctx, nil)
	accessOK(t, err)
	t.Cleanup(func() { _ = tx.Rollback() })
	version, err := store.SchemaVersion(ctx, tx)
	accessOK(t, err)
	id, now := store.NewID("inst"), clk.Now()
	accessOK(t, store.CreateInstance(ctx, tx, id, now))
	prepared := store.DatabaseRole{Role: "platform", Preparing: true}
	accessOK(t, store.SetDatabaseRole(ctx, tx, store.DatabaseRole{Role: "combined"}, prepared))
	accessOK(t, store.SetDatabaseRole(ctx, tx, prepared, store.DatabaseRole{Role: "platform"}))
	for _, name := range []string{"omega", "main", "lost"} {
		accessOK(t, store.CreateTenant(ctx, tx, store.Tenant{ID: name, Name: name, Created: now, SchemaVersion: version, Default: name == "main"}))
	}
	return tx, id, version, now
}

func TestSplitSAMLTargetsRegistry(t *testing.T) {
	ctx := t.Context()
	tx, id, version, now := samlTargetFixture(t)
	claim := store.DirectoryClaim{Source: SourceDirectory, Kind: "group", Value: accessGroup}
	accessOK(t, store.CreateTenantRoleMapping(ctx, tx, store.TenantRoleMapping{
		DirectoryClaim: claim, Target: "lost", DisplayName: "Fixture", Role: "viewer", Created: now,
	}))
	accessOK(t, store.PublishTenantGeneration(ctx, tx, "omega", 1, 11, version))
	accessOK(t, store.ChangeTenantState(ctx, tx, "main", "active", "suspended", now.Add(time.Second)))
	accessOK(t, store.PublishTenantGeneration(ctx, tx, "main", 1, 6, version))
	want := []SAMLRevocationTarget{
		{SAMLCellGeneration{id, "lost", 1}, SAMLTargetActive, false, version, now},
		{SAMLCellGeneration{id, "main", 6}, SAMLTargetSuspended, true, version, now.Add(time.Second)},
		{SAMLCellGeneration{id, "omega", 11}, SAMLTargetActive, false, version, now},
	}
	check := func() {
		t.Helper()
		before := samlCount(t, tx, `SELECT total_changes()`)
		got, err := SAMLRevocationTargetsTx(ctx, tx, id, nil)
		accessOK(t, err)
		if !slices.Equal(got, want) || samlCount(t, tx, `SELECT total_changes()`) != before {
			t.Fatal("selection filtered an offline cell, invented a generation, or wrote to the platform")
		}
	}
	check()
	accessOK(t, store.RemoveTenantRoleMapping(ctx, tx, "lost", claim))
	check()
	for _, name := range []string{"omega", "lost"} {
		accessOK(t, store.ChangeTenantState(ctx, tx, name, "active", "suspended", now))
	}
	want[0].State, want[2].State = SAMLTargetSuspended, SAMLTargetSuspended
	check()
	accessOK(t, store.ChangeTenantState(ctx, tx, "lost", "suspended", "deleting", now))
	want[0].State = SAMLTargetDeleting
	check()
	later := now.Add(31 * 24 * time.Hour)
	accessOK(t, store.TombstoneTenant(ctx, tx, "lost", later))
	want[0].State, want[0].StateSince = SAMLTargetDeleted, later
	check()
	// A reused name cannot retarget outstanding work to the replacement.
	accessOK(t, store.CreateTenant(ctx, tx, store.Tenant{ID: "replacement", Name: "lost", Created: later, SchemaVersion: version}))
	want = append(want, SAMLRevocationTarget{SAMLCellGeneration{id, "replacement", 1}, SAMLTargetActive, false, version, later})
	got, err := SAMLRevocationTargetsTx(ctx, tx, id, []SAMLCellGeneration{{id, "lost", 1}})
	accessOK(t, err)
	if !slices.Equal(got, want) {
		t.Fatal("name reuse replaced the tombstone or duplicated a pending key")
	}
}

func TestSplitSAMLTargetsPending(t *testing.T) {
	ctx := t.Context()
	tx, id, version, now := samlTargetFixture(t)
	accessOK(t, store.PublishTenantGeneration(ctx, tx, "main", 1, 2, version))
	accessOK(t, store.PublishTenantGeneration(ctx, tx, "main", 2, 10, version))
	pending := []SAMLCellGeneration{
		{id, "main", 10}, {id, "missing", 5}, {id, "main", 2}, {id, "main", 1},
		{id, "missing", 5}, {id, "main", 2}, {id, "omega", 12},
	}
	want := []SAMLRevocationTarget{
		{SAMLCellGeneration{id, "lost", 1}, SAMLTargetActive, false, version, now},
		{SAMLCellGeneration: SAMLCellGeneration{id, "main", 1}, State: SAMLTargetOtherGeneration},
		{SAMLCellGeneration: SAMLCellGeneration{id, "main", 2}, State: SAMLTargetOtherGeneration},
		{SAMLCellGeneration{id, "main", 10}, SAMLTargetActive, true, version, now},
		{SAMLCellGeneration: SAMLCellGeneration{id, "missing", 5}, State: SAMLTargetMissing},
		{SAMLCellGeneration{id, "omega", 1}, SAMLTargetActive, false, version, now},
		{SAMLCellGeneration: SAMLCellGeneration{id, "omega", 12}, State: SAMLTargetOtherGeneration},
	}
	for range 2 {
		before := slices.Clone(pending)
		got, err := SAMLRevocationTargetsTx(ctx, tx, id, pending)
		accessOK(t, err)
		if !slices.Equal(got, want) || !slices.Equal(before, pending) {
			t.Fatal("lost, duplicated or relabelled an outstanding generation, or changed caller input")
		}
		slices.Reverse(pending)
	}
}

func TestSplitSAMLTargetsRefuse(t *testing.T) {
	ctx := t.Context()
	tx, id, _, _ := samlTargetFixture(t)
	refuse := func(ctx context.Context, tx *sql.Tx, platform string, pending ...SAMLCellGeneration) {
		t.Helper()
		got, err := SAMLRevocationTargetsTx(ctx, tx, platform, pending)
		if !errors.Is(err, store.ErrConflict) || got != nil {
			t.Fatal("expected conflict without partial selection")
		}
	}
	refuse(ctx, nil, id)
	refuse(ctx, tx, "")
	refuse(ctx, tx, store.NewID("inst"))
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	refuse(cancelled, tx, id)
	for _, bad := range []SAMLCellGeneration{
		{store.NewID("inst"), "main", 1}, {id, "", 1}, {id, "combined", 1}, {id, "platform", 1},
		{id, "../other", 1}, {id, "main", 0}, {id, "main", -1},
	} {
		refuse(ctx, tx, id, SAMLCellGeneration{id, "lost", 1}, bad)
	}
	accessOK(t, tx.Rollback())
	refuse(ctx, tx, id)
}

func TestSplitSAMLTargetsRegistryConflict(t *testing.T) {
	for name, change := range map[string]string{
		"combined":         `UPDATE database_role SET role='combined'`,
		"tenant":           `UPDATE database_role SET role='tenant',tenant_id='lost',platform_instance_id='fixture'`,
		"preparing":        `UPDATE database_role SET preparing=1`,
		"missing-instance": `DELETE FROM instance`,
		"missing-default":  `UPDATE tenants SET is_default=0`,
		"deferred":         `PRAGMA defer_foreign_keys=ON`,
		"unchecked":        `PRAGMA ignore_check_constraints=ON`,
		"invalid-last-id":  `UPDATE tenants SET id='zzz/invalid' WHERE id='omega'`,
		"shadow":           `CREATE TEMP TABLE tenants AS SELECT * FROM main.tenants WHERE is_default=1`,
		"orphan": `PRAGMA defer_foreign_keys=ON; INSERT INTO tenant_role_mappings
			(target,tenant_id,source,kind,value,display_name,role,created_ms)
			VALUES('absent','absent','entra','app_role','reader','Fixture','viewer',1)`,
		"state":           `PRAGMA ignore_check_constraints=ON; UPDATE tenants SET state='unknown' WHERE id='omega'`,
		"generation":      `PRAGMA ignore_check_constraints=ON; UPDATE tenants SET generation=0 WHERE id='omega'`,
		"schema":          `PRAGMA ignore_check_constraints=ON; UPDATE tenants SET schema_version=0 WHERE id='omega'`,
		"raw-link":        `PRAGMA ignore_check_constraints=ON; UPDATE database_role SET tenant_id=''`,
		"deleted-default": `PRAGMA ignore_check_constraints=ON; UPDATE tenants SET state='deleted',name=NULL WHERE is_default=1`,
	} {
		t.Run(name, func(t *testing.T) {
			tx, id, _, _ := samlTargetFixture(t)
			_, err := tx.ExecContext(t.Context(), change)
			accessOK(t, err)
			// Test malformed rows independently of the connection guards.
			if name != "deferred" && name != "unchecked" {
				_, err = tx.ExecContext(t.Context(), `PRAGMA ignore_check_constraints=OFF; PRAGMA defer_foreign_keys=OFF`)
				accessOK(t, err)
			}
			got, err := SAMLRevocationTargetsTx(t.Context(), tx, id, nil)
			if !errors.Is(err, store.ErrConflict) || got != nil {
				t.Fatal("malformed registry produced a selection")
			}
		})
	}
}
