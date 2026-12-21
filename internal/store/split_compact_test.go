package store

import (
	"context"
	"database/sql"
	"testing"
)

func compactCellFixture(t *testing.T) inactiveFixture {
	t.Helper()
	f := newInactiveFixture(t)
	tx := inventoryTx(t, f.db.SQL())
	f.flip(t, tx)
	f.check(t, tx, f.tenant(), nil)
	platformOK(t, tx.Commit())
	platformOK(t, f.source.Rollback())
	platformOK(t, f.platform.Rollback())
	return f
}

func (f inactiveFixture) checkCompact(t *testing.T, tx *sql.Tx, want error) {
	t.Helper()
	before := transientChanges(t, tx)
	if got := CheckSplitCompact(t.Context(), tx, f.tenant(), f.cell, f.attempt, f.approval); got != want {
		t.Fatalf("compact check: got %v, want %v", got, want)
	}
	if transientChanges(t, tx) != before {
		t.Fatal("compact check changed the transaction")
	}
}

func TestCheckSplitCompactReader(t *testing.T) {
	f := compactCellFixture(t)
	writer := inventoryTx(t, f.db.SQL())
	f.checkCompact(t, writer, ErrConflict)
	platformOK(t, writer.Rollback())
	platformOK(t, f.db.Close())
	reader := splitUsersReader(t, f.db)
	var free int64
	platformOK(t, reader.QueryRowContext(t.Context(), `PRAGMA main.freelist_count`).Scan(&free))
	if free != 0 {
		t.Fatalf("expected a synthetic cell without free pages, got %d", free)
	}
	f.checkCompact(t, reader, nil)
	f.checkCompact(t, reader, nil)
	var queryOnly bool
	platformOK(t, reader.QueryRowContext(t.Context(), `PRAGMA query_only`).Scan(&queryOnly))
	if !queryOnly {
		t.Fatal("compact check disabled query_only")
	}
	platformOK(t, reader.Rollback())
	if CheckSplitCompact(t.Context(), reader, f.tenant(), f.cell, f.attempt, f.approval) != ErrConflict {
		t.Fatal("accepted ended reader")
	}
}

func TestCheckSplitCompactOnlyF(t *testing.T) {
	f := newInactiveFixture(t)
	for _, state := range []struct {
		tx   *sql.Tx
		role DatabaseRole
	}{
		{f.source, DatabaseRole{Role: "combined"}},
		{f.platform, DatabaseRole{Role: "platform", Preparing: true}},
	} {
		f.check(t, state.tx, state.role, nil)
		f.checkCompact(t, state.tx, ErrConflict)
	}
	writer := inventoryTx(t, f.db.SQL())
	f.flip(t, writer)
	platformOK(t, writer.Commit())
	f.checkCompact(t, splitUsersReader(t, f.db), nil)
	migrationFixtures(t, f.db, `UPDATE main.split_attempts SET phase='completed',revision=4`)
	f.checkCompact(t, splitUsersReader(t, f.db), ErrConflict)
}

func TestCheckSplitCompactBinding(t *testing.T) {
	f := compactCellFixture(t)
	ctx := t.Context()
	tx := splitUsersReader(t, f.db)
	f.checkCompact(t, tx, nil)
	for _, role := range []DatabaseRole{
		{}, {Role: "combined"}, {Role: "platform", Preparing: true},
		{Role: "tenant", TenantID: projectTenant, PlatformInstanceID: f.installation, Preparing: true},
		{Role: "tenant", TenantID: NewID("tenant"), PlatformInstanceID: f.installation},
		{Role: "tenant", TenantID: projectTenant, PlatformInstanceID: NewID("inst")},
	} {
		if CheckSplitCompact(ctx, tx, role, f.cell, f.attempt, f.approval) != ErrConflict {
			t.Fatal("accepted mismatched role")
		}
	}
	for _, ids := range [][3]string{
		{"", f.attempt, f.approval}, {f.installation, f.attempt, f.approval},
		{NewID("inst"), f.attempt, f.approval}, {f.cell, NewID("split"), f.approval},
		{f.cell, f.attempt, NewID("apv")},
	} {
		if CheckSplitCompact(ctx, tx, f.tenant(), ids[0], ids[1], ids[2]) != ErrConflict {
			t.Fatal("accepted mismatched identity")
		}
	}
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	if CheckSplitCompact(nil, tx, f.tenant(), f.cell, f.attempt, f.approval) != ErrConflict ||
		CheckSplitCompact(canceled, tx, f.tenant(), f.cell, f.attempt, f.approval) != ErrConflict ||
		CheckSplitCompact(ctx, nil, f.tenant(), f.cell, f.attempt, f.approval) != ErrConflict {
		t.Fatal("accepted missing context, canceled context or nil reader")
	}
	f.checkCompact(t, tx, nil)
}
