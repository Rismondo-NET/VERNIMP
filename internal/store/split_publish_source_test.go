package store

import (
	"context"
	"database/sql"
	"path/filepath"
	"testing"
)

func (f inactiveFixture) checkPublishSource(t *testing.T, tx *sql.Tx, want error) {
	t.Helper()
	before := transientChanges(t, tx)
	if got := CheckSplitPublishSource(t.Context(), tx, f.installation, f.attempt, f.approval, projectTenant, splitAdminNamed); got != want {
		t.Fatalf("publish source: got %v, want %v", got, want)
	}
	if transientChanges(t, tx) != before {
		t.Fatal("publish source check changed the transaction")
	}
}

func TestCheckSplitPublishSourceCopy(t *testing.T) {
	ctx := t.Context()
	f := newInactiveFixture(t)
	platformOK(t, f.platform.Rollback())
	before, closeBefore := trialReader(t, f.staged.Path())
	f.checkPublishSource(t, before, nil)
	audit := trialAudit(t, before)
	closeBefore()

	// Only the fixture makes a standalone copy in a new test directory.
	// Never copy a live main file without its committed WAL state.
	path := filepath.Join(t.TempDir(), "isolated-q.db")
	_, err := f.staged.SQL().ExecContext(ctx, `VACUUM main INTO ?`, path)
	platformOK(t, err)
	platformOK(t, f.staged.Close())
	for _, candidate := range []string{f.staged.Path(), path} {
		reader, closeReader := trialReader(t, candidate)
		f.checkPublishSource(t, reader, nil)
		f.checkPublishSource(t, reader, nil)
		if !inactiveCheck(ctx, reader, `PRAGMA query_only`) || trialAudit(t, reader) != audit {
			t.Fatal("reader mode or synthetic audit changed")
		}
		f.check(t, reader, DatabaseRole{Role: "platform", Preparing: true}, nil)
		closeReader()
	}

	// A different valid name still satisfies the profile. Only an independent
	// inventory comparison can establish equality with the prepared Q.
	copyDB, err := OpenExisting(ctx, path)
	platformOK(t, err)
	t.Cleanup(func() { _ = copyDB.Close() })
	migrationFixtures(t, copyDB, `UPDATE main.tenants SET name='Renamed'`)
	renamed, closeRenamed := trialReader(t, path)
	if !inactiveCheck(ctx, renamed, `SELECT name='Renamed' FROM main.tenants`) {
		t.Fatal("copy not renamed")
	}
	f.checkPublishSource(t, renamed, nil)
	closeRenamed()

	migrationFixtures(t, copyDB, `UPDATE main.tenant_members SET role='viewer' WHERE tenant_id IS NOT NULL`)
	platformOK(t, copyDB.Close())
	changed, closeChanged := trialReader(t, path)
	f.checkPublishSource(t, changed, ErrConflict)
	closeChanged()
	source, closeSource := trialReader(t, f.staged.Path())
	if !inactiveCheck(ctx, source, `SELECT name='Default' FROM main.tenants`) {
		t.Fatal("unexpected source name")
	}
	f.checkPublishSource(t, source, nil)
	closeSource()
}

func TestCheckSplitPublishSourceBindings(t *testing.T) {
	f := newInactiveFixture(t)
	ctx, tx := t.Context(), f.platform
	f.checkPublishSource(t, tx, nil)
	for _, tc := range []struct {
		name, installation, attempt, approval, tenant, admin string
	}{
		{"other-installation", NewID("inst"), f.attempt, f.approval, projectTenant, splitAdminNamed},
		{"other-tenant", f.installation, f.attempt, f.approval, NewID("tenant"), splitAdminNamed},
		{"other-admin", f.installation, f.attempt, f.approval, projectTenant, splitAdminOther},
		{"tenant-name", f.installation, f.attempt, f.approval, "Default", splitAdminNamed},
		{"login", f.installation, f.attempt, f.approval, projectTenant, "admin"},
		{"attempt", f.installation, "split_bad", f.approval, projectTenant, splitAdminNamed},
		{"approval", f.installation, f.attempt, "", projectTenant, splitAdminNamed},
	} {
		t.Run(tc.name, func(t *testing.T) {
			before := transientChanges(t, tx)
			if CheckSplitPublishSource(ctx, tx, tc.installation, tc.attempt, tc.approval, tc.tenant, tc.admin) != ErrConflict ||
				transientChanges(t, tx) != before {
				t.Fatal("accepted wrong binding or changed the snapshot")
			}
		})
	}
	// Only the authenticated preparation outside Q can distinguish these.
	platformOK(t, CheckSplitPublishSource(ctx, tx, f.installation, NewID("split"), NewID("apv"), projectTenant, splitAdminNamed))
}

func TestCheckSplitPublishSourceTransactions(t *testing.T) {
	f := newInactiveFixture(t)
	ctx := t.Context()
	writer := inventoryTx(t, f.staged.SQL())
	f.check(t, writer, DatabaseRole{Role: "platform", Preparing: true}, nil)
	f.checkPublishSource(t, writer, ErrConflict)
	platformOK(t, writer.Rollback())
	f.checkPublishSource(t, f.source, ErrConflict)
	cell := inventoryTx(t, f.db.SQL())
	f.flip(t, cell)
	platformOK(t, cell.Commit())
	f.checkPublishSource(t, splitUsersReader(t, f.db), ErrConflict)
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	for _, tc := range []struct {
		ctx context.Context
		tx  *sql.Tx
	}{{nil, f.platform}, {canceled, f.platform}, {ctx, nil}, {ctx, writer}} {
		if CheckSplitPublishSource(tc.ctx, tc.tx, f.installation, f.attempt, f.approval, projectTenant, splitAdminNamed) != ErrConflict {
			t.Fatal("accepted unavailable context or transaction")
		}
	}
	f.checkPublishSource(t, f.platform, nil)
	migrationFixtures(t, f.staged, `UPDATE main.database_role SET preparing=0`)
	f.checkPublishSource(t, f.platform, nil) // pinned before the change
	f.checkPublishSource(t, splitUsersReader(t, f.staged), ErrConflict)
}
