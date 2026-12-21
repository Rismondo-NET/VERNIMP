package store

import (
	"database/sql"
	"errors"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/clock"
)

func disableCellDirectory(t *testing.T, tx *sql.Tx, b SplitCellDirectoryBinding, want bool) {
	t.Helper()
	before := transientChanges(t, tx)
	got, err := DisableSplitCellDirectory(t.Context(), tx, b, cellTestDirectory)
	if err != nil || got != want || transientChanges(t, tx)-before != int64(b2i(want)) {
		t.Fatal("unexpected disable result or change count")
	}
	role := b.UserRole
	b.UserRole = ""
	checkCellLookup(t, tx, b, SplitCellDirectoryProjection{State: SplitCellDirectoryPresent, UserRole: role, Disabled: true})
}

func TestDisableSplitCellDirectoryIsolation(t *testing.T) {
	ctx, b := t.Context(), cellDirectoryBinding("admin")
	db, peer := cellMCPFixture(t, b, false)
	second := b
	second.CellInstanceID, second.TenantID = NewID("inst"), NewID("tenant")
	other, otherPeer := cellDirectoryFixture(t, second, false)
	_, err := db.SQL().ExecContext(ctx, `INSERT INTO approvals(id,kind,state,created_ms,expires_ms,created_by)
		VALUES('fixture','single_use','active',1,100,?)`, b.UserID)
	platformOK(t, err)
	pinned := splitUsersReader(t, db)
	checkCellDirectory(t, pinned, b, peer, false, 2)
	platformOK(t, db.Tx(ctx, func(tx *sql.Tx) error {
		binding := b
		binding.UserRole = ""
		projection := checkCellLookup(t, tx, binding, SplitCellDirectoryProjection{State: SplitCellDirectoryPresent, UserRole: "admin"})
		binding.UserRole = projection.UserRole
		disableCellDirectory(t, tx, binding, true)
		disableCellDirectory(t, tx, binding, false)
		checkCellDirectory(t, tx, b, peer, true, 2)
		return nil
	}))
	checkCellDirectory(t, pinned, b, peer, false, 2)
	checkCellDirectory(t, splitUsersReader(t, other), second, otherPeer, false, 2)
	fresh := splitUsersReader(t, db)
	checkCellDirectory(t, fresh, b, peer, true, 2)
	checkCellMCP(t, fresh, b, peer, false)
	if !inactiveCheck(ctx, fresh, `SELECT EXISTS(SELECT 1 FROM users WHERE id=? AND disabled=0 AND team_only=1)
		AND EXISTS(SELECT 1 FROM approvals WHERE id='fixture' AND state='active' AND revoked_ms IS NULL)
		AND NOT EXISTS(SELECT 1 FROM audit_log)`, peer) {
		t.Fatal("unexpected peer, approval or journal mutation")
	}
	disableCellDirectory(t, inventoryTx(t, db.SQL()), b, false)
}

func TestDisableSplitCellDirectoryWriteFailure(t *testing.T) {
	ctx, b := t.Context(), cellDirectoryBinding("admin")
	db, peer := cellDirectoryFixture(t, b, false)
	// Only the peer qualifies until the attempted disable. This fixture
	// forces the actual UPDATE to fail, without an extra trigger.
	migrationFixtures(t, db, `CREATE UNIQUE INDEX fixture_once ON users(1) WHERE disabled=1 OR username='fixture:second'`)
	err := db.Tx(ctx, func(tx *sql.Tx) error {
		revokeCellDirectory(t, tx, b, 2)
		if !splitUserTriggers(ctx, tx) || !inactiveCheck(ctx, tx, cellDisableSchema) {
			t.Fatal("fixture did not reach disable boundary")
		}
		changed, err := DisableSplitCellDirectory(ctx, tx, b, cellTestDirectory)
		if changed || err != ErrConflict {
			t.Fatal("expected neutral disable write failure")
		}
		checkCellDirectory(t, tx, b, peer, false, 0)
		return err
	})
	if err != ErrConflict {
		t.Fatal("missing rollback on disable write failure")
	}
	checkCellDirectory(t, splitUsersReader(t, db), b, peer, false, 2)
}

// Exercise the private conditional write and postconditions independently.
// The public entry point must reject every fault before the UPDATE.
func TestDisableSplitCellDirectoryReadback(t *testing.T) {
	for _, tc := range []struct {
		name, setup string
		changes     int64
	}{
		{"ignored", `CREATE TRIGGER fault BEFORE UPDATE ON users BEGIN SELECT RAISE(IGNORE); END`, 0},
		{"side-effect", `CREATE TRIGGER fault AFTER UPDATE OF disabled ON users BEGIN UPDATE users SET display_name='fixture' WHERE id<>NEW.id; END`, 2},
		{"role", `UPDATE users SET role='viewer' WHERE username='fixture:first'`, 0},
		{"wrong-cell", `UPDATE instance SET instance_id='other'`, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, b := t.Context(), cellDirectoryBinding("operator")
			db, peer := cellDirectoryFixture(t, b, false)
			tx := inventoryTx(t, db.SQL())
			_, err := tx.ExecContext(ctx, tc.setup)
			platformOK(t, err)
			refuseCellDisable(t, tx, b)
			before := transientChanges(t, tx)
			changed, err := b.disable(ctx, tx, cellTestDirectory, before)
			if changed || err != ErrConflict || transientChanges(t, tx)-before != tc.changes {
				t.Fatal("unexpected conditional write or readback result")
			}
			platformOK(t, tx.Rollback())
			checkCellDirectory(t, splitUsersReader(t, db), b, peer, false, 2)
		})
	}
}

func TestDisableSplitCellDirectoryRollback(t *testing.T) {
	for _, role := range []string{"admin", "operator", "viewer", TeamOnlyRole, RequestOnlyRole} {
		t.Run(role, func(t *testing.T) {
			ctx, b := t.Context(), cellDirectoryBinding(role)
			if role == TeamOnlyRole || role == RequestOnlyRole {
				b.IDPTenant, b.Source = LDAPIdentityTenant, LDAPIdentityTenant
				if role == RequestOnlyRole {
					b.IDPSubject = "0123456789abcdef0123456789abcdef"
				}
			}
			db, peer := cellMCPFixture(t, b, false)
			stop := errors.New("downstream refusal")
			err := db.Tx(ctx, func(tx *sql.Tx) error {
				revokeCellDirectory(t, tx, b, 2)
				revokeCellMCP(t, tx, b, clock.NewFake(T(10)), 2)
				disableCellDirectory(t, tx, b, true)
				checkCellDirectory(t, tx, b, peer, true, 0)
				checkCellMCP(t, tx, b, peer, true)
				return stop
			})
			if err != stop {
				t.Fatal("missing rollback of combined withdrawals")
			}
			fresh := splitUsersReader(t, db)
			checkCellDirectory(t, fresh, b, peer, false, 2)
			checkCellMCP(t, fresh, b, peer, false)
		})
	}
}
