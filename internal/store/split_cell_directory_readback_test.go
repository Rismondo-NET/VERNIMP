package store

import (
	"database/sql"
	"errors"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/clock"
)

func checkWithdrawal(t *testing.T, tx *sql.Tx, b SplitCellDirectoryBinding, want error) {
	t.Helper()
	before := transientChanges(t, tx)
	err := CheckSplitCellDirectoryWithdrawal(t.Context(), tx, b, cellTestDirectory)
	if err != want || transientChanges(t, tx) != before {
		t.Fatalf("unexpected withdrawal readback or mutation: conflict=%t wantConflict=%t", err == ErrConflict, want == ErrConflict)
	}
}

func withdrawForReadback(t *testing.T, tx *sql.Tx, b SplitCellDirectoryBinding) {
	t.Helper()
	lookup := b
	lookup.UserRole = ""
	p := checkCellLookup(t, tx, lookup, SplitCellDirectoryProjection{State: SplitCellDirectoryPresent, UserRole: b.UserRole})
	lookup.UserRole = p.UserRole
	revokeCellDirectory(t, tx, lookup, 2)
	revokeCellMCP(t, tx, lookup, clock.NewFake(T(10)), 2)
	disableCellDirectory(t, tx, lookup, true)
}

func TestCheckSplitCellDirectoryWithdrawalSnapshots(t *testing.T) {
	ctx, b := t.Context(), cellDirectoryBinding("admin")
	db, peer := cellMCPFixture(t, b, false)
	prior := splitUsersReader(t, db)
	checkWithdrawal(t, prior, b, ErrConflict)
	platformOK(t, db.Tx(ctx, func(tx *sql.Tx) error {
		withdrawForReadback(t, tx, b)
		checkWithdrawal(t, tx, b, ErrConflict)
		return nil
	}))
	checkWithdrawal(t, prior, b, ErrConflict)
	committed := splitUsersReader(t, db)
	checkWithdrawal(t, committed, b, nil)
	checkCellDirectory(t, committed, b, peer, true, 0)
	// The peer's own grant remains unrevoked even though the target created it.
	checkCellMCP(t, committed, b, peer, true)

	// A later cache change is invisible to the previously successful reader.
	platformOK(t, db.Tx(ctx, func(tx *sql.Tx) error {
		return ReplaceVerifiedTeamGroups(ctx, tx, b.UserID, b.Source, []string{directoryGroup})
	}))
	checkWithdrawal(t, committed, b, nil)
	checkWithdrawal(t, splitUsersReader(t, db), b, ErrConflict)
}

func TestCheckSplitCellDirectoryWithdrawalRollback(t *testing.T) {
	ctx, b := t.Context(), cellDirectoryBinding("operator")
	db, peer := cellMCPFixture(t, b, false)
	stop := errors.New("fixture rollback")
	err := db.Tx(ctx, func(tx *sql.Tx) error {
		withdrawForReadback(t, tx, b)
		checkCellDirectory(t, tx, b, peer, true, 0)
		checkCellMCP(t, tx, b, peer, true)
		// query_only alone must not turn this writer's provisional DML
		// into a successful post-commit check.
		if _, err := tx.ExecContext(ctx, `PRAGMA query_only=ON`); err != nil {
			return err
		}
		checkWithdrawal(t, tx, b, ErrConflict)
		return stop
	})
	if err != stop {
		t.Fatal("expected rollback after provisional withdrawal")
	}
	fresh := splitUsersReader(t, db)
	checkWithdrawal(t, fresh, b, ErrConflict)
	checkCellDirectory(t, fresh, b, peer, false, 2)
	checkCellMCP(t, fresh, b, peer, false)
}

func TestCheckSplitCellDirectoryWithdrawalOwners(t *testing.T) {
	ctx, b := t.Context(), cellDirectoryBinding("viewer")
	db, peer := cellMCPFixture(t, b, true)
	platformOK(t, db.Tx(ctx, func(tx *sql.Tx) error {
		revokeCellDirectory(t, tx, b, 2)
		_, err := tx.ExecContext(ctx, `UPDATE mcp_tokens SET revoked_ms=10,revoked_reason='account' WHERE id='own'`)
		return err
	}))
	// Only the expired, peer-created grant remains unrevoked for this owner.
	pending := splitUsersReader(t, db)
	if !inactiveCheck(ctx, pending, `SELECT count(*)=1 AND min(created_by=? AND expires_ms=6)=1
		FROM mcp_tokens WHERE user_id=? AND revoked_ms IS NULL`, peer, b.UserID) {
		t.Fatal("missing expired ownership control")
	}
	checkWithdrawal(t, pending, b, ErrConflict)
	platformOK(t, db.Tx(ctx, func(tx *sql.Tx) error {
		revokeCellMCP(t, tx, b, clock.NewFake(T(10)), 1)
		return nil
	}))
	fresh := splitUsersReader(t, db)
	checkWithdrawal(t, fresh, b, nil)
	checkCellMCP(t, fresh, b, peer, true)
}

func TestCheckSplitCellDirectoryWithdrawalRoles(t *testing.T) {
	for _, role := range []string{"admin", "operator", "viewer", TeamOnlyRole, RequestOnlyRole} {
		t.Run(role, func(t *testing.T) {
			ctx, b := t.Context(), cellDirectoryBinding(role)
			if role == TeamOnlyRole || role == RequestOnlyRole {
				b.IDPTenant, b.Source = LDAPIdentityTenant, LDAPIdentityTenant
				if role == RequestOnlyRole {
					b.IDPSubject = "0123456789abcdef0123456789abcdef"
				}
			}
			db, _ := cellDirectoryFixture(t, b, false)
			platformOK(t, db.Tx(ctx, func(tx *sql.Tx) error {
				revokeCellDirectory(t, tx, b, 2)
				return nil
			}))
			// Empty grants do not establish that the projection is disabled.
			checkWithdrawal(t, splitUsersReader(t, db), b, ErrConflict)
			platformOK(t, db.Tx(ctx, func(tx *sql.Tx) error {
				disableCellDirectory(t, tx, b, true)
				return nil
			}))
			checkWithdrawal(t, splitUsersReader(t, db), b, nil)
		})
	}
}
