package store

import (
	"database/sql"
	"errors"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/clock"
)

func checkGuestCell(t *testing.T, tx *sql.Tx, b SplitCellDirectoryBinding, want error) {
	t.Helper()
	before := transientChanges(t, tx)
	if err := CheckStagedSplitSAMLGuestCell(t.Context(), tx, b, cellTestDirectory, T(10)); err != want || transientChanges(t, tx) != before {
		t.Fatalf("unexpected guest readback or mutation: conflict=%t wantConflict=%t", err == ErrConflict, want == ErrConflict)
	}
}

func refuseGuestCell(t *testing.T, tx *sql.Tx, b SplitCellDirectoryBinding) {
	t.Helper()
	before := transientChanges(t, tx)
	if StageSplitSAMLGuestCell(t.Context(), tx, b, cellTestDirectory, T(10)) != ErrConflict || transientChanges(t, tx) != before {
		t.Fatal("expected guest refusal without any changes")
	}
}

func stageGuestCell(t *testing.T, tx *sql.Tx, b SplitCellDirectoryBinding) {
	t.Helper()
	ctx, before := t.Context(), transientChanges(t, tx)
	clk := clock.NewFake(T(10))
	platformOK(t, StageSplitSAMLGuestCell(ctx, tx, b, cellTestDirectory, clk.Now()))
	if transientChanges(t, tx)-before != 1 || !inactiveCheck(ctx, tx, `SELECT EXISTS(SELECT 1 FROM main.users
		WHERE id=? AND username=? AND role='viewer' AND request_only=1 AND team_only=0 AND disabled=1 AND retired=0
		AND password_hash='' AND idp_login='' AND display_name='' AND directory_verified_ms IS NULL AND created_ms=10)
		AND NOT EXISTS(SELECT 1 FROM audit_log)`, b.UserID, cellTestDirectory+":"+b.IDPTenant+":"+b.IDPSubject) {
		t.Fatal("expected exactly one disabled projection and no implicit audit")
	}
	checkCellLookup(t, tx, b, SplitCellDirectoryProjection{State: SplitCellDirectoryPresent, Disabled: true, UserRole: RequestOnlyRole})
	checkGuestCell(t, tx, b, ErrConflict)
}

func TestStageSplitSAMLGuestCell(t *testing.T) {
	ctx, owner := t.Context(), cellDirectoryBinding("admin")
	db, peer := cellMCPFixture(t, owner, false)
	b := missingCellIdentity(owner) // same value as a mapped group, not membership
	prior := splitUsersReader(t, db)
	checkCellAbsent(t, prior, b, nil)
	checkGuestCell(t, prior, b, ErrConflict)
	refuseGuestCell(t, prior, b)
	platformOK(t, db.Tx(ctx, func(tx *sql.Tx) error {
		stageGuestCell(t, tx, b)
		refuseGuestCell(t, tx, b)
		checkCellAbsent(t, splitUsersReader(t, db), b, nil)
		return nil
	}))
	checkCellAbsent(t, prior, b, nil)
	checkGuestCell(t, prior, b, ErrConflict)
	fresh := splitUsersReader(t, db)
	checkGuestCell(t, fresh, b, nil)
	checkCellAbsent(t, fresh, b, ErrConflict)
	stored := b
	stored.UserRole = RequestOnlyRole
	checkWithdrawal(t, fresh, stored, nil)
	checkSAMLCell(t, fresh, stored, SplitCellDirectoryPresent, ErrConflict)
	u, err := GetUserByIdentity(ctx, fresh, b.IDPTenant, b.IDPSubject)
	if err != nil || u.ID != b.UserID || !u.External() || !u.Disabled || u.Retired || u.Role != RequestOnlyRole || !u.Created.Equal(T(10)) {
		t.Fatal("ordinary account reader did not see the disabled guest")
	}
	if grants, err := TeamGrants(ctx, fresh, u); err != nil || len(grants) != 0 {
		t.Fatal("unexpected team authority")
	}
	checkCellDirectory(t, fresh, owner, peer, false, 2)
	checkCellMCP(t, fresh, owner, peer, false)
	writer := inventoryTx(t, db.SQL())
	refuseGuestCell(t, writer, b)
	platformOK(t, writer.Rollback())
	platformOK(t, RecordDirectoryVerification(ctx, db.SQL(), b.UserID, T(11)))
	checkGuestCell(t, fresh, b, nil) // pinned snapshots cannot attest freshness
	checkGuestCell(t, splitUsersReader(t, db), b, ErrConflict)
}

func TestStageSplitSAMLGuestCellRollback(t *testing.T) {
	for _, fault := range []string{"insert", "downstream", "switched-writer"} {
		t.Run(fault, func(t *testing.T) {
			ctx, owner := t.Context(), cellDirectoryBinding("operator")
			db, peer := cellDirectoryFixture(t, owner, false)
			b := missingCellIdentity(owner)
			stop := errors.New("downstream refusal")
			if fault == "insert" {
				// The peer occupies the unique slot. Only the actual INSERT collides.
				migrationFixtures(t, db, `CREATE UNIQUE INDEX fixture_once ON users(1) WHERE disabled=1 OR username='fixture:second'`)
				stop = ErrConflict
			}
			err := db.Tx(ctx, func(tx *sql.Tx) error {
				if fault == "insert" {
					checkCellLookup(t, tx, b, SplitCellDirectoryProjection{State: SplitCellDirectoryAbsent})
					before := transientChanges(t, tx)
					err := StageSplitSAMLGuestCell(ctx, tx, b, cellTestDirectory, T(10))
					if err != ErrConflict || transientChanges(t, tx) != before {
						t.Fatal("unexpected insert failure outcome")
					}
					return err
				}
				stageGuestCell(t, tx, b)
				if fault == "switched-writer" {
					_, err := tx.ExecContext(ctx, `PRAGMA query_only=ON`)
					platformOK(t, err)
					checkGuestCell(t, tx, b, ErrConflict)
				}
				return stop
			})
			if err != stop {
				t.Fatal("missing writer rollback")
			}
			fresh := splitUsersReader(t, db)
			checkCellAbsent(t, fresh, b, nil)
			checkGuestCell(t, fresh, b, ErrConflict)
			checkCellDirectory(t, fresh, owner, peer, false, 2)
			splitUsersCount(t, fresh, 2)
		})
	}
}
