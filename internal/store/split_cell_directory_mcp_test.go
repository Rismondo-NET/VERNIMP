package store

import (
	"database/sql"
	"errors"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/clock"
)

// Inert, database-generated digests only. Never create or use a bearer value.
func cellMCPFixture(t *testing.T, b SplitCellDirectoryBinding, disabled bool) (*DB, string) {
	t.Helper()
	db, peer := cellDirectoryFixture(t, b, disabled)
	_, err := db.SQL().ExecContext(t.Context(), `INSERT INTO mcp_tokens
		(id,token_hash,name,user_id,created_by,created_ms,last_used_ms,expires_ms,revoked_ms,revoked_reason,global_role,team_grants) VALUES
		('own',randomblob(32),'fixture',?1,?1,4,5,NULL,NULL,'','operator','[{"teamId":"read","access":"read"}]'),
		('expired',randomblob(32),'fixture',?1,?2,4,NULL,6,NULL,'','viewer','[]'),
		('manual',randomblob(32),'fixture',?1,?2,4,NULL,NULL,7,'manual','viewer','[]'),
		('restore',randomblob(32),'fixture',?1,?1,4,NULL,NULL,8,'restore','viewer','[]'),
		('same-ms',randomblob(32),'fixture',?1,?1,4,NULL,NULL,10,'account','viewer','[]'),
		('peer',randomblob(32),'fixture',?2,?1,4,NULL,NULL,NULL,'','viewer','[]')`, b.UserID, peer)
	platformOK(t, err)
	return db, peer
}

func checkCellMCP(t *testing.T, tx *sql.Tx, b SplitCellDirectoryBinding, peer string, revoked bool) {
	t.Helper()
	var stamp any
	reason := ""
	if revoked {
		stamp, reason = 10, "account"
	}
	if !inactiveCheck(t.Context(), tx, `SELECT count(*)=6 AND count(*) FILTER (WHERE
		(id='peer' AND user_id=?2 AND created_by=?1 AND revoked_ms IS NULL AND revoked_reason='') OR
		(user_id=?1 AND (
			(id='manual' AND revoked_ms=7 AND revoked_reason='manual') OR
			(id='restore' AND revoked_ms=8 AND revoked_reason='restore') OR
			(id='same-ms' AND revoked_ms=10 AND revoked_reason='account') OR
			(revoked_ms IS ?3 AND revoked_reason=?4 AND (
				(id='expired' AND created_by=?2 AND expires_ms=6) OR
				(id='own' AND created_by=?1 AND created_ms=4 AND last_used_ms=5 AND expires_ms IS NULL
					AND global_role='operator' AND team_grants='[{"teamId":"read","access":"read"}]'))))))=6
		FROM mcp_tokens`, b.UserID, peer, stamp, reason) {
		t.Fatal("unexpected owner, revocation metadata or saved ceiling")
	}
}

func revokeCellMCP(t *testing.T, tx *sql.Tx, b SplitCellDirectoryBinding, c clock.Clock, want int64) {
	t.Helper()
	before := transientChanges(t, tx)
	n, err := RevokeSplitCellDirectoryMCP(t.Context(), tx, b, cellTestDirectory, true, c.Now())
	if err != nil || n != want || transientChanges(t, tx)-before != want {
		t.Fatalf("unexpected MCP withdrawal: conflict=%t rows=%d want=%d", err == ErrConflict, n, want)
	}
}

func TestRevokeSplitCellDirectoryMCPIsolation(t *testing.T) {
	b := cellDirectoryBinding("operator")
	db, peer := cellMCPFixture(t, b, false)
	second := b
	second.TenantID, second.CellInstanceID = NewID("tenant"), NewID("inst")
	untouched, other := cellMCPFixture(t, second, false)
	pinned := splitUsersReader(t, db)
	checkCellMCP(t, pinned, b, peer, false)
	c := clock.NewFake(T(10))
	platformOK(t, db.Tx(t.Context(), func(tx *sql.Tx) error {
		lookup := b
		lookup.UserRole = ""
		p := checkCellLookup(t, tx, lookup, SplitCellDirectoryProjection{State: SplitCellDirectoryPresent, UserRole: "operator"})
		lookup.UserRole = p.UserRole
		revokeCellMCP(t, tx, lookup, c, 2)
		checkCellMCP(t, tx, b, peer, true)
		checkCellDirectory(t, tx, b, peer, false, 2)
		c.Advance(time.Millisecond)
		revokeCellMCP(t, tx, lookup, c, 0)
		return nil
	}))
	checkCellMCP(t, pinned, b, peer, false)
	checkCellMCP(t, splitUsersReader(t, db), b, peer, true)
	checkCellMCP(t, splitUsersReader(t, untouched), second, other, false)
	revokeCellMCP(t, inventoryTx(t, db.SQL()), b, c, 0)
}

func TestRevokeSplitCellDirectoryMCPClock(t *testing.T) {
	ctx, b := t.Context(), cellDirectoryBinding("viewer")
	db, _ := cellMCPFixture(t, b, false)
	tx := inventoryTx(t, db.SQL())
	c := clock.NewFake(T(10))
	c.Advance(37 * time.Millisecond)
	revokeCellMCP(t, tx, b, c, 2)
	if !inactiveCheck(ctx, tx, `SELECT count(*)=3 AND count(*) FILTER (WHERE revoked_ms=47 AND id IN ('own','expired'))=2
		AND count(*) FILTER (WHERE revoked_ms=10 AND id='same-ms')=1 FROM mcp_tokens WHERE user_id=? AND revoked_reason='account'`, b.UserID) {
		t.Fatal("new or historical account revocation timestamp changed unexpectedly")
	}
}

func TestRevokeSplitCellDirectoryMCPWriteFailure(t *testing.T) {
	ctx, b := t.Context(), cellDirectoryBinding("operator")
	db, peer := cellMCPFixture(t, b, false)
	// A disposable fixture constraint lets preflight succeed but refuses the
	// second matching row in the real account UPDATE. No trigger is involved.
	migrationFixtures(t, db, `CREATE UNIQUE INDEX fixture_once ON mcp_tokens(revoked_ms) WHERE revoked_ms=47`)
	c := clock.NewFake(T(47))
	err := db.Tx(ctx, func(tx *sql.Tx) error {
		revokeCellDirectory(t, tx, b, 2)
		if !inactiveCheck(ctx, tx, cellMCPSchema) {
			t.Fatal("fixture did not reach MCP write boundary")
		}
		n, err := RevokeSplitCellDirectoryMCP(ctx, tx, b, cellTestDirectory, true, c.Now())
		if n != 0 || err != ErrConflict {
			t.Fatal("expected neutral write failure")
		}
		checkCellMCP(t, tx, b, peer, false)
		checkCellDirectory(t, tx, b, peer, false, 0)
		return err
	})
	if err != ErrConflict {
		t.Fatal("expected caller rollback on MCP write failure")
	}
	fresh := splitUsersReader(t, db)
	checkCellMCP(t, fresh, b, peer, false)
	checkCellDirectory(t, fresh, b, peer, false, 2)
}

func TestRevokeSplitCellDirectoryMCPRollback(t *testing.T) {
	for _, role := range []string{"admin", "operator", "viewer", TeamOnlyRole, RequestOnlyRole} {
		t.Run(role, func(t *testing.T) {
			b := cellDirectoryBinding(role)
			if role == TeamOnlyRole {
				b.Source, b.IDPTenant = LDAPIdentityTenant, LDAPIdentityTenant
			}
			disabled := role == "admin"
			db, peer := cellMCPFixture(t, b, disabled)
			stop := errors.New("fixture downstream refusal")
			err := db.Tx(t.Context(), func(tx *sql.Tx) error {
				revokeCellDirectory(t, tx, b, 2)
				checkCellMCP(t, tx, b, peer, false)
				revokeCellMCP(t, tx, b, clock.NewFake(T(10)), 2)
				checkCellMCP(t, tx, b, peer, true)
				checkCellDirectory(t, tx, b, peer, disabled, 0)
				return stop
			})
			if err != stop {
				t.Fatal("caller failed to abort withdrawal")
			}
			fresh := splitUsersReader(t, db)
			checkCellMCP(t, fresh, b, peer, false)
			checkCellDirectory(t, fresh, b, peer, disabled, 2)
		})
	}
}
