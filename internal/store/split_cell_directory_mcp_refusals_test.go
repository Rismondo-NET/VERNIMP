package store

import (
	"context"
	"database/sql"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/clock"
)

func refuseCellMCP(t *testing.T, tx *sql.Tx, b SplitCellDirectoryBinding) {
	t.Helper()
	before := transientChanges(t, tx)
	n, err := RevokeSplitCellDirectoryMCP(t.Context(), tx, b, cellTestDirectory, true, clock.NewFake(T(10)).Now())
	if n != 0 || err != ErrConflict || transientChanges(t, tx) != before {
		t.Fatal("expected neutral MCP refusal without writes")
	}
}

func TestRevokeSplitCellDirectoryMCPInputs(t *testing.T) {
	b := cellDirectoryBinding(TeamOnlyRole)
	db, peer := cellMCPFixture(t, b, false)
	tx := inventoryTx(t, db.SQL())
	for name, change := range map[string]func(*SplitCellDirectoryBinding){
		"platform":     func(c *SplitCellDirectoryBinding) { c.PlatformInstanceID = NewID("inst") },
		"cell":         func(c *SplitCellDirectoryBinding) { c.CellInstanceID = NewID("inst") },
		"tenant":       func(c *SplitCellDirectoryBinding) { c.TenantID = NewID("tenant") },
		"user":         func(c *SplitCellDirectoryBinding) { c.UserID = NewID("usr") },
		"crossed":      func(c *SplitCellDirectoryBinding) { c.UserID = peer },
		"subject":      func(c *SplitCellDirectoryBinding) { c.IDPSubject = directoryGroup },
		"issuer":       func(c *SplitCellDirectoryBinding) { c.IDPTenant = directoryGroup },
		"source":       func(c *SplitCellDirectoryBinding) { c.Source = "local" },
		"absent":       func(c *SplitCellDirectoryBinding) { c.UserID, c.IDPSubject = NewID("usr"), directoryGroup },
		"missing-role": func(c *SplitCellDirectoryBinding) { c.UserRole = "" },
		"wrong-role":   func(c *SplitCellDirectoryBinding) { c.UserRole = "viewer" },
		"wrong-flag":   func(c *SplitCellDirectoryBinding) { c.UserRole = RequestOnlyRole },
	} {
		t.Run(name, func(t *testing.T) {
			wrong := b
			change(&wrong)
			refuseCellMCP(t, tx, wrong)
		})
	}
	ctx, now := t.Context(), clock.NewFake(T(10)).Now()
	refuse := func(ctx context.Context, q *sql.Tx, source string, full bool, at time.Time) {
		t.Helper()
		if n, err := RevokeSplitCellDirectoryMCP(ctx, q, b, source, full, at); err != ErrConflict || n != 0 {
			t.Fatal("expected refusal without partial count")
		}
	}
	before := transientChanges(t, tx)
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	refuse(cancelled, tx, cellTestDirectory, true, now)
	refuse(nil, tx, cellTestDirectory, true, now)
	refuse(ctx, nil, cellTestDirectory, true, now)
	refuse(ctx, tx, "other", true, now)
	refuse(ctx, tx, cellTestDirectory, false, now)
	refuse(ctx, tx, cellTestDirectory, true, time.Time{})
	if transientChanges(t, tx) != before {
		t.Fatal("invalid withdrawal changed transaction")
	}
	refuseCellMCP(t, splitUsersReader(t, db), b)
	checkCellMCP(t, tx, b, peer, false)
	// Even fully removing cached groups is not confirmation of full loss.
	revokeCellDirectory(t, tx, b, 2)
	refuse(ctx, tx, cellTestDirectory, false, now)
	checkCellMCP(t, tx, b, peer, false)
	_, err := tx.ExecContext(ctx, `UPDATE users SET team_only=0 WHERE id=?`, b.UserID)
	platformOK(t, err)
	refuseCellMCP(t, tx, b)
	platformOK(t, tx.Rollback())
	refuse(ctx, tx, cellTestDirectory, true, now)
}

func TestRevokeSplitCellDirectoryMCPEmpty(t *testing.T) {
	b := cellDirectoryBinding("viewer")
	db, _ := cellDirectoryFixture(t, b, false)
	tx := inventoryTx(t, db.SQL())
	revokeCellMCP(t, tx, b, clock.NewFake(T(10)), 0)
	wrong := b
	wrong.UserRole = "admin"
	refuseCellMCP(t, tx, wrong)
	_, err := tx.ExecContext(t.Context(), `CREATE TRIGGER inert AFTER UPDATE ON mcp_tokens BEGIN SELECT 1; END`)
	platformOK(t, err)
	refuseCellMCP(t, tx, b)
}

func TestRevokeSplitCellDirectoryMCPDrift(t *testing.T) {
	const replace = `ALTER TABLE mcp_tokens RENAME TO old_mcp; `
	for name, setup := range map[string]string{
		"combined":       `UPDATE database_role SET role='combined',tenant_id=NULL,platform_instance_id=NULL`,
		"identity":       `DROP INDEX users_identity; UPDATE users SET idp_subject='` + directoryOther + `'`,
		"source":         `UPDATE verified_team_groups SET source='ldap'`,
		"verifier":       `UPDATE users SET password_hash='inert'`,
		"missing":        `DROP TABLE mcp_tokens`,
		"view":           replace + `CREATE VIEW mcp_tokens AS SELECT * FROM old_mcp`,
		"extra":          `ALTER TABLE mcp_tokens ADD COLUMN extra TEXT`,
		"missing-fk":     replace + `CREATE TABLE mcp_tokens AS SELECT * FROM old_mcp WHERE 0`,
		"incoming":       `CREATE TABLE dep(owner TEXT REFERENCES mcp_tokens(id) ON UPDATE CASCADE)`,
		"orphan-owner":   `UPDATE mcp_tokens SET user_id='missing' WHERE id='own'`,
		"orphan-creator": `UPDATE mcp_tokens SET created_by='missing' WHERE id='expired'`,
		"owner-type":     `UPDATE mcp_tokens SET user_id=cast(user_id AS BLOB) WHERE id='own'`,
		"pending-reason": `UPDATE mcp_tokens SET revoked_reason='manual' WHERE id='own'`,
		"pragma-shadow":  `CREATE TABLE pragma_table_xinfo(v)`,
		"trigger":        `CREATE TRIGGER extra AFTER UPDATE ON mcp_tokens BEGIN UPDATE users SET disabled=1; END`,
		"temp-shadow":    `CREATE TEMP TABLE mcp_tokens(user_id,revoked_ms,revoked_reason)`,
		"temp-trigger":   `CREATE TEMP TRIGGER extra AFTER UPDATE ON main.mcp_tokens BEGIN SELECT 1; END`,
	} {
		t.Run(name, func(t *testing.T) {
			b := cellDirectoryBinding("operator")
			db, _ := cellMCPFixture(t, b, false)
			db.SQL().SetMaxOpenConns(1)
			migrationFixtures(t, db, `PRAGMA foreign_keys=OFF; `+setup+`; PRAGMA foreign_keys=ON`)
			tx := inventoryTx(t, db.SQL())
			if !inactiveCheck(t.Context(), tx, `PRAGMA foreign_keys`) {
				t.Fatal("fixture FK check not restored")
			}
			refuseCellMCP(t, tx, b)
		})
	}
}

func TestRevokeSplitCellDirectoryMCPReadOnlyFile(t *testing.T) {
	ctx, b := t.Context(), cellDirectoryBinding("operator")
	db, peer := cellMCPFixture(t, b, false)
	ro, err := OpenReadOnly(ctx, db.Path())
	platformOK(t, err)
	t.Cleanup(func() { _ = ro.Close() })
	ro.SQL().SetMaxOpenConns(1)
	migrationFixtures(t, ro, `PRAGMA foreign_keys=ON; PRAGMA query_only=OFF`)
	tx := inventoryTx(t, ro.SQL())
	lookup := b
	lookup.UserRole = ""
	checkCellLookup(t, tx, lookup, SplitCellDirectoryProjection{State: SplitCellDirectoryPresent, UserRole: b.UserRole})
	if counts, ok := cellMCPCounts(ctx, tx, b.UserID, clock.NewFake(T(10)).Now()); !ok || counts.pending != 2 || !inactiveCheck(ctx, tx, cellMCPSchema) {
		t.Fatal("fixture did not reach write boundary")
	}
	refuseCellMCP(t, tx, b)
	platformOK(t, tx.Rollback())
	checkCellMCP(t, splitUsersReader(t, db), b, peer, false)
}

// Exercise the readback independently of the public trigger refusal. Every
// provisional change below is rolled back, including the simulated faults.
func TestRevokeSplitCellDirectoryMCPReadback(t *testing.T) {
	for _, tc := range []struct {
		name, fault string
		changes     int64
	}{
		{"partial", `CREATE TRIGGER fault BEFORE UPDATE ON mcp_tokens WHEN OLD.id='expired' BEGIN SELECT RAISE(IGNORE); END`, 1},
		{"side-effect", `CREATE TRIGGER fault AFTER UPDATE ON mcp_tokens WHEN OLD.id='own' BEGIN UPDATE mcp_tokens SET last_used_ms=9 WHERE id='peer'; END`, 3},
		{"stale-role", `UPDATE users SET role='viewer' WHERE username='fixture:first'`, 2},
		{"wrong-stamp", "", 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, b := t.Context(), cellDirectoryBinding("operator")
			db, peer := cellMCPFixture(t, b, false)
			tx := inventoryTx(t, db.SQL())
			c := clock.NewFake(T(10))
			if tc.fault != "" {
				_, err := tx.ExecContext(ctx, tc.fault)
				platformOK(t, err)
				refuseCellMCP(t, tx, b)
			}
			before, ok := cellMCPCounts(ctx, tx, b.UserID, c.Now())
			if !ok || before.pending != 2 {
				t.Fatal("unexpected fixture counts")
			}
			platformOK(t, RevokeUserMCPTokens(ctx, tx, b.UserID, c.Now()))
			if tc.name == "wrong-stamp" {
				c.Advance(time.Millisecond)
			}
			if before.revoked(ctx, tx, b, c.Now()) || transientChanges(t, tx)-before.changes != tc.changes {
				t.Fatal("expected readback refusal at injected boundary")
			}
			platformOK(t, tx.Rollback())
			checkCellMCP(t, splitUsersReader(t, db), b, peer, false)
		})
	}
}
