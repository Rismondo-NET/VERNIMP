package backup

import (
	"crypto/rand"
	"path/filepath"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

func TestUpdateRollbackRestoresOnlyMatchingInstanceWithoutQuarantine(t *testing.T) {
	limitBackup(t)
	f := newFixture(t, "")
	_, archive := f.pack(t)
	dst := filepath.Join(t.TempDir(), "replacement.db")
	opt := RestoreOptions{Database: dst, From: archive, KEKFile: f.keyPath, Clock: f.clk}
	if _, err := RestoreUpdate(f.ctx, opt, "different", "test"); err == nil {
		t.Fatal("restored a different instance")
	}
	_, err := RestoreUpdate(f.ctx, opt, f.id, "test")
	must(t, err)
	db, err := store.OpenSnapshot(f.ctx, dst)
	must(t, err)
	defer db.Close()
	paused, err := Quarantined(f.ctx, db.SQL())
	must(t, err)
	if paused {
		t.Fatal("update rollback entered ordinary restore quarantine")
	}
	var n int
	must(t, db.SQL().QueryRowContext(f.ctx, `SELECT count(*) FROM audit_log WHERE action='update.rollback_restored'`).Scan(&n))
	if n != 1 {
		t.Fatal("rollback audit event missing")
	}
}

func TestUpdateRollbackResetsMCP(t *testing.T) {
	limitBackup(t)
	f := newFixture(t, "")
	q, now := f.db.SQL(), f.clk.Now()
	must(t, store.PutMCPSettings(f.ctx, q, store.MCPSettings{Enabled: true, DirectoryVerificationDays: 7}))
	user := store.User{ID: store.NewID("usr"), Username: "rollback-fixture", Role: "admin", Created: now}
	must(t, store.CreateUser(f.ctx, q, user))
	token := store.MCPToken{ID: store.NewID("mcpt"), Name: "fixture", UserID: user.ID, CreatedBy: user.ID, Scopes: []string{store.MCPBeforeScopes}, Created: now}
	var digest [32]byte
	_, err := rand.Read(digest[:])
	must(t, err)
	must(t, store.CreateMCPToken(f.ctx, q, token, digest))
	_, err = store.ActiveMCPToken(f.ctx, q, digest, now)
	must(t, err)
	_, archive := f.pack(t)
	dst := filepath.Join(t.TempDir(), "replacement.db")
	_, err = RestoreUpdate(f.ctx, RestoreOptions{Database: dst, From: archive, KEKFile: f.keyPath, Clock: f.clk}, f.id, "test")
	must(t, err)
	db, err := store.OpenSnapshot(f.ctx, dst)
	must(t, err)
	defer db.Close()
	settings, err := store.GetMCPSettings(f.ctx, db.SQL())
	must(t, err)
	if settings.Enabled || !settings.LabApprovalRequired || !settings.ProductionApprovalRequired {
		t.Fatal("update rollback restored permissive MCP settings")
	}
	var revoked, audited int
	must(t, db.SQL().QueryRowContext(f.ctx, `SELECT COUNT(*) FROM mcp_tokens
		WHERE id=? AND revoked_ms IS NOT NULL AND revoked_reason='restore'`, token.ID).Scan(&revoked))
	must(t, db.SQL().QueryRowContext(f.ctx, `SELECT COUNT(*) FROM audit_log WHERE action='update.rollback_restored'
		AND json_extract(detail,'$.mcp_tokens_revoked')=1 AND json_extract(detail,'$.mcp_disabled')=1
		AND json_extract(detail,'$.mcp_approval_modes_reset')=1`).Scan(&audited))
	if revoked != 1 || audited != 1 {
		t.Fatal("update rollback did not revoke and audit the archived MCP token")
	}
}
