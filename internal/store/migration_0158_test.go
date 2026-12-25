package store

import (
	"testing"
	"time"
)

// The upgrade marks every token of an older release. A row that names no
// permissions afterwards may use nothing.
func TestMCPTokenScopesMigration(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	db := openReferenceAt(t, ctx, 157)
	t.Cleanup(func() { _ = db.Close() })
	const token = `INSERT INTO mcp_tokens(id,token_hash,name,user_id,created_by,created_ms,global_role) VALUES(?,?,?,'person','person',1,'admin')`
	migrationFixtures(t, db, `INSERT INTO users(id,username,password_hash,role,created_ms) VALUES('person','person','','admin',1)`)
	older, bare, fresh := [32]byte{1}, [32]byte{2}, [32]byte{3}
	migrationFixtures(t, db, token, "older", older[:], "older")
	if err := db.migrate(ctx); err != nil {
		t.Fatal(err)
	}
	q, now := db.SQL(), time.UnixMilli(5)
	migrationFixtures(t, db, token, "bare", bare[:], "bare")
	if err := CreateMCPToken(ctx, q, MCPToken{ID: "fresh", Name: "fresh", UserID: "person", CreatedBy: "person", Created: now, Scopes: []string{"work:read", "gone:read"}}, fresh); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		digest [32]byte
		allows map[[2]string]bool
	}{
		{older, map[[2]string]bool{{"list_certificates", "certificates:read"}: true, {"add_host", "systems:add_computer"}: true, {"add_host", ""}: true,
			{"tool_of_a_later_release", "work:read"}: false, {"tool_of_a_later_release", MCPBeforeScopes + "x"}: false}},
		{bare, map[[2]string]bool{{"list_certificates", "certificates:read"}: false, {"list_certificates", ""}: false}},
		{fresh, map[[2]string]bool{{"list_jobs", "work:read"}: true, {"list_certificates", "certificates:read"}: false, {"list_jobs", ""}: false}},
	} {
		p, err := ActiveMCPToken(ctx, q, tc.digest, now)
		if err != nil {
			t.Fatal(err)
		}
		for call, want := range tc.allows {
			if got := p.MayUse(call[0], call[1]); got != want {
				t.Errorf("%s with %v: %v = %t, want %t", p.TokenID, p.Scopes, call, got, want)
			}
		}
	}
	migrationFixtures(t, db, `UPDATE mcp_tokens SET scopes='broken' WHERE id='fresh'`)
	if _, err := ActiveMCPToken(ctx, q, fresh, now); err == nil {
		t.Error("a list that cannot be read lets the token in")
	}
}
