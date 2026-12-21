package store_test

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/authn"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

func TestApplySplitSAMLGuestViewerBinding(t *testing.T) {
	t.Parallel()
	ctx, f := t.Context(), stagedViewer(t, nil)
	cases := map[string]func(*viewerFixture){
		"platform": func(g *viewerFixture) { g.b.PlatformInstanceID = store.NewID("inst") },
		"tenant":   func(g *viewerFixture) { g.b.TenantID = store.NewID("tenant") },
		"cell":     func(g *viewerFixture) { g.b.CellInstanceID = store.NewID("inst") },
		"user":     func(g *viewerFixture) { g.b.UserID = store.NewID("usr") },
		"source":   func(g *viewerFixture) { g.b.Source = "local" },
		"issuer":   func(g *viewerFixture) { g.b.IDPTenant = g.b.IDPSubject },
		"subject":  func(g *viewerFixture) { g.b.IDPSubject = g.b.IDPTenant },
		"ldap": func(g *viewerFixture) {
			g.b.IDPTenant, g.b.Source = store.LDAPIdentityTenant, store.LDAPIdentityTenant
		},
		"created":        func(g *viewerFixture) { g.p.Created = store.T(11) },
		"submillisecond": func(g *viewerFixture) { g.p.Created = g.p.Created.Add(time.Nanosecond) },
		"zero":           func(g *viewerFixture) { g.p.Created = store.T(0) },
		"clock":          func(g *viewerFixture) { g.p.Now = store.T(9) },
		"stale":          func(g *viewerFixture) { g.p.Now = store.T(10) },
		"generation":     func(g *viewerFixture) { g.p.Generation++ },
		"no-generation":  func(g *viewerFixture) { g.p.Generation = 0 },
		"before":         func(g *viewerFixture) { g.p.BeforeHash = viewerWrongHash },
		"platform-hash":  func(g *viewerFixture) { g.p.PlatformHash = viewerWrongHash },
		"platform-seq":   func(g *viewerFixture) { g.p.PlatformSeq++; g.p.ReceiptSeq++ },
		"empty-handoff":  func(g *viewerFixture) { g.p.PlatformSeq, g.p.ReceiptSeq = 0, 1 },
		"staged-seq":     func(g *viewerFixture) { g.p.StagedSeq++ },
		"no-prefix":      func(g *viewerFixture) { g.p.StagedSeq = 1 },
		"staged-hash":    func(g *viewerFixture) { g.p.StagedHash = viewerWrongHash },
		"receipt-gap":    func(g *viewerFixture) { g.p.ReceiptSeq++ },
		"receipt-reuse":  func(g *viewerFixture) { g.p.ReceiptHash = g.p.PlatformHash },
		"genesis":        func(g *viewerFixture) { g.p.ReceiptHash = audit.GenesisHash },
		"short":          func(g *viewerFixture) { g.p.ReceiptHash = "a" },
		"case":           func(g *viewerFixture) { g.p.ReceiptHash = strings.ToUpper(viewerWrongHash) },
		"nil-check":      func(g *viewerFixture) { g.p.CheckSnapshot = nil },
		"check-error": func(g *viewerFixture) {
			g.p.CheckSnapshot = func(context.Context, *sql.Tx, int64, string) error { return errors.New("fixture refusal") }
		},
	}
	for _, role := range []string{"", "admin", "operator", store.RequestOnlyRole, store.TeamOnlyRole, "Viewer"} {
		cases["role-"+role] = func(g *viewerFixture) { g.b.UserRole = role }
	}
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	invalid := func(tx *sql.Tx, op func(context.Context, *sql.Tx, string) error) {
		t.Helper()
		before := viewerChanges(t, tx)
		if op(nil, tx, authn.SourceDirectory) != store.ErrConflict || op(cancelled, tx, authn.SourceDirectory) != store.ErrConflict ||
			op(ctx, nil, authn.SourceDirectory) != store.ErrConflict || op(ctx, tx, "other") != store.ErrConflict || viewerChanges(t, tx) != before {
			t.Fatal("accepted invalid call")
		}
	}
	viewerOK(t, f.cell.Tx(ctx, func(tx *sql.Tx) error {
		invalid(tx, func(c context.Context, tx *sql.Tx, source string) error {
			return store.ApplySplitSAMLGuestViewer(c, tx, f.b, source, f.p)
		})
		for name, change := range cases {
			t.Run("write-"+name, func(t *testing.T) {
				g := f
				change(&g)
				g.apply(t, tx, store.ErrConflict)
			})
		}
		return nil
	}))
	h := f.commit(t, 20, f.event(true))
	fresh := store.GuestViewerReader(t, f.cell)
	f.check(t, fresh, h, nil)
	invalid(fresh, func(c context.Context, tx *sql.Tx, source string) error {
		return store.CheckSplitSAMLGuestViewer(c, tx, f.b, source, f.p, h.Seq, h.Hash)
	})
	cases["receipt-mismatch"] = func(g *viewerFixture) { g.p.ReceiptHash = viewerWrongHash }
	for name, change := range cases {
		t.Run("read-"+name, func(t *testing.T) {
			g := f
			change(&g)
			g.check(t, fresh, h, store.ErrConflict)
		})
	}
	for _, wrong := range []audit.Head{{Seq: h.Seq + 1, Hash: h.Hash}, {Seq: h.Seq, Hash: viewerWrongHash}, {Seq: h.Seq, Hash: f.p.StagedHash}} {
		f.check(t, fresh, wrong, store.ErrConflict)
	}
	viewerOK(t, fresh.Rollback())
	if store.CheckSplitSAMLGuestViewer(ctx, fresh, f.b, authn.SourceDirectory, f.p, h.Seq, h.Hash) != store.ErrConflict {
		t.Fatal("ended reader accepted")
	}
}

func TestApplySplitSAMLGuestViewerDrift(t *testing.T) {
	t.Parallel()
	for _, active := range []bool{false, true} {
		f := stagedViewer(t, nil)
		var h audit.Head
		prefix := "write-"
		if active {
			h = f.commit(t, 20, f.event(true))
			prefix = "read-"
		}
		copyCell := store.GuestViewerCopies(t, f.cell)
		const guest = ` WHERE created_ms=10`
		const user = `(SELECT id FROM users` + guest + `)`
		for name, change := range map[string]string{
			"disabled":        `UPDATE users SET disabled=1-disabled` + guest,
			"requester":       `UPDATE users SET request_only=1-request_only` + guest,
			"retired":         `UPDATE users SET retired=1` + guest,
			"raw":             `UPDATE users SET role='admin'` + guest,
			"team":            `UPDATE users SET team_only=1` + guest,
			"absent":          `DELETE FROM users` + guest,
			"identity":        `UPDATE users SET idp_subject=idp_tenant` + guest,
			"name":            `UPDATE users SET username=upper(username)` + guest,
			"second":          `UPDATE users SET username=cast((SELECT username FROM users` + guest + `) AS BLOB) WHERE username='fixture:second'`,
			"created":         `UPDATE users SET created_ms=9` + guest,
			"verified":        `UPDATE users SET directory_verified_ms=10` + guest,
			"credential":      `UPDATE users SET password_hash='inert'` + guest,
			"display":         `UPDATE users SET display_name='fixture'` + guest,
			"cache":           `INSERT INTO verified_team_groups SELECT id,'entra',idp_subject FROM users` + guest,
			"membership":      `INSERT INTO team_member_sources VALUES('read','local',` + user + `,'read')`,
			"platform":        `INSERT INTO tenant_members(user_id,target,role,created_ms) VALUES(` + user + `,'platform','admin',1)`,
			"session":         `INSERT INTO sessions(id_hash,user_id,csrf_hash,created_ms,expires_ms,last_seen_ms) VALUES(hex(randomblob(32)),` + user + `,hex(randomblob(32)),1,2,1)`,
			"active-token":    `UPDATE mcp_tokens SET user_id=` + user + ` WHERE id='own'`,
			"old-token":       `UPDATE mcp_tokens SET user_id=` + user + ` WHERE id='manual'`,
			"creator":         `UPDATE mcp_tokens SET created_by=` + user + ` WHERE id='manual'`,
			"approval":        `INSERT INTO approvals(id,kind,state,created_by,created_ms,expires_ms,objects) VALUES('a','standing','revoked','other',1,9,json_object('confirmedBy',` + user + `))`,
			"wrong-cell":      `UPDATE instance SET instance_id='other'`,
			"unknown-fk":      `CREATE TABLE other(actor TEXT REFERENCES users(id))`,
			"missing-trigger": `DROP TRIGGER sessions_clear_renewal_on_user_change`,
			"extra-trigger":   `CREATE TRIGGER extra AFTER UPDATE OF disabled ON users BEGIN SELECT 1; END`,
			"audit-trigger":   `CREATE TRIGGER extra AFTER INSERT ON audit_log BEGIN SELECT 1; END`,
			"audit-layout":    `ALTER TABLE audit_log ADD COLUMN extra TEXT`,
			"allocation":      `INSERT INTO sqlite_sequence(name,seq) VALUES('audit_log',99)`,
			"index":           `DROP INDEX users_identity`,
		} {
			t.Run(prefix+name, func(t *testing.T) {
				cell := copyCell(t)
				_, err := cell.SQL().ExecContext(t.Context(), `PRAGMA ignore_check_constraints=ON; `+change+`; PRAGMA ignore_check_constraints=OFF`)
				viewerOK(t, err)
				if active {
					f.check(t, store.GuestViewerReader(t, cell), h, store.ErrConflict)
					return
				}
				viewerOK(t, cell.Tx(t.Context(), func(tx *sql.Tx) error {
					f.apply(t, tx, store.ErrConflict)
					return nil
				}))
			})
		}
	}
}

func TestCheckSplitSAMLGuestViewerModes(t *testing.T) {
	t.Parallel()
	f := stagedViewer(t, nil)
	h := f.commit(t, 20, f.event(true))
	for name, setup := range map[string]string{
		"writable":  `PRAGMA query_only=OFF`,
		"unchecked": `PRAGMA ignore_check_constraints=ON`,
		"dirty":     `PRAGMA read_uncommitted=ON`,
		"deferred":  `PRAGMA defer_foreign_keys=ON`,
		"temp":      `PRAGMA query_only=OFF; CREATE TEMP TABLE audit_log(seq); PRAGMA query_only=ON`,
	} {
		t.Run(name, func(t *testing.T) {
			tx := store.GuestViewerReader(t, f.cell)
			f.check(t, tx, h, nil)
			_, err := tx.ExecContext(t.Context(), setup)
			viewerOK(t, err)
			f.check(t, tx, h, store.ErrConflict)
		})
	}
}

func TestApplySplitSAMLGuestViewerModes(t *testing.T) {
	t.Parallel()
	f := stagedViewer(t, nil)
	copyCell := store.GuestViewerCopies(t, f.cell)
	for name, change := range map[string]string{
		"temp": `CREATE TEMP TABLE audit_log(seq)`, "shadow": `CREATE TABLE pragma_table_xinfo(v)`,
		"unchecked": `PRAGMA ignore_check_constraints=ON`, "dirty": `PRAGMA read_uncommitted=ON`,
		"deferred": `PRAGMA defer_foreign_keys=ON`, "query-only": `PRAGMA query_only=ON`, "foreign-keys": `PRAGMA foreign_keys=OFF`,
	} {
		t.Run(name, func(t *testing.T) {
			ctx, cell := t.Context(), copyCell(t)
			if name == "foreign-keys" {
				_, err := cell.SQL().ExecContext(ctx, change)
				viewerOK(t, err)
			}
			viewerOK(t, cell.Tx(ctx, func(tx *sql.Tx) error {
				_, err := tx.ExecContext(ctx, change)
				viewerOK(t, err)
				f.apply(t, tx, store.ErrConflict)
				return nil
			}))
		})
	}
}
