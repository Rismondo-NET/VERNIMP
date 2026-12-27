package updater

import (
	"context"
	"fmt"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// Each condition of the rollback's own revocation row is pinned here by a row
// that differs from the genuine shape in exactly that condition.
func TestClassifyLiveRollbackRevocationRows(t *testing.T) {
	type row struct {
		seq                   int64 // offset from the archive head
		actor, action, detail string
		prev                  string // "head", a row label or a literal
		label                 string
		marker                bool
	}
	revoke := func(seq int64, prev, detail string) row {
		return row{seq: seq, actor: "system:update", action: "metrics.token_revoked", detail: detail, prev: prev, label: "r"}
	}
	marker := func(seq int64, prev string) row {
		return row{seq: seq, actor: "system:update", action: "update.rollback_restored", prev: prev, label: "m", marker: true}
	}
	backup := func(seq int64, action string) row {
		return row{seq: seq, actor: "cli", action: action, detail: "{}", prev: "m", label: "b"}
	}
	for _, tc := range []struct {
		name string
		rows []row
		want string
	}{
		{"genuine pair", []row{revoke(1, "head", "{}"), marker(2, "r")}, "backup"},
		{"revocation not linked to the head", []row{revoke(1, "0000", "{}"), marker(2, "r")}, "new"},
		{"revocation without marker", []row{revoke(1, "head", "{}")}, "new"},
		{"marker not linked to the revocation", []row{revoke(1, "head", "{}"), marker(2, "0000")}, "new"},
		{"revocation after a gap", []row{revoke(2, "head", "{}"), marker(3, "r")}, "new"},
		{"revocation with detail", []row{revoke(1, "head", `{"x":1}`), marker(2, "r")}, "new"},
		{"a scheduled backup after the return", []row{marker(1, "head"), backup(2, "backup.created")}, "backup"},
		{"its stopped cleanup", []row{marker(1, "head"), backup(2, "backup.retention_stopped")}, "backup"},
		{"its next cleanup", []row{marker(1, "head"), backup(2, "backup.retention_finished")}, "backup"},
		{"other work after the return", []row{marker(1, "head"), backup(2, "certificate.created")}, "new"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := t.Context()
			l := newLab(t)
			a := archiveHead{Instance: l.instance}
			q := l.db.SQL()
			must(t, q.QueryRowContext(ctx, `SELECT max(version) FROM schema_migrations`).Scan(&a.Schema))
			must(t, q.QueryRowContext(ctx, `SELECT seq,hash FROM audit_log ORDER BY seq DESC LIMIT 1`).Scan(&a.Seq, &a.Hash))
			hashes := map[string]string{"head": a.Hash}
			for i, r := range tc.rows {
				prev, ok := hashes[r.prev]
				if !ok {
					prev = r.prev
				}
				hash := fmt.Sprintf("%064x", i+1)
				hashes[r.label] = hash
				objectType, objectID, detail := "system", "metrics", r.detail
				if r.marker {
					objectType, objectID = "instance", l.instance
					detail = fmt.Sprintf(`{"fork_head_seq":%d,"fork_head_hash":%q}`, a.Seq, a.Hash)
				}
				must(t, insertAuditRow(ctx, l.db, a.Seq+r.seq, r.actor, r.action, objectType, objectID, detail, prev, hash))
			}
			must(t, l.db.Close())
			var f Facts
			classifyLive(ctx, l.dbPath, a, &f)
			if f.Class != tc.want {
				t.Fatalf("class=%q detail=%q, want %q", f.Class, f.Detail, tc.want)
			}
		})
	}
}

func insertAuditRow(ctx context.Context, db *store.DB, seq int64, actor, action, objectType, objectID, detail, prev, hash string) error {
	_, err := db.SQL().ExecContext(ctx, `INSERT INTO audit_log(seq,ts_ms,actor,action,object_type,object_id,outcome,detail,prev_hash,hash)
		VALUES(?,0,?,?,?,?,'ok',?,?,?)`, seq, actor, action, objectType, objectID, detail, prev, hash)
	return err
}
