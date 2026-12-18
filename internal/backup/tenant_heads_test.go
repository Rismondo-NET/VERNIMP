package backup

import (
	"database/sql"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

func TestBackupTenantHeads(t *testing.T) {
	limitBackup(t)
	l := newSplit(t, "amber", "blue")
	l.opt.Keep = 3
	l.run(t, nil)
	first, old := l.latest(t, "complete")
	l.clk.Advance(time.Hour)
	l.run(t, nil)
	second, current := l.latest(t, "complete")
	if first.ID == second.ID {
		t.Fatal("no second set")
	}
	platform := filepath.Join(t.TempDir(), "platform.db")
	_, err := Restore(l.ctx, RestoreOptions{Database: platform, From: l.path(current[2]), Clock: l.clk, KEKFile: l.keyPath})
	must(t, err)
	p, err := store.OpenExisting(l.ctx, platform)
	must(t, err)
	defer p.Close()
	for i, id := range []string{"amber", "blue"} {
		prev, err := audit.TenantHead(l.ctx, p.SQL(), id, first.ID)
		must(t, err)
		next, err := audit.TenantHead(l.ctx, p.SQL(), id, second.ID)
		must(t, err)
		if prev.Seq >= next.Seq || prev.Hash == next.Hash {
			t.Fatal("checkpoint did not advance")
		}
		opt := RestoreOptions{Database: filepath.Join(t.TempDir(), "tenant.db"), From: l.path(old[i]), Clock: l.clk, KEKFile: l.tenants[id].keyPath}
		if _, err := RestoreTenant(l.ctx, opt, p, id); !errors.Is(err, audit.ErrChainBroken) {
			t.Fatalf("old member: %v", err)
		}
		var alerts int
		must(t, p.SQL().QueryRow(`SELECT count(*) FROM alerts WHERE condition='tenant_unavailable' AND state='open' AND object_type='tenant' AND object_id=?`, id).Scan(&alerts))
		if alerts != 1 {
			t.Fatal("missing restore mismatch alert")
		}
		for _, suffix := range []string{"", ".audit-anchor"} {
			if _, err := os.Stat(opt.Database + suffix); !errors.Is(err, os.ErrNotExist) {
				t.Fatal("published rejected member")
			}
		}
		opt.From = l.path(current[i])
		m, err := RestoreTenant(l.ctx, opt, p, id)
		must(t, err)
		if m.ChainHead != next {
			t.Fatal("checkpoint not the authenticated snapshot head")
		}
		must(t, audit.CheckTenantHead(l.ctx, p.SQL(), id, l.tenants[id].db.SQL()))
	}
	// An inconsistent platform receipt must not pass retained-set readback.
	must(t, l.db.Tx(l.ctx, func(tx *sql.Tx) error {
		h, err := audit.TenantHead(l.ctx, tx, "amber", first.ID)
		if err != nil {
			return err
		}
		return l.aud.RecordTenantHead(l.ctx, tx, "amber", second.ID, h)
	}))
	if !errors.Is(l.reader(second.ID).verifySet(l.ctx, current), errArchive) {
		t.Fatal("incorrect checkpoint accepted")
	}
}

func TestBackupTenantHeadResume(t *testing.T) {
	limitBackup(t)
	l := newSplit(t, "amber", "blue")
	q := l.db.SQL()
	_, err := q.Exec(`CREATE TRIGGER block_checkpoint BEFORE INSERT ON audit_log WHEN NEW.action='backup.tenant_head' AND NEW.object_id='amber' BEGIN SELECT RAISE(ABORT,'fixture'); END`)
	must(t, err)
	if _, err := Create(l.ctx, l.opt); err == nil {
		t.Fatal("checkpoint failure ignored")
	}
	pending, rows := l.latest(t, "pending")
	if rows[0].State != "pending" || rows[1].State != "success" || rows[2].State != "pending" {
		t.Fatal("member receipt or platform snapshot advanced early")
	}
	if _, err := audit.TenantHead(l.ctx, q, "amber", pending.ID); !errors.Is(err, store.ErrNotFound) {
		t.Fatal("failed checkpoint persisted")
	}
	_, err = q.Exec(`DROP TRIGGER block_checkpoint`)
	must(t, err)
	l.run(t, nil)
	set, members := l.latest(t, "complete")
	if set.ID != pending.ID {
		t.Fatal("did not resume original set")
	}
	must(t, l.reader(set.ID).verifySet(l.ctx, members))
	var count int
	must(t, q.QueryRow(`SELECT count(*) FROM audit_log WHERE action='backup.tenant_head' AND json_extract(detail,'$.setId')=?`, set.ID).Scan(&count))
	if count != 2 {
		t.Fatal("missing or duplicated receipt")
	}
	must(t, l.tenants["amber"].db.SQL().QueryRow(`SELECT count(*) FROM audit_log WHERE action='backup.created'`).Scan(&count))
	if count != 1 {
		t.Fatal("repeated tenant publication")
	}
}
