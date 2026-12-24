package backup

import (
	"database/sql"
	"encoding/json"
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
	saved := map[string]store.SavedSetting{"scan_allow_cidrs": {Value: json.RawMessage(`["10.21.0.0/16"]`), Start: json.RawMessage("null")}}
	must(t, l.db.Tx(l.ctx, func(tx *sql.Tx) error {
		_, err := store.PutServerSettings(l.ctx, tx, store.ServerSettings{Saved: saved})
		return err
	}))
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
	// The platform holds the settings of the server. Restoring it marks them.
	// Restoring one tenant leaves them alone.
	settings, err := store.GetServerSettings(l.ctx, p.SQL())
	must(t, err)
	if !settings.Saved["scan_allow_cidrs"].Restored {
		t.Fatal("the restored platform uses the server settings of its backup")
	}
	defer func() {
		after, err := store.GetServerSettings(l.ctx, p.SQL())
		must(t, err)
		if after.Revision != settings.Revision {
			t.Error("the restore of a tenant changed the server settings")
		}
	}()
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

// Hold the platform stable. Use the ownership handoff of the staged anchor
// as a deterministic point after quarantine and before either link is live.
func TestRestoreTenantSiblingWrites(t *testing.T) {
	limitBackup(t)
	l := newSplit(t, "amber", "blue")
	l.run(t, nil)
	set, members := l.latest(t, "complete")
	if len(members) != 3 || members[0].Target != "amber" || members[1].Target != "blue" {
		t.Fatal("unexpected set members")
	}
	a, b := l.tenants["amber"], l.tenants["blue"]
	platform, err := l.aud.Head(l.ctx)
	must(t, err)
	source, err := a.aud.Head(l.ctx)
	must(t, err)
	want, err := audit.TenantHead(l.ctx, l.db.SQL(), "amber", set.ID)
	must(t, err)

	for _, mode := range []string{"wrongMember", "interrupted", "restored"} {
		t.Run(mode, func(t *testing.T) {
			dir := t.TempDir()
			dst := filepath.Join(dir, "restored.db")
			unpublished := func() {
				t.Helper()
				for _, path := range []string{dst, dst + ".audit-anchor"} {
					if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
						t.Fatal("destination published early")
					}
				}
			}
			before, err := b.aud.Head(l.ctx)
			must(t, err)
			stop := errors.New("stop before publication")
			writes := 0
			marker := store.NewID("job")
			checkMarker := func(db *store.DB, expected int) error {
				var n int
				if err := db.SQL().QueryRowContext(l.ctx, `SELECT count(*) FROM audit_log WHERE action='job.test' AND object_type='job' AND object_id=?`, marker).Scan(&n); err != nil {
					return err
				}
				if n != expected {
					return errors.New("unexpected sibling marker count")
				}
				return nil
			}
			opt := RestoreOptions{Database: dst, From: l.path(members[0]), KEKFile: a.keyPath, Clock: l.clk}
			if mode == "wrongMember" {
				// Authentic archive and matching key, but for the wrong tenant.
				opt.From, opt.KEKFile = l.path(members[1]), b.keyPath
			}
			opt.Own = func(f *os.File) error {
				if filepath.Base(f.Name()) != anchorName {
					return nil
				}
				unpublished()
				if err := b.aud.Append(l.ctx, audit.Event{Actor: "system", Action: "job.test", ObjectType: "job", ObjectID: marker}); err != nil {
					return err
				}
				reader, err := store.OpenReadOnly(l.ctx, b.dbPath)
				if err != nil {
					return err
				}
				if err := errors.Join(checkMarker(reader, 1), reader.Close()); err != nil {
					return err
				}
				writes++
				if mode == "interrupted" {
					return stop
				}
				return nil
			}
			m, err := RestoreTenant(l.ctx, opt, l.db, "amber")
			switch mode {
			case "wrongMember":
				if !errors.Is(err, store.ErrConflict) || writes != 0 {
					t.Fatal("wrong member not rejected during binding check")
				}
				unpublished()
			case "interrupted":
				if !errors.Is(err, stop) || writes != 1 {
					t.Fatal("did not stop after the sibling committed")
				}
				unpublished()
			case "restored":
				must(t, err)
				if writes != 1 || m.InstanceID != a.id || m.ChainHead != want {
					t.Fatal("wrong restore or missing sibling commit")
				}
				db, err := store.OpenExisting(l.ctx, dst)
				must(t, err)
				defer db.Close()
				id, _, err := store.GetInstance(l.ctx, db.SQL())
				must(t, err)
				if id != a.id {
					t.Fatal("wrong published tenant")
				}
				anchor, err := readAnchor(dst + ".audit-anchor")
				must(t, err)
				must(t, validateAnchor(l.ctx, db, anchor))
				must(t, audit.New(db, l.clk).CheckAnchor(l.ctx, want.Seq, want.Hash))
				must(t, checkMarker(db, 0))
				must(t, audit.CheckTenantHead(l.ctx, l.db.SQL(), "amber", db.SQL()))
				var alerts int
				must(t, db.SQL().QueryRow(`SELECT count(*) FROM alerts WHERE condition=? AND state='open'`, ConditionRestored).Scan(&alerts))
				if alerts != 1 {
					t.Fatal("restored tenant not quarantined")
				}
			}
			peer, err := store.OpenReadOnly(l.ctx, b.dbPath)
			must(t, err)
			defer peer.Close()
			writer := audit.New(peer, b.clk)
			must(t, writer.CheckAnchor(l.ctx, before.Seq, before.Hash))
			after, err := writer.Head(l.ctx)
			must(t, err)
			if after.Seq != before.Seq+int64(writes) {
				t.Fatal("sibling history changed unexpectedly")
			}
			must(t, audit.CheckTenantHead(l.ctx, l.db.SQL(), "blue", peer.SQL()))
			must(t, checkMarker(peer, writes))
			must(t, checkMarker(a.db, 0))
			must(t, checkMarker(l.db, 0))
			var alerts int
			must(t, peer.SQL().QueryRow(`SELECT count(*) FROM alerts WHERE condition=? AND state='open'`, ConditionRestored).Scan(&alerts))
			if alerts != 0 {
				t.Fatal("sibling placed in restore quarantine")
			}
			p, err := l.aud.Head(l.ctx)
			must(t, err)
			original, err := a.aud.Head(l.ctx)
			must(t, err)
			if p != platform || original != source {
				t.Fatal("restore changed the platform or source history")
			}
		})
	}
}
