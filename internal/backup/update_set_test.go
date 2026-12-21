package backup

import (
	"context"
	"database/sql"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/instancelock"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

func updateLab(t *testing.T) (splitLab, UpdateSetOptions) {
	t.Helper()
	l := newSplit(t, "amber", "blue")
	_, err := l.db.SQL().Exec(`UPDATE tenants SET is_default=1 WHERE id='amber'`)
	must(t, err)
	must(t, store.ChangeTenantState(l.ctx, l.db.SQL(), "blue", "active", "suspended", l.clk.Now()))
	must(t, os.Mkdir(l.out, 0700))
	opt := UpdateSetOptions{Platform: l.db, Installation: l.vault, InstanceID: l.id, RequestID: store.NewID("update"),
		ServerVersion: "0.1.37", Out: l.out, Clock: l.clk, Cells: map[string]UpdateCell{}}
	for id, c := range l.tenants {
		opt.Cells[id] = UpdateCell{DB: c.db, InstanceID: c.id, Generation: 1}
	}
	return l, opt
}

func refuseUpdate(t *testing.T, ctx context.Context, opt UpdateSetOptions) error {
	t.Helper()
	got, err := CreateUpdateSet(ctx, opt)
	if err == nil || !reflect.DeepEqual(got, UpdateSet{}) {
		t.Fatal("returned success or partial evidence for an unusable update set")
	}
	if strings.Contains(err.Error(), opt.Out) || strings.Contains(err.Error(), opt.RequestID) {
		t.Fatal("update details exposed")
	}
	return err
}

func TestUpdateSetOfflineMembers(t *testing.T) {
	limitBackup(t)
	l, opt := updateLab(t)
	l.addTenant(t, "retired")
	must(t, store.ChangeTenantState(l.ctx, l.db.SQL(), "retired", "active", "suspended", l.clk.Now()))
	must(t, store.ChangeTenantState(l.ctx, l.db.SQL(), "retired", "suspended", "deleting", l.clk.Now()))
	l.clk.Advance(31 * 24 * time.Hour)
	must(t, l.db.Tx(l.ctx, func(tx *sql.Tx) error {
		return store.TombstoneTenant(l.ctx, tx, "retired", l.clk.Now())
	}))
	row, err := store.GetTenant(l.ctx, l.db.SQL(), "amber")
	must(t, err)
	must(t, l.db.Tx(l.ctx, func(tx *sql.Tx) error {
		return store.PublishTenantGeneration(l.ctx, tx, row.ID, 1, 2, row.SchemaVersion)
	}))
	c := opt.Cells[row.ID]
	c.Generation = 2
	opt.Cells[row.ID] = c
	// Only the already open installation vault and wrapped tenant keys exist.
	for _, f := range []fixture{l.fixture, l.tenants["amber"], l.tenants["blue"]} {
		must(t, os.Rename(f.keyPath, f.keyPath+".away"))
	}
	got, err := CreateUpdateSet(l.ctx, opt)
	must(t, err)
	set, rows := l.latest(t, "complete")
	if got.ID != set.ID || len(got.Members) != 3 || len(rows) != 3 {
		t.Fatal("wrong set inventory")
	}
	raw, err := os.ReadFile(filepath.Join(l.out, got.ID+".vset"))
	must(t, err)
	if got.ManifestSHA256 != digest(raw) {
		t.Fatal("manifest hash mismatch")
	}
	seen := map[string]bool{}
	for _, member := range got.Members {
		id := member.Target
		f := l.fixture
		generation := 0
		role := store.DatabaseRole{Role: platformTarget}
		if id != platformTarget {
			f = l.tenants[id]
			generation = opt.Cells[id].Generation
			role = store.DatabaseRole{Role: "tenant", TenantID: id, PlatformInstanceID: l.id}
		}
		if seen[id] || f.db == nil || id == "retired" || f.id != member.InstanceID || member.Generation != generation || !member.Record.Authenticated {
			t.Fatal("bad member binding")
		}
		seen[id] = true
		archive := filepath.Join(l.out, member.Directory, member.Record.Name)
		sha, err := fileDigest(l.ctx, archive)
		must(t, err)
		if sha != member.SHA256 {
			t.Fatal("wrong archive digest")
		}
		path := filepath.Join(t.TempDir(), "snapshot.db")
		m, _, err := verify(l.ctx, l.clk, archive, path, f.vault, false)
		must(t, err)
		if m.InstanceID != f.id || m.ServerVersion != opt.ServerVersion || m.ChainHead != member.Record.ChainHead {
			t.Fatal("member proof does not match authenticated archive")
		}
		db, err := store.OpenSnapshot(l.ctx, path)
		must(t, err)
		actual, err := store.GetDatabaseRole(l.ctx, db.SQL())
		must(t, err)
		if actual != role {
			t.Fatal("wrong archived role")
		}
		if id == platformTarget {
			for _, item := range got.Members {
				if item.Target != platformTarget {
					head, err := audit.TenantHead(l.ctx, db.SQL(), item.Target, set.ID)
					must(t, err)
					if head != item.Record.ChainHead {
						t.Fatal("platform was taken before tenant checkpoints")
					}
				}
			}
			suspended, err := store.GetTenant(l.ctx, db.SQL(), "blue")
			must(t, err)
			if suspended.State != "suspended" {
				t.Fatal("suspension lost")
			}
		}
		must(t, db.Close())
		last, err := LastVerifiedAt(l.ctx, f.db.SQL())
		must(t, err)
		if !last.IsZero() {
			t.Fatal("rollback archive counted as an ordinary backup")
		}
	}
	// Simulate losing the reply after commit but before the helper receipt.
	again, err := CreateUpdateSet(l.ctx, opt)
	must(t, err)
	if !reflect.DeepEqual(got, again) {
		t.Fatal("repeated request did not return identical evidence")
	}
}

func TestUpdateSetRetentionIsolation(t *testing.T) {
	limitBackup(t)
	l, opt := updateLab(t)
	must(t, store.SetTenantRetention(l.ctx, l.db.SQL(), "amber", 1))
	l.run(t, nil)
	first, ordinary := l.latest(t, "complete")
	l.clk.Advance(48 * time.Hour)
	_, err := CreateUpdateSet(l.ctx, opt)
	must(t, err)
	update, protected := l.latest(t, "complete")
	must(t, l.reader(first.ID).verifySet(l.ctx, ordinary))
	if _, err := store.LastBackupIntent(l.ctx, l.db.SQL(), first.ID, "prune", "amber"); !errors.Is(err, store.ErrNotFound) {
		t.Fatal("update started a retention pass")
	}
	// Even with a shared output folder the update is not a survivor.
	must(t, l.reader(first.ID).prune(l.ctx))
	must(t, l.reader(first.ID).verifySet(l.ctx, ordinary))
	l.clk.Advance(48 * time.Hour)
	l.run(t, nil)
	must(t, l.reader(update.ID).verifySet(l.ctx, protected))
	if _, err := os.Stat(l.path(ordinary[0])); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("ordinary retention no longer runs")
	}
}

func TestUpdateSetRejectsBadBindingsBeforePublication(t *testing.T) {
	limitBackup(t)
	l, opt := updateLab(t)
	for name, change := range map[string]func(*UpdateSetOptions){
		"missing suspended": func(o *UpdateSetOptions) { delete(o.Cells, "blue") },
		"extra":             func(o *UpdateSetOptions) { o.Cells["extra"] = o.Cells["amber"] },
		"wrong role": func(o *UpdateSetOptions) {
			o.Platform, o.Installation = l.tenants["amber"].db, l.tenants["amber"].vault
		},
		"wrong key":        func(o *UpdateSetOptions) { o.Installation = l.tenants["amber"].vault },
		"foreign platform": func(o *UpdateSetOptions) { o.InstanceID = store.NewID("inst") },
		"wrong generation": func(o *UpdateSetOptions) {
			c := o.Cells["blue"]
			c.Generation++
			o.Cells["blue"] = c
		},
		"swapped": func(o *UpdateSetOptions) { o.Cells["amber"], o.Cells["blue"] = o.Cells["blue"], o.Cells["amber"] },
		"wrong cell instance": func(o *UpdateSetOptions) {
			c := o.Cells["blue"]
			c.InstanceID = store.NewID("inst")
			o.Cells["blue"] = c
		},
	} {
		t.Run(name, func(t *testing.T) {
			bad := opt
			bad.Cells = map[string]UpdateCell{"amber": opt.Cells["amber"], "blue": opt.Cells["blue"]}
			change(&bad)
			refuseUpdate(t, l.ctx, bad)
		})
	}
	lock, err := instancelock.AcquireOffline(l.dbPath+".backup-set.lock", nil)
	must(t, err)
	refuseUpdate(t, l.ctx, opt)
	must(t, lock.Release())
	sets, err := store.ListBackupSets(l.ctx, l.db.SQL())
	must(t, err)
	files, err := os.ReadDir(l.out)
	must(t, err)
	if len(sets) != 0 || len(files) != 0 {
		t.Fatal("invalid binding left a roster or archive")
	}
}

func TestUpdateSetPendingIsolation(t *testing.T) {
	limitBackup(t)
	l, opt := updateLab(t)
	l.interrupt(t, "Backup roster recorded.")
	ordinary, _ := l.latest(t, "pending")
	refuseUpdate(t, l.ctx, opt)
	if after, _ := l.latest(t, "pending"); after.ID != ordinary.ID {
		t.Fatal("foreign pending set changed")
	}
	l.run(t, nil)
	l.clk.Advance(time.Hour)
	ctx, cancel := context.WithCancel(l.ctx)
	defer cancel()
	opt.Progress = func(step string) {
		if strings.HasPrefix(step, "Verified archive published:") {
			cancel()
		}
	}
	refuseUpdate(t, ctx, opt)
	pending, members := l.latest(t, "pending")
	if members[0].State != "pending" || archiveCount(t, memberDir(l.out, "amber")) != 2 {
		t.Fatal("missed unknown publication")
	}
	opt.Progress = nil
	l.run(t, store.ErrConflict)
	other := opt
	other.RequestID = store.NewID("update")
	refuseUpdate(t, l.ctx, other)
	other = opt
	other.ServerVersion = "0.1.38"
	refuseUpdate(t, l.ctx, other)
	other = opt
	other.Out = t.TempDir()
	refuseUpdate(t, l.ctx, other)
	got, err := CreateUpdateSet(l.ctx, opt)
	must(t, err)
	if got.ID != pending.ID || archiveCount(t, memberDir(l.out, "amber")) != 2 {
		t.Fatal("published member repeated or set changed")
	}
	var n int
	must(t, l.tenants["amber"].db.SQL().QueryRow(`SELECT count(*) FROM audit_log WHERE action=?`, updateArchiveAction).Scan(&n))
	if n != 1 {
		t.Fatal("recovery did not record exactly one update success")
	}
}

func TestUpdateSetRegistryDrift(t *testing.T) {
	limitBackup(t)
	l, opt := updateLab(t)
	opt.Progress = func(step string) {
		if step == "Backup set manifest verified." {
			must(t, store.ChangeTenantState(l.ctx, l.db.SQL(), "blue", "suspended", "active", l.clk.Now()))
		}
	}
	refuseUpdate(t, l.ctx, opt)
	before, _ := l.latest(t, "pending")
	opt.Progress = nil
	refuseUpdate(t, l.ctx, opt)
	if after, _ := l.latest(t, "pending"); after.ID != before.ID {
		t.Fatal("changed registry replaced the pending update")
	}
}

func TestUpdateSetRequiresWrappedKeys(t *testing.T) {
	limitBackup(t)
	l, opt := updateLab(t)
	_, err := l.db.SQL().Exec(`UPDATE tenant_keys SET ciphertext=zeroblob(length(ciphertext)) WHERE tenant_id='blue'`)
	must(t, err)
	refuseUpdate(t, l.ctx, opt)
	_, members := l.latest(t, "incomplete")
	if members[1].Target != "blue" || members[1].State != "failed" {
		t.Fatal("unreadable suspended key was not recorded as failed")
	}
}

func TestUpdateSetIncompleteAndDamaged(t *testing.T) {
	limitBackup(t)
	l, opt := updateLab(t)
	must(t, store.SetTenantRetention(l.ctx, l.db.SQL(), "amber", 1))
	l.run(t, nil)
	prior, ordinary := l.latest(t, "complete")
	l.clk.Advance(48 * time.Hour)
	anchor := l.tenants["blue"].dbPath + ".audit-anchor"
	must(t, os.Rename(anchor, anchor+".held"))
	if err := refuseUpdate(t, l.ctx, opt); !errors.Is(err, errIncomplete) {
		t.Fatal("missing suspended member did not fail the set")
	}
	incomplete, _ := l.latest(t, "incomplete")
	must(t, l.reader(prior.ID).verifySet(l.ctx, ordinary))
	must(t, os.Rename(anchor+".held", anchor))
	refuseUpdate(t, l.ctx, opt)
	if after, _ := l.latest(t, "incomplete"); after.ID != incomplete.ID {
		t.Fatal("silently replaced incomplete set")
	}
	opt.RequestID = store.NewID("update")
	l.clk.Advance(time.Hour)
	got, err := CreateUpdateSet(l.ctx, opt)
	must(t, err)
	set, members := l.latest(t, "complete")
	for _, path := range []string{filepath.Join(l.out, got.ID+".vset"), l.path(members[0])} {
		must(t, os.Rename(path, path+".held"))
		refuseUpdate(t, l.ctx, opt)
		must(t, os.WriteFile(path, []byte("damaged"), 0600))
		refuseUpdate(t, l.ctx, opt)
		must(t, os.Rename(path, path+".bad"))
		must(t, os.Rename(path+".held", path))
	}
	must(t, l.reader(set.ID).verifySet(l.ctx, members))
	sets, err := store.ListBackupSets(l.ctx, l.db.SQL())
	must(t, err)
	if len(sets) != 3 {
		t.Fatal("created a replacement instead of reconciling")
	}
}
