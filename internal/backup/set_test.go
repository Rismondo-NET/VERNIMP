package backup

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/erasure"
	"github.com/Rismondo-NET/VERNIMP/internal/keystore"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

type splitLab struct {
	fixture
	opt     CreateOptions
	tenants map[string]fixture
}

func newSplit(t *testing.T, ids ...string) splitLab {
	t.Helper()
	f := newFixture(t, "")
	l := splitLab{fixture: f, opt: CreateOptions{Database: f.dbPath, KEKFile: f.keyPath, Out: f.out, ServerVersion: "test", Clock: f.clk, Keep: 1, cells: map[string]setCell{}}, tenants: map[string]fixture{}}
	combined := store.DatabaseRole{Role: "combined"}
	preparing := store.DatabaseRole{Role: "platform", Preparing: true}
	must(t, store.SetDatabaseRole(f.ctx, f.db.SQL(), combined, preparing))
	must(t, store.SetDatabaseRole(f.ctx, f.db.SQL(), preparing, store.DatabaseRole{Role: "platform"}))
	for _, id := range ids {
		c := newFixture(t, "")
		must(t, store.SetDatabaseRole(f.ctx, c.db.SQL(), combined, store.DatabaseRole{Role: "tenant", TenantID: id, PlatformInstanceID: f.id}))
		schema, err := store.SchemaVersion(f.ctx, c.db.SQL())
		must(t, err)
		must(t, store.CreateTenant(f.ctx, f.db.SQL(), store.Tenant{ID: id, Name: id, Created: f.clk.Now(), SchemaVersion: schema}))
		// Independently generated tenant keys are also available as fixture files
		// so the original single-file Restore can be exercised without exporting a ring.
		key := vault.NewSecret(c.key)
		envelope, err := f.vault.Seal(hex.EncodeToString([]byte(id))+":1", "tenant-kek/v1", key)
		key.Zero()
		must(t, err)
		must(t, store.CreateTenantKey(f.ctx, f.db.SQL(), id, 1, envelope, f.clk.Now()))
		l.tenants[id] = c
		l.opt.cells[id] = setCell{db: c.db, aud: c.aud, generation: 1}
	}
	return l
}

func (l splitLab) run(t *testing.T, want error) {
	t.Helper()
	_, err := Create(l.ctx, l.opt)
	if !errors.Is(err, want) {
		t.Fatalf("set error %v, want %v", err, want)
	}
	if err != nil && (strings.Contains(err.Error(), l.out) || strings.Contains(err.Error(), l.dbPath)) {
		t.Fatal("path exposed")
	}
}

func (l splitLab) latest(t *testing.T, state string) (store.BackupSet, []store.BackupSetMember) {
	t.Helper()
	sets, err := store.ListBackupSets(l.ctx, l.db.SQL())
	must(t, err)
	if len(sets) == 0 || sets[0].State != state {
		t.Fatalf("expected %s, got %v", state, sets)
	}
	rows, err := store.ListBackupSetMembers(l.ctx, l.db.SQL(), sets[0].ID)
	must(t, err)
	if state != "pending" {
		manifest, err := makeManifest(sets[0].ID, l.id, rows)
		must(t, err)
		must(t, manifest.check(l.out, l.vault))
		if manifest.Complete != (state == "complete") {
			t.Fatal("manifest disagrees with results")
		}
	}
	return sets[0], rows
}

func (l splitLab) path(m store.BackupSetMember) string {
	return filepath.Join(memberDir(l.out, m.Target), m.Archive)
}

func TestBackupSetStandalone(t *testing.T) {
	limitBackup(t)
	l := newSplit(t, "amber", "blue")
	opt := l.opt
	opt.cells = nil
	if _, err := Create(l.ctx, opt); err == nil {
		t.Fatal("platform treated as combined")
	}
	mapping := store.TenantRoleMapping{Target: "amber", Role: "viewer", DisplayName: "Example", DirectoryClaim: store.DirectoryClaim{Source: "ldap", Kind: "group", Value: "example"}, Created: l.clk.Now()}
	must(t, store.CreateTenantRoleMapping(l.ctx, l.db.SQL(), mapping))
	a := l.tenants["amber"]
	k, _ := fixtureKey(t, a)
	destroy(t, a, &keystore.Keystore{Vault: a.vault, Clock: a.clk}, k)
	ledger, err := os.ReadFile(a.dbPath + erasure.Suffix)
	must(t, err)
	l.run(t, nil)
	set, members := l.latest(t, "complete")
	if len(members) != 3 {
		t.Fatal("missing file")
	}
	manifest, err := makeManifest(set.ID, l.id, members)
	must(t, err)
	if manifest.check(l.out, a.vault) == nil {
		t.Fatal("tenant authenticated set")
	}
	for _, m := range members {
		f := l.fixture
		wrong := a.keyPath
		if m.Target != "platform" {
			f = l.tenants[m.Target]
			wrong = l.keyPath
		}
		_, err := memberFile(l.ctx, l.out, m)
		must(t, err)
		dst := filepath.Join(t.TempDir(), "recovered.db")
		opt := RestoreOptions{Database: dst, KEKFile: wrong, From: l.path(m), Clock: l.clk}
		if _, err := Restore(l.ctx, opt); err == nil {
			t.Fatal("wrong key accepted")
		}
		opt.KEKFile = f.keyPath
		got, err := Restore(l.ctx, opt)
		must(t, err)
		if got.FormatVersion != 3 || got.InstanceID != f.id {
			t.Fatal("wrong member identity")
		}
		db, err := store.OpenExisting(l.ctx, dst)
		must(t, err)
		defer db.Close()
		if m.Target == "platform" {
			tenants, err := store.ListTenants(l.ctx, db.SQL())
			must(t, err)
			mappings, err := store.ListTenantRoleMappings(l.ctx, db.SQL(), "amber")
			must(t, err)
			if len(tenants) != 2 || len(mappings) != 1 || mappings[0] != mapping {
				t.Fatal("registry or mapping lost")
			}
			for target, c := range l.tenants {
				ring, err := (&keystore.Keystore{Vault: l.vault, Clock: l.clk}).LoadTenantVault(l.ctx, db, target)
				must(t, err)
				ok, err := (&keystore.Keystore{Vault: ring}).ProveKEK(l.ctx, c.db.SQL())
				ring.Zero()
				must(t, err)
				if !ok {
					t.Fatal("wrapped key lost")
				}
			}
		} else {
			role, err := store.GetDatabaseRole(l.ctx, db.SQL())
			must(t, err)
			if role.TenantID != m.Target || role.PlatformInstanceID != l.id {
				t.Fatal("wrong pairing")
			}
			if m.Target == "amber" {
				b, err := os.ReadFile(dst + erasure.Suffix)
				must(t, err)
				if !bytes.Equal(ledger, b) {
					t.Fatal("wrong erasure record")
				}
				if _, err := store.GetSecret(l.ctx, db.SQL(), k.SecretID); !errors.Is(err, store.ErrNotFound) {
					t.Fatal("erased key returned")
				}
			} else if got.SHA256[erasureName] == digest(ledger) {
				t.Fatal("other tenant's ledger")
			}
		}
	}
}

func TestBackupSetFailureIsLocal(t *testing.T) {
	limitBackup(t)
	l := newSplit(t, "amber", "blue")
	a, b := l.tenants["amber"], l.tenants["blue"]
	anchor := a.dbPath + ".audit-anchor"
	must(t, os.Rename(anchor, anchor+".held"))
	check := func(f fixture, state string, n int) {
		t.Helper()
		var occurrences, opened int
		var got, msg string
		err := f.db.SQL().QueryRow(`SELECT state,occurrences,message FROM alerts WHERE condition=?`, incompleteCondition).Scan(&got, &occurrences, &msg)
		if state == "" && errors.Is(err, sql.ErrNoRows) {
			return
		}
		must(t, err)
		must(t, f.db.SQL().QueryRow(`SELECT count(*) FROM audit_log WHERE action='alert.opened' AND json_extract(detail,'$.condition')=?`, incompleteCondition).Scan(&opened))
		if got != state || occurrences != n || opened != 1 || strings.Contains(msg, a.dbPath) || strings.Contains(msg, ".audit-anchor") {
			t.Fatalf("alert state=%s count=%d openings=%d", got, occurrences, opened)
		}
	}
	for i := 1; i <= 2; i++ {
		l.clk.Advance(time.Hour)
		l.run(t, errIncomplete)
		_, members := l.latest(t, "incomplete")
		if len(members) != 3 || members[0].Target != "amber" || members[0].State != "failed" || members[1].State != "success" || members[2].State != "success" {
			t.Fatal("failure did not stay local")
		}
		check(l.fixture, "open", i)
		check(a, "open", i)
		check(b, "", 0)
	}
	must(t, os.Rename(anchor+".held", anchor))
	l.clk.Advance(time.Hour)
	l.run(t, nil)
	l.latest(t, "complete")
	check(a, "closed", 2)
	check(l.fixture, "closed", 2)
	check(b, "", 0)
}

func (l splitLab) interrupt(t *testing.T, step string) {
	t.Helper()
	ctx, cancel := context.WithCancel(l.ctx)
	defer cancel()
	opt := l.opt
	opt.Progress = func(line string) {
		if strings.HasPrefix(line, step) {
			cancel()
		}
	}
	_, err := Create(ctx, opt)
	if err == nil || ctx.Err() == nil {
		t.Fatalf("missed interruption %s", step)
	}
}

func TestBackupSetResume(t *testing.T) {
	limitBackup(t)
	for _, stop := range []string{"Backup roster recorded.", "Verified archive published:", "Backup member recorded.", "Backup members recorded.", "Backup set manifest verified."} {
		t.Run(stop, func(t *testing.T) {
			l := newSplit(t, "amber")
			l.interrupt(t, stop)
			set, before := l.latest(t, "pending")
			if len(before) != 2 {
				t.Fatal("roster")
			}
			if stop == "Backup roster recorded." {
				if _, err := os.Stat(l.out); !errors.Is(err, os.ErrNotExist) {
					t.Fatal("output before roster")
				}
			}
			if stop == "Verified archive published:" && (before[0].State != "pending" || archiveCount(t, memberDir(l.out, "amber")) != 1) {
				t.Fatal("missing unknown outcome")
			}
			if stop == "Backup member recorded." && (before[0].State != "success" || before[1].State != "pending") {
				t.Fatal("member result not durable")
			}
			if stop == "Backup members recorded." {
				if _, err := os.Stat(filepath.Join(l.out, set.ID+".vset")); !errors.Is(err, os.ErrNotExist) {
					t.Fatal("unexpected manifest")
				}
			}
			l.clk.Advance(time.Hour)
			l.run(t, nil)
			after, rows := l.latest(t, "complete")
			if after.ID != set.ID || len(rows) != 2 {
				t.Fatal("started another set")
			}
			for i, m := range rows {
				if before[i].State == "success" && before[i] != m {
					t.Fatal("repeated member")
				}
				if archiveCount(t, memberDir(l.out, m.Target)) != 1 {
					t.Fatal("more than one publication")
				}
				db := l.db
				if m.Target != "platform" {
					db = l.tenants[m.Target].db
				}
				var n int
				must(t, db.SQL().QueryRow(`SELECT count(*) FROM audit_log WHERE action='backup.created'`).Scan(&n))
				if n != 1 {
					t.Fatal("wrong success audit count")
				}
			}
		})
	}
}

func TestBackupSetReadback(t *testing.T) {
	limitBackup(t)
	l := newSplit(t, "amber")
	l.interrupt(t, "Backup set manifest verified.")
	set, members := l.latest(t, "pending")
	path := filepath.Join(l.out, set.ID+".vset")
	raw, err := os.ReadFile(path)
	must(t, err)
	raw[len(raw)-1] ^= 1
	must(t, os.WriteFile(path, raw, 0600))
	l.run(t, errArchive)
	raw[len(raw)-1] ^= 1
	must(t, os.WriteFile(path, raw, 0600))
	name := l.path(members[0])
	must(t, os.Rename(name, name+".away"))
	l.run(t, os.ErrNotExist)
	l.latest(t, "pending")
	must(t, os.Rename(name+".away", name))
	l.run(t, nil)
	l.latest(t, "complete")
	check := func(want error) {
		t.Helper()
		if err := verifySet(l.ctx, l.out, set.ID, l.id, l.vault, members); !errors.Is(err, want) {
			t.Fatalf("retained set check %v, want %v", err, want)
		}
	}
	check(nil)
	raw[0] ^= 1
	must(t, os.WriteFile(path, raw, 0600))
	check(errArchive)
	raw[0] ^= 1
	must(t, os.WriteFile(path, raw, 0600))
	must(t, os.Rename(name, name+".away"))
	check(os.ErrNotExist)
	must(t, os.WriteFile(name, []byte("not an archive"), 0600))
	check(errArchive)
}

func TestBackupSetPendingEvidence(t *testing.T) {
	limitBackup(t)
	l := newSplit(t, "amber", "blue")
	l.interrupt(t, "Verified archive published:")
	set, _ := l.latest(t, "pending")
	opt := l.opt
	opt.Out = t.TempDir()
	if _, err := Create(l.ctx, opt); !errors.Is(err, store.ErrConflict) {
		t.Fatal("resumed into a different directory")
	}
	orig, err := store.LastBackupIntent(l.ctx, l.db.SQL(), set.ID, "publish", "amber")
	must(t, err)
	must(t, store.BackupIntent(l.ctx, l.db.SQL(), set.ID, "publish", "amber", strings.Replace(orig, "\"Actor\":\"\"", "\"Actor\":\"different\"", 1), l.clk.Now()))
	l.run(t, errArchive)
	must(t, store.BackupIntent(l.ctx, l.db.SQL(), set.ID, "publish", "amber", orig, l.clk.Now()))
	l.run(t, nil)
	l.latest(t, "complete")
}

func TestBackupSetWrongBinding(t *testing.T) {
	limitBackup(t)
	l := newSplit(t, "amber", "blue")
	l.opt.cells["amber"] = l.opt.cells["blue"]
	l.run(t, errIncomplete)
	_, members := l.latest(t, "incomplete")
	if members[0].State != "failed" || members[1].State != "success" {
		t.Fatal("wrong binding archived")
	}
	if _, err := os.Stat(memberDir(l.out, "amber")); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("crossed tenant boundary")
	}
	if open, err := store.HasOpenAlert(l.ctx, l.tenants["blue"].db.SQL(), incompleteCondition); err != nil || open {
		t.Fatal("alert sent to another tenant")
	}
}

func TestBackupSetRetention(t *testing.T) {
	limitBackup(t)
	l := newSplit(t, "amber", "blue")
	must(t, store.SetTenantRetention(l.ctx, l.db.SQL(), "amber", 2))
	l.opt.Progress = func(step string) {
		if step == "Backup roster recorded." {
			l.clk.Advance(24 * time.Hour)
		}
	}
	l.run(t, nil)
	l.opt.Progress = nil
	l.clk.Advance(36 * time.Hour)
	l.run(t, nil)
	count := func(id string, n int) {
		t.Helper()
		if got := archiveCount(t, memberDir(l.out, id)); got != n {
			t.Fatalf("%s got %d archives, want %d", id, got, n)
		}
	}
	count("amber", 2)
	count("blue", 2)
	must(t, store.ChangeTenantState(l.ctx, l.db.SQL(), "amber", "active", "suspended", l.clk.Now()))
	must(t, store.ChangeTenantState(l.ctx, l.db.SQL(), "amber", "suspended", "deleting", l.clk.Now()))
	l.clk.Advance(31 * 24 * time.Hour)
	must(t, l.db.Tx(l.ctx, func(tx *sql.Tx) error { return store.TombstoneTenant(l.ctx, tx, "amber", l.clk.Now()) }))
	history, err := store.SuccessfulBackups(l.ctx, l.db.SQL(), "amber")
	must(t, err)
	newest := l.path(history[0])
	must(t, os.Rename(newest, newest+".away"))
	l.run(t, nil)
	count("amber", 1)
	count("blue", 3)
	if _, err = os.Stat(l.path(history[1])); err != nil {
		t.Fatal("deleted only good archive")
	}
	must(t, os.Rename(newest+".away", newest))
	l.clk.Advance(time.Hour)
	l.run(t, nil)
	count("amber", 1)
	count("blue", 4)
	if _, err = os.Stat(newest); err != nil {
		t.Fatal("wrong survivor")
	}
}
