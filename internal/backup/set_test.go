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

	"github.com/Rismondo-NET/VERNIMP/internal/cause"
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
		l.addTenant(t, id)
	}
	return l
}

func (l splitLab) addTenant(t *testing.T, id string) {
	t.Helper()
	f := l.fixture
	combined := store.DatabaseRole{Role: "combined"}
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
		must(t, manifest.check(l.out, l.reader(sets[0].ID)))
		if manifest.Complete != (state == "complete") {
			t.Fatal("manifest disagrees with results")
		}
	}
	return sets[0], rows
}

func (l splitLab) reader(id string) *backupSet {
	return &backupSet{platform: l.db, installation: l.vault, id: id, instance: l.id, opt: l.opt}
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
	if manifest.check(l.out, &backupSet{installation: a.vault}) == nil {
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
	other := b.dbPath + ".audit-anchor"
	must(t, os.Rename(other, other+".held"))
	l.clk.Advance(time.Hour)
	l.run(t, errIncomplete)
	check(a, "open", 3)
	check(b, "open", 1)
	must(t, os.Rename(anchor+".held", anchor))
	l.clk.Advance(time.Hour)
	l.run(t, errIncomplete)
	check(a, "closed", 3)
	check(b, "open", 2)
	check(l.fixture, "open", 4)
	must(t, os.Rename(other+".held", other))
	l.clk.Advance(time.Hour)
	l.run(t, nil)
	l.latest(t, "complete")
	check(a, "closed", 3)
	check(l.fixture, "closed", 4)
	check(b, "closed", 2)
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
	l.checkPark(t, set.ID, "the publication evidence could not be verified", 1)
	raw[len(raw)-1] ^= 1
	must(t, os.WriteFile(path, raw, 0600))
	name := l.path(members[0])
	l.clk.Advance(time.Hour)
	l.run(t, nil)
	l.latest(t, "complete")
	check := func(want error) {
		t.Helper()
		if err := l.reader(set.ID).verifySet(l.ctx, members); !errors.Is(err, want) {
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
	orig, err := store.LastBackupIntent(l.ctx, l.db.SQL(), set.ID, "publish", "amber")
	must(t, err)
	must(t, store.BackupIntent(l.ctx, l.db.SQL(), set.ID, "publish", "amber", strings.Replace(orig, "\"Actor\":\"\"", "\"Actor\":\"different\"", 1), l.clk.Now()))
	l.run(t, errArchive)
	l.checkPark(t, set.ID, "the publication evidence could not be verified", 1)
	l.clk.Advance(time.Hour)
	l.run(t, nil)
	l.latest(t, "complete")
}

// Rotate the synthetic platform's two fixture secrets and wrapped tenant keys.
// The current key file is still the one used by Create for each new archive.
func (l *splitLab) rotate(t *testing.T) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "next")
	key := randomKey(t, path)
	v, err := vault.New(2, key)
	clear(key)
	must(t, err)
	t.Cleanup(v.Zero)
	must(t, v.AddKey(1, l.key))
	must(t, (&keystore.Keystore{Vault: v, Clock: l.clk}).RewrapTenantKeys(l.ctx, l.db))
	must(t, l.db.Tx(l.ctx, func(tx *sql.Tx) error {
		for _, purpose := range []string{keystore.PurposeKEKCheck, keystore.PurposeCertificateKey} {
			r, err := store.FirstSecret(l.ctx, tx, purpose)
			if err != nil {
				return err
			}
			next, err := v.Rewrap(r.ObjectID, r.Purpose, r.Sealed)
			if err != nil {
				return err
			}
			if _, err = tx.Exec(`UPDATE secrets SET key_version=?,wrapped_dek=?,ciphertext=? WHERE id=?`, next.KeyVersion, next.WrappedDEK, next.Ciphertext, r.ID); err != nil {
				return err
			}
		}
		return nil
	}))
	l.opt.KEKVersion, l.opt.KEKFile = 2, path
	l.opt.retained = map[uint32]*vault.Vault{1: l.vault}
	l.vault = v
}

func TestBackupSetRotation(t *testing.T) {
	limitBackup(t)
	l := newSplit(t, "amber")
	must(t, store.SetTenantRetention(l.ctx, l.db.SQL(), "amber", 1))
	l.run(t, nil)
	first, members := l.latest(t, "complete")
	l.rotate(t)
	old := l.reader(first.ID)
	var err error
	old.plan, err = store.LastBackupIntent(l.ctx, l.db.SQL(), first.ID, "plan", l.id)
	must(t, err)
	must(t, old.verifySet(l.ctx, members))
	for _, m := range members {
		a, err := old.prepared(l.ctx, m.Target)
		must(t, err)
		if a.KeyVersion != 1 {
			t.Fatal("wrong publication verifier")
		}
	}
	l.clk.Advance(48 * time.Hour)
	l.run(t, nil)
	second, newer := l.latest(t, "complete")
	current := l.reader(second.ID)
	current.opt.retained = nil
	must(t, current.verifySet(l.ctx, newer))
	current.plan, err = store.LastBackupIntent(l.ctx, l.db.SQL(), second.ID, "plan", l.id)
	must(t, err)
	a, err := current.prepared(l.ctx, "amber")
	must(t, err)
	if a.KeyVersion != 2 {
		t.Fatal("new publication did not use rotated key")
	}
	if _, err := os.Stat(l.path(members[0])); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("expired member not pruned after rotation")
	}
	if _, err = memberFile(l.ctx, l.out, newer[0]); err != nil {
		t.Fatal("rotated survivor missing")
	}
}

func TestBackupSetMissingVerifier(t *testing.T) {
	limitBackup(t)
	l := newSplit(t, "amber")
	must(t, store.SetTenantRetention(l.ctx, l.db.SQL(), "amber", 1))
	l.run(t, nil)
	first, members := l.latest(t, "complete")
	l.rotate(t)
	retained := l.opt.retained
	l.opt.retained = nil
	old := l.reader(first.ID)
	var err error
	old.plan, err = store.LastBackupIntent(l.ctx, l.db.SQL(), first.ID, "plan", l.id)
	must(t, err)
	check := func(err error) {
		t.Helper()
		if !errors.Is(err, missingSetKey(1)) || errors.Is(err, errArchive) || !strings.Contains(err.Error(), "installation key version 1 is unavailable") {
			t.Fatal("missing key version not distinguished from damage")
		}
	}
	check(old.verifySet(l.ctx, members))
	_, err = old.prepared(l.ctx, "amber")
	check(err)
	l.clk.Advance(48 * time.Hour)
	rec, err := Create(l.ctx, l.opt)
	check(err)
	if cause.Of(err).Code != "backup_retention_failed" || !rec.Authenticated {
		t.Fatal("retention error hid a successful backup")
	}
	l.latest(t, "complete")
	l.opt.retained = retained
	must(t, l.reader(first.ID).verifySet(l.ctx, members))
	l.clk.Advance(time.Hour)
	l.run(t, nil)
	if _, err = os.Stat(l.path(members[0])); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("retention did not recover")
	}
}

func (l splitLab) checkPark(t *testing.T, id, reason string, n int) {
	t.Helper()
	q := l.db.SQL()
	s, err := store.GetBackupSet(l.ctx, q, id)
	must(t, err)
	if s.State != "incomplete" || !s.Finished.Equal(l.clk.Now()) {
		t.Fatal("abandonment not terminal")
	}
	members, err := store.ListBackupSetMembers(l.ctx, q, id)
	must(t, err)
	for _, m := range members {
		if m.State == "pending" {
			t.Fatal("unresolved member after abandonment")
		}
	}
	var rows, count, opens, events, outcomes int
	var message string
	must(t, q.QueryRow(`SELECT count(*),occurrences,message FROM alerts WHERE condition=? AND state='open'`, abandonedCondition).Scan(&rows, &count, &message))
	must(t, q.QueryRow(`SELECT count(*) FROM audit_log WHERE action='alert.opened' AND json_extract(detail,'$.condition')=?`, abandonedCondition).Scan(&opens))
	must(t, q.QueryRow(`SELECT count(*) FROM audit_log WHERE action='backup.set_abandoned' AND json_extract(detail,'$.setId')=? AND json_extract(detail,'$.reason')=?`, id, reason).Scan(&events))
	must(t, q.QueryRow(`SELECT count(*) FROM journal WHERE job_id=? AND event='outcome' AND outcome='abandoned' AND detail=?`, "backup-set:"+id, reason).Scan(&outcomes))
	if rows != 1 || count != n || opens != 1 || events != 1 || outcomes != 1 || message != "An interrupted backup was abandoned because "+reason+". The next backup will start a new set." {
		t.Fatal("incorrect abandonment reason, history or alert")
	}
}

func TestBackupSetPark(t *testing.T) {
	limitBackup(t)
	for _, tc := range []struct{ name, reason string }{
		{"server", "the server version changed"}, {"installation", "the installation key version changed"},
		{"tenantKey", "the tenant key inventory changed"}, {"roster", "the tenant roster changed"},
		{"destination", "the output folder changed"}, {"generation", "a tenant generation changed"},
		{"missing", "a confirmed archive is missing"}, {"altered", "the publication evidence could not be verified"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			l := newSplit(t, "amber")
			must(t, store.SetTenantRetention(l.ctx, l.db.SQL(), "amber", 1))
			l.interrupt(t, "Backup members recorded.")
			before, members := l.latest(t, "pending")
			oldRoot := l.out
			switch tc.name {
			case "server":
				l.opt.ServerVersion = "changed"
			case "installation":
				l.rotate(t)
			case "tenantKey":
				must(t, (&keystore.Keystore{Vault: l.vault, Clock: l.clk}).RotateTenantKey(l.ctx, l.db, l.tenants["amber"].db, "amber", 2))
			case "roster":
				l.addTenant(t, "blue")
			case "destination":
				l.out = t.TempDir()
				l.opt.Out = l.out
			case "generation":
				tenant, err := store.GetTenant(l.ctx, l.db.SQL(), "amber")
				must(t, err)
				must(t, l.db.Tx(l.ctx, func(tx *sql.Tx) error {
					return store.PublishTenantGeneration(l.ctx, tx, "amber", 1, 2, tenant.SchemaVersion)
				}))
				c := l.opt.cells["amber"]
				c.generation = 2
				l.opt.cells["amber"] = c
			case "missing":
				must(t, os.Rename(l.path(members[0]), l.path(members[0])+".away"))
			case "altered":
				must(t, os.WriteFile(l.path(members[0]), []byte("changed"), 0600))
			}
			l.clk.Advance(time.Hour)
			l.run(t, errAbandoned)
			l.checkPark(t, before.ID, tc.reason, 1)
			l.clk.Advance(48 * time.Hour)
			l.run(t, nil)
			after, _ := l.latest(t, "complete")
			if before.ID == after.ID {
				t.Fatal("reused abandoned set")
			}
			if open, err := store.HasOpenAlert(l.ctx, l.db.SQL(), abandonedCondition); err != nil || open {
				t.Fatal("stale abandonment alert")
			}
			for _, m := range members {
				if m.Target == "amber" && (tc.name == "missing" || tc.name == "altered") {
					continue
				}
				// The retention of amber is over. It covers the backup folder in use.
				_, err := memberFile(l.ctx, oldRoot, m)
				if gone := m.Target == "amber" && tc.name != "destination"; gone && !errors.Is(err, os.ErrNotExist) || !gone && err != nil {
					t.Fatalf("abandoned archive of %s: %v", m.Target, err)
				}
			}
		})
	}
}

func TestBackupSetParkAtomic(t *testing.T) {
	limitBackup(t)
	l := newSplit(t, "amber")
	for i, version := range []string{"next", "later"} {
		l.clk.Advance(time.Hour)
		l.interrupt(t, "Backup roster recorded.")
		set, _ := l.latest(t, "pending")
		l.opt.ServerVersion = version
		if i == 0 {
			_, err := l.db.SQL().Exec(`CREATE TRIGGER hold_alert BEFORE INSERT ON alerts BEGIN SELECT RAISE(ABORT,'fixture'); END`)
			must(t, err)
			if _, err = Create(l.ctx, l.opt); err == nil || errors.Is(err, errAbandoned) || strings.Contains(err.Error(), "fixture") {
				t.Fatal("claimed or exposed failed park")
			}
			l.latest(t, "pending")
			_, err = l.db.SQL().Exec(`DROP TRIGGER hold_alert`)
			must(t, err)
		}
		l.run(t, errAbandoned)
		l.checkPark(t, set.ID, "the server version changed", i+1)
	}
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
	if len(history) != 2 {
		t.Fatal("fixture: two archives of the deleted tenant")
	}
	// Nothing of a deleted tenant outlives its retention, also not the newest.
	l.run(t, nil)
	count("amber", 0)
	count("blue", 3)
}

// The archives of an abandoned set end with the retention of their tenant, like
// those of a finished one, and only behind a newer good archive.
func TestBackupSetRetentionOfAbandonedSets(t *testing.T) {
	limitBackup(t)
	for _, tc := range []struct {
		name string
		days int
		gone bool
	}{{"older than the retention", 2, true}, {"within the retention", 9, false}, {"no retention", 0, false}} {
		t.Run(tc.name, func(t *testing.T) {
			l := newSplit(t, "amber", "blue")
			must(t, store.SetTenantRetention(l.ctx, l.db.SQL(), "amber", tc.days))
			l.interrupt(t, "Backup members recorded.")
			abandoned, old := l.latest(t, "pending")
			l.opt.ServerVersion = "next"
			l.run(t, errAbandoned)
			there := func(when string, members []store.BackupSetMember, amber bool) {
				t.Helper()
				for _, m := range members {
					_, err := memberFile(l.ctx, l.out, m)
					if want := m.Target != "amber" || amber; want && err != nil || !want && !errors.Is(err, os.ErrNotExist) {
						t.Fatalf("%s: the archive of %s: %v", when, m.Target, err)
					}
				}
			}
			events := func() (n int) {
				t.Helper()
				must(t, l.db.SQL().QueryRow(`SELECT count(*) FROM audit_log WHERE action='backup.abandoned_archive_expired' AND json_extract(detail,'$.setId')=? AND json_extract(detail,'$.tenantId')='amber'`, abandoned.ID).Scan(&n))
				return n
			}
			l.clk.Advance(3 * 24 * time.Hour)
			l.interrupt(t, "Backup members recorded.")
			_, next := l.latest(t, "pending")
			// Nothing newer is complete, and the running set can be resumed.
			must(t, l.reader(abandoned.ID).prune(l.ctx))
			there("while the next one runs", old, true)
			there("while it runs", next, true)
			l.clk.Advance(3 * 24 * time.Hour)
			raw, err := os.ReadFile(l.path(old[0]))
			must(t, err)
			l.run(t, nil)
			there("after the next backup", old, !tc.gone)
			there("the next backup", next, true)
			kept := 1
			if tc.gone {
				kept = 0
			}
			if got := events(); got != 1-kept {
				t.Fatalf("%d entries in the history", got)
			}
			archives, err := store.TenantArchives(l.ctx, l.db.SQL())
			must(t, err)
			if archives["amber"].Count != 1+kept || archives["blue"].Count != 2 {
				t.Fatalf("counted: %+v", archives)
			}
			if !tc.gone {
				return
			}
			must(t, os.WriteFile(l.path(old[0]), []byte("not from this set"), 0600))
			must(t, l.reader(next[0].SetID).prune(l.ctx))
			if _, err := os.Stat(l.path(old[0])); err != nil {
				t.Fatal("another file was removed")
			}
			// As after a stop between the record and the removal.
			must(t, os.WriteFile(l.path(old[0]), raw, 0600))
			must(t, l.reader(next[0].SetID).prune(l.ctx))
			if _, err := os.Stat(l.path(old[0])); !errors.Is(err, os.ErrNotExist) || events() != 1 {
				t.Fatal("the next pass did not finish the removal, or recorded it twice")
			}
		})
	}
}

// The newest good archive of a tenant that exists stays whatever its age.
func TestBackupSetRetentionKeepsTheNewest(t *testing.T) {
	limitBackup(t)
	l := newSplit(t, "amber", "blue")
	must(t, store.SetTenantRetention(l.ctx, l.db.SQL(), "amber", 2))
	l.run(t, nil)
	l.clk.Advance(time.Hour)
	l.run(t, nil)
	must(t, store.ChangeTenantState(l.ctx, l.db.SQL(), "amber", "active", "suspended", l.clk.Now()))
	l.clk.Advance(31 * 24 * time.Hour)
	must(t, store.ChangeTenantState(l.ctx, l.db.SQL(), "amber", "suspended", "deleting", l.clk.Now()))
	count := func(n int) {
		t.Helper()
		if got := archiveCount(t, memberDir(l.out, "amber")); got != n {
			t.Fatalf("%d archives, want %d", got, n)
		}
	}
	l.run(t, nil)
	count(1)
}
