package app

import (
	"bytes"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/authn"
	"github.com/Rismondo-NET/VERNIMP/internal/backup"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/tenancy"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

// lostSite is a server whose disk is gone. Only the backup folder and the key
// are left.
type lostSite struct {
	*crashSite
	backups string
}

func moveTree(t *testing.T, from, to string) {
	t.Helper()
	splitCheck(t, filepath.WalkDir(from, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		below, err := filepath.Rel(from, path)
		if err != nil {
			return err
		}
		if d.IsDir() {
			return os.MkdirAll(filepath.Join(to, below), 0o700)
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		return os.WriteFile(filepath.Join(to, below), data, 0o600)
	}))
}

func emptyTree(t *testing.T, dir string) {
	t.Helper()
	entries, err := os.ReadDir(dir)
	splitCheck(t, err)
	for _, e := range entries {
		splitCheck(t, os.RemoveAll(filepath.Join(dir, e.Name())))
	}
}

// lose backs the running installation up and removes it.
func (c *crashSite) lose(t *testing.T, a *App) *lostSite {
	t.Helper()
	_, err := a.backupInstallation(t.Context(), "system")
	splitCheck(t, err)
	s := &lostSite{c, t.TempDir()}
	moveTree(t, a.backupFolder(), s.backups)
	splitCheck(t, a.release())
	return s
}

// rebuild does what the installer does with the backup: databases and start
// records go to private folders and then, all at once, to their place.
func (s *lostSite) rebuild(t *testing.T) (backup.RestoredSet, error) {
	t.Helper()
	data := t.TempDir()
	return s.rebuildIn(t, data)
}

func (s *lostSite) rebuildIn(t *testing.T, data string) (backup.RestoredSet, error) {
	t.Helper()
	ctx := t.Context()
	r := InstallationRestore{RestoreSetOptions: backup.RestoreSetOptions{From: s.backups, Dir: data, Clock: s.site.clk},
		KEKFile: s.cfg.KEKFile, Config: s.cfg, Records: t.TempDir(), Layout: s.launch, Authority: filepath.Join(filepath.Dir(s.launch.Records), "authority")}
	set, err := RestoreInstallation(ctx, r)
	if err != nil {
		return set, err
	}
	emptyTree(t, filepath.Dir(s.cfg.Database))
	moveTree(t, data, filepath.Dir(s.cfg.Database))
	for _, root := range s.launch.roots() {
		emptyTree(t, root)
		moveTree(t, r.stage(root), root)
	}
	claim, err := os.ReadFile(filepath.Join(r.stage(r.Authority), "in-use.json"))
	splitCheck(t, err)
	s.launch = TenantLaunch{}
	splitCheck(t, json.Unmarshal(claim, &s.launch))
	return set, nil
}

func (s *lostSite) held(t *testing.T, owner *App, want bool) {
	t.Helper()
	if held, err := backup.Quarantined(t.Context(), owner.DB.SQL()); err != nil || held != want {
		t.Fatalf("hold %t, want %t (%v)", held, want, err)
	}
}

func (s *lostSite) start(t *testing.T) *App {
	t.Helper()
	r, err := s.recover(t)
	splitCheck(t, err)
	if len(r.Closed) != 0 {
		t.Fatalf("closed %v", r.Closed)
	}
	a, err := s.open(t)
	splitCheck(t, err)
	return a
}

func (s *lostSite) stop(t *testing.T, a *App) {
	t.Helper()
	next, err := a.reloadForStop(t.Context(), s.opt)
	splitCheck(t, err)
	stop, err := s.storage().stop(t.Context(), next)
	splitCheck(t, err)
	s.launch.First, s.launch.Previous = "", stop.digest()
}

// The whole way: a converted server with two tenants is lost, and a new one
// starts from its backup with every database on hold. The hold survives clean
// stops, and each database is released on its own.
func TestRestoredInstallation(t *testing.T) {
	t.Parallel()
	c := newCrashSite(t)
	a, err := c.open(t)
	splitCheck(t, err)
	for _, child := range a.cells() {
		appendEvent(t, child)
	}
	s := c.lose(t, a)
	set, err := s.rebuild(t)
	splitCheck(t, err)
	if len(set.Tenants) != 2 || set.Tenants[0].Problem != "" || set.Tenants[1].Problem != "" {
		t.Fatalf("restored tenants %+v", set.Tenants)
	}
	a = s.start(t)
	s.running(t, a, s.original, s.added)
	s.held(t, a, true)
	for _, child := range a.cells() {
		s.held(t, child, true)
	}
	s.stop(t, a)
	a, err = s.open(t)
	splitCheck(t, err)
	s.running(t, a, s.original, s.added)
	const root, reviewed = "/api/v1/installation", "inventoryReviewed"
	const button = root + "/backup"
	admin, err := signInTo(t.Context(), a, "admin", s.password, s.original)
	splitCheck(t, err)
	state := func(v map[string]any) any { return v["manualBackup"].(map[string]any)["state"] }
	if v := admin.must(t, 200, "GET", button, nil); v["quarantined"] != true || v["restoredBackupAt"] == nil || state(v) != "restore" {
		t.Fatalf("the platform's hold is not shown: %v", v)
	}
	if v := admin.must(t, 200, "GET", "/api/v1/backup-status", nil); v["restoredBackupAt"] == nil || v["manualBackup"] != nil || v["maintenance"] != nil {
		t.Fatalf("a tenant's own status: %v", v)
	}
	admin.must(t, 400, "POST", root+"/restore/acknowledge", map[string]any{reviewed: false})
	admin.must(t, 204, "POST", root+"/restore/acknowledge", map[string]any{reviewed: true})
	s.held(t, a, false)
	for _, child := range a.cells() {
		s.held(t, child, true)
	}
	admin.must(t, 204, "POST", "/api/v1/restore/acknowledge", map[string]any{reviewed: true, "revocationsReconciled": true})
	s.stop(t, a)
	a, err = s.open(t)
	splitCheck(t, err)
	defer func() { _ = a.release() }()
	s.running(t, a, s.original, s.added)
	for _, child := range a.cells() {
		s.held(t, child, !child.Default)
	}
	admin, err = signInTo(t.Context(), a, "admin", s.password, s.original)
	splitCheck(t, err)
	press := func(want int) map[string]any {
		v := admin.must(t, 200, "GET", button, nil)
		if state(v) != "ready" || v["quarantined"] != false {
			t.Fatalf("the button is not ready: %v", v)
		}
		revision := map[string]any{"revision": v["manualBackup"].(map[string]any)["revision"]}
		out := admin.must(t, want, "POST", root+"/backups", revision)
		admin.must(t, 409, "POST", root+"/backups", revision)
		s.site.clk.Advance(2 * time.Minute)
		return out
	}
	press(201)
	added := a.child(withID(s.added))
	row, err := store.GetTenant(t.Context(), a.DB.SQL(), s.added)
	splitCheck(t, err)
	added.admission.fence()
	if out := press(409); !strings.Contains(fmt.Sprint(out["error"]), row.Name) {
		t.Fatalf("the answer does not name the failed tenant: %v", out)
	}
	if v := admin.must(t, 200, "GET", button, nil); !strings.Contains(fmt.Sprint(v["incomplete"]), row.Name) {
		t.Fatalf("the page does not name the failed tenant: %v", v)
	}
	added.admission.reopen()
	press(201)
	if v := admin.must(t, 200, "GET", button, nil); v["incomplete"] != "" {
		t.Fatalf("a complete backup left %v", v)
	}
}

// Only the hold that this restore wrote may start.
func TestRestoredHoldOnly(t *testing.T) {
	t.Parallel()
	c := newCrashSite(t)
	a, err := c.open(t)
	splitCheck(t, err)
	s := c.lose(t, a)
	_, err = s.rebuild(t)
	splitCheck(t, err)
	launch, clean := s.launch, s.save(t)
	if r, err := s.recover(t); err != nil || len(r.Closed) != 0 {
		t.Fatalf("the untouched restore: %v, closed %v", err, r.Closed)
	}
	record := filepath.Join(s.launch.Records, restoredName)
	refused := func(name, want string, change func(*testing.T)) {
		t.Run(name, func(t *testing.T) {
			s.launch = launch
			s.crashSite.restore(t, clean)
			change(t)
			if _, err := s.recover(t); !errors.Is(err, tenancy.ErrUnavailable) || !strings.Contains(err.Error(), want) {
				t.Fatalf("got %v, want %q", err, want)
			}
		})
	}
	refused("no record", string(faultHeld), func(t *testing.T) { splitCheck(t, os.Remove(record)) })
	refused("changed record", "record of the restore", func(t *testing.T) {
		raw := bytes.Replace(clean[record], []byte(`"Set":"set_`), []byte(`"Set":"set-`), 1)
		splitCheck(t, os.WriteFile(record, raw, 0o600))
	})
	refused("another hold of the platform", string(faultHeld), func(t *testing.T) { holdAgain(t, s.paths[0]) })
	t.Run("another hold of a tenant", func(t *testing.T) {
		s.launch = launch
		s.crashSite.restore(t, clean)
		holdAgain(t, s.paths[2])
		if r, err := s.recover(t); err != nil || len(r.Closed) != 1 || r.Closed[s.added] != string(faultHeld) {
			t.Fatalf("closed %v (%v)", r.Closed, err)
		}
	})
}

// holdAgain records one more restore, as another one of the same file would.
func holdAgain(t *testing.T, path string) {
	t.Helper()
	db, err := store.OpenExisting(t.Context(), path)
	splitCheck(t, err)
	splitCheck(t, audit.New(db, clock.Real()).Append(t.Context(), audit.Event{Actor: "system:restore", Action: "backup.restored", ObjectType: "instance", ObjectID: "again"}))
	splitCheck(t, db.Close())
}

// A tenant whose part cannot be used stays closed with the reason, and the
// others start. What lies in its folder later does not change that.
func TestRestoredSeparation(t *testing.T) {
	t.Parallel()
	c := newCrashSite(t)
	a, err := c.open(t)
	splitCheck(t, err)
	_, err = a.backupInstallation(t.Context(), "system")
	splitCheck(t, err)
	archives := func(root, id string) []string {
		found, err := filepath.Glob(filepath.Join(root, fmt.Sprintf("tenant-%x", sha256.Sum256([]byte(id))), "*.vbackup"))
		splitCheck(t, err)
		if len(found) == 0 {
			t.Fatalf("no archive of %s", id)
		}
		return found
	}
	first := filepath.Base(archives(a.backupFolder(), c.added)[0])
	for _, child := range a.cells() {
		appendEvent(t, child)
	}
	c.site.clk.Advance(time.Hour)
	s := c.lose(t, a)
	complete := make(map[string][]byte)
	splitCheck(t, filepath.WalkDir(s.backups, func(path string, d fs.DirEntry, err error) error {
		if err == nil && !d.IsDir() {
			complete[path], err = os.ReadFile(path)
		}
		return err
	}))
	older := complete[filepath.Join(filepath.Dir(archives(s.backups, s.added)[0]), first)]
	newest := func(id string) string {
		found := archives(s.backups, id) // the names carry the time
		return found[len(found)-1]
	}
	launch := s.launch
	for _, tc := range []struct {
		name, reason string
		change       func(*testing.T, string)
	}{
		{"missing", "archive is missing", func(t *testing.T, path string) { splitCheck(t, os.Remove(path)) }},
		{"older", "not the one of this backup", func(t *testing.T, path string) { splitCheck(t, os.WriteFile(path, older, 0o600)) }},
		{"another tenant's", "not the one of this backup", func(t *testing.T, path string) {
			splitCheck(t, os.WriteFile(path, complete[newest(s.original)], 0o600))
		}},
		{"damaged", "not the one of this backup", func(t *testing.T, path string) {
			raw := bytes.Clone(complete[path])
			raw[len(raw)/2] ^= 1
			splitCheck(t, os.WriteFile(path, raw, 0o600))
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for path, raw := range complete {
				splitCheck(t, os.WriteFile(path, raw, 0o600))
			}
			s.launch = launch
			tc.change(t, newest(s.added))
			set, err := s.rebuild(t)
			splitCheck(t, err)
			for _, tenant := range set.Tenants {
				if want := tenant.ID == s.added; want != strings.Contains(tenant.Problem, tc.reason) || !want && tenant.Problem != "" {
					t.Fatalf("tenant %s: %q", tenant.ID, tenant.Problem)
				}
			}
			// Even intact files of the tenant put there later stay closed.
			if tc.name == "older" {
				raw, err := os.ReadFile(s.paths[1])
				splitCheck(t, err)
				splitCheck(t, os.WriteFile(s.paths[2], raw, 0o600))
			}
			r, err := s.recover(t)
			splitCheck(t, err)
			if len(r.Closed) != 1 || !strings.Contains(r.Closed[s.added], "it was not restored, because") {
				t.Fatalf("closed %v", r.Closed)
			}
			a, err := s.open(t)
			splitCheck(t, err)
			s.running(t, a, s.original)
			if got := openTenantAlert(t, a, s.added); !strings.Contains(got, tc.reason) {
				t.Fatalf("alert %q", got)
			}
			splitCheck(t, a.release())
			// A crash of the new server does not open it either.
			if r, err = s.recover(t); err != nil || len(r.Closed) != 1 {
				t.Fatalf("closed %v (%v)", r.Closed, err)
			}
		})
	}
	t.Run("databases exchanged after the restore", func(t *testing.T) {
		for path, raw := range complete {
			splitCheck(t, os.WriteFile(path, raw, 0o600))
		}
		s.launch = launch
		_, err := s.rebuild(t)
		splitCheck(t, err)
		for _, suffix := range []string{"", ".audit-anchor"} {
			raw, err := os.ReadFile(s.paths[1] + suffix)
			splitCheck(t, err)
			splitCheck(t, os.WriteFile(s.paths[2]+suffix, raw, 0o600))
		}
		r, err := s.recover(t)
		splitCheck(t, err)
		if len(r.Closed) != 1 || r.Closed[s.added] != string(faultForeign) {
			t.Fatalf("closed %v", r.Closed)
		}
	})
	t.Run("no storage on this server", func(t *testing.T) {
		for path, raw := range complete {
			splitCheck(t, os.WriteFile(path, raw, 0o600))
		}
		for _, blocked := range []func(string) string{
			func(data string) string { return filepath.Join(data, "tenants") },
			func(data string) string { return filepath.Join(data, "vernimp.db.lock", "x") },
			func(data string) string { return filepath.Join(data, "platform.db.lock", "x") },
		} {
			data := t.TempDir()
			path := blocked(data)
			splitCheck(t, os.MkdirAll(filepath.Dir(path), 0o700))
			splitCheck(t, os.WriteFile(path, nil, 0o600))
			s.launch = launch
			_, err := s.rebuildIn(t, data)
			if err == nil || !strings.Contains(err.Error(), data) || !strings.Contains(err.Error(), "could not be read or written") {
				t.Fatalf("%s: %v", path, err)
			}
		}
	})
	t.Run("without the platform", func(t *testing.T) {
		for path, raw := range complete {
			splitCheck(t, os.WriteFile(path, raw, 0o600))
		}
		found, err := filepath.Glob(filepath.Join(s.backups, "platform", "*.vbackup"))
		splitCheck(t, err)
		if len(found) != 2 {
			t.Fatalf("%d archives of the platform", len(found))
		}
		s.launch = launch
		// The first look and the restore choose alike and give the same advice.
		both := func(want string) string {
			t.Helper()
			_, first := backup.ReadManifest(t.Context(), s.backups)
			_, err := s.rebuild(t)
			if first == nil || err == nil || first.Error() != err.Error() || !strings.Contains(err.Error(), want) {
				t.Fatalf("got %v and %v", first, err)
			}
			return err.Error()
		}
		splitCheck(t, os.Remove(found[1]))
		_, older, _ := strings.Cut(both("next older intact backup is of"), "instead of the folder: ")
		if _, err := backup.ReadManifest(t.Context(), older); err != nil {
			t.Fatalf("the named list %q: %v", older, err)
		}
		folder := s.backups
		s.backups = older
		set, err := s.rebuild(t)
		splitCheck(t, err)
		if set.Tenants[0].Problem+set.Tenants[1].Problem != "" {
			t.Fatalf("the older backup is not whole: %+v", set.Tenants)
		}
		s.backups, s.launch = folder, launch
		splitCheck(t, os.Remove(archives(s.backups, s.added)[0]))
		both("None of the older backups")
	})
}

// A suspended tenant is backed up from its closed file, which stays as it is,
// and is suspended on the new server. Releasing the platform lets an
// administrator open it again, still on its own hold.
func TestRestoredSuspendedTenant(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	c := newCrashSite(t)
	a, err := c.open(t)
	splitCheck(t, err)
	login := func(a *App) string {
		secret := vault.SecretString(c.password)
		defer secret.Zero()
		session, err := a.Auth.Login(ctx, "admin", secret, splitLoginSource)
		splitCheck(t, err)
		if session.ActiveTenantID != c.original {
			session, err = a.Auth.SwitchTenant(ctx, session.Token, c.added, c.original)
			splitCheck(t, err)
		}
		return session.Token
	}
	splitCheck(t, a.Auth.BeginTenantSuspension(ctx, login(a), c.original, c.added, a.suspendTenant))
	a.TenantsPass(ctx)
	a.TenantsPass(ctx)
	c.running(t, a, c.original)
	closed, err := os.ReadFile(c.paths[2])
	splitCheck(t, err)
	_, err = a.backupInstallation(ctx, "system")
	splitCheck(t, err)
	c.site.clk.Advance(time.Hour)
	s := c.lose(t, a)
	if now, err := os.ReadFile(c.paths[2]); err != nil || !bytes.Equal(now, closed) {
		t.Fatal("the backup changed the closed file")
	}
	set, err := s.rebuild(t)
	splitCheck(t, err)
	for _, tenant := range set.Tenants {
		if tenant.Problem != "" {
			t.Fatalf("%s: %s", tenant.ID, tenant.Problem)
		}
	}
	a = s.start(t)
	s.running(t, a, s.original)
	token := login(a) // signing in works before anything is released
	if _, err := a.Auth.ReactivateTenant(ctx, token, c.original, c.added, a.tenantTransition); err == nil {
		t.Fatal("a tenant opened before the platform was released")
	}
	splitCheck(t, backup.Acknowledge(ctx, a.DB, a.Audit, "admin", true))
	_, err = a.Auth.ReactivateTenant(ctx, token, c.original, c.added, a.tenantTransition)
	splitCheck(t, err)
	a.TenantsPass(ctx)
	s.running(t, a, s.original, s.added)
	for _, child := range a.cells() {
		s.held(t, child, true)
	}
	// The earlier backups are not on this server. Its own ones do not mind.
	_, err = a.backupInstallation(ctx, "system")
	splitCheck(t, err)
	s.stop(t, a)
	a, err = s.open(t)
	splitCheck(t, err)
	s.running(t, a, s.original, s.added)
	splitCheck(t, a.release())
}

// The first run after a conversion has no earlier stop. Its backup restores too.
func TestRestoredFirstRun(t *testing.T) {
	t.Parallel()
	c := convertCrashSite(t)
	a, err := c.open(t)
	splitCheck(t, err)
	c.original = string(a.cells()[0].ID)
	s := c.lose(t, a)
	_, err = s.rebuild(t)
	splitCheck(t, err)
	a = s.start(t)
	s.running(t, a, s.original)
	s.held(t, a, true)
	splitCheck(t, a.release())
}

// A tenant that a restore left out for good does not spoil the later backups.
// They say so, and the next restore names it and keeps it closed.
func TestRestoredWithoutTenantTwice(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	c := newCrashSite(t)
	a, err := c.open(t)
	splitCheck(t, err)
	s := c.lose(t, a)
	found, err := filepath.Glob(filepath.Join(s.backups, fmt.Sprintf("tenant-%x", sha256.Sum256([]byte(c.added))), "*.vbackup"))
	splitCheck(t, err)
	for _, path := range found {
		splitCheck(t, os.Remove(path))
	}
	problem, why := "its archive is missing", "its archive is missing"
	for round := range 2 {
		set, err := s.rebuild(t)
		splitCheck(t, err)
		for _, tenant := range set.Tenants {
			if want := tenant.ID == s.added; want != (tenant.Problem == problem) || !want && tenant.Problem != "" {
				t.Fatalf("round %d, tenant %s: %q", round, tenant.ID, tenant.Problem)
			}
		}
		if r, err := s.recover(t); err != nil || len(r.Closed) != 1 || !strings.Contains(r.Closed[s.added], why) {
			t.Fatalf("round %d: closed %v (%v)", round, r.Closed, err)
		}
		a, err = s.open(t)
		splitCheck(t, err)
		s.running(t, a, s.original)
		for _, owner := range append(a.cells(), a) {
			splitCheck(t, backup.Acknowledge(ctx, owner.DB, owner.Audit, "admin", true))
		}
		before := s.site.clk.Now()
		s.site.clk.Advance(time.Hour)
		_, err = a.backupInstallation(ctx, "system")
		splitCheck(t, err)
		if last, err := backup.LastComplete(ctx, a.DB.SQL()); err != nil || !last.After(before) || openAlert(t, a, "system", "backup_set_incomplete") != "" {
			t.Fatalf("round %d: no complete backup without the lost tenant (%v)", round, err)
		}
		// A passing failure still makes a backup incomplete, and only that is named.
		s.site.clk.Advance(time.Hour)
		child := a.child(withID(s.original))
		child.admission.fence()
		names, err := store.TenantTitles(ctx, a.DB.SQL())
		splitCheck(t, err)
		if _, err = a.backupInstallation(ctx, "system"); err == nil || !strings.Contains(err.Error(), names[s.original]) || strings.Contains(err.Error(), names[s.added]) {
			t.Fatalf("round %d: %v", round, err)
		}
		child.admission.reopen()
		s.site.clk.Advance(time.Hour)
		s = c.lose(t, a)
		if _, err := backup.ReadManifest(ctx, s.backups); err != nil {
			t.Fatal(err)
		}
		problem, why = backup.LeftOut, backup.LeftOut
	}
}

// A deletion that waited when the backup was made does not take place on the
// restored server. The tenant stays suspended until somebody orders it again.
func TestRestoreErasesNoTenant(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	c := newCrashSite(t)
	a, err := c.open(t)
	splitCheck(t, err)
	admin, err := signInTo(ctx, a, "admin", c.password, c.original)
	splitCheck(t, err)
	admin.must(t, 200, "POST", "/api/v1/tenants/state", map[string]any{"id": c.added, "previousState": "active", "state": "suspended"})
	a.TenantsPass(ctx)
	a.TenantsPass(ctx)
	c.running(t, a, c.original)
	due := c.site.clk.Now().Add(48 * time.Hour)
	splitCheck(t, a.DB.Tx(ctx, func(tx *sql.Tx) error {
		now := c.site.clk.Now()
		return errors.Join(store.ChangeTenantState(ctx, tx, c.added, "suspended", "deleting", now),
			store.BeginTenantTransition(ctx, tx, store.TenantTransition{TenantID: c.added, Kind: store.TenantDeleting, Actor: "admin", Started: now, Due: due}))
	}))
	s := c.lose(t, a)
	s.site.clk.Advance(72 * time.Hour)
	set, err := s.rebuild(t)
	splitCheck(t, err)
	for _, tenant := range set.Tenants {
		if tenant.Problem != "" || tenant.ID == s.added && tenant.State != "suspended" {
			t.Fatalf("restored %+v", tenant)
		}
	}
	a = s.start(t)
	defer func() { _ = a.release() }()
	admin, err = signInTo(ctx, a, "admin", s.password, s.original)
	splitCheck(t, err)
	row, err := store.GetTenant(ctx, a.DB.SQL(), s.added)
	splitCheck(t, err)
	const page = "/api/v1/installation/backup"
	ended, _ := admin.must(t, 200, "GET", page, nil)["endedDeletions"].([]any)
	if len(ended) != 1 || fmt.Sprint(ended[0]) != fmt.Sprint(map[string]any{"tenantId": s.added, "name": row.Name, "due": due.UTC().Format(time.RFC3339)}) {
		t.Fatalf("the review names %v", ended)
	}
	if n := textRows(t, ctx, a.DB.SQL(), `SELECT object_id FROM audit_log WHERE actor='system:restore' AND action='tenant.deletion_cancelled'`); len(n) != 1 || !strings.Contains(n[0], s.added) {
		t.Fatalf("audit entries for %v", n)
	}
	// Until the review nothing about the tenants changes, and the answer says why.
	for path, body := range map[string]map[string]any{
		"create":  {"name": "Third tenant", "adminUsername": "admin", "backupRetentionDays": 30},
		"state":   {"id": s.added, "previousState": "suspended", "state": "active"},
		"restore": {"id": s.added, "operation": "checkpoint"},
	} {
		if v := admin.must(t, 409, "POST", "/api/v1/tenants/"+path, body); !strings.Contains(fmt.Sprint(v["error"]), "Open Settings, Backup and release the installation first") {
			t.Errorf("%s during the review: %v", path, v)
		}
	}
	admin.must(t, 204, "POST", "/api/v1/installation/restore/acknowledge", map[string]any{"inventoryReviewed": true})
	folder := filepath.Dir(filepath.Dir(s.paths[2]))
	for range 6 {
		s.site.clk.Advance(30 * time.Minute)
		a.TenantsPass(ctx)
	}
	row, err = store.GetTenant(ctx, a.DB.SQL(), s.added)
	splitCheck(t, err)
	if _, err := os.Stat(s.paths[2]); err != nil || row.State != "suspended" {
		t.Fatalf("the tenant is %s, its database in %s: %v", row.State, folder, err)
	}
	admin, err = signInTo(ctx, a, "admin", s.password, s.original)
	splitCheck(t, err)
	if ended, _ := admin.must(t, 200, "GET", page, nil)["endedDeletions"].([]any); len(ended) != 0 {
		t.Fatalf("still shown after the release: %v", ended)
	}
}

// holdRestored puts databases on the hold that a restore leaves.
func holdRestored(t *testing.T, owners ...*App) (release func()) {
	t.Helper()
	for _, owner := range owners {
		splitCheck(t, owner.Audit.RaiseAlert(t.Context(), owner.DB.SQL(), "system", "restore", backup.ConditionRestored, "fixture"))
	}
	return func() {
		t.Helper()
		for _, owner := range owners {
			splitCheck(t, backup.Acknowledge(t.Context(), owner.DB, owner.Audit, "admin", true))
		}
	}
}

// People sign in with Microsoft to review a restore. The hold of one tenant
// does not matter to those of another.
func checkSignInOnHold(t *testing.T, live *App, after func(*App) *authn.Session, added string) {
	t.Helper()
	ctx := t.Context()
	clk := live.Platform.Auth.Clock.(*clock.Fake)
	everything := append([]*App{live}, live.cells()...)
	for _, owner := range everything {
		release := holdRestored(t, owner)
		if s := after(live); len(s.TenantIDs) != 2 {
			t.Fatalf("on hold, the administrator reaches %v", s.TenantIDs)
		} else {
			splitCheck(t, live.Auth.Logout(ctx, s.Token, s.User.ID))
		}
		release()
		clk.Advance(time.Minute)
	}
	// An administrator of one tenant only signs in and releases that tenant.
	release := holdRestored(t, everything...)
	assigned, err := store.AllRoleMappings(ctx, live.DB.SQL())
	splitCheck(t, err)
	assign := func(rows ...store.TenantRoleMapping) {
		t.Helper()
		splitCheck(t, live.DB.Tx(ctx, func(tx *sql.Tx) error {
			_, err := tx.ExecContext(ctx, `DELETE FROM tenant_role_mappings`)
			for _, row := range rows {
				err = errors.Join(err, store.CreateTenantRoleMapping(ctx, tx, row))
			}
			return err
		}))
	}
	own := assigned[0]
	own.Target, own.Role = added, "admin"
	assign(own)
	respond, _ := directoryAnswers.Load(t)
	out, err := live.API.ConvertedSignIn(ctx, respond.(func(authn.Departure, error) authn.Callback)(live.API.SignIn.StartConvertedSignIn(ctx)))
	splitCheck(t, err)
	if out.Session == nil || out.Session.PlatformAdmin || out.Session.ActiveTenantID != added || len(out.Session.TenantIDs) != 1 {
		t.Fatalf("the administrator of one tenant: %+v", out)
	}
	restoreClient{live, *out.Session}.must(t, 204, "POST", "/api/v1/restore/acknowledge", map[string]any{"inventoryReviewed": true, "revocationsReconciled": true})
	for _, owner := range everything {
		held, err := backup.Quarantined(ctx, owner.DB.SQL())
		splitCheck(t, err)
		if released := owner.Cell != nil && string(owner.ID) == added; held == released {
			t.Fatalf("hold %t after the release of one tenant", held)
		}
	}
	splitCheck(t, live.Auth.Logout(ctx, out.Session.Token, out.Session.User.ID))
	assign(assigned...)
	release()
	clk.Advance(time.Minute)
}

func TestLDAPSignInOnHold(t *testing.T) {
	t.Parallel()
	f := newFollowSite(t)
	holdRestored(t, append([]*App{f.a}, f.a.cells()...)...)
	if s, err := f.login(); err != nil || s.ActiveTenantID != followTenant {
		t.Fatalf("got %q (%v)", s.ActiveTenantID, err)
	}
}
