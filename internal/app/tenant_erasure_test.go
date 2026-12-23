package app

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"errors"
	"maps"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/cellpath"
	"github.com/Rismondo-NET/VERNIMP/internal/erasure"
	"github.com/Rismondo-NET/VERNIMP/internal/keystore"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

var errInterrupted = errors.New("interrupted")

func putKey(ctx context.Context, owner *App) (id, object string, err error) {
	object = store.NewID("ord")
	id, err = owner.Keys.Put(ctx, owner.DB.SQL(), object, keystore.PurposeCertificateKey, vault.SecretString("test only"))
	return id, object, err
}

// eraseKey deletes a key as a permanent certificate deletion does. fail ends
// the transaction after the intent is on disk, as a crash would.
func eraseKey(ctx context.Context, owner *App, id, object string, fail error) error {
	return owner.DB.Tx(ctx, func(tx *sql.Tx) error {
		k := erasure.Key{SecretID: id, Fingerprint: "fp-invented"}
		if err := erasure.Record(ctx, tx, owner.DB.Path(), owner.Keys, owner.Audit, []erasure.Key{k}); err != nil {
			return err
		}
		if fail != nil {
			return fail
		}
		if err := owner.Keys.Delete(ctx, tx, id, object, keystore.PurposeCertificateKey); err != nil {
			return err
		}
		return owner.Audit.AppendTx(ctx, tx, erasure.ErasedEvent("system", "cert_invented", k))
	})
}

func holdsKey(t *testing.T, owner *App, id string) bool {
	t.Helper()
	_, err := store.GetSecret(t.Context(), owner.DB.SQL(), id)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		t.Fatal(err)
	}
	return err == nil
}

func (c *crashSite) tenant(t *testing.T, a *App, id string) *App {
	t.Helper()
	for _, child := range a.splitCells {
		if string(child.ID) == id {
			return child
		}
	}
	t.Fatal("tenant is not open")
	return nil
}

// TestTenantErasure stops, crashes and restarts tenants that hold a ledger of
// permanently deleted keys.
func TestTenantErasure(t *testing.T) {
	t.Parallel()
	c := newCrashSite(t)
	clean, launch := c.save(t), c.launch
	added := c.paths[2]
	ledger := added + erasure.Suffix
	run := func(name string, test func(*testing.T)) {
		t.Run(name, func(t *testing.T) {
			c.launch = launch
			c.restore(t, clean)
			test(t)
		})
	}
	erase := func(t *testing.T, owner *App) string {
		t.Helper()
		id, object, err := putKey(t.Context(), owner)
		splitCheck(t, err)
		splitCheck(t, eraseKey(t.Context(), owner, id, object, nil))
		splitCheck(t, erasure.Truncate(t.Context(), owner.DB, owner.Audit))
		return id
	}
	stop := func(t *testing.T, a *App) splitStop {
		t.Helper()
		s, err := c.storage().stop(t.Context(), a)
		splitCheck(t, err)
		c.launch.Previous = s.digest()
		return s
	}
	// gone opens the installation and expects every tenant without the keys.
	gone := func(t *testing.T, keys map[string][]string) *App {
		t.Helper()
		a, err := c.open(t)
		splitCheck(t, err)
		c.running(t, a, c.original, c.added)
		for tenant, ids := range keys {
			for _, id := range ids {
				if holdsKey(t, c.tenant(t, a, tenant), id) {
					t.Fatal("an erased key came back")
				}
			}
		}
		return a
	}
	run("clean stop", func(t *testing.T) {
		a, err := c.open(t)
		splitCheck(t, err)
		keys := map[string][]string{
			c.original: {erase(t, c.tenant(t, a, c.original))},
			c.added:    {erase(t, c.tenant(t, a, c.added)), erase(t, c.tenant(t, a, c.added))},
		}
		stop(t, a)
		splitCheck(t, c.launch.CheckRestart(t.Context(), c.cfg, c.opt.Clock))
		a = gone(t, keys)
		// A further erasure extends the same ledger.
		keys[c.added] = append(keys[c.added], erase(t, c.tenant(t, a, c.added)))
		stop(t, a)
		// The strict start, without isolation of single tenants.
		a, err = c.launch.open(t.Context(), c.cfg, c.opt)
		splitCheck(t, err)
		stop(t, a)
		a = gone(t, keys)
		splitCheck(t, a.release())
	})
	run("pending erasure at a clean stop", func(t *testing.T) {
		a, err := c.open(t)
		splitCheck(t, err)
		owner := c.tenant(t, a, c.added)
		id, object, err := putKey(t.Context(), owner)
		splitCheck(t, err)
		if err := eraseKey(t.Context(), owner, id, object, errInterrupted); !errors.Is(err, errInterrupted) {
			t.Fatal(err)
		}
		stop(t, a)
		splitCheck(t, gone(t, map[string][]string{c.added: {id}}).release())
	})
	run("offline copy", func(t *testing.T) {
		a, err := c.open(t)
		splitCheck(t, err)
		id := erase(t, c.tenant(t, a, c.added))
		stop(t, a)
		dir := t.TempDir()
		splitCheck(t, os.Chmod(dir, 0700))
		ctx := t.Context()
		splitCheck(t, c.launch.ExportStopped(ctx, c.cfg, c.opt.Clock, dir, always))
		splitCheck(t, c.launch.CheckStoppedCopy(ctx, c.cfg, c.opt.Clock, dir, always))
		splitCheck(t, c.launch.CheckUpgradeSource(ctx, c.cfg, c.opt.Clock, dir, always))
		want, err := os.ReadFile(ledger)
		splitCheck(t, err)
		copied := filepath.Join(dir, "tenant-"+c.added+".db"+erasure.Suffix)
		if got, err := os.ReadFile(copied); err != nil || !bytes.Equal(got, want) {
			t.Fatal("the copy has no exact ledger", err)
		}
		splitCheck(t, os.WriteFile(copied, want[:len(want)-1], 0600))
		if c.launch.CheckStoppedCopy(ctx, c.cfg, c.opt.Clock, dir, always) == nil {
			t.Fatal("a copy with a shortened ledger was accepted")
		}
		splitCheck(t, os.WriteFile(copied, want, 0600))
		splitCheck(t, os.Remove(ledger))
		if c.launch.CheckRestart(ctx, c.cfg, c.opt.Clock) == nil {
			t.Fatal("a missing ledger was accepted")
		}
		if c.launch.CheckUpgradeSource(ctx, c.cfg, c.opt.Clock, dir, always) == nil {
			t.Fatal("an upgrade accepted a missing ledger")
		}
		splitCheck(t, c.launch.RepairStopped(ctx, c.cfg, c.opt.Clock, dir, always))
		// A ledger that the stop does not record blocks a repair.
		stray := c.paths[1] + erasure.Suffix
		splitCheck(t, os.WriteFile(stray, want, 0600))
		splitCheck(t, os.Remove(ledger))
		if c.launch.RepairStopped(ctx, c.cfg, c.opt.Clock, dir, always) == nil {
			t.Fatal("a repair ignored an unrecorded ledger")
		}
		splitCheck(t, os.Remove(stray))
		for _, name := range []string{added, added + ".audit-anchor"} {
			splitCheck(t, os.Remove(name))
		}
		splitCheck(t, c.launch.RepairMissingStopped(ctx, c.cfg, c.opt.Clock, dir, always))
		// An upgrade carries the ledger over and needs it unchanged.
		const target = "0.1.38"
		pkg := sha256.Sum256([]byte("fixture package"))
		splitCheck(t, os.WriteFile(ledger, want[:len(want)-1], 0600))
		if _, err := c.launch.CommitTenantUpgrade(ctx, c.cfg, c.opt.Clock, target, pkg, dir, always); err == nil {
			t.Fatal("an upgrade accepted a shortened ledger")
		}
		splitCheck(t, os.WriteFile(ledger, want, 0600))
		next, err := c.launch.CommitTenantUpgrade(ctx, c.cfg, c.opt.Clock, target, pkg, dir, always)
		splitCheck(t, err)
		version := c.opt.Version
		defer func() { c.opt.Version = version }()
		c.launch.Version, c.launch.Previous, c.opt.Version = target, next, target
		splitCheck(t, gone(t, map[string][]string{c.added: {id}}).release())
	})

	// Every step of an erasure, with a run that ends there. The step may also
	// follow an idle moment whose exact image is recorded.
	for _, step := range []struct {
		name   string
		erased bool // the crash happened after the intent was complete
		run    func(t *testing.T, a, owner *App) string
	}{
		{"ledger created", false, func(t *testing.T, _, owner *App) string {
			id, _, err := putKey(t.Context(), owner)
			splitCheck(t, err)
			splitCheck(t, os.WriteFile(owner.DB.Path()+erasure.Suffix, []byte("VERNIMP era"), 0600))
			return id
		}},
		{"entry torn", false, func(t *testing.T, a, owner *App) string {
			erase(t, owner)
			id, object, err := putKey(t.Context(), owner)
			splitCheck(t, err)
			idle(t, a)
			if err := eraseKey(t.Context(), owner, id, object, errInterrupted); !errors.Is(err, errInterrupted) {
				t.Fatal(err)
			}
			name := owner.DB.Path() + erasure.Suffix
			info, err := os.Stat(name)
			splitCheck(t, err)
			splitCheck(t, os.Truncate(name, info.Size()-20))
			return id
		}},
		{"intent recorded", true, func(t *testing.T, a, owner *App) string {
			erase(t, owner)
			id, object, err := putKey(t.Context(), owner)
			splitCheck(t, err)
			idle(t, a)
			if err := eraseKey(t.Context(), owner, id, object, errInterrupted); !errors.Is(err, errInterrupted) {
				t.Fatal(err)
			}
			return id
		}},
		{"deletion committed", true, func(t *testing.T, _, owner *App) string {
			id, object, err := putKey(t.Context(), owner)
			splitCheck(t, err)
			splitCheck(t, eraseKey(t.Context(), owner, id, object, nil))
			return id
		}},
		{"log emptied", true, func(t *testing.T, _, owner *App) string { return erase(t, owner) }},
	} {
		run("crash: "+step.name, func(t *testing.T) {
			// A crash records no head after the step.
			a, err := c.open(t)
			splitCheck(t, err)
			id := step.run(t, a, c.tenant(t, a, c.added))
			splitCheck(t, a.release())
			for range 2 { // the recovered state survives a further crash
				r, err := c.recover(t)
				splitCheck(t, err)
				if len(r.Closed) != 0 {
					t.Fatalf("closed %q", r.Closed)
				}
				a, err = c.open(t)
				splitCheck(t, err)
				c.running(t, a, c.original, c.added)
				if holdsKey(t, c.tenant(t, a, c.added), id) == step.erased {
					t.Fatalf("erased %t, want %t", !step.erased, step.erased)
				}
				splitCheck(t, a.release())
			}
			_, err = c.recover(t)
			splitCheck(t, err)
			a, err = c.open(t)
			splitCheck(t, err)
			owner := c.tenant(t, a, c.added)
			// The ledger still works.
			next := erase(t, owner)
			stop(t, a)
			splitCheck(t, gone(t, map[string][]string{c.added: {next}}).release())
		})
	}

	// A ledger that cannot be right closes the tenant, after a crash and after
	// a clean stop, until the right one is back.
	for _, tc := range []struct {
		name   string
		change func(t *testing.T, older []byte)
	}{
		{"missing", func(t *testing.T, _ []byte) { splitCheck(t, os.Remove(ledger)) }},
		{"older", func(t *testing.T, older []byte) { splitCheck(t, os.WriteFile(ledger, older, 0600)) }},
		{"of another tenant", func(t *testing.T, _ []byte) {
			raw, err := os.ReadFile(c.paths[1] + erasure.Suffix)
			splitCheck(t, err)
			splitCheck(t, os.WriteFile(ledger, raw, 0600))
		}},
		{"changed", func(t *testing.T, _ []byte) {
			raw, err := os.ReadFile(ledger)
			splitCheck(t, err)
			raw[len(raw)-3] ^= 1
			splitCheck(t, os.WriteFile(ledger, raw, 0600))
		}},
		{"linked", func(t *testing.T, _ []byte) { splitCheck(t, os.Link(ledger, ledger+".held")) }},
	} {
		for _, crash := range []bool{true, false} {
			name := tc.name + " after a clean stop"
			if crash {
				name = tc.name + " after a crash"
			}
			run(name, func(t *testing.T) {
				a, err := c.open(t)
				splitCheck(t, err)
				other := erase(t, c.tenant(t, a, c.original))
				first := erase(t, c.tenant(t, a, c.added))
				older, err := os.ReadFile(ledger)
				splitCheck(t, err)
				second := erase(t, c.tenant(t, a, c.added))
				if crash {
					splitCheck(t, a.release())
				} else {
					stop(t, a)
				}
				intact, err := os.ReadFile(ledger)
				splitCheck(t, err)
				tc.change(t, older)
				closed := func(t *testing.T) {
					t.Helper()
					a, err := c.open(t)
					splitCheck(t, err)
					c.running(t, a, c.original)
					if holdsKey(t, c.tenant(t, a, c.original), other) {
						t.Fatal("an erased key came back")
					}
					if got := openTenantAlert(t, a, c.added); got != string(faultLedger) {
						t.Fatalf("alert %q", got)
					}
					splitCheck(t, a.release())
				}
				if crash {
					r, err := c.recover(t)
					splitCheck(t, err)
					if len(r.Closed) != 1 || r.Closed[c.added] != string(faultLedger) {
						t.Fatalf("closed %q", r.Closed)
					}
				} else if c.launch.CheckRestart(t.Context(), c.cfg, c.opt.Clock) == nil {
					t.Fatal("repair and upgrade checks accepted the ledger")
				}
				closed(t)
				_ = os.Remove(ledger + ".held")
				splitCheck(t, os.WriteFile(ledger, intact, 0600))
				r, err := c.recover(t)
				splitCheck(t, err)
				if len(r.Closed) != 0 {
					t.Fatalf("the right ledger was refused: %q", r.Closed)
				}
				splitCheck(t, gone(t, map[string][]string{c.added: {first, second}, c.original: {other}}).release())
			})
		}
	}
	run("lost intent", func(t *testing.T) {
		// The database knows nothing of an intent whose deletion never
		// committed. The recorded idle state still names it.
		a, err := c.open(t)
		splitCheck(t, err)
		owner := c.tenant(t, a, c.added)
		erase(t, owner)
		older, err := os.ReadFile(ledger)
		splitCheck(t, err)
		id, object, err := putKey(t.Context(), owner)
		splitCheck(t, err)
		if err := eraseKey(t.Context(), owner, id, object, errInterrupted); !errors.Is(err, errInterrupted) {
			t.Fatal(err)
		}
		idle(t, a)
		splitCheck(t, a.release())
		splitCheck(t, os.WriteFile(ledger, older, 0600))
		r, err := c.recover(t)
		splitCheck(t, err)
		if len(r.Closed) != 1 || r.Closed[c.added] != string(faultLedger) {
			t.Fatalf("closed %q", r.Closed)
		}
	})
	run("replaced while running", func(t *testing.T) {
		a, err := c.open(t)
		splitCheck(t, err)
		owner := c.tenant(t, a, c.added)
		erase(t, owner)
		older, err := os.ReadFile(ledger)
		splitCheck(t, err)
		erase(t, owner)
		splitCheck(t, os.WriteFile(ledger, older, 0600))
		if !a.initialPair.live.capture(a, t.Context()) || a.initialPair.live.observation() == "published" {
			t.Fatal("an older ledger was recorded as an idle state")
		}
		if _, err := c.storage().stop(t.Context(), a); err == nil {
			t.Fatal("an older ledger was recorded in a clean stop")
		}
		r, err := c.recover(t)
		splitCheck(t, err)
		if len(r.Closed) != 1 || r.Closed[c.added] != string(faultLedger) {
			t.Fatalf("closed %q", r.Closed)
		}
	})
	run("older database with its ledger", func(t *testing.T) {
		a, err := c.open(t)
		splitCheck(t, err)
		owner := c.tenant(t, a, c.added)
		id, object, err := putKey(t.Context(), owner)
		splitCheck(t, err)
		erase(t, owner)
		stop(t, a)
		old := c.save(t)
		c.interrupt(t, func(a *App) {
			splitCheck(t, eraseKey(t.Context(), c.tenant(t, a, c.added), id, object, nil))
		})
		_ = os.Remove(added + "-wal")
		_ = os.Remove(added + "-shm")
		for _, name := range []string{added, added + ".audit-anchor", ledger} {
			splitCheck(t, os.WriteFile(name, old[name], 0600))
		}
		r, err := c.recover(t)
		splitCheck(t, err)
		if r.Closed[c.added] != string(faultOlder) {
			t.Fatalf("a database from before the erasure was accepted: %q", r.Closed)
		}
	})
	run("platform", func(t *testing.T) {
		c.interrupt(t, func(*App) {})
		splitCheck(t, os.WriteFile(c.paths[0]+erasure.Suffix, []byte("VERNIMP erasures 1\n"), 0600))
		if _, err := c.recover(t); err == nil || !strings.Contains(err.Error(), "platform") {
			t.Fatal("a ledger beside the platform database was accepted", err)
		}
	})
}

// idle records the exact image of an idle moment, as the service does.
func idle(t *testing.T, a *App) {
	t.Helper()
	if !a.initialPair.live.capture(a, t.Context()) || a.initialPair.live.observation() != "published" {
		t.Fatal("no checkpoint of an idle installation with a ledger")
	}
}

// TestConvertedErasure ends the first run of a converted installation around
// the moment its default tenant takes over the ledger of deleted keys. Until
// then the ledger carries the identity from before the conversion.
func TestConvertedErasure(t *testing.T) {
	t.Parallel()
	var keys []string
	var older []byte
	c := convertCrashSiteWith(t, func(a *App) {
		for range 2 {
			var err error
			older, err = os.ReadFile(a.DB.Path() + erasure.Suffix)
			if err != nil && !errors.Is(err, os.ErrNotExist) {
				t.Fatal(err)
			}
			id, object, err := putKey(t.Context(), a)
			splitCheck(t, err)
			splitCheck(t, eraseKey(t.Context(), a, id, object, nil))
			splitCheck(t, erasure.Truncate(t.Context(), a.DB, a.Audit))
			keys = append(keys, id)
		}
	})
	launch, databases := c.launch, filepath.Dir(c.cfg.Database)
	ledger := c.cfg.Database + erasure.Suffix
	converted := c.save(t)
	a, err := c.open(t)
	splitCheck(t, err)
	c.original = string(a.splitCells[0].ID)
	splitCheck(t, a.release()) // without a record of the new heads
	first := c.save(t)
	if bytes.Equal(first[ledger], converted[ledger]) {
		t.Fatal("the first run did not take the ledger over")
	}
	// spent is the state after the launch was used, with the databases as the
	// conversion left them.
	spent := maps.Clone(first)
	for name := range spent {
		if strings.HasPrefix(name, databases+string(filepath.Separator)) {
			delete(spent, name)
		}
	}
	for name, raw := range converted {
		if strings.HasPrefix(name, databases+string(filepath.Separator)) {
			spent[name] = raw
		}
	}
	run := func(name string, files map[string][]byte, test func(*testing.T)) {
		t.Run(name, func(t *testing.T) {
			c.launch, c.added = launch, ""
			c.restore(t, files)
			test(t)
		})
	}
	// works recovers, opens the tenant and uses its ledger further.
	works := func(t *testing.T) {
		t.Helper()
		r, err := c.recover(t)
		splitCheck(t, err)
		if len(r.Closed) != 0 {
			t.Fatalf("closed %q", r.Closed)
		}
		if left, err := filepath.Glob(filepath.Join(databases, ".erasures-*")); err != nil || len(left) != 0 {
			t.Fatal("an interrupted copy of the ledger stayed", err)
		}
		a, err := c.open(t)
		splitCheck(t, err)
		c.running(t, a, c.original)
		owner := c.tenant(t, a, c.original)
		state, err := erasure.Check(t.Context(), owner.DB.SQL(), owner.DB.Path(), owner.Keys.Vault)
		if err != nil || state.Size != int64(len(converted[ledger])) {
			t.Fatal("the ledger changed its content", err)
		}
		var adopted, entries int
		splitCheck(t, owner.DB.SQL().QueryRowContext(t.Context(), `SELECT count(*),coalesce(max(json_extract(detail,'$.entries')),0) FROM audit_log WHERE action=?`, erasure.ActionAdopted).Scan(&adopted, &entries))
		if adopted != 1 || entries != len(keys) {
			t.Fatalf("%d records of the takeover with %d keys", adopted, entries)
		}
		id, object, err := putKey(t.Context(), owner)
		splitCheck(t, err)
		splitCheck(t, eraseKey(t.Context(), owner, id, object, nil))
		splitCheck(t, a.release())
		_, err = c.recover(t)
		splitCheck(t, err)
		a, err = c.open(t)
		splitCheck(t, err)
		for _, key := range append([]string{id}, keys...) {
			if holdsKey(t, c.tenant(t, a, c.original), key) {
				t.Fatal("an erased key came back")
			}
		}
		stop, err := c.storage().stop(t.Context(), a)
		splitCheck(t, err)
		c.launch.Previous = stop.digest()
		splitCheck(t, c.launch.CheckRestart(t.Context(), c.cfg, c.opt.Clock))
	}
	// refused keeps the tenant closed until the right ledger is back.
	refused := func(t *testing.T, id string) {
		t.Helper()
		r, err := c.recover(t)
		splitCheck(t, err)
		if len(r.Closed) != 1 || r.Closed[id] != string(faultLedger) {
			t.Fatalf("closed %q", r.Closed)
		}
	}
	run("killed before", spent, works)
	for name, raw := range map[string][]byte{"empty": nil, "torn": first[ledger][:40], "complete": first[ledger]} {
		run("killed during, new copy "+name, spent, func(t *testing.T) {
			splitCheck(t, os.WriteFile(filepath.Join(databases, ".erasures-123"), raw, 0600))
			works(t)
		})
	}
	run("killed after", spent, func(t *testing.T) {
		splitCheck(t, os.WriteFile(ledger, first[ledger], 0600))
		works(t)
	})
	run("killed later", first, works)

	changed := bytes.Clone(converted[ledger])
	changed[len(changed)-3] ^= 1
	for name, raw := range map[string][]byte{
		"older":     older,
		"shortened": converted[ledger][:len(converted[ledger])-1],
		"emptied":   nil,
		"changed":   changed,
		"missing":   {},
	} {
		run(name+" before the takeover", spent, func(t *testing.T) {
			if name == "missing" {
				splitCheck(t, os.Remove(ledger))
			} else {
				splitCheck(t, os.WriteFile(ledger, raw, 0600))
			}
			refused(t, c.original)
			a, err := c.open(t)
			splitCheck(t, err)
			c.running(t, a)
			splitCheck(t, a.release())
			splitCheck(t, os.WriteFile(ledger, converted[ledger], 0600))
			works(t)
		})
	}
	run("previous ledger after the takeover", first, func(t *testing.T) {
		splitCheck(t, os.WriteFile(ledger, converted[ledger], 0600))
		refused(t, c.original)
	})
	run("previous ledger after a recovery", spent, func(t *testing.T) {
		_, err := c.recover(t)
		splitCheck(t, err)
		splitCheck(t, os.WriteFile(ledger, converted[ledger], 0600))
		a, err := c.open(t)
		splitCheck(t, err)
		c.running(t, a)
		splitCheck(t, a.release())
		refused(t, c.original)
	})
	run("previous ledger beside another tenant", first, func(t *testing.T) {
		_, err := c.recover(t)
		splitCheck(t, err)
		c.interrupt(t, func(a *App) {
			c.added = checkMigratedAdmin(t, a, c.password, c.original)
			row, err := store.GetTenant(t.Context(), a.Platform.DB.SQL(), c.added)
			splitCheck(t, err)
			path, err := cellpath.CellPath(c.cfg.Database, row)
			splitCheck(t, err)
			splitCheck(t, os.WriteFile(path+erasure.Suffix, converted[ledger], 0600))
		})
		refused(t, c.added)
	})
	// The process ends at any moment of its first run.
	t.Run("killed at any moment", func(t *testing.T) {
		reached := 0
		used := filepath.Join(launch.First, "migration.first-start.spent")
		for i := range 12 {
			c.launch, c.added = launch, ""
			c.restore(t, converted)
			c.after = func() bool { _, err := os.Stat(used); return err == nil }
			_, last := c.killed(t, false, false, "begin", time.Duration(i)*6*time.Millisecond)
			c.after = nil
			if i%2 == 1 {
				// The recovery is interrupted as well.
				c.killed(t, true, false, "begin", time.Duration(i)*12*time.Millisecond)
			}
			raw, err := os.ReadFile(ledger)
			splitCheck(t, err)
			r, err := c.recover(t)
			splitCheck(t, err)
			t.Logf("ended after %q, taken over %t, unspent %t", last, !bytes.Equal(raw, converted[ledger]), r.Unspent)
			if r.Unspent {
				continue
			}
			reached++
			if len(r.Closed) != 0 {
				t.Fatalf("closed %q", r.Closed)
			}
			a, err := c.open(t)
			splitCheck(t, err)
			c.running(t, a, c.original)
			splitCheck(t, a.release())
		}
		if reached == 0 {
			t.Fatal("no run was ended after its launch was used")
		}
	})
}
