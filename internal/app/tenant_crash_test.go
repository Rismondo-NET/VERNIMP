package app

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/splitrecovery"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/tenancy"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

// crashSite is a converted installation with an original and an added tenant,
// stopped cleanly. launch names that stop.
type crashSite struct {
	site     *site
	launch   TenantLaunch
	cfg      Config
	opt      Options
	password string
	original string // tenant IDs
	added    string
	paths    [3]string   // platform, original, added
	after    func() bool // delays the end of a killed process until it holds
}

func (c *crashSite) storage() splitRuntimeStore { return c.launch.storage(c.cfg) }

// convertCrashSite runs the real local conversion and leaves its first launch
// unspent.
func convertCrashSite(t *testing.T) *crashSite { return convertCrashSiteWith(t, nil) }

// convertCrashSiteWith converts an installation that did some work before.
func convertCrashSiteWith(t *testing.T, work func(*App)) *crashSite {
	t.Helper()
	ctx := t.Context()
	password := store.NewID("test")
	s := prepareRegisterSite(t, password).copySite(t)
	if work != nil {
		a := s.open()
		work(a)
		splitCheck(t, a.Close())
	}
	private := func() string { dir := t.TempDir(); splitCheck(t, os.Chmod(dir, 0700)); return dir }
	p := splitPreparationPaths{private(), private(), private()}
	inst, admin, token, err := PrepareTenantSource(ctx, s.cfg, s.clk, p.cold, "admin", vault.SecretString(password))
	splitCheck(t, err)
	defer token.Zero()
	for _, path := range []string{filepath.Join(p.attempt, "backup"), filepath.Join(p.state, "reserved"), filepath.Join(p.state, "restart")} {
		splitCheck(t, os.Mkdir(path, 0700))
	}
	storage := newRuntimeStore(t, splitRestartPaths{Original: s.cfg.Database, Attempt: p.attempt, State: p.state, KeyFile: s.cfg.KEKFile, Installation: inst})
	launch := tenantLaunchForTest(storage, "0.1.37")
	launch.First = private()
	opt := constructionOptions(s)
	opt.Version = launch.Version
	confirm := func(splitrecovery.Plan) (vault.Secret, error) {
		s.clk.Advance(time.Second)
		return vault.SecretString(password), nil
	}
	start := func(scope context.Context, attemptID string) (io.WriteCloser, io.ReadCloser, func() error, error) {
		exe, err := os.Executable()
		splitCheck(t, err)
		cmd := exec.CommandContext(scope, exe, "-test.run=^TestPrepareLocalConversion$", "--", "conversion-writer")
		cmd.Dir = private()
		cmd.Env = []string{"TEMP=" + cmd.Dir, "TMP=" + cmd.Dir, "TMPDIR=" + cmd.Dir}
		in, err := cmd.StdinPipe()
		splitCheck(t, err)
		out, err := cmd.StdoutPipe()
		splitCheck(t, err)
		splitCheck(t, cmd.Start())
		splitCheck(t, sendSplitFrame(in, conversionTestSetup{launch, s.cfg.Database, s.cfg.KEKFile, attemptID, s.clk.Now().UnixMilli()}))
		return in, out, cmd.Wait, nil
	}
	conversion := LocalConversion{Admin: admin, Name: "Default", Source: splitLoginSource, Cold: p.cold, Deadline: s.clk.Now().Add(time.Minute)}
	splitCheck(t, launch.Convert(ctx, s.cfg, opt, conversion, string(token.Reveal()), confirm, start))
	opt.Split = true
	return &crashSite{site: s, launch: launch, cfg: s.cfg, opt: opt, password: password}
}

// newCrashSite adds a second tenant and stops cleanly.
func newCrashSite(t *testing.T) *crashSite {
	t.Helper()
	ctx := t.Context()
	c := convertCrashSite(t)
	a, err := c.launch.open(ctx, c.cfg, c.opt)
	splitCheck(t, err)
	c.original = string(a.splitCells[0].ID)
	c.added = checkMigratedAdmin(t, a, c.password, c.original)
	a, err = a.reloadForStop(ctx, c.opt)
	splitCheck(t, err)
	c.paths[0] = a.DB.Path()
	for _, child := range a.splitCells {
		if child.Default {
			c.paths[1] = child.DB.Path()
		} else {
			c.paths[2] = child.DB.Path()
		}
	}
	stop, err := c.storage().stop(ctx, a)
	splitCheck(t, err)
	c.launch.First, c.launch.Previous = "", stop.digest()
	return c
}

// files are the paths that a run or a recovery can change.
func (c *crashSite) roots() []string {
	roots := []string{filepath.Dir(c.cfg.Database), c.launch.Records, c.launch.External}
	if c.launch.First != "" {
		roots = append(roots, c.launch.First)
	}
	return roots
}

func (c *crashSite) save(t *testing.T) map[string][]byte {
	t.Helper()
	files := make(map[string][]byte)
	for _, root := range c.roots() {
		splitCheck(t, filepath.WalkDir(root, func(path string, d os.DirEntry, err error) error {
			if err != nil || d.IsDir() {
				return err
			}
			files[path], err = os.ReadFile(path)
			return err
		}))
	}
	return files
}

func (c *crashSite) restore(t *testing.T, files map[string][]byte) {
	t.Helper()
	for _, root := range c.roots() {
		splitCheck(t, filepath.WalkDir(root, func(path string, d os.DirEntry, err error) error {
			if err != nil || d.IsDir() {
				return err
			}
			if _, ok := files[path]; !ok {
				return os.Remove(path)
			}
			return nil
		}))
	}
	for path, data := range files {
		splitCheck(t, os.MkdirAll(filepath.Dir(path), 0700))
		splitCheck(t, os.WriteFile(path, data, 0600))
	}
}

func always() bool { return true }

func (c *crashSite) open(t *testing.T) (*App, error) {
	t.Helper()
	opt := c.opt
	opt.live = &liveCheckpoint{}
	return c.launch.open(t.Context(), c.cfg, opt)
}

// interrupt starts the service, lets it work and ends it without a stop.
func (c *crashSite) interrupt(t *testing.T, work func(*App)) {
	t.Helper()
	a, err := c.open(t)
	splitCheck(t, err)
	work(a)
	if !a.initialPair.live.record(t.Context(), a) {
		t.Fatal("heads not recorded")
	}
	splitCheck(t, a.release())
}

func (c *crashSite) recover(t *testing.T) (CrashRecovery, error) {
	t.Helper()
	r, err := c.launch.RecoverCrash(t.Context(), c.cfg, c.opt.Clock, always)
	if err == nil && !r.Unspent {
		c.launch.First, c.launch.Previous = "", r.Stop
	}
	return r, err
}

func appendEvent(t *testing.T, owner *App) {
	t.Helper()
	splitCheck(t, owner.Audit.Append(t.Context(), audit.Event{Actor: "system", Action: "fixture.change", ObjectType: "fixture", ObjectID: "local", Outcome: "ok"}))
}

func addRunningJob(t *testing.T, owner *App) {
	t.Helper()
	_, err := owner.DB.SQL().ExecContext(t.Context(), `INSERT INTO jobs(id,kind,idempotency_key,subject_type,subject_id,state,next_run_ms,created_ms,updated_ms)
		VALUES('crash-test','test','crash-test','host','test','running',1,1,1)`)
	splitCheck(t, err)
}

func (c *crashSite) running(t *testing.T, a *App, want ...string) {
	t.Helper()
	got := make(map[string]bool)
	for _, child := range a.splitCells {
		got[string(child.ID)] = child.Available() && a.API.SessionCell(t.Context(), string(child.ID)) != nil
	}
	if len(got) != len(want) {
		t.Fatalf("%d tenants opened, want %d", len(got), len(want))
	}
	for _, id := range want {
		if !got[id] {
			t.Fatal("expected tenant is not available")
		}
	}
}

func openTenantAlert(t *testing.T, a *App, id string) string {
	t.Helper()
	alerts, err := store.ListAlerts(t.Context(), a.Platform.DB.SQL())
	splitCheck(t, err)
	for _, v := range alerts {
		if v.ObjectType == "tenant" && v.ObjectID == id && v.Condition == cellUnavailable && v.State == "open" {
			return v.Message
		}
	}
	return ""
}

func TestCrashRecovery(t *testing.T) {
	t.Parallel()
	c := newCrashSite(t)
	clean, launch := c.save(t), c.launch
	platform, original, added := c.paths[0], c.paths[1], c.paths[2]
	run := func(name string, test func(*testing.T)) {
		t.Run(name, func(t *testing.T) {
			c.launch = launch
			c.restore(t, clean)
			test(t)
		})
	}
	busy := func(t *testing.T) {
		c.interrupt(t, func(a *App) {
			for _, child := range a.splitCells {
				addRunningJob(t, child)
				appendEvent(t, child)
			}
			appendEvent(t, a)
		})
	}
	put := func(t *testing.T, path string, files map[string][]byte) {
		t.Helper()
		splitCheck(t, os.WriteFile(path, files[path], 0600))
		splitCheck(t, os.WriteFile(path+".audit-anchor", files[path+".audit-anchor"], 0600))
	}
	run("unfinished work", func(t *testing.T) {
		busy(t)
		r, err := c.recover(t)
		splitCheck(t, err)
		if r.Unspent || len(r.Closed) != 0 {
			t.Fatal("intact installation not recovered as a whole")
		}
		a, err := c.open(t)
		splitCheck(t, err)
		defer a.release()
		c.running(t, a, c.original, c.added)
		var n int
		splitCheck(t, a.Platform.DB.SQL().QueryRow(`SELECT count(*) FROM audit_log WHERE action='service.recovered'`).Scan(&n))
		if n != 1 {
			t.Fatal("recovery not audited")
		}
	})
	for _, tc := range []struct {
		name, path string
		change     func(*testing.T, string)
		want       tenantFault
	}{
		{"older added tenant", added, func(t *testing.T, path string) { put(t, path, clean) }, faultOlder},
		{"older original tenant", original, func(t *testing.T, path string) { put(t, path, clean) }, faultOlder},
		{"older database only", added, func(t *testing.T, path string) { splitCheck(t, os.WriteFile(path, clean[path], 0600)) }, faultOlder},
		{"another tenant's files", added, func(t *testing.T, path string) {
			for _, suffix := range []string{"", ".audit-anchor"} {
				raw, err := os.ReadFile(original + suffix)
				splitCheck(t, err)
				splitCheck(t, os.WriteFile(path+suffix, raw, 0600))
			}
		}, faultForeign},
		{"damaged database", added, func(t *testing.T, path string) {
			raw, err := os.ReadFile(path)
			splitCheck(t, err)
			splitCheck(t, os.WriteFile(path, append(raw[:len(raw)/2:len(raw)/2], bytes.Repeat([]byte{0xa5}, len(raw)-len(raw)/2)...), 0600))
		}, faultDamaged},
		{"missing database", added, func(t *testing.T, path string) { splitCheck(t, os.Remove(path)) }, faultFiles},
		{"missing audit head", added, func(t *testing.T, path string) { splitCheck(t, os.Remove(path+".audit-anchor")) }, faultFiles},
		{"foreign audit head", added, func(t *testing.T, path string) {
			splitCheck(t, os.WriteFile(path+".audit-anchor", []byte("1 "+strings.Repeat("0", 64)+" 1\n"), 0600))
		}, faultChain},
	} {
		run(tc.name, func(t *testing.T) {
			busy(t)
			current := c.save(t)
			tc.change(t, tc.path)
			id, other := c.added, c.original
			if tc.path == original {
				id, other = other, id
			}
			changed := c.save(t)
			r, err := c.recover(t)
			splitCheck(t, err)
			if len(r.Closed) != 1 || r.Closed[id] != string(tc.want) {
				t.Fatalf("closed %q", r.Closed)
			}
			a, err := c.open(t)
			splitCheck(t, err)
			c.running(t, a, other)
			if got := openTenantAlert(t, a, id); got != string(tc.want) {
				t.Fatalf("alert %q", got)
			}
			// A run with a closed tenant can be interrupted again. The
			// refused files stay refused and unchanged.
			splitCheck(t, a.release())
			for _, suffix := range []string{"", ".audit-anchor"} {
				raw, err := os.ReadFile(tc.path + suffix)
				if want, ok := changed[tc.path+suffix]; ok != (err == nil) || !bytes.Equal(raw, want) {
					t.Fatal("refused file changed")
				}
			}
			r, err = c.recover(t)
			splitCheck(t, err)
			if len(r.Closed) != 1 {
				t.Fatal("refused tenant opened after a second crash")
			}
			// The files of the interrupted run open the tenant again.
			c.interrupt(t, func(*App) {})
			put(t, tc.path, current)
			r, err = c.recover(t)
			splitCheck(t, err)
			if len(r.Closed) != 0 {
				t.Fatal("matching files refused")
			}
			a, err = c.open(t)
			splitCheck(t, err)
			defer a.release()
			c.running(t, a, c.original, c.added)
			if openTenantAlert(t, a, id) != "" {
				t.Fatal("alert stayed open")
			}
		})
	}
	// The files are intact here, so the advice about files would be wrong.
	run("damaged networks", func(t *testing.T) {
		c.interrupt(t, func(a *App) {
			_, err := a.Platform.DB.SQL().ExecContext(t.Context(), `INSERT INTO tenant_networks(tenant_id,environment,purpose,prefix,created_ms) VALUES(?,'lab','device','10.87.2.1/24',1)`, c.added)
			splitCheck(t, err)
		})
		r, err := c.recover(t)
		splitCheck(t, err)
		if len(r.Closed) != 1 || r.Closed[c.added] != string(faultNetwork) {
			t.Fatalf("closed %q", r.Closed)
		}
		c.interrupt(t, func(a *App) {
			c.running(t, a, c.original)
			if got := openTenantAlert(t, a, c.added); got != string(faultNetwork) {
				t.Fatalf("alert %q", got)
			}
			_, err := a.Platform.DB.SQL().ExecContext(t.Context(), `DELETE FROM tenant_networks WHERE tenant_id=?`, c.added)
			splitCheck(t, err)
		})
		r, err = c.recover(t)
		splitCheck(t, err)
		if len(r.Closed) != 0 {
			t.Fatalf("closed after the repair: %q", r.Closed)
		}
		a, err := c.open(t)
		splitCheck(t, err)
		defer a.release()
		c.running(t, a, c.original, c.added)
	})
	refused := func(t *testing.T) {
		t.Helper()
		if r, err := c.recover(t); !errors.Is(err, tenancy.ErrUnavailable) || r.Unspent || r.Stop != [32]byte{} {
			t.Fatal("unverified installation accepted")
		}
	}
	run("older platform", func(t *testing.T) {
		busy(t)
		current := c.save(t)
		put(t, platform, clean)
		refused(t)
		put(t, platform, current)
		_, err := c.recover(t)
		splitCheck(t, err)
	})
	run("everything older", func(t *testing.T) {
		busy(t)
		for _, path := range c.paths {
			put(t, path, clean)
		}
		refused(t)
	})
	run("changed record", func(t *testing.T) {
		busy(t)
		name := filepath.Join(c.launch.Records, progressName(c.launch.Previous))
		raw, err := os.ReadFile(name)
		splitCheck(t, err)
		raw[len(raw)/2] ^= 1
		splitCheck(t, os.WriteFile(name, raw, 0600))
		refused(t)
	})
	run("missing record", func(t *testing.T) {
		busy(t)
		splitCheck(t, os.Remove(filepath.Join(c.launch.Records, progressName(c.launch.Previous))))
		refused(t)
	})
	run("consumed without a writer", func(t *testing.T) {
		slot, dir, err := c.storage().open(t.Context())
		splitCheck(t, err)
		defer slot.Key.Zero()
		splitCheck(t, dir.Close())
		splitCheck(t, slot.Consume(t.Context(), c.launch.Previous))
		_, err = c.recover(t)
		splitCheck(t, err)
	})
	run("large database", func(t *testing.T) {
		grow := func(a *App) {
			for _, child := range a.splitCells {
				addRunningJob(t, child)
				_, err := child.DB.SQL().ExecContext(t.Context(), `UPDATE jobs SET state='succeeded',params=json_object('v',hex(randomblob(36*1024*1024)))`)
				splitCheck(t, err)
				appendEvent(t, child)
			}
		}
		c.interrupt(t, func(a *App) {
			grow(a)
			// The receipt of an idle moment still binds the exact files.
			if !a.initialPair.live.capture(a, t.Context()) || a.initialPair.live.observation() != "published" {
				t.Fatal("no checkpoint above 64 MiB")
			}
		})
		if info, err := os.Stat(added); err != nil || info.Size() <= 64<<20 {
			t.Fatal("the database is not above 64 MiB")
		}
		digest, err := c.launch.RecoverCheckpoint(t.Context(), c.cfg, c.opt.Clock, always)
		splitCheck(t, err)
		c.launch.Previous = digest
		c.interrupt(t, func(a *App) { appendEvent(t, a.splitCells[0]) })
		r, err := c.recover(t)
		splitCheck(t, err)
		if len(r.Closed) != 0 {
			t.Fatal("large tenant closed")
		}
		a, err := c.open(t)
		splitCheck(t, err)
		c.running(t, a, c.original, c.added)
		_, err = c.storage().stop(t.Context(), a)
		splitCheck(t, err)
	})
	run("not consumed", func(t *testing.T) {
		if r, err := c.recover(t); err != nil || !r.Unspent {
			t.Fatal("unused launch not recognised", err)
		}
	})
	run("interrupted writes", func(t *testing.T) {
		busy(t)
		live := ".live-" + strings.TrimSuffix(strings.TrimPrefix(progressName(c.launch.Previous), progressPrefix), ".json") + ".receipt.pending"
		for dir, names := range map[string][]string{
			c.launch.External: {".migration.decision.pending", ".runtime.pending"},
			c.launch.Records:  {stopWriteProbe, progressStage, live},
		} {
			for _, name := range names {
				splitCheck(t, os.WriteFile(filepath.Join(dir, name), nil, 0600))
			}
		}
		for _, path := range c.paths {
			f, err := os.OpenFile(path+".audit-anchor", os.O_WRONLY|os.O_APPEND, 0)
			splitCheck(t, err)
			_, err = f.WriteString("9999 torn")
			splitCheck(t, errors.Join(err, f.Close()))
		}
		_, err := c.recover(t)
		splitCheck(t, err)
		a, err := c.open(t)
		splitCheck(t, err)
		defer a.release()
		c.running(t, a, c.original, c.added)
	})
	run("stop not recorded", func(t *testing.T) {
		a, err := c.launch.open(t.Context(), c.cfg, c.opt)
		splitCheck(t, err)
		stop, err := c.storage().stop(t.Context(), a)
		splitCheck(t, err)
		if r, err := c.recover(t); err != nil || r.Stop != stop.digest() {
			t.Fatal("published stop not found", err)
		}
	})
	run("damaged after a clean stop", func(t *testing.T) {
		splitCheck(t, os.WriteFile(added, clean[original], 0600))
		splitCheck(t, c.launch.CheckLaunch(t.Context(), c.cfg, c.opt.Clock, c.launch.Version))
		if c.launch.CheckRestart(t.Context(), c.cfg, c.opt.Clock) == nil {
			t.Fatal("repair and upgrade checks accepted a damaged tenant")
		}
		a, err := c.open(t)
		splitCheck(t, err)
		defer a.release()
		c.running(t, a, c.original)
		if openTenantAlert(t, a, c.added) == "" {
			t.Fatal("closed tenant raised no alert")
		}
	})
	run("platform changed after a clean stop", func(t *testing.T) {
		splitCheck(t, os.WriteFile(platform, append(bytes.Clone(clean[platform]), 0), 0600))
		if c.launch.CheckLaunch(t.Context(), c.cfg, c.opt.Clock, c.launch.Version) == nil {
			t.Fatal("changed platform accepted")
		}
		if a, err := c.open(t); err == nil {
			_ = a.release()
			t.Fatal("changed platform started")
		}
	})
}

func TestCrashFirstRun(t *testing.T) {
	t.Parallel()
	c := convertCrashSite(t)
	if r, err := c.recover(t); err != nil || !r.Unspent {
		t.Fatal("unused first launch not recognised", err)
	}
	var id string
	c.interrupt(t, func(a *App) {
		id = string(a.splitCells[0].ID)
		addRunningJob(t, a.splitCells[0])
		// The new tenant exists only in the registry and its closed file.
		c.added = checkMigratedAdmin(t, a, c.password, id)
	})
	_, err := c.recover(t)
	splitCheck(t, err)
	a, err := c.open(t)
	splitCheck(t, err)
	defer a.release()
	c.running(t, a, id, c.added)
}
