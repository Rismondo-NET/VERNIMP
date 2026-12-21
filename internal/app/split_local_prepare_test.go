package app

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/instancelock"
	"github.com/Rismondo-NET/VERNIMP/internal/splitrecovery"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/tenancy"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

type conversionTestSetup struct {
	Launch           TenantLaunch
	DB, Key, Attempt string
	Now              int64
}

func TestPrepareLocalConversion(t *testing.T) {
	if n := len(os.Args); n >= 3 && os.Args[n-2] == "--" && os.Args[n-1] == "conversion-writer" {
		r := bufio.NewReaderSize(os.Stdin, splitFrameLimit)
		in, err := readSplitFrame[conversionTestSetup](r)
		splitCheck(t, err)
		cfg := Config{Database: in.DB, KEKFile: in.Key}
		splitCheck(t, in.Launch.WriteConversion(t.Context(), cfg, clock.NewFake(time.UnixMilli(in.Now)), "0.1.37", in.Attempt, r, os.Stdout))
		os.Exit(0)
	}
	t.Parallel()
	for _, name := range []string{"new", "existing", "manual"} {
		used := name != "new"
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			ctx := t.Context()
			var s *site
			var password string
			if name == "manual" {
				var input manualInput
				s, input, _ = manualSite(t)
				password = input.Password
			} else if used {
				s, password = usedLocalSite(t)
			} else {
				password = store.NewID("test")
				s = prepareRegisterSite(t, password).copySite(t)
			}
			private := func() string { dir := t.TempDir(); splitCheck(t, os.Chmod(dir, 0700)); return dir }
			p := splitPreparationPaths{private(), private(), private()}
			inst, admin, token, err := PrepareTenantSource(ctx, s.cfg, s.clk, p.cold, "admin", used, vault.SecretString(password))
			defer token.Zero()
			splitCheck(t, err)
			r := splitLocalReview{database: s.cfg.Database, keyFile: s.cfg.KEKFile, installation: inst,
				version: "0.1.37", admin: admin, name: "Default", usedLocal: used, clock: s.clk}
			for _, path := range []string{filepath.Join(p.attempt, "backup"), filepath.Join(p.state, "reserved"), filepath.Join(p.state, "restart")} {
				splitCheck(t, os.Mkdir(path, 0700))
			}
			confirmations := 0
			confirm := func(plan splitrecovery.Plan) (vault.Secret, error) {
				confirmations++
				if plan.AdminID != r.admin || plan.InstallationID != r.installation {
					t.Fatal("wrong preview")
				}
				if lock, e := instancelock.AcquireOffline(r.database+".lock", nil); lock != nil || !errors.Is(e, instancelock.ErrHeld) {
					t.Fatal("unlocked during confirmation")
				}
				s.clk.Advance(time.Second)
				return vault.SecretString(password), nil
			}
			calls := 0
			slot := private()
			storage := newRuntimeStore(t, splitRestartPaths{Original: r.database, Attempt: p.attempt, State: p.state, KeyFile: r.keyFile, Installation: r.installation})
			launch := tenantLaunchForTest(storage, r.version)
			launch.First = slot
			opt := constructionOptions(s)
			opt.Version = r.version
			start := func(scope context.Context, attemptID string) (io.WriteCloser, io.ReadCloser, func() error, error) {
				calls++
				lock, err := instancelock.AcquireOffline(r.database+".lock", nil)
				splitCheck(t, err)
				splitCheck(t, lock.Release())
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
				if sendSplitFrame(in, conversionTestSetup{launch, r.database, r.keyFile, attemptID, s.clk.Now().UnixMilli()}) != nil {
					_ = in.Close()
					_ = out.Close()
					_ = cmd.Wait()
					t.Fatal("writer setup failed")
				}
				return in, out, cmd.Wait, nil
			}
			attempt := func() error {
				c := LocalConversion{Admin: r.admin, Name: r.name, Source: splitLoginSource, Cold: p.cold, UsedLocal: used, Deadline: s.clk.Now().Add(time.Minute)}
				return launch.Convert(ctx, s.cfg, opt, c, string(token.Reveal()), confirm, start)
			}
			reject := func() {
				t.Helper()
				if !errors.Is(attempt(), tenancy.ErrUnavailable) || calls != 0 {
					t.Fatal("invalid recovery copy accepted")
				}
			}
			cold := p.cold
			p.cold = private()
			reject()
			p.cold = cold
			for _, suffix := range []string{"", ".audit-anchor"} {
				data, err := os.ReadFile(r.database + suffix)
				splitCheck(t, err)
				copy, err := os.ReadFile(filepath.Join(p.cold, "database"+suffix))
				splitCheck(t, err)
				if !bytes.Equal(copy, data) {
					t.Fatal("cold copy changed")
				}
			}
			path := filepath.Join(p.cold, "database.audit-anchor")
			data, err := os.ReadFile(path)
			splitCheck(t, err)
			data[0] ^= 1
			splitCheck(t, os.WriteFile(path, data, 0600))
			reject()
			data[0] ^= 1
			splitCheck(t, os.WriteFile(path, data, 0600))
			oldCount := confirmations
			saved := launch
			launch.Enrollment[0] ^= 1
			reject()
			launch = saved
			launch.External = private()
			reject()
			launch = saved
			launch.Previous[0] = 1
			reject()
			launch = saved
			launch.First = p.cold
			reject()
			launch = saved
			if confirmations != oldCount {
				t.Fatal("unbound external store reached confirmation")
			}
			splitCheck(t, attempt())
			if calls != 1 {
				t.Fatal("supervisor did not receive prepared source")
			}
			if attempt() == nil || calls != 1 {
				t.Fatal("admission replayed")
			}
			splitCheck(t, launch.CheckFirst(ctx, s.cfg, s.clk))
			if launch.CheckRestart(ctx, s.cfg, s.clk) == nil {
				t.Fatal("first launch accepted as a restart")
			}
			opt.Split = true
			verify := func(l TenantLaunch) {
				t.Helper()
				splitCheck(t, l.CheckLaunch(ctx, s.cfg, s.clk, opt.Version))
				bad := s.cfg
				bad.AllowPublicListen, bad.Listen = false, "192.0.2.1:443"
				if l.CheckLaunch(ctx, bad, s.clk, opt.Version) == nil || l.CheckLaunch(ctx, s.cfg, s.clk, "other") == nil {
					t.Fatal("invalid launch accepted")
				}
				splitCheck(t, l.CheckLaunch(ctx, s.cfg, s.clk, opt.Version))
			}
			verify(launch)
			app, err := launch.open(ctx, s.cfg, opt)
			splitCheck(t, err)
			if app.InstanceID(ctx) != r.installation || len(app.splitCells) != 1 {
				t.Fatal("tenant installation lost")
			}
			stop, err := storage.stop(ctx, app)
			splitCheck(t, err)
			splitCheck(t, launch.CheckStop(ctx, s.cfg, s.clk, stop.digest()))
			previous := launch
			launch.First, launch.Previous = "", stop.digest()
			splitCheck(t, previous.CheckPublishedStop(ctx, s.cfg, s.clk, launch))
			unrelated := launch
			unrelated.Enrollment[0] ^= 1
			if previous.CheckPublishedStop(ctx, s.cfg, s.clk, unrelated) == nil {
				t.Fatal("foreign enrollment accepted")
			}
			splitCheck(t, launch.CheckRestart(ctx, s.cfg, s.clk))
			if name == "new" {
				checkStoppedRepair(t, launch, s.cfg, s.clk, stop)
			}
			verify(launch)
			if launch.CheckFirst(ctx, s.cfg, s.clk) == nil || launch.CheckStop(ctx, s.cfg, s.clk, launch.Previous) == nil {
				t.Fatal("stop accepted as new evidence")
			}
			if name == "new" {
				launch = checkLiveCheckpoint(t, launch, s.cfg, opt)
				launch, opt.Version = checkTenantUpgrade(t, launch, s.cfg, opt)
			}
			next, err := launch.open(ctx, s.cfg, opt)
			splitCheck(t, err)
			splitCheck(t, next.Close())
		})
	}
}
