//go:build windows

package agent

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
)

type steppingAgentClock struct{ *clock.Fake }

func (c steppingAgentClock) Sleep(ctx context.Context, d time.Duration) error {
	c.Advance(d)
	return ctx.Err()
}

func TestWatchdogStopsOnlyPinnedServiceAfterBudget(t *testing.T) {
	t.Parallel()
	for _, changed := range []bool{false, true} {
		start := time.Unix(100, 0)
		clk := steppingAgentClock{clock.NewFake(start)}
		s := svc.Status{State: svc.Running, ProcessId: 123}
		terminated := false
		err := stopPinnedAgent(t.Context(), clk, 123, func() (svc.Status, error) { return s, nil },
			func() error {
				s.State = svc.StopPending
				if changed {
					s.ProcessId++
				}
				return nil
			}, func() error {
				if clk.Now().Sub(start) != updateStopBudget || s.ProcessId != 123 {
					t.Errorf("terminated the wrong process or at the wrong time: %d %v", s.ProcessId, clk.Now().Sub(start))
				}
				terminated = true
				s.State = svc.Stopped
				return nil
			})
		if changed && (err == nil || terminated) || !changed && (err != nil || !terminated) {
			t.Errorf("PID changed=%t, terminated=%t, err=%v", changed, terminated, err)
		}
	}
}

func TestAgentPathGuardsUseProtectedDirectoriesAndFiles(t *testing.T) {
	t.Parallel()
	dir := filepath.Clean(t.TempDir())
	p := agentPaths{state: filepath.Join(dir, "state")}
	if err := os.MkdirAll(p.code(), 0700); err != nil {
		t.Fatal(err)
	}
	identity := filepath.Join(p.state, "identity.json")
	if err := os.WriteFile(identity, []byte("fixture"), 0600); err != nil {
		t.Fatal(err)
	}
	expected := errors.New("unsafe state file")
	got := checkStatePaths(p, func(path string, directory, protected, interactive, ancestor bool) error {
		if interactive {
			t.Errorf("interactive access allowed at %s", path)
		}
		switch path {
		case p.state, p.code():
			if !protected || !directory || ancestor {
				t.Errorf("bad directory check for %s", path)
			}
		case identity:
			if directory || protected || ancestor {
				t.Errorf("bad file check for %s", path)
			}
			return expected
		default:
			if !ancestor || !directory {
				t.Errorf("bad ancestor check for %s", path)
			}
		}
		return nil
	})
	if !errors.Is(got, expected) {
		t.Fatalf("state did not reject its unsafe child: %v", got)
	}
	bad := checkAncestorPaths(identity, func(path string, directory, protected, interactive, ancestor bool) error {
		if path == dir && ancestor {
			return expected
		}
		return nil
	})
	if !errors.Is(bad, expected) {
		t.Fatalf("state path skipped its unsafe ancestor: %v", bad)
	}
	if _, err := openProtectedUpdateFile(identity, false, 4096, func(string, bool, bool, bool, bool) error { return expected }); !errors.Is(err, expected) {
		t.Fatalf("read a file without passing its path check: %v", err)
	}
	if err := checkPath(identity, true, false, false, false); err == nil || !strings.Contains(err.Error(), "unexpected file type") {
		t.Fatalf("file accepted as directory: %v", err)
	}
	sd, err := windows.SecurityDescriptorFromString(programACL)
	if err != nil {
		t.Fatal(err)
	}
	if err := checkPathDescriptor(sd, true, true, false); err != nil {
		t.Fatal(err)
	}
	if err := checkPathDescriptor(sd, true, false, false); err == nil {
		t.Fatal("interactive read/execute accepted for a private image")
	}
}

func TestAgentUpdaterVerifiesDownloadAndReconcilesTrialFiles(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	c := clock.NewFake(time.Unix(100, 0))
	u := windowsUpdater{paths: agentPaths{state: dir, program: dir}, clock: c, version: "1.2.3",
		checkPath: func(path string, directory, protected, interactive, ancestor bool) error {
			if interactive {
				t.Errorf("unexpected interactive access to %s", path)
			}
			_, err := os.Stat(path)
			return err
		}}
	write := func(path, contents string) {
		t.Helper()
		if err := os.WriteFile(path, []byte(contents), 0600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Mkdir(u.paths.updateDir(), 0700); err != nil {
		t.Fatal(err)
	}
	p := updatePlan{ID: "wau_test", PreviousVersion: "1.2.2", NextVersion: u.version,
		OldSHA256: updateDigest([]byte("previous")), NewSHA256: updateDigest([]byte("candidate")),
		Phase: updateTrial, PreparedUntil: c.Now().Add(time.Minute), Deadline: c.Now().Add(updateTrialTime), PrivateImages: true}
	write(u.download(), "tampered")
	if _, err := u.verifiedDownload(p.NewSHA256); err == nil {
		t.Fatal("accepted wrong download digest")
	}
	write(u.download(), "candidate")
	if b, err := u.verifiedDownload(p.NewSHA256); err != nil || string(b) != "candidate" {
		t.Fatalf("read candidate: %q, %v", b, err)
	}
	if err := u.save(p); err != nil {
		t.Fatal(err)
	}
	write(u.paths.executable(), "tampered")
	if _, err := u.poll(); err == nil {
		t.Fatal("trial poll accepted an unrecognized running image")
	}
	write(u.paths.executable(), "candidate")
	poll, err := u.poll()
	if err != nil || poll.ID != p.ID || poll.Paused {
		t.Fatal(poll, err)
	}
	if err := u.acknowledge(updatePoll{ID: "wau_other"}); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(u.ackPath()); !os.IsNotExist(err) {
		t.Fatal("acknowledged a different attempt")
	}
	if err := u.acknowledge(poll); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(u.ackPath())
	if err != nil || string(b) != p.ID {
		t.Fatalf("ack: %q, %v", b, err)
	}
	c.Advance(updateTrialTime)
	if err := os.Remove(u.ackPath()); err != nil {
		t.Fatal(err)
	}
	if err := u.acknowledge(poll); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(u.ackPath()); !os.IsNotExist(err) {
		t.Fatal("accepted an acknowledgement after the deadline")
	}

	p.Phase = updateCommitted
	if err := u.save(p); err != nil {
		t.Fatal(err)
	}
	write(u.image(p, updatePrevious), "tampered")
	if err := u.cleanImages(p, false); err == nil {
		t.Fatal("cleaned an unexpected image")
	}
	if _, err := os.Stat(u.image(p, updatePrevious)); err != nil {
		t.Fatal("cleanup removed the unexpected image")
	}
	write(u.image(p, updatePrevious), "previous")
	if done, err := u.finalizeStopped(p, func(updatePlan) (bool, error) { return false, nil }); done || err != nil {
		t.Fatalf("finalized while watchdog was live: %t %v", done, err)
	}
	if done, err := u.finalizeStopped(p, func(updatePlan) (bool, error) { return true, nil }); !done || err != nil {
		t.Fatalf("did not finalize stopped watchdog: %t %v", done, err)
	}
	for _, path := range []string{u.planPath(), u.image(p, updatePrevious), u.download()} {
		if _, err := os.Stat(path); !os.IsNotExist(err) {
			t.Errorf("left %s: %v", path, err)
		}
	}
}

func TestBridgeCannotRunBeforeJobAssignmentAndDiesWithJob(t *testing.T) {
	t.Parallel()
	const childArg = "vernimp-test-contained-bridge"
	if os.Args[len(os.Args)-1] == childArg {
		fmt.Println("ready")
		_, _ = io.Copy(io.Discard, os.Stdin)
		return
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := clock.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, exe, "-test.run=^TestBridgeCannotRunBeforeJobAssignmentAndDiesWithJob$", "--", childArg)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: windows.CREATE_NO_WINDOW}
	system, err := windows.GetSystemDirectory()
	if err != nil {
		t.Fatal(err)
	}
	cmd.Env = []string{"SystemRoot=" + filepath.Dir(system)}
	in, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	defer in.Close()
	out, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	defer out.Close()
	ready := make(chan string, 1)
	go func() { line, _ := bufio.NewReader(out).ReadString('\n'); ready <- line }()
	job, err := startContainedBridge(cmd, func(pid int) (windows.Handle, error) {
		t.Logf("created bridge test child PID %d", pid)
		select {
		case <-ready:
			return 0, fmt.Errorf("child ran before being assigned to its job")
		case <-clock.Real().After(400 * time.Millisecond):
		}
		return ownBridgeJob(pid)
	})
	if err != nil {
		t.Fatal(err)
	}
	select {
	case line := <-ready:
		if line != "ready\n" {
			t.Errorf("unexpected child readiness %q", line)
		}
	case <-ctx.Done():
		t.Error("the job-contained child never resumed")
	}
	h, err := windows.OpenProcess(windows.SYNCHRONIZE, false, uint32(cmd.Process.Pid))
	if err != nil {
		_ = windows.CloseHandle(job)
		_ = cmd.Wait()
		t.Fatal(err)
	}
	defer windows.CloseHandle(h)
	if state, err := windows.WaitForSingleObject(h, 0); err != nil || state != uint32(windows.WAIT_TIMEOUT) {
		t.Errorf("child was not alive before the job closed: %d %v", state, err)
	}
	if err := windows.CloseHandle(job); err != nil {
		t.Error(err)
	}
	// Job termination is asynchronous. Keep this wait shorter than the
	// command deadline so the test cannot pass via context cancellation.
	state, err := windows.WaitForSingleObject(h, 8000)
	if err != nil || state != windows.WAIT_OBJECT_0 || ctx.Err() != nil {
		t.Errorf("the pinned child was not stopped by job close: %d %v", state, err)
	}
	_ = cmd.Wait()
}

func TestAgentUpdateRestartsCurrentImageOnSharingViolation(t *testing.T) {
	t.Parallel()
	for _, locked := range []updateSlot{updateActive, updateNext} {
		t.Run(string(locked)+"_locked", func(t *testing.T) {
			dir := t.TempDir()
			name := func(slot updateSlot) string { return filepath.Join(dir, "agent-"+string(slot)+".exe") }
			for slot, data := range map[updateSlot]string{updateActive: "old", updateNext: "new"} {
				if err := os.WriteFile(name(slot), []byte(data), 0600); err != nil {
					t.Fatal(err)
				}
			}
			file, err := windows.UTF16PtrFromString(name(locked))
			if err != nil {
				t.Fatal(err)
			}
			h, err := windows.CreateFile(file, windows.GENERIC_READ, windows.FILE_SHARE_READ, nil, windows.OPEN_EXISTING, 0, 0)
			if err != nil {
				t.Fatal(err)
			}
			defer windows.CloseHandle(h)
			running := true
			m := updateMachine{
				digest: func(slot updateSlot) (string, error) {
					b, err := os.ReadFile(name(slot))
					if os.IsNotExist(err) {
						err = nil
					}
					return string(b), err
				},
				move: func(from, to updateSlot) error { return moveUpdateFile(name(from), name(to), 0) },
				stop: func() error { running = false; return nil },
				start: func() error {
					d, err := os.ReadFile(name(updateActive))
					if err != nil || string(d) != "old" {
						t.Fatalf("cannot start original image: %q, %v", d, err)
					}
					running = true
					return nil
				},
			}
			if err := m.selectImage("new", "old", updateNext, updatePrevious, false); err == nil || !running {
				t.Fatalf("rename during a sharing violation returned %v with running=%t", err, running)
			}
		})
	}
}

func TestAgentUpdateRenamesImageUsedByTray(t *testing.T) {
	t.Parallel()
	// The child holds an image mapping as an interactive tray would. No
	// actual service or notification icon is started.
	const childArg = "vernimp-test-mapped-image"
	if os.Args[len(os.Args)-1] == childArg {
		fmt.Println("image loaded")
		_, _ = io.Copy(io.Discard, os.Stdin)
		return
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(exe)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	active, previous := filepath.Join(dir, "current.exe"), filepath.Join(dir, "previous.exe")
	if err := os.WriteFile(active, raw, 0o700); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := clock.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, active, "-test.run=^TestAgentUpdateRenamesImageUsedByTray$", "--", childArg)
	system, err := windows.GetSystemDirectory()
	if err != nil {
		t.Fatal(err)
	}
	cmd.Env = []string{"SystemRoot=" + filepath.Dir(system), "TEMP=" + dir, "TMP=" + dir}
	in, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	out, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Logf("mapped test image PID %d", cmd.Process.Pid)
	defer func() {
		_ = in.Close()
		if err := cmd.Wait(); err != nil {
			t.Error(err)
		}
	}()
	if line, err := bufio.NewReader(out).ReadString('\n'); line != "image loaded\n" || err != nil {
		t.Fatalf("child did not load test image: %q, %v", line, err)
	}
	if err := moveUpdateFile(active, previous, 0); err != nil {
		t.Fatalf("rename active image: %v", err)
	}
	if err := os.WriteFile(active, []byte("next image"), 0o600); err != nil {
		t.Fatal(err)
	}
	if data, err := os.ReadFile(previous); err != nil || updateDigest(data) != updateDigest(raw) {
		t.Fatalf("previous image changed: %v", err)
	}
}

func TestTrayLaunchOnlyHidesConsole(t *testing.T) {
	t.Parallel()
	p := agentPaths{program: filepath.Join(t.TempDir(), "VERNIMP Agent")}
	cmd := p.trayCommand()
	if cmd.Path != p.trayExecutable() || cmd.Dir != p.trayDir() || len(cmd.Args) != 2 || cmd.Args[1] != "tray" {
		t.Fatal("restart must invoke the fixed installed tray directly")
	}
	if cmd.SysProcAttr.HideWindow || cmd.SysProcAttr.CreationFlags != windows.CREATE_NO_WINDOW || cmd.SysProcAttr.Token != 0 {
		t.Fatal("suppress only the console, keeping the interactive user's window and token")
	}
	if cmd.Env == nil {
		t.Fatal("the tray must not inherit the entire environment")
	}
}

func TestTrayReloadWaitsForInstalledImage(t *testing.T) {
	t.Parallel()
	p := agentPaths{program: t.TempDir()}
	if err := os.Mkdir(p.trayDir(), 0700); err != nil {
		t.Fatal(err)
	}
	path := p.trayExecutable()
	install := func() {
		t.Helper()
		if err := writeUpdateFile(path, []byte("fixture")); err != nil {
			t.Fatal(err)
		}
	}
	install()
	r := trayReload{paths: p}
	now := time.Date(2026, 12, 12, 0, 0, 0, 0, time.UTC)
	if r.ready(now, "old", "trial") || r.ready(now, "old", "old") || r.running == nil || r.ready(now, "old", "trial") {
		t.Fatal("trial or rollback without a committed tray must not restart")
	}
	if err := os.Rename(path, filepath.Join(p.trayDir(), "previous.exe")); err != nil {
		t.Fatal(err)
	}
	if r.ready(now, "old", "new") {
		t.Fatal("the gap between rename and installation must not trigger a restart")
	}
	install()
	if r.ready(now, "old", "") || r.ready(now, "new", "new") {
		t.Fatal("no fresh version difference")
	}
	for _, delay := range []time.Duration{0, time.Minute, 5 * time.Minute, 15 * time.Minute} {
		now = now.Add(delay)
		if !r.ready(now, "old", "new") || r.ready(now, "old", "new") {
			t.Fatal("missing or repeated restart attempt")
		}
	}
	if r.ready(now.Add(24*time.Hour), "old", "new") {
		t.Fatal("unbounded launch attempts for a blocked binary")
	}
	if err := r.start(); err == nil {
		t.Fatal("must not launch from an unprotected temporary directory")
	}
	install()
	if !r.ready(now, "old", "newer") {
		t.Fatal("a different replacement needs a fresh retry budget")
	}
}

func TestTrayHandoffFailureKeepsOriginal(t *testing.T) {
	t.Parallel()
	i := trayInstance{name: fmt.Sprintf(`Local\VERNIMPTrayFailure-%d`, os.Getpid())}
	if err := i.claim(); err != nil {
		t.Fatal(err)
	}
	defer i.release()
	for _, launchErr := range []error{os.ErrPermission, nil} {
		called := false
		if i.handoff(t.Context(), steppingAgentClock{clock.NewFake(time.Unix(100, 0))}, func() error {
			called = true
			return launchErr
		}) || !called || i.handle == 0 {
			t.Fatal("blocked or silent launch lost the original tray")
		}
		duplicate := trayInstance{name: i.name}
		if !errors.Is(duplicate.claim(), windows.ERROR_ALREADY_EXISTS) {
			duplicate.release()
			t.Fatal("a duplicate launch must leave the original in place")
		}
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if i.handoff(ctx, steppingAgentClock{clock.NewFake(time.Unix(100, 0))}, func() error {
		t.Fatal("exit must not launch a new process")
		return nil
	}) || i.handle == 0 {
		t.Fatal("exiting session released its lock early")
	}
}

func TestTrayHandoffBetweenProcesses(t *testing.T) {
	t.Parallel()
	const childArg = "vernimp-test-tray-replacement"
	if os.Args[len(os.Args)-1] == childArg {
		child := trayInstance{name: os.Args[len(os.Args)-2]}
		if err := child.claim(); err != nil {
			t.Fatal(err)
		}
		defer child.release()
		_, _ = os.Stdin.Read(make([]byte, 1))
		return
	}
	i := trayInstance{name: fmt.Sprintf(`Local\VERNIMPTrayHandoff-%d`, os.Getpid())}
	if err := i.claim(); err != nil {
		t.Fatal(err)
	}
	defer i.release()
	ctx, cancel := clock.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.CommandContext(ctx, exe, "-test.run=^TestTrayHandoffBetweenProcesses$", "--", i.name, childArg)
	system, err := windows.GetSystemDirectory()
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	cmd.Env = []string{"SystemRoot=" + filepath.Dir(system), "TEMP=" + dir, "TMP=" + dir}
	in, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		in.Close()
		if err := cmd.Wait(); err != nil {
			t.Error(err)
		}
	}()
	if !i.handoff(ctx, clock.Real(), cmd.Start) || i.handle != 0 {
		t.Fatal("replacement never claimed the session")
	}
	if !errors.Is(i.claim(), windows.ERROR_ALREADY_EXISTS) {
		t.Fatal("a second instance took over a live replacement")
	}
}

type renameTestFiles struct {
	files            map[updateSlot]string
	failMove         map[[2]updateSlot]bool
	afterFailedMove  func(*renameTestFiles)
	starts, stops    int
	startedWithImage string
}

func (f *renameTestFiles) machine() updateMachine {
	return updateMachine{
		digest: func(s updateSlot) (string, error) { return f.files[s], nil },
		move: func(from, to updateSlot) error {
			if f.failMove[[2]updateSlot{from, to}] {
				if f.afterFailedMove != nil {
					f.afterFailedMove(f)
				}
				return windows.ERROR_SHARING_VIOLATION
			}
			f.files[to] = f.files[from]
			delete(f.files, from)
			return nil
		},
		stop:  func() error { f.stops++; return nil },
		start: func() error { f.starts++; f.startedWithImage = f.files[updateActive]; return nil },
	}
}

func TestAgentUpdateRenameFailureStartsOnlyVerifiedImage(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name      string
		fail      [2]updateSlot
		after     func(*renameTestFiles)
		wantStart bool
		wantImage string
	}{
		{"first move fails, old stays", [2]updateSlot{updateActive, updatePrevious}, nil, true, "old"},
		{"first move fails, active swapped to foreign", [2]updateSlot{updateActive, updatePrevious},
			func(f *renameTestFiles) { f.files[updateActive] = "foreign" }, false, ""},
		{"second move fails, restore verified previous", [2]updateSlot{updateNext, updateActive}, nil, true, "old"},
		{"second move fails, previous replaced", [2]updateSlot{updateNext, updateActive},
			func(f *renameTestFiles) { f.files[updatePrevious] = "foreign" }, false, ""},
		{"second move fails, foreign appears at active", [2]updateSlot{updateNext, updateActive},
			func(f *renameTestFiles) { f.files[updateActive] = "foreign" }, false, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := &renameTestFiles{files: map[updateSlot]string{updateActive: "old", updateNext: "new"},
				failMove: map[[2]updateSlot]bool{tc.fail: true}, afterFailedMove: tc.after}
			err := f.machine().selectImage("new", "old", updateNext, updatePrevious, false)
			if err == nil {
				t.Fatal("failed rename reported success")
			}
			if (f.starts > 0) != tc.wantStart {
				t.Fatalf("starts=%d want start=%t (image %q)", f.starts, tc.wantStart, f.startedWithImage)
			}
			if tc.wantStart && f.startedWithImage != tc.wantImage {
				t.Fatalf("started %q", f.startedWithImage)
			}
		})
	}
}

func TestAgentRollbackDoesNotRestoreChangedImage(t *testing.T) {
	t.Parallel()
	f := &renameTestFiles{files: map[updateSlot]string{updateActive: "new", updatePrevious: "old"},
		failMove:        map[[2]updateSlot]bool{{updatePrevious, updateActive}: true},
		afterFailedMove: func(f *renameTestFiles) { f.files[updateRejected] = "foreign" }}
	if err := f.machine().selectImage("old", "new", updatePrevious, updateRejected, false); err == nil || f.starts != 0 {
		t.Fatalf("rollback restored an unverified rejected image: err=%v starts=%d image=%q", err, f.starts, f.startedWithImage)
	}
}

func TestWatchdogStopHandlesSCMChanges(t *testing.T) {
	t.Parallel()
	type step func(n int, s *svc.Status) error
	run := func(t *testing.T, ctx context.Context, q step) (bool, error) {
		clk := steppingAgentClock{clock.NewFake(time.Unix(100, 0))}
		s := svc.Status{State: svc.Running, ProcessId: 7}
		n := 0
		terminated := false
		err := stopPinnedAgent(ctx, clk, 7, func() (svc.Status, error) {
			n++
			if err := q(n, &s); err != nil {
				return svc.Status{}, err
			}
			return s, nil
		}, func() error { s.State = svc.StopPending; return nil }, func() error {
			terminated = true
			s.State = svc.Stopped
			return nil
		})
		return terminated, err
	}
	t.Run("stops in time", func(t *testing.T) {
		term, err := run(t, t.Context(), func(n int, s *svc.Status) error {
			if n > 10 {
				s.State, s.ProcessId = svc.Stopped, 0
			}
			return nil
		})
		if term || err != nil {
			t.Fatalf("terminated=%t err=%v", term, err)
		}
	})
	t.Run("query error", func(t *testing.T) {
		term, err := run(t, t.Context(), func(n int, s *svc.Status) error {
			if n > 3 {
				return errors.New("scm unavailable")
			}
			return nil
		})
		if term || err == nil {
			t.Fatalf("terminated=%t err=%v", term, err)
		}
	})
	t.Run("pid changes just before budget", func(t *testing.T) {
		term, err := run(t, t.Context(), func(n int, s *svc.Status) error {
			if n == 359 { // 358 * 250ms = 89.5 s
				s.ProcessId = 8
			}
			return nil
		})
		if term || err == nil {
			t.Fatalf("terminated=%t err=%v", term, err)
		}
	})
	t.Run("cancelled", func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		term, err := run(t, ctx, func(n int, s *svc.Status) error {
			if n == 5 {
				cancel()
			}
			return nil
		})
		if term || err == nil {
			t.Fatalf("terminated=%t err=%v", term, err)
		}
	})
	t.Run("restart after terminate", func(t *testing.T) {
		clk := steppingAgentClock{clock.NewFake(time.Unix(100, 0))}
		s := svc.Status{State: svc.StopPending, ProcessId: 7}
		killed := false
		err := stopPinnedAgent(t.Context(), clk, 7, func() (svc.Status, error) { return s, nil }, func() error { return nil },
			func() error { killed = true; s.ProcessId = 9; s.State = svc.StartPending; return nil })
		if !killed || err == nil {
			t.Fatalf("restart after terminate not reported: killed=%t err=%v", killed, err)
		}
	})
}

func TestAgentPathDescriptorRejectsUnsafePermissions(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		sddl                           string
		protected, interactive, accept bool
	}{
		{privateACL, true, false, true},
		{"O:BAD:(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)", true, false, false},                  // not protected
		{"O:BUD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)", true, false, false},                 // owned by Users
		{privateACL + "(A;OICI;FA;;;BU)", true, false, false},                           // Users full
		{privateACL + "(A;OICI;GRGX;;;BU)", true, true, false},                          // Users read
		{privateACL + "(A;OICI;0x1301bf;;;IU)", true, true, false},                      // interactive modify
		{privateACL + "(A;OICI;GRGX;;;IU)", true, false, false},                         // interactive on private
		{"O:BAD:P(A;OICI;FA;;;SY)", true, false, false},                                 // admins missing
		{"O:BAD:P(D;OICI;FA;;;BU)(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)", true, false, false}, // deny ACE
	} {
		sd, err := windows.SecurityDescriptorFromString(tc.sddl)
		if err != nil {
			t.Fatal(err)
		}
		got := checkPathDescriptor(sd, tc.protected, tc.interactive, false) == nil
		if got != tc.accept {
			t.Errorf("%s protected=%t interactive=%t: accepted=%t", tc.sddl, tc.protected, tc.interactive, got)
		}
	}
}

func TestRolledBackDigestSurvivesPlanCleanup(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	c := clock.NewFake(time.Unix(100, 0))
	u := windowsUpdater{paths: agentPaths{state: dir, program: dir}, clock: c, version: "1.2.2",
		checkPath: func(path string, _, _, _, _ bool) error {
			_, err := os.Stat(path)
			return err
		}}
	p := updatePlan{ID: "wau_test", PreviousVersion: u.version, NextVersion: "1.2.3",
		OldSHA256: updateDigest([]byte("previous")), NewSHA256: updateDigest([]byte("candidate")),
		Phase: updateRolledBack, PreparedUntil: c.Now().Add(time.Minute)}
	if err := u.save(p); err != nil {
		t.Fatal(err)
	}
	if cleared, err := u.finalizeStopped(p, func(updatePlan) (bool, error) { return true, nil }); err != nil || !cleared {
		t.Fatalf("plan cleanup: %v %v", cleared, err)
	}
	path := filepath.Join(dir, "agent-rolled-back-"+p.NewSHA256)
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("rollback digest disappeared with the plan: %v", err)
	}
	target := updateTarget{ID: "wau_second", Version: p.NextVersion, SHA256: p.NewSHA256}
	if err := u.stage(target, c.Now().Add(time.Minute)); !errors.Is(err, errRollbackDigestRefused) {
		t.Fatalf("known rollback digest was not refused at staging: %v", err)
	}
	// A fresh updater can report the refusal even if the run loop restarted.
	if pending, err := u.readRollbackRefusal(); err != nil || pending != target.ID {
		t.Fatalf("refusal was not retained for polling: %q %v", pending, err)
	}
	if err := u.acknowledge(updatePoll{ID: target.ID, RollbackRefused: true}); err != nil {
		t.Fatal(err)
	}
	if _, err := u.readRollbackRefusal(); !updateMissing(err) {
		t.Fatalf("acknowledged refusal was retained: %v", err)
	}
	target.RollbackOverrideSHA256 = p.OldSHA256
	if err := u.checkRollbackDigest(target); err == nil {
		t.Fatal("an approval for a different digest overrode the local record")
	}
	target.RollbackOverrideSHA256 = p.NewSHA256
	if err := u.checkRollbackDigest(target); err != nil {
		t.Fatalf("exact digest override refused: %v", err)
	}
	target.SHA256, target.RollbackOverrideSHA256 = updateDigest([]byte("other image")), ""
	if err := u.checkRollbackDigest(target); err != nil {
		t.Fatalf("a different unrecorded digest was refused: %v", err)
	}
}

func TestRollbackMarkerWithUnsafeDACLRefusesStaging(t *testing.T) {
	t.Parallel()
	dir := filepath.Clean(t.TempDir())
	c := clock.NewFake(time.Unix(100, 0))
	u := windowsUpdater{paths: agentPaths{state: dir, program: dir}, clock: c, version: "1.2.2"}
	digest := updateDigest([]byte("candidate"))
	target := updateTarget{ID: "wau_unsafe", Version: "1.2.3", SHA256: digest, RollbackOverrideSHA256: digest}
	path := u.rollbackDigestPath(digest)
	if err := os.WriteFile(path, []byte(target.Version+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	sd, err := windows.SecurityDescriptorFromString("D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FR;;;WD)(A;;FA;;;" + user.User.Sid.String() + ")")
	if err != nil {
		t.Fatal(err)
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		t.Fatal(err)
	}
	if err := windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, dacl, nil); err != nil {
		t.Fatal(err)
	}
	if err := u.stage(target, c.Now().Add(time.Minute)); !errors.Is(err, errRollbackMarkerInvalid) {
		t.Fatalf("staging did not fail closed on the real marker ACL or owner check: %v", err)
	}
}

// windowsPublisherFixture stands in for the bridge: agent_proof writes the
// relayed proof and agent_download the executable, as Binary-Worker.ps1 does.
type windowsPublisherFixture struct {
	u       windowsUpdater
	target  updateTarget
	proof   func() ([]byte, int)
	calls   []string
	unsafe  map[string]bool
	clock   *clock.Fake
	deliver []byte
}

func newWindowsPublisherFixture(t *testing.T, pins []byte) *windowsPublisherFixture {
	t.Helper()
	dir := t.TempDir()
	f := &windowsPublisherFixture{clock: clock.NewFake(time.Unix(100, 0)), unsafe: map[string]bool{}, deliver: []byte("next")}
	f.target = updateTarget{ID: "wau_test", Version: "1.2.4", SHA256: updateDigest(f.deliver)}
	f.u = windowsUpdater{paths: agentPaths{state: dir, program: dir}, clock: f.clock, version: "1.2.3",
		checkPath: func(path string, _, _, _, _ bool) error {
			if f.unsafe[filepath.Base(path)] {
				return errors.New("agent path is owned by an unexpected account")
			}
			_, err := os.Stat(path)
			return err
		},
		exchange: func(r Request, _ time.Duration) (Reply, error) {
			f.calls = append(f.calls, r.Action)
			switch r.Action {
			case "agent_proof":
				if f.proof == nil {
					return Reply{Status: 409}, nil
				}
				raw, status := f.proof()
				if status == 200 {
					if err := os.WriteFile(f.u.proofPath(), raw, 0o600); err != nil {
						t.Fatal(err)
					}
				}
				return Reply{Status: status}, nil
			case "agent_download":
				if err := os.WriteFile(f.u.download(), f.deliver, 0o600); err != nil {
					t.Fatal(err)
				}
				return Reply{Status: 200}, nil
			}
			t.Fatalf("unexpected bridge action %q", r.Action)
			return Reply{}, nil
		}}
	if pins != nil {
		if err := os.WriteFile(f.u.pinsPath(), pins, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return f
}

func (f *windowsPublisherFixture) log(t *testing.T) string {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(f.u.paths.state, "agent-update.log"))
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		t.Fatal(err)
	}
	return string(raw)
}

func TestWindowsFetchVerifiesPublisherProofBeforeDownloading(t *testing.T) {
	t.Parallel()
	p := newTestPublisher(t)
	f := newWindowsPublisherFixture(t, p.pins)
	f.proof = func() ([]byte, int) { return p.proof(t, f.target.Version, f.target.SHA256, p.private, nil), 200 }
	next, rotation, step, err := f.u.fetch(f.target, f.clock.Now().Add(5*time.Minute))
	if err != nil || string(next) != "next" || rotation != nil || step != "" {
		t.Fatalf("fetch: %q, %s, %q, %v", next, rotation, step, err)
	}
	if !slices.Equal(f.calls, []string{"agent_proof", "agent_download"}) || !strings.Contains(f.log(t), " "+logPublisherVerified+"\n") {
		t.Fatalf("calls %v, log %q", f.calls, f.log(t))
	}
	if _, err := os.Stat(f.u.proofPath()); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("relayed proof was left behind: %v", err)
	}
}

func TestWindowsFetchFailsClosedWithPublisherPins(t *testing.T) {
	t.Parallel()
	p := newTestPublisher(t)
	other := newTestPublisher(t)
	for name, c := range map[string]struct {
		proof func(f *windowsPublisherFixture) ([]byte, int)
		step  string
	}{
		"server has none": {nil, logPublisherUnavailable + "_http_409"},
		"bridge failed":   {func(*windowsPublisherFixture) ([]byte, int) { return nil, 0 }, logPublisherUnavailable},
		"other publisher": {func(f *windowsPublisherFixture) ([]byte, int) {
			return other.proof(t, f.target.Version, f.target.SHA256, other.private, nil), 200
		}, logPublisherRefused},
		"other digest": {func(f *windowsPublisherFixture) ([]byte, int) {
			return p.proof(t, f.target.Version, testSHA256("other"), p.private, nil), 200
		}, logPublisherMismatch},
		"not a proof": {func(*windowsPublisherFixture) ([]byte, int) { return []byte("{}"), 200 }, logPublisherInvalid},
		"signed downgrade": {func(f *windowsPublisherFixture) ([]byte, int) {
			return p.proof(t, "1.2.2", f.target.SHA256, p.private, nil), 200
		}, logPublisherDowngrade},
	} {
		t.Run(name, func(t *testing.T) {
			f := newWindowsPublisherFixture(t, p.pins)
			if c.proof != nil {
				f.proof = func() ([]byte, int) { return c.proof(f) }
			}
			if name == "signed downgrade" {
				f.target.Version = "1.2.2"
			}
			next, _, step, err := f.u.fetch(f.target, f.clock.Now().Add(5*time.Minute))
			if !errors.Is(err, errPublisherProof) || next != nil || step != c.step {
				t.Fatalf("fetch: %q, %v", step, err)
			}
			if slices.Contains(f.calls, "agent_download") {
				t.Fatalf("executable requested without a valid proof: %v", f.calls)
			}
			if _, err := os.Stat(f.u.proofPath()); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("refused proof was left behind: %v", err)
			}
		})
	}
}

func TestWindowsFetchRefusesUnprotectedOrBrokenPins(t *testing.T) {
	t.Parallel()
	p := newTestPublisher(t)
	for name, prepare := range map[string]func(f *windowsPublisherFixture) error{
		"unexpected owner": func(f *windowsPublisherFixture) error { f.unsafe[publisherPinsFile] = true; return nil },
		"broken record": func(f *windowsPublisherFixture) error {
			return os.WriteFile(f.u.pinsPath(), []byte(`{"schema":1}`), 0o600)
		},
		"broken rotation": func(f *windowsPublisherFixture) error { return os.WriteFile(f.u.rotationPath(), []byte(`{}`), 0o600) },
		"unsafe rotation": func(f *windowsPublisherFixture) error {
			f.unsafe[publisherRotationFile] = true
			return os.WriteFile(f.u.rotationPath(), []byte(`{}`), 0o600)
		},
	} {
		t.Run(name, func(t *testing.T) {
			f := newWindowsPublisherFixture(t, p.pins)
			f.proof = func() ([]byte, int) { return p.proof(t, f.target.Version, f.target.SHA256, p.private, nil), 200 }
			if err := prepare(f); err != nil {
				t.Fatal(err)
			}
			if _, _, step, err := f.u.fetch(f.target, f.clock.Now().Add(5*time.Minute)); !errors.Is(err, errPublisherTrust) || step != logPublisherTrustInvalid || len(f.calls) != 0 {
				t.Fatalf("fetch with unusable pins: %q, %v, calls %v", step, err, f.calls)
			}
		})
	}
}

func TestWindowsFetchWithoutPinsKeepsTheUnpinnedMode(t *testing.T) {
	t.Parallel()
	f := newWindowsPublisherFixture(t, nil)
	next, rotation, _, err := f.u.fetch(f.target, f.clock.Now().Add(5*time.Minute))
	if err != nil || string(next) != "next" || rotation != nil {
		t.Fatalf("unpinned fetch: %q, %v", next, err)
	}
	if !slices.Equal(f.calls, []string{"agent_download"}) || !strings.Contains(f.log(t), " "+logPublisherUnpinned+"\n") {
		t.Fatalf("calls %v, log %q", f.calls, f.log(t))
	}
	// The lease digest still binds the executable in unpinned mode.
	f.deliver = []byte("substituted")
	if _, _, step, err := f.u.fetch(f.target, f.clock.Now().Add(5*time.Minute)); err == nil || step != "update_digest_mismatch" {
		t.Fatalf("unpinned fetch accepted another executable: %q, %v", step, err)
	}
}

func TestEmbeddedBridgeKnowsTheAgentProofAction(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	if err := extractWorkerFiles(dir); err != nil {
		t.Fatal(err)
	}
	worker, err := startBridge(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer worker.close()
	// Without an initialized channel and a software lease the bridge refuses
	// the action by state, not as an unknown command.
	reply, err := worker.exchange(Request{Action: "agent_proof", BudgetMS: 1000}, 15*time.Second)
	if err != nil || reply.Failure != "control_state" {
		t.Fatalf("agent_proof before a lease = %+v, %v", reply, err)
	}
}
