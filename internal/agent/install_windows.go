//go:build windows

package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/updates"
	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"
)

func setupPaths() (agentPaths, func(), error) {
	if !windows.GetCurrentProcessToken().IsElevated() {
		return agentPaths{}, nil, errors.New("run from an elevated administrator session")
	}
	p, err := windowsPaths()
	if err != nil {
		return p, nil, err
	}
	if err := checkState(p); err != nil {
		return p, nil, fmt.Errorf("protected legacy worker state is required: %w", err)
	}
	release, err := openMigrationLock(filepath.Join(p.state, "agent-install.lock"))
	if err != nil {
		return p, nil, fmt.Errorf("another agent install or uninstall may be running: %w", err)
	}
	updater := windowsUpdater{paths: p}
	plan, planErr := updater.load()
	if planErr == nil && (plan.Phase == updateCommitted || plan.Phase == updateRolledBack) {
		cleared, err := updater.finalizeStopped(plan, updater.retireStoppedWatchdog)
		if err == nil && cleared {
			return p, release, nil
		}
	}
	if !updateMissing(planErr) {
		release()
		return p, nil, errors.New("an agent software update is still being reconciled")
	}
	return p, release, nil
}

// replace puts this program in place of a different installed one. Without it,
// a different one is refused.
func copyAgentBinary(p agentPaths, replace func(previous, next []byte) error) error {
	if err := checkAncestors(p.program); err != nil {
		return err
	}
	if err := createProtectedDirectory(p.program, programACL); err != nil {
		return err
	}
	if err := createProtectedDirectory(p.updateDir(), privateACL); err != nil {
		return err
	}
	source, err := os.Executable()
	if err != nil {
		return err
	}
	sourceBytes, err := os.ReadFile(source)
	if err != nil {
		return err
	}
	target := p.executable()
	if err := checkPath(target, false, false, true, false); err == nil {
		targetBytes, err := os.ReadFile(target)
		if err != nil {
			return err
		}
		if !bytes.Equal(sourceBytes, targetBytes) {
			if replace == nil {
				return errors.New("a different agent executable is already installed")
			}
			return replace(targetBytes, sourceBytes)
		}
		return protectServiceImage(target)
	} else if !errors.Is(err, windows.ERROR_FILE_NOT_FOUND) {
		return err
	}
	if err := writeUpdateFileFrom(p.updateDir(), target, sourceBytes); err != nil {
		return err
	}
	return protectServiceImage(target)
}

// agentReplacement updates an installed agent in place. The service, its
// identity and its journal stay. The rename leaves the previous program or the
// next one, never a part, so an interrupted setup is repeated by running it again.
type agentReplacement struct {
	stop, start func() error
	write       func([]byte) error
	root        func() string // of the tenant, as the stored identity has it
}

func (r agentReplacement) run(previous, next []byte) error {
	before := r.root()
	err := r.stop()
	if err != nil {
		return errors.Join(err, r.start())
	}
	if err = r.write(next); err != nil {
		return errors.Join(err, r.start())
	}
	if err = r.start(); err == nil {
		return nil
	}
	err = fmt.Errorf("the new agent did not start: %w", err)
	if stopped := r.stop(); stopped != nil {
		return errors.Join(err, stopped, r.start())
	}
	if r.root() != before {
		// It did start, only too late for setup, and the previous version may
		// not know what it has stored since.
		return errors.Join(fmt.Errorf("%w. It has already changed the identity of this host, so it stays installed. Run setup again", err), r.start())
	}
	return errors.Join(err, r.write(previous), r.start())
}

// storedAgentRoot is what identity.json says about the root of the tenant.
func storedAgentRoot(p agentPaths) string {
	raw, err := os.ReadFile(filepath.Join(p.state, "identity.json"))
	defer clear(raw)
	var identity struct {
		Root string `json:"agent_root"`
	}
	if err == nil {
		err = json.Unmarshal(raw, &identity)
	}
	if err != nil {
		return "unreadable"
	}
	return identity.Root
}

func installedAgentReplacement(c clock.Clock, p agentPaths, s *mgr.Service) agentReplacement {
	return agentReplacement{
		stop:  func() error { return stopServiceForUpdate(context.Background(), c, p, s) },
		start: func() error { return startInstalledService(c, s) },
		root:  func() string { return storedAgentRoot(p) },
		write: func(image []byte) error {
			ctx, cancel := clock.WithTimeout(context.Background(), 15*time.Second)
			defer cancel()
			for {
				// Windows can hold the image of a process a moment longer.
				err := writeUpdateFileFrom(p.updateDir(), p.executable(), image)
				if err == nil {
					return protectServiceImage(p.executable())
				}
				if !fileInUse(err) || c.Sleep(ctx, 250*time.Millisecond) != nil {
					return err
				}
			}
		},
	}
}

// refuseOlderAgent: a setup from before the installed version may not know the
// state that the installed agent keeps.
func refuseOlderAgent(r programRegistry, p agentPaths, version string) error {
	installed, err := programVersion(r, p)
	if err != nil {
		return err
	}
	if updates.Newer(installed, version) {
		return fmt.Errorf("version %s of the VERNIMP Agent is installed. This setup has the older version %s", installed, version)
	}
	return nil
}

func serviceConfig(p agentPaths) mgr.Config {
	return mgr.Config{
		ServiceType: windows.SERVICE_WIN32_OWN_PROCESS, StartType: mgr.StartManual,
		ErrorControl: mgr.ErrorNormal, BinaryPathName: `"` + p.executable() + `" service`,
		ServiceStartName: "LocalSystem", DisplayName: "VERNIMP Agent",
		Description: "VERNIMP certificate operations for this Windows host",
	}
}

func verifyService(p agentPaths, s *mgr.Service) (mgr.Config, error) {
	config, err := s.Config()
	if err != nil {
		return config, err
	}
	want := serviceConfig(p)
	if !strings.EqualFold(config.BinaryPathName, want.BinaryPathName) ||
		!strings.EqualFold(config.ServiceStartName, want.ServiceStartName) ||
		config.ServiceType != want.ServiceType {
		return config, errors.New("a service with the VERNIMPAgent name has an unexpected configuration")
	}
	return config, nil
}

func taskAction(c clock.Clock, p agentPaths, action string) (err error) {
	code := "worker_bridge_start_failed"
	defer func() {
		if logErr := appendTaskOutcome(p.state, c.Now(), action, code); logErr != nil {
			err = errors.Join(err, fmt.Errorf("legacy worker task %s: worker_install_log_failed", action))
		}
	}()
	worker, err := startBridge(p.code())
	if err != nil {
		code = bridgeStartFailure(err)
		return fmt.Errorf("legacy worker task %s: %s", action, code)
	}
	defer worker.close()
	reply, err := worker.exchange(Request{Action: action}, 30*time.Second)
	if err != nil {
		code = "worker_bridge_reply_unknown"
		return fmt.Errorf("legacy worker task %s: %s", action, code)
	}
	code = legacyTaskOutcome(action, reply)
	if reply.Failure != "" || code == "worker_bridge_invalid_failure" {
		return fmt.Errorf("legacy worker task %s: %s", action, code)
	}
	return nil
}

func waitService(c clock.Clock, s *mgr.Service, desired svc.State, budget time.Duration) error {
	ctx, cancel := clock.WithTimeout(context.Background(), budget)
	defer cancel()
	for {
		status, err := s.Query()
		if err != nil || status.State == desired {
			return err
		}
		if desired == svc.Running && status.State == svc.Stopped {
			if reason, ok := stopReasonOf(status.ServiceSpecificExitCode); ok {
				return fmt.Errorf("VERNIMPAgent stopped during startup because %s. %s (service exit %d)", reason.cause, reason.step, status.ServiceSpecificExitCode)
			}
			return fmt.Errorf("VERNIMPAgent stopped during startup (service exit %d)", status.ServiceSpecificExitCode)
		}
		if c.Sleep(ctx, 250*time.Millisecond) != nil {
			return errors.New("timed out waiting for VERNIMPAgent service state")
		}
	}
}

func stopService(c clock.Clock, s *mgr.Service) error {
	status, err := s.Query()
	if err != nil || status.State == svc.Stopped {
		return err
	}
	if status.State == svc.StartPending {
		if err := waitService(c, s, svc.Running, 45*time.Second); err != nil {
			if current, queryErr := s.Query(); queryErr == nil && current.State == svc.Stopped {
				return nil
			}
			return err
		}
	}
	if status.State != svc.StopPending {
		if _, err := s.Control(svc.Stop); err != nil && !errors.Is(err, windows.ERROR_SERVICE_NOT_ACTIVE) {
			return err
		}
	}
	return waitService(c, s, svc.Stopped, 135*time.Second)
}

// SCM and the process image both identify the service. Keeping the handle
// open across the stop pins that process even if Windows reuses its PID.
func stopServiceForUpdate(ctx context.Context, c clock.Clock, p agentPaths, s *mgr.Service) error {
	if _, err := verifyService(p, s); err != nil {
		return err
	}
	status, err := s.Query()
	if err != nil || status.State == svc.Stopped {
		return err
	}
	pid := status.ProcessId
	if pid == 0 {
		return errors.New("SCM has not identified the agent process")
	}
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION|windows.PROCESS_TERMINATE|windows.SYNCHRONIZE, false, pid)
	if err != nil {
		return err
	}
	defer windows.CloseHandle(h)
	path := make([]uint16, 32768)
	size := uint32(len(path))
	if err := windows.QueryFullProcessImageName(h, 0, &path[0], &size); err != nil {
		return err
	}
	if !strings.EqualFold(filepath.Clean(windows.UTF16ToString(path[:size])), p.executable()) {
		return errors.New("SCM PID does not run the installed agent image")
	}
	return stopPinnedAgent(ctx, c, pid, s.Query, func() error {
		_, err := s.Control(svc.Stop)
		return err
	}, func() error {
		state, err := windows.WaitForSingleObject(h, 0)
		if err != nil || state == windows.WAIT_OBJECT_0 {
			return err
		}
		if state != uint32(windows.WAIT_TIMEOUT) {
			return errors.New("unable to verify the pinned agent process state")
		}
		return windows.TerminateProcess(h, 1)
	})
}

func stopPinnedAgent(ctx context.Context, c clock.Clock, pid uint32, query func() (svc.Status, error), request, terminate func() error) error {
	deadline := c.Now().Add(updateStopBudget)
	requested := false
	for ctx.Err() == nil {
		status, err := query()
		if err != nil || status.State == svc.Stopped {
			return err
		}
		if status.ProcessId != pid {
			return errors.New("agent service process changed before stopping")
		}
		if !c.Now().Before(deadline) {
			if err := terminate(); err != nil {
				return err
			}
			break
		}
		if !requested && status.State != svc.StartPending && status.State != svc.StopPending {
			if err := request(); err != nil && !errors.Is(err, windows.ERROR_SERVICE_NOT_ACTIVE) &&
				!errors.Is(err, windows.ERROR_SERVICE_CANNOT_ACCEPT_CTRL) {
				return err
			}
			requested = true
		}
		if err := c.Sleep(ctx, 250*time.Millisecond); err != nil {
			return err
		}
	}
	deadline = c.Now().Add(5 * time.Second)
	for ctx.Err() == nil && c.Now().Before(deadline) {
		status, err := query()
		if err != nil || status.State == svc.Stopped {
			return err
		}
		if status.ProcessId != pid {
			return errors.New("SCM restarted the agent while stopping the prior process")
		}
		if err := c.Sleep(ctx, 250*time.Millisecond); err != nil {
			return err
		}
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	return errors.New("SCM has not confirmed the agent stopped")
}

// ErrStartRefused: Windows did not let the service control manager start the
// agent. Microsoft Defender does that to a program that its rules block.
var ErrStartRefused = errors.New("Windows refused to start the VERNIMP Agent: access denied")

func startInstalledService(c clock.Clock, s *mgr.Service) error {
	status, err := s.Query()
	if err != nil {
		return err
	}
	if status.State == svc.Stopped {
		if err := s.Start(); errors.Is(err, windows.ERROR_ACCESS_DENIED) {
			return ErrStartRefused
		} else if err != nil && !errors.Is(err, windows.ERROR_SERVICE_ALREADY_RUNNING) {
			return err
		}
	}
	return waitService(c, s, svc.Running, 45*time.Second)
}

func automaticService(s *mgr.Service, config mgr.Config) error {
	config.StartType = mgr.StartAutomatic
	return s.UpdateConfig(config)
}

// Open-WorkerRemovalGuard in State.ps1 uses the same fixed machine location.
// Its handle spans the point where Windows requires all state files closed.
func removalGuardPath(p agentPaths) string {
	return filepath.Join(filepath.Dir(p.program), "VERNIMP Agent Maintenance", "removal.lock")
}

func openRemovalGuard(p agentPaths) (func(), error) {
	path := removalGuardPath(p)
	dir := filepath.Dir(path)
	if err := checkAncestors(dir); err != nil {
		return nil, err
	}
	if err := createProtectedDirectory(dir, privateACL); err != nil {
		return nil, err
	}
	release, err := openMigrationLock(path)
	if err != nil {
		return nil, fmt.Errorf("cannot lock %s. Check permissions or wait for removal to finish: %w", path, err)
	}
	if err := checkPath(path, false, false, false, false); err != nil {
		release()
		return nil, err
	}
	return release, nil
}

// Install takes over from the legacy task, then registers the tray and the
// Installed apps entry. Rerunning it refreshes both, and a newer version
// replaces the installed agent.
func Install(c clock.Clock, version string) error {
	p, release, err := setupPaths()
	if err != nil {
		return err
	}
	defer release()
	unlock, err := openRemovalGuard(p)
	if err != nil {
		return err
	}
	defer unlock()
	if err := installService(c, p, version); err != nil {
		return err
	}
	if err := refreshTrayImage(p); err != nil {
		return fmt.Errorf("VERNIMPAgent is installed. Refresh the tray copy by rerunning install: %w", err)
	}
	if err := setTrayRegistration(p, true); err != nil {
		return fmt.Errorf("VERNIMPAgent is installed. Set the tray logon entry by rerunning install after resolving the registry error: %w", err)
	}
	if err := publishProgram(p, version, c.Now()); err != nil {
		return fmt.Errorf("VERNIMPAgent is installed. Add it to Installed apps by rerunning install: %w", err)
	}
	return nil
}

func installService(c clock.Clock, p agentPaths, version string) error {
	manager, err := mgr.Connect()
	if err != nil {
		return err
	}
	defer manager.Disconnect()

	var config mgr.Config
	s, err := manager.OpenService(ServiceName)
	if err == nil {
		defer s.Close()
		config, err = verifyService(p, s)
		if err != nil {
			return err
		}
	} else if !errors.Is(err, windows.ERROR_SERVICE_DOES_NOT_EXIST) {
		return err
	}
	var replace func(previous, next []byte) error
	if _, err := os.Stat(p.active()); err == nil && s != nil {
		replace = func(previous, next []byte) error {
			if err := refuseOlderAgent(machinePrograms(), p, version); err != nil {
				return err
			}
			return installedAgentReplacement(c, p, s).run(previous, next)
		}
	}
	if err := copyAgentBinary(p, replace); err != nil {
		return err
	}
	if _, err := os.Stat(p.active()); err == nil {
		if s != nil {
			if err := automaticService(s, config); err != nil {
				return err
			}
			return startInstalledService(c, s)
		}
		if err := os.Remove(p.active()); err != nil {
			return err
		}
	} else if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if s != nil {
		status, err := s.Query()
		if err != nil {
			return err
		}
		if status.State != svc.Stopped {
			// A previous attempt reached startup. Read the actual task
			// state before repeating retirement or allowing polls.
			if err := startInstalledService(c, s); err != nil {
				return err
			}
			if err := taskAction(c, p, "check_task"); err != nil {
				return err
			}
			if err := automaticService(s, config); err != nil {
				return err
			}
			if err := taskAction(c, p, "retire_task"); err != nil {
				return err
			}
			return replaceFile(p.active(), []byte("active\n"))
		}
	}
	if err := prepareCode(p); err != nil {
		return err
	}
	ops := takeover{
		prepare: func() error { return taskAction(c, p, "prepare") },
		ready: func() error {
			if s == nil {
				config = serviceConfig(p)
				s, err = manager.CreateService(ServiceName, p.executable(), config, "service")
				if err != nil {
					return err
				}
			}
			if err := s.SetRecoveryActions([]mgr.RecoveryAction{{Type: mgr.ServiceRestart, Delay: 15 * time.Second}}, 86400); err != nil {
				return err
			}
			if err := s.SetRecoveryActionsOnNonCrashFailures(true); err != nil {
				return err
			}
			return startInstalledService(c, s)
		},
		automatic: func() error { return automaticService(s, config) },
		retire:    func() error { return taskAction(c, p, "retire_task") },
		activate:  func() error { return replaceFile(p.active(), []byte("active\n")) },
		rollback: func() error {
			if s != nil {
				if err := stopService(c, s); err != nil {
					return err
				}
				if err := s.Delete(); err != nil {
					return err
				}
			}
			return taskAction(c, p, "restore_task")
		},
	}
	alreadyOpen := s != nil
	err = ops.run()
	if !alreadyOpen && s != nil {
		_ = s.Close()
	}
	return err
}

// UninstallResult says whether Windows still has to delete a file that was
// in use, such as the image of the process that ran the uninstall.
type UninstallResult struct {
	RestartPending bool
}

// Uninstall detaches the agent service and removes its program files and
// Installed apps entry. The protected identity, journal and holds are kept
// for reinstallation, and delivered certificates are left in place. The
// tray image stays usable until its Installed apps entry has been removed.
func Uninstall(c clock.Clock) (UninstallResult, error) {
	p, release, err := setupPaths()
	if err != nil {
		return UninstallResult{}, err
	}
	defer release()
	code, err := reviewCode(p.code(), checkPath)
	if err != nil {
		return UninstallResult{}, err
	}
	defer code.close()
	if err := removeAgentService(c, p); err != nil {
		return UninstallResult{}, err
	}
	if err := setTrayRegistration(p, false); err != nil {
		return UninstallResult{}, fmt.Errorf("remove the tray logon entry: %w", err)
	}
	files := newFileDisposal()
	result := func() UninstallResult { return UninstallResult{RestartPending: len(files.pending) > 0} }
	if err := removeProgramFiles(p, files, func() error {
		if err := removeServiceFiles(p); err != nil {
			return err
		}
		return code.removeCode(p.code())
	}, func() error { return unregisterProgram(machinePrograms(), p) }); err != nil {
		return result(), err
	}
	return result(), nil
}

func removeAgentService(c clock.Clock, p agentPaths) error {
	manager, err := mgr.Connect()
	if err != nil {
		return err
	}
	defer manager.Disconnect()
	s, err := manager.OpenService(ServiceName)
	if errors.Is(err, windows.ERROR_SERVICE_DOES_NOT_EXIST) {
		return nil
	}
	if err != nil {
		return err
	}
	defer s.Close()
	config, err := verifyService(p, s)
	if err != nil {
		return err
	}
	disabled := config
	disabled.StartType = mgr.StartDisabled
	if err := s.UpdateConfig(disabled); err != nil {
		return err
	}
	if err := stopService(c, s); err != nil {
		return errors.Join(err, s.UpdateConfig(config))
	}
	return s.Delete()
}

// The state directory outlives the agent. Its activation marker and the tray
// request history do not.
func removeServiceFiles(p agentPaths) error {
	if err := removeHistoryTemp(p.requestHistory()); err != nil {
		return err
	}
	for _, path := range []string{p.active(), p.requestHistory()} {
		if err := removeOwnTemp(path, 0); err != nil {
			return err
		}
	}
	return nil
}

// Both uninstall commands launch the tray copy. Keep it until all other
// images and the registry entry are gone so a failed uninstall can be retried.
func removeProgramFiles(p agentPaths, files *fileDisposal, removeState, unregister func() error) error {
	if err := removeState(); err != nil {
		return err
	}
	if err := files.ancestors(p.program); err != nil {
		return err
	}
	if err := files.check(p.program, true, true); updateMissing(err) {
		return unregister()
	} else if err != nil {
		return err
	}
	if err := files.file(p.programIcon(), true); err != nil {
		return err
	}
	if err := files.file(p.executable(), true); err != nil {
		return fmt.Errorf("service removed. Remove %s from a separate administrator process: %w", p.executable(), err)
	}
	if err := unregister(); err != nil {
		return fmt.Errorf("remove the Installed apps entry: %w", err)
	}
	if err := files.check(p.trayDir(), true, true); err == nil {
		if err := files.file(p.trayExecutable(), true); err != nil {
			return fmt.Errorf("remove the tray copy: %w", err)
		}
	} else if !updateMissing(err) {
		return fmt.Errorf("remove the tray copy: %w", err)
	}
	for _, dir := range []string{p.trayDir(), p.updateDir(), p.program} {
		if err := files.folder(dir); err != nil {
			return err
		}
	}
	return nil
}
