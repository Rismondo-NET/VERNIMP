//go:build windows

package agent

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
)

const ServiceName = "VERNIMPAgent"
const updateStopBudget = 90 * time.Second

type windowsService struct {
	version string
	clock   clock.Clock
}

func RunService(version string, c clock.Clock) error {
	service, err := svc.IsWindowsService()
	if err != nil {
		return err
	}
	if !service {
		return errors.New("start VERNIMPAgent through the Service Control Manager")
	}
	return svc.Run(ServiceName, windowsService{version: version, clock: c})
}

func (s windowsService) Execute(_ []string, controls <-chan svc.ChangeRequest, updates chan<- svc.Status) (bool, uint32) {
	return serviceControl(s.clock, s.run, controls, updates)
}

func serviceControl(c clock.Clock, run func(context.Context, chan<- struct{}) error, controls <-chan svc.ChangeRequest, updates chan<- svc.Status) (bool, uint32) {
	ctx, stop := context.WithCancel(context.Background())
	defer stop()
	ready := make(chan struct{})
	done := make(chan error, 1)
	go func() { done <- run(ctx, ready) }()
	status := svc.Status{State: svc.StartPending, WaitHint: 10000, CheckPoint: 1}
	var stopDeadline time.Time
	updates <- status
	for {
		var check <-chan time.Time
		if status.State == svc.StartPending || (status.State == svc.StopPending && c.Now().Before(stopDeadline)) {
			check = c.After(2 * time.Second)
		}
		select {
		case <-check:
			if status.State != svc.StopPending || c.Now().Before(stopDeadline) {
				status.CheckPoint++
				updates <- status
			}
		case <-ready:
			ready = nil
			if status.State == svc.StartPending {
				status = svc.Status{State: svc.Running, Accepts: svc.AcceptStop | svc.AcceptShutdown}
				updates <- status
			}
		case err := <-done:
			if err != nil && ctx.Err() == nil {
				return true, stopExit(err)
			}
			return false, 0
		case change := <-controls:
			switch change.Cmd {
			case svc.Interrogate:
				updates <- status
			case svc.Stop, svc.Shutdown:
				if status.State == svc.StopPending {
					continue
				}
				stopDeadline = c.Now().Add(updateStopBudget)
				status = svc.Status{State: svc.StopPending, WaitHint: 10000, CheckPoint: 1}
				updates <- status
				stop()
			}
		}
	}
}

func requireSystem() error {
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil || user.User.Sid.String() != systemSID {
		return errors.New("VERNIMPAgent requires LocalSystem")
	}
	return nil
}

func (s windowsService) run(ctx context.Context, ready chan<- struct{}) (err error) {
	if err := requireSystem(); err != nil {
		return err
	}
	paths, err := windowsPaths()
	if err != nil {
		return err
	}
	// Validate the state tree, then remove what interrupted writes left.
	if err := startState(paths, checkState, openMigrationLock, func(code string) {
		_ = appendTaskOutcome(paths.state, s.clock.Now(), "service_start", code)
	}); err != nil {
		return serviceStop{stopFolder, "state_refused"} // Nothing is written into a folder that is not trusted.
	}
	defer func() {
		if err != nil && ctx.Err() == nil {
			_ = recordStop(paths.state, s.clock.Now(), err)
		}
	}()
	// Discard an interrupted history save before waiting for activation.
	store := newHistoryStore(paths, func(code string) {
		_ = appendTaskOutcome(paths.state, s.clock.Now(), "request_history", code)
	})
	if err := prepareCode(paths); err != nil {
		return serviceStop{stopFiles, "agent_code_failed"}
	}
	worker, err := startBridge(paths.code())
	if err != nil {
		return serviceStop{stopScripts, bridgeStartFailure(err)}
	}
	defer worker.close()
	initial, err := worker.exchange(Request{Action: "init"}, 30*time.Second)
	if err := initialStop(initial, err); err != nil {
		return err
	}
	worker.stopping = ctx.Done()
	loop := newServiceLoop(s.clock, worker.exchange, s.version, initial)
	allowTray := allowRequestClient(paths.trayExecutable())
	submissions := make(traySubmissions)
	loop.idle = submissions.idleWait(loop)
	loop.publish(func(s *Status) { s.DirectRequests, s.RequestTracking = true, true })
	updater := windowsUpdater{paths: paths, clock: s.clock, version: s.version, exchange: worker.exchange}
	loop.updater, loop.updateLog = &updater, updater.record
	loop.condition("installing")
	close(ready)
	work := func(runCtx context.Context) error {
		if err := waitForActivation(runCtx, s.clock, paths.active()); err != nil {
			return err
		}
		if err := refreshSetupCopies(paths); err != nil {
			_ = appendTaskOutcome(paths.state, s.clock.Now(), "service_start", "setup_scripts_refresh_failed")
		}
		entryCtx, stopEntry := context.WithCancel(runCtx)
		entryDone := make(chan struct{})
		go func() {
			defer close(entryDone)
			keepProgramEntry(entryCtx, s.clock, paths, s.version, os.Executable, refreshProgramEntry)
		}()
		defer func() { stopEntry(); <-entryDone }()
		loop.condition("connecting")
		return submissions.serve(runCtx, s.clock, allowTray, loop.Run, loop.handOff, &loop.tracking, loop.Status(), store)
	}
	// Only the installed tray of an interactive session receives the request code.
	status := func(h windows.Handle) Status {
		view := trayStatus(loop.Status(), s.clock.Now(), h, allowTray)
		view.ADCSConsent = readTrayConsent(paths.state, checkPath)
		return view
	}
	allowCode := func(h windows.Handle) error {
		_, err := allowTray(h)
		return err
	}
	return withStatusPublisher(ctx, s.clock, startStatusPipe, status, func(statusCtx context.Context) error {
		return withRequestPublisher(statusCtx, s.clock, startRequestPipe, allowCode, loop.RequestCode, work)
	})
}

// initialStop is why the service can't work with the first answer of its
// operation process, or nil.
func initialStop(initial Reply, err error) error {
	switch {
	case err != nil:
		return serviceStop{stopScripts, "worker_bridge_reply_unknown"}
	case initial.Failure != "":
		return workerStop(initial.Failure)
	case initial.Hostname == "" || initial.Server == "":
		return serviceStop{stopRecords, "identity_incomplete"}
	}
	return nil
}

// newServiceLoop is the loop of a backend that can change to the root of the
// host's tenant.
func newServiceLoop(c clock.Clock, exchange Exchange, version string, initial Reply) *Loop {
	loop := NewLoop(c, exchange, version, initial)
	loop.root = "ready"
	return loop
}

func waitForActivation(ctx context.Context, c clock.Clock, path string) error {
	for ctx.Err() == nil {
		if _, err := os.Stat(path); err == nil {
			return nil
		} else if !errors.Is(err, os.ErrNotExist) {
			return err
		}
		_ = c.Sleep(ctx, 250*time.Millisecond)
	}
	return nil
}

// After an update the new image starts as the service. Bring the Installed
// apps entry to the running version; an earlier install gains one here.
// Install, uninstall and updates hold the install lock, so a busy lock is
// retried a few times rather than waited on.
func keepProgramEntry(ctx context.Context, c clock.Clock, p agentPaths, version string,
	executable func() (string, error), refresh func(agentPaths, string, time.Time) error) {
	exe, err := executable()
	if err != nil || !strings.EqualFold(filepath.Clean(exe), p.executable()) {
		return
	}
	for _, wait := range []time.Duration{0, time.Minute, 5 * time.Minute, 15 * time.Minute} {
		if c.Sleep(ctx, wait) != nil {
			return
		}
		if refresh(p, version, c.Now()) == nil {
			return
		}
	}
	_ = appendTaskOutcome(p.state, c.Now(), "program_entry", "program_entry_deferred")
}

func refreshProgramEntry(p agentPaths, version string, now time.Time) error {
	release, err := openMigrationLock(filepath.Join(p.state, "agent-install.lock"))
	if err != nil {
		return err
	}
	defer release()
	if _, err := os.Stat(p.active()); err != nil {
		return err
	}
	if err := checkAncestors(p.program); err != nil {
		return err
	}
	if err := checkPath(p.program, true, true, true, false); err != nil {
		return err
	}
	return publishProgram(p, version, now)
}
