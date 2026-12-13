//go:build windows

package agent

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/agentproof"
	"github.com/Rismondo-NET/VERNIMP/internal/agentrelease"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/updates"
	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"
)

const watchdogName = "VERNIMPAgentWatchdog"

type windowsUpdater struct {
	paths           agentPaths
	clock           clock.Clock
	version         string
	exchange        Exchange
	nextTrayRefresh time.Time
	checkPath       agentPathCheck
}

func (u windowsUpdater) planPath() string { return filepath.Join(u.paths.state, "agent-update.json") }
func (u windowsUpdater) ackPath() string  { return filepath.Join(u.paths.state, "agent-update-ack") }
func (u windowsUpdater) download() string { return filepath.Join(u.paths.state, "agent-download.bin") }
func (u windowsUpdater) lock() (func(), error) {
	return openMigrationLock(filepath.Join(u.paths.state, "agent-install.lock"))
}

func (u windowsUpdater) image(p updatePlan, slot updateSlot) string {
	if slot == updateActive {
		return u.paths.executable()
	}
	dir := u.paths.program
	if p.PrivateImages {
		dir = u.paths.updateDir()
	}
	return filepath.Join(dir, "vernimp-agent-"+p.ID+"-"+string(slot)+".exe")
}

func (u windowsUpdater) load() (updatePlan, error) {
	var p updatePlan
	raw, err := u.readFile(u.planPath(), false, 4096)
	if err != nil {
		return p, err
	}
	if json.Unmarshal(raw, &p) != nil || !p.valid() {
		return p, errors.New("invalid protected agent update plan")
	}
	return p, nil
}

func (u windowsUpdater) save(p updatePlan) error {
	if !p.valid() {
		return errors.New("invalid agent update transition")
	}
	data, err := json.Marshal(p)
	if err != nil {
		return err
	}
	return writeUpdateFile(u.planPath(), data)
}

func protectedUpdateFile(path string, interactive bool, limit int64) ([]byte, error) {
	return openProtectedUpdateFile(path, interactive, limit, checkPath)
}

func (u windowsUpdater) verifyPath(path string, directory, protected, interactive, ancestor bool) error {
	check := u.checkPath
	if check == nil {
		check = checkPath
	}
	return check(path, directory, protected, interactive, ancestor)
}

func (u windowsUpdater) readFile(path string, interactive bool, limit int64) ([]byte, error) {
	return openProtectedUpdateFile(path, interactive, limit, u.verifyPath)
}

func openProtectedUpdateFile(path string, interactive bool, limit int64, check agentPathCheck) ([]byte, error) {
	if err := check(path, false, false, interactive, false); err != nil {
		return nil, err
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err == nil && int64(len(raw)) > limit {
		err = errors.New("agent update file exceeds size limit")
	}
	return raw, err
}

func updateMissing(err error) bool {
	return errors.Is(err, os.ErrNotExist) || errors.Is(err, windows.ERROR_FILE_NOT_FOUND)
}

func updateDigest(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func (u windowsUpdater) imageDigest(p updatePlan, slot updateSlot) (string, error) {
	raw, err := u.readFile(u.image(p, slot), !p.PrivateImages, agentrelease.MaxBinary)
	if updateMissing(err) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	return updateDigest(raw), nil
}

func moveUpdateFile(from, to string, flags uint32) error {
	src, err := windows.UTF16PtrFromString(from)
	if err != nil {
		return err
	}
	dst, err := windows.UTF16PtrFromString(to)
	if err != nil {
		return err
	}
	return windows.MoveFileEx(src, dst, flags|windows.MOVEFILE_WRITE_THROUGH)
}

func writeUpdateFile(path string, raw []byte) error {
	return writeUpdateFileFrom(filepath.Dir(path), path, raw)
}

func writeUpdateFileFrom(dir, path string, raw []byte) error {
	temp, err := os.CreateTemp(dir, ".agent-update-*")
	if err != nil {
		return err
	}
	defer os.Remove(temp.Name())
	_, writeErr := temp.Write(raw)
	if err := errors.Join(writeErr, temp.Sync(), temp.Close()); err != nil {
		return err
	}
	return moveUpdateFile(temp.Name(), path, windows.MOVEFILE_REPLACE_EXISTING)
}

func (u windowsUpdater) checkProgram() error {
	if err := checkAncestors(u.paths.program); err != nil {
		return err
	}
	return checkPath(u.paths.program, true, true, true, false)
}

func (u windowsUpdater) stage(t updateTarget, deadline time.Time) (err error) {
	u.record("update_offer_received")
	step := "invalid_update_lease"
	defer func() {
		if err != nil {
			u.record(step)
		}
	}()
	if !t.valid() || t.Version == u.version || !u.clock.Now().Before(deadline) {
		return errors.New("invalid or expired agent update")
	}
	step = "update_lock_unavailable"
	release, err := u.lock()
	if err != nil {
		return err
	}
	defer release()
	step = "update_in_progress"
	if _, err := u.load(); !updateMissing(err) {
		return errors.New("another agent update still needs reconciliation")
	}
	if err := u.checkRollbackDigest(t); err != nil {
		step = "update_rollback_marker_invalid"
		if errors.Is(err, errRollbackDigestRefused) {
			step = "update_rollback_digest_refused"
			if writeErr := writeUpdateFile(u.rollbackRefusalPath(), []byte(t.ID)); writeErr != nil {
				u.record("update_rollback_refusal_write_failed")
				return errors.Join(err, writeErr)
			}
		}
		return err
	}
	step = "update_paths_unavailable"
	if err := u.checkProgram(); err != nil {
		return err
	}
	if err := createProtectedDirectory(u.paths.updateDir(), privateACL); err != nil {
		return err
	}
	if err := protectServiceImage(u.paths.executable()); err != nil {
		return err
	}
	if err := u.cleanDownload(); err != nil {
		return err
	}
	defer u.cleanDownload()
	next, rotation, failed, err := u.fetch(t, deadline)
	if err != nil {
		step = failed
		return err
	}
	step = "update_staging_failed"
	old, err := protectedUpdateFile(u.paths.executable(), false, agentrelease.MaxBinary)
	if err != nil {
		return err
	}
	p := updatePlan{ID: t.ID, PreviousVersion: u.version, NextVersion: t.Version,
		OldSHA256: updateDigest(old), NewSHA256: t.SHA256, Phase: updateStaging, PreparedUntil: deadline.UTC(), PrivateImages: true}
	// A recovery statement is authenticated by the recovery key on its own,
	// so record it even if this particular update is later rolled back.
	if rotation != nil {
		if err := writeUpdateFile(u.rotationPath(), rotation); err != nil {
			return err
		}
		u.record(logPublisherRotationSaved)
	}
	if err := u.save(p); err != nil {
		return err
	}
	if err := writeUpdateFile(u.image(p, updateNext), next); err != nil {
		return err
	}
	if err := protectServiceImage(u.image(p, updateNext)); err != nil {
		return err
	}
	// Copy the actual running image, including its Authenticode signature.
	if err := writeUpdateFile(u.image(p, updateWatchdog), old); err != nil {
		return err
	}
	p.Phase = updatePrepared
	if err := u.save(p); err != nil {
		return err
	}
	u.record("update_staged")
	step = "watchdog_start_unconfirmed"
	return u.startWatchdog(p)
}

// fetch authenticates the offer when this host has publisher pins, then has
// the bridge download the executable and checks the leased SHA-256. With pins,
// no executable byte is requested until the proof verified. It returns the
// log code of a failed step.
func (u windowsUpdater) fetch(t updateTarget, deadline time.Time) (next, rotation []byte, step string, err error) {
	gate, err := u.publisher()
	if err != nil {
		return nil, nil, logPublisherTrustInvalid, err
	}
	if gate.required() {
		rotation, step, err = u.authorizePublisher(gate, t, deadline)
		if err != nil {
			return nil, nil, step, err
		}
		u.record(step)
	} else {
		u.record(logPublisherUnpinned)
	}
	// Leave time for the protected file writes and SCM handoff.
	left := min(4*time.Minute, deadline.Sub(u.clock.Now())-30*time.Second)
	if left < time.Millisecond {
		return nil, nil, "update_download_budget_exhausted", errors.New("agent update download lease expired")
	}
	u.record("update_download_requested")
	answer, err := u.exchange(Request{Action: "agent_download", BudgetMS: left.Milliseconds()}, left+5*time.Second)
	if err != nil || answer.Status != 200 {
		step = "update_download_failed"
		if answer.Status >= 100 && answer.Status <= 599 {
			step = fmt.Sprintf("update_download_http_%d", answer.Status)
		}
		return nil, nil, step, errors.New("agent update download failed")
	}
	next, err = u.verifiedDownload(t.SHA256)
	if err != nil {
		return nil, nil, "update_digest_mismatch", err
	}
	u.record("update_download_verified")
	return next, rotation, "", nil
}

func (u windowsUpdater) pinsPath() string { return filepath.Join(u.paths.state, publisherPinsFile) }
func (u windowsUpdater) rotationPath() string {
	return filepath.Join(u.paths.state, publisherRotationFile)
}
func (u windowsUpdater) proofPath() string { return filepath.Join(u.paths.state, "agent-proof.json") }

// publisher loads this host's publisher policy from the protected state
// directory. Absent records are not an error; a record with an unexpected
// owner or writable by others refuses every update.
func (u windowsUpdater) publisher() (publisherGate, error) {
	record := func(path string) ([]byte, error) {
		raw, err := u.readFile(path, false, updates.SignatureLimit)
		if updateMissing(err) {
			return nil, nil
		}
		if err != nil {
			return nil, errPublisherTrust
		}
		return raw, nil
	}
	pins, err := record(u.pinsPath())
	if err != nil {
		return publisherGate{}, err
	}
	rotation, err := record(u.rotationPath())
	if err != nil {
		return publisherGate{}, err
	}
	return newPublisherGate(pins, rotation)
}

// authorizePublisher has the bridge fetch the relayed proof for the leased
// update and verifies it with this host's trust. It returns the log code for
// the outcome and any recovery statement to record before staging.
func (u windowsUpdater) authorizePublisher(gate publisherGate, t updateTarget, deadline time.Time) ([]byte, string, error) {
	if err := u.cleanProof(); err != nil {
		return nil, logPublisherUnavailable, err
	}
	defer u.cleanProof()
	budget := min(30*time.Second, deadline.Sub(u.clock.Now())/4)
	if budget < time.Millisecond {
		return nil, logPublisherUnavailable, errPublisherProof
	}
	answer, err := u.exchange(Request{Action: "agent_proof", BudgetMS: budget.Milliseconds()}, budget+5*time.Second)
	if err != nil || answer.Status != 200 {
		code := logPublisherUnavailable
		if answer.Status >= 100 && answer.Status <= 599 {
			code = fmt.Sprintf("%s_http_%d", logPublisherUnavailable, answer.Status)
		}
		return nil, code, errPublisherProof
	}
	raw, err := u.readFile(u.proofPath(), false, agentproof.MaxWire)
	if err != nil {
		return nil, logPublisherUnavailable, errors.Join(errPublisherProof, err)
	}
	return gate.verify(raw, t, u.version)
}

func (u windowsUpdater) cleanProof() error {
	err := u.verifyPath(u.proofPath(), false, false, false, false)
	if updateMissing(err) {
		return nil
	}
	if err != nil {
		return err
	}
	return os.Remove(u.proofPath())
}

func (u windowsUpdater) verifiedDownload(want string) ([]byte, error) {
	data, err := u.readFile(u.download(), false, agentrelease.MaxBinary)
	if err != nil || updateDigest(data) != want {
		return nil, errors.New("agent update download SHA-256 did not match the lease")
	}
	return data, nil
}

func (u windowsUpdater) cleanDownload() error {
	err := u.verifyPath(u.download(), false, false, false, false)
	if updateMissing(err) {
		return nil
	}
	if err != nil {
		return err
	}
	return os.Remove(u.download())
}

func (u windowsUpdater) watchdogConfig(p updatePlan) mgr.Config {
	return mgr.Config{
		ServiceType: windows.SERVICE_WIN32_OWN_PROCESS, StartType: mgr.StartAutomatic,
		ErrorControl: mgr.ErrorNormal, BinaryPathName: `"` + u.image(p, updateWatchdog) + `" watchdog`,
		ServiceStartName: "LocalSystem", DisplayName: "VERNIMP Agent Update Watchdog",
		Description: "Restores the previous VERNIMP Agent if the replacement cannot connect",
	}
}

func (u windowsUpdater) verifyWatchdog(p updatePlan, s *mgr.Service) error {
	want := u.watchdogConfig(p)
	have, err := s.Config()
	if err != nil {
		return err
	}
	if !strings.EqualFold(have.BinaryPathName, want.BinaryPathName) ||
		!strings.EqualFold(have.ServiceStartName, want.ServiceStartName) ||
		have.ServiceType != want.ServiceType {
		return errors.New("unexpected agent watchdog service configuration")
	}
	return nil
}

// Start is asynchronous. The agent releases the install lock before the
// watchdog attempts to acquire it and stop the agent's service.
func (u windowsUpdater) startWatchdog(p updatePlan) error {
	digest, err := u.imageDigest(p, updateWatchdog)
	if err != nil || digest != p.OldSHA256 {
		return errors.New("agent update watchdog image is missing or changed")
	}
	m, err := mgr.Connect()
	if err != nil {
		return err
	}
	defer m.Disconnect()
	s, err := m.OpenService(watchdogName)
	if errors.Is(err, windows.ERROR_SERVICE_DOES_NOT_EXIST) {
		s, err = m.CreateService(watchdogName, u.image(p, updateWatchdog), u.watchdogConfig(p), "watchdog")
	}
	if err != nil {
		return err
	}
	defer s.Close()
	if err := u.verifyWatchdog(p, s); err != nil {
		return err
	}
	if err := s.SetRecoveryActions([]mgr.RecoveryAction{{Type: mgr.ServiceRestart, Delay: 5 * time.Second}}, 86400); err != nil {
		return err
	}
	if err := s.SetRecoveryActionsOnNonCrashFailures(true); err != nil {
		return err
	}
	if err := s.Start(); err != nil && !errors.Is(err, windows.ERROR_SERVICE_ALREADY_RUNNING) {
		return err
	}
	return nil
}

func (u *windowsUpdater) poll() (updatePoll, error) {
	p, err := u.load()
	if updateMissing(err) {
		id, err := u.readRollbackRefusal()
		if !updateMissing(err) {
			return updatePoll{ID: id, RollbackRefused: id != ""}, err
		}
		u.tryTrayRefresh()
		return updatePoll{}, nil
	}
	if err != nil {
		return updatePoll{}, err
	}
	switch p.Phase {
	case updateStaging:
		// If we see staging in the run loop after stage returned or after
		// reboot, there cannot yet be a registered watchdog or a swap.
		release, err := u.lock()
		if err != nil {
			return updatePoll{Paused: true}, nil
		}
		defer release()
		return updatePoll{Paused: true}, u.abandon(p)
	case updatePrepared:
		if release, err := u.lock(); err == nil {
			// A crash can land after the plan was recorded but before SCM
			// registered or started the watchdog.
			defer release()
			if !u.clock.Now().Before(p.PreparedUntil) {
				stopped, err := u.retireStoppedWatchdog(p)
				if err != nil {
					return updatePoll{}, err
				}
				if stopped {
					return updatePoll{Paused: true}, u.abandon(p)
				}
			} else if err := u.startWatchdog(p); err != nil {
				return updatePoll{Paused: true}, nil
			}
		}
		return updatePoll{Paused: true}, nil
	case updateTrial:
		if u.version != p.NextVersion {
			return updatePoll{Paused: true}, nil
		}
		if digest, err := u.imageDigest(p, updateActive); err != nil || digest != p.NewSHA256 {
			return updatePoll{}, errors.New("installed trial agent does not match the update")
		}
		return updatePoll{ID: p.ID}, nil
	case updateRollback:
		return updatePoll{Paused: true}, nil
	case updateRolledBack:
		if u.version != p.PreviousVersion {
			return updatePoll{}, errors.New("installed agent version does not match rollback")
		}
		return updatePoll{ID: p.ID, RolledBack: true}, nil
	case updateCommitted:
		if u.version != p.NextVersion {
			return updatePoll{}, errors.New("installed agent version does not match the committed update")
		}
		return updatePoll{ID: p.ID, Committed: true}, nil
	default:
		return updatePoll{}, errors.New("unrecognized agent update plan")
	}
}

func (u *windowsUpdater) tryTrayRefresh() {
	if !u.nextTrayRefresh.IsZero() && u.clock.Now().Before(u.nextTrayRefresh) {
		return
	}
	u.nextTrayRefresh = u.clock.Now().Add(time.Minute)
	release, err := u.lock()
	if err != nil {
		return
	}
	defer release()
	if err := u.checkProgram(); err != nil {
		return
	}
	if err := refreshTrayImage(u.paths); err != nil {
		u.record("tray_refresh_deferred")
		return
	}
	if err := setTrayRegistration(u.paths, true); err != nil {
		u.record("tray_registration_deferred")
		return
	}
	u.nextTrayRefresh = u.clock.Now().Add(24 * time.Hour)
}

func (u windowsUpdater) acknowledge(poll updatePoll) error {
	if poll.RollbackRefused {
		return u.acknowledgeRollbackRefusal(poll.ID)
	}
	p, err := u.load()
	if updateMissing(err) {
		return nil
	}
	if err != nil || p.ID != poll.ID {
		return err
	}
	if p.Phase == updateTrial && !poll.RolledBack && u.version == p.NextVersion && u.clock.Now().Before(p.Deadline) {
		if err := writeUpdateFile(u.ackPath(), []byte(p.ID)); err != nil {
			u.record("update_trial_ack_write_failed")
			return err
		}
		u.record("update_trial_acknowledged")
		return nil
	}
	if (p.Phase == updateRolledBack && poll.RolledBack && u.version == p.PreviousVersion) ||
		(p.Phase == updateCommitted && poll.Committed && u.version == p.NextVersion) {
		release, err := u.lock()
		if err != nil {
			return nil // repeat the authenticated readback after cleanup
		}
		defer release()
		_, err = u.finalizeStopped(p, u.retireStoppedWatchdog)
		return err
	}
	return nil
}

func (u windowsUpdater) abandon(p updatePlan) error {
	if err := u.cleanImages(p, false); err != nil {
		return err
	}
	p.Phase = updateRolledBack
	u.record("staging_abandoned")
	return u.save(p)
}

func (u windowsUpdater) finalizeStopped(p updatePlan, retire func(updatePlan) (bool, error)) (bool, error) {
	stopped, err := retire(p)
	if err != nil || !stopped {
		return false, err
	}
	if p.Phase == updateRolledBack {
		if err := u.rememberRollbackDigest(p); err != nil {
			return false, err
		}
	}
	if err := u.cleanImages(p, false); err != nil {
		return false, err
	}
	if err := os.Remove(u.ackPath()); err != nil && !updateMissing(err) {
		return false, err
	}
	err = os.Remove(u.planPath())
	return err == nil, err
}

func (u windowsUpdater) retireStoppedWatchdog(p updatePlan) (bool, error) {
	m, err := mgr.Connect()
	if err != nil {
		return false, err
	}
	defer m.Disconnect()
	s, err := m.OpenService(watchdogName)
	if errors.Is(err, windows.ERROR_SERVICE_DOES_NOT_EXIST) {
		return true, nil
	}
	if errors.Is(err, windows.ERROR_SERVICE_MARKED_FOR_DELETE) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	defer s.Close()
	if err := u.verifyWatchdog(p, s); err != nil {
		return false, err
	}
	st, err := s.Query()
	if err != nil || st.State != svc.Stopped {
		return false, err
	}
	return true, s.Delete()
}

func (u windowsUpdater) cleanImages(p updatePlan, runningWatchdog bool) error {
	if p.PrivateImages {
		if err := u.verifyPath(u.paths.updateDir(), true, true, false, false); err != nil {
			return err
		}
	}
	for _, slot := range []updateSlot{updateNext, updatePrevious, updateRejected, updateWatchdog} {
		name := u.image(p, slot)
		digest, err := u.imageDigest(p, slot)
		if err != nil {
			return err
		}
		if digest == "" {
			continue
		}
		want := p.NewSHA256
		if slot == updatePrevious || slot == updateWatchdog {
			want = p.OldSHA256
		}
		if digest != want {
			return errors.New("unexpected image in the agent update staging area")
		}
		if !runningWatchdog || slot != updateWatchdog {
			err = os.Remove(name)
			if err == nil || updateMissing(err) {
				continue
			}
			if !errors.Is(err, windows.ERROR_ACCESS_DENIED) && !errors.Is(err, windows.ERROR_SHARING_VIOLATION) {
				return err
			}
		}
		// An interactive tray may still have the previous image mapped.
		// The unique operation-specific name is never used again.
		file, err := windows.UTF16PtrFromString(name)
		if err != nil {
			return err
		}
		if err := windows.MoveFileEx(file, nil, windows.MOVEFILE_DELAY_UNTIL_REBOOT); err != nil {
			return err
		}
	}
	return u.cleanDownload()
}

func RunWatchdog(c clock.Clock) error {
	service, err := svc.IsWindowsService()
	if err != nil || !service {
		return errors.New("start the agent update watchdog through the Service Control Manager")
	}
	return svc.Run(watchdogName, watchdogService{clock: c})
}

type watchdogService struct{ clock clock.Clock }

func (s watchdogService) Execute(_ []string, controls <-chan svc.ChangeRequest, updates chan<- svc.Status) (bool, uint32) {
	return serviceControl(s.clock, s.run, controls, updates)
}

func (s watchdogService) run(ctx context.Context, ready chan<- struct{}) error {
	if err := requireSystem(); err != nil {
		return err
	}
	paths, err := windowsPaths()
	if err != nil {
		return err
	}
	if err := checkState(paths); err != nil {
		return err
	}
	u := windowsUpdater{paths: paths, clock: s.clock}
	if err := u.checkProgram(); err != nil {
		return err
	}
	close(ready)
	for ctx.Err() == nil {
		release, err := u.lock()
		if err == nil {
			defer release()
			return u.watch(ctx)
		}
		if !errors.Is(err, windows.ERROR_SHARING_VIOLATION) && !errors.Is(err, windows.ERROR_LOCK_VIOLATION) {
			return err
		}
		_ = s.clock.Sleep(ctx, 250*time.Millisecond)
	}
	return nil
}

func (u windowsUpdater) watch(ctx context.Context) error {
	p, err := u.load()
	if err != nil {
		return err
	}
	if p.PrivateImages {
		if err := checkPath(u.paths.updateDir(), true, true, false, false); err != nil {
			return err
		}
	}
	exe, err := os.Executable()
	if err != nil || !strings.EqualFold(exe, u.image(p, updateWatchdog)) {
		return errors.New("unexpected agent watchdog image path")
	}
	digest, err := u.imageDigest(p, updateWatchdog)
	if err != nil || digest != p.OldSHA256 {
		return errors.New("agent watchdog image failed integrity check")
	}
	manager, err := mgr.Connect()
	if err != nil {
		return err
	}
	defer manager.Disconnect()
	own, err := manager.OpenService(watchdogName)
	if err != nil {
		return err
	}
	defer own.Close()
	if err := u.verifyWatchdog(p, own); err != nil {
		return err
	}
	main, err := manager.OpenService(ServiceName)
	if err != nil {
		return err
	}
	defer main.Close()
	if _, err := verifyService(u.paths, main); err != nil {
		return err
	}
	retrying := false
	for ctx.Err() == nil {
		p, err = u.load()
		if err != nil {
			return err
		}
		machine := updateMachine{
			save: func(next updatePlan) error {
				if err := u.save(next); err != nil {
					return err
				}
				if next.Phase == updateRollback {
					u.record("update_trial_unconfirmed")
				}
				if next.Phase == updateTrial {
					u.record("update_trial_started")
				}
				return nil
			},
			digest: func(slot updateSlot) (string, error) { return u.imageDigest(p, slot) },
			move:   func(from, to updateSlot) error { return moveUpdateFile(u.image(p, from), u.image(p, to), 0) },
			stop:   func() error { return stopServiceForUpdate(ctx, u.clock, u.paths, main) },
			start:  func() error { return startInstalledService(u.clock, main) },
			acknowledged: func() (bool, error) {
				raw, err := protectedUpdateFile(u.ackPath(), false, 128)
				if updateMissing(err) {
					return false, nil
				}
				return string(raw) == p.ID, err
			},
		}
		done, err := machine.advance(p, u.clock.Now())
		if err != nil && !retrying {
			u.record("watchdog_retry")
		}
		retrying = err != nil
		if done {
			if p.Phase == updateCommitted {
				if err := refreshTrayImage(u.paths); err != nil {
					u.record("tray_refresh_deferred")
				} else if err := setTrayRegistration(u.paths, true); err != nil {
					u.record("tray_registration_deferred")
				}
			}
			if p.Phase == updateRolledBack {
				if err := u.rememberRollbackDigest(p); err != nil {
					return err
				}
			}
			if err := u.cleanImages(p, true); err != nil {
				return err
			}
			if err := os.Remove(u.ackPath()); err != nil && !updateMissing(err) {
				return err
			}
			u.record(p.Phase)
			if err := own.Delete(); err != nil && !errors.Is(err, windows.ERROR_SERVICE_MARKED_FOR_DELETE) {
				return err
			}
			// The agent keeps the terminal plan until the server accepts
			// its outcome, including a commit after a server restore.
			return nil
		}
		_ = u.clock.Sleep(ctx, 2*time.Second)
	}
	return nil
}

func (u windowsUpdater) record(code string) {
	path := filepath.Join(u.paths.state, "agent-update.log")
	if info, err := os.Stat(path); err == nil && info.Size() > 64<<10 {
		_ = writeUpdateFile(path, nil)
	}
	file, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return
	}
	defer file.Close()
	_, _ = fmt.Fprintln(file, u.clock.Now().UTC().Format(time.RFC3339), code)
}
