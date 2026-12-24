//go:build linux

package agent

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/agentrelease"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/updates"
)

var errLinuxUpdateDigest = errors.New("agent update SHA-256 did not match the lease")

type linuxUpdater struct {
	ctx        context.Context
	state      string
	clock      clock.Clock
	version    string
	trustPath  string
	activePath string
	download   func(context.Context, updateTarget) ([]byte, error)
	// proof fetches the release manifest and detached signature that the
	// server relays for the leased update. It is used only with local pins.
	proof func(context.Context, updateTarget) ([]byte, error)
	// pinsPath overrides linuxPublisherPins in tests.
	pinsPath  string
	run       func(context.Context, []string) error
	log       func(string)
	protected *linuxInstalledImages
}

type linuxInstalledImages struct{ config, cli, watchdog string }

// linuxPublisherPins is the administrator's publisher pins record. Like the
// rest of /etc/vernimp-agent it is root-owned and outside the service's
// writable paths. It must be a regular file with mode 0600.
const linuxPublisherPins = linuxConfigDir + "/" + publisherPinsFile

// publisher loads this host's publisher policy. Absent records are not an
// error; an unreadable or unprotected record refuses every update.
func (u linuxUpdater) publisher() (publisherGate, error) {
	pinsPath := u.pinsPath
	if pinsPath == "" {
		pinsPath = linuxPublisherPins
	}
	record := func(path string) ([]byte, error) {
		raw, err := linuxReadPrivate(path, updates.SignatureLimit)
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		if err != nil {
			return nil, errPublisherTrust
		}
		return raw, nil
	}
	pins, err := record(pinsPath)
	if err != nil {
		return publisherGate{}, err
	}
	rotation, err := record(u.path(publisherRotationFile))
	if err == nil && rotation == nil {
		// Kept by the setup when it set the previous state aside.
		rotation, err = record(filepath.Join(filepath.Dir(pinsPath), publisherRotationFile))
	}
	if err != nil {
		return publisherGate{}, err
	}
	return newPublisherGate(pins, rotation)
}

func (u linuxUpdater) note(code string) {
	if u.log != nil {
		u.log(code)
	}
}

func linuxVersionIncreases(previous, next string) bool {
	if !agentrelease.ValidVersion(next) || strings.Contains(next, "-") {
		return false
	}
	if previous == "0.0.0-dev" || agentrelease.ValidVersion(previous) && strings.HasPrefix(previous, "0.0.0-dev.") {
		return next != "0.0.0"
	}
	if !agentrelease.ValidVersion(previous) {
		return false
	}
	oldParts, newParts := strings.Split(previous, "."), strings.Split(next, ".")
	for i, p := range oldParts {
		old, _ := strconv.Atoi(p)
		newPart, _ := strconv.Atoi(newParts[i])
		if old != newPart {
			return newPart > old
		}
	}
	return false
}

func linuxVerifyRunningImage(config linuxConfig) error {
	return linuxVerifyImage("/proc/self/exe", config)
}

func linuxVerifyImage(path string, config linuxConfig) error {
	f, err := os.Open(path)
	if err != nil {
		return errors.New("cannot open running agent image")
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() || !linuxOwned(st) || st.Mode().Perm()&0022 != 0 {
		return errors.New("unprotected running agent image")
	}
	image, err := io.ReadAll(io.LimitReader(f, agentrelease.MaxBinary+1))
	if err != nil || len(image) > agentrelease.MaxBinary {
		return errors.New("invalid running agent image")
	}
	digest := linuxDigest(image)
	if digest != config.InstalledDigest && !slices.Contains(config.UpdateDigests, digest) {
		return errors.New("running agent image is outside local trust")
	}
	return nil
}

func (u linuxUpdater) path(name string) string { return filepath.Join(u.state, name) }

func (u linuxUpdater) image(p updatePlan, slot updateSlot) string {
	if slot == updateActive {
		if u.activePath != "" {
			return u.activePath
		}
		return u.path("vernimp-agent")
	}
	return u.path("update-" + p.ID + "-" + string(slot))
}

func (u linuxUpdater) load() (updatePlan, error) {
	var p updatePlan
	if err := linuxLoadJSON(u.path("update-plan.json"), &p); err != nil {
		return p, err
	}
	if !p.valid() {
		return p, errors.New("invalid agent update journal")
	}
	return p, nil
}

func (u linuxUpdater) save(p updatePlan) error {
	if !p.valid() {
		return errors.New("invalid agent update transition")
	}
	return linuxWriteJSON(u.path("update-plan.json"), p)
}

func linuxImageDigest(path string) (string, error) {
	data, err := linuxReadImage(path, 0700)
	if errors.Is(err, os.ErrNotExist) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	return linuxDigest(data), nil
}

func linuxReadImage(path string, mode os.FileMode) ([]byte, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || !linuxOwned(info) || info.Mode().Perm() != mode || info.Size() > agentrelease.MaxBinary {
		return nil, errors.New("invalid protected agent binary")
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil || !os.SameFile(info, st) {
		return nil, errors.New("agent image changed")
	}
	b, err := io.ReadAll(io.LimitReader(f, agentrelease.MaxBinary+1))
	if err != nil || len(b) > agentrelease.MaxBinary {
		return nil, errors.New("invalid agent executable size")
	}
	return b, nil
}

func (u linuxUpdater) stage(t updateTarget, deadline time.Time) error {
	var trust linuxConfig
	if err := linuxLoadJSON(u.trustPath, &trust); err != nil {
		return err
	}
	if trust.InstalledVersion != u.version {
		return errors.New("running agent version has not yet been committed")
	}
	allowed := slices.Contains(trust.UpdateDigests, t.SHA256)
	if !t.valid() || !linuxVersionIncreases(u.version, t.Version) || !u.clock.Now().Before(deadline) || !allowed {
		if u.log != nil && t.valid() && !allowed {
			u.log("update_digest_not_allowed")
		}
		return errors.New("agent update is expired or its digest is outside local trust")
	}
	if trust.UpdateVersions[t.SHA256] != t.Version {
		return errors.New("agent update version is outside local trust")
	}
	if _, err := u.load(); !errors.Is(err, os.ErrNotExist) {
		return errors.New("an agent update is already pending")
	}
	if digest, err := linuxReadPrivate(u.path("update-refused"), 128); err == nil && string(digest) == t.SHA256 && t.RollbackOverrideSHA256 != t.SHA256 {
		if err := linuxAtomic(u.path("update-refusal-id"), []byte(t.ID), 0600); err != nil {
			return err
		}
		return errors.New("agent update digest previously rolled back")
	} else if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	// Use the protected rollback digest. A different image would leave
	// ordinary polls paused on a plan the watchdog cannot accept.
	p := updatePlan{ID: t.ID, PreviousVersion: u.version, NextVersion: t.Version, OldSHA256: trust.InstalledDigest, NewSHA256: t.SHA256,
		Phase: updateStaging, PreparedUntil: deadline.UTC()}
	if !p.valid() {
		return errors.New("invalid agent update plan")
	}
	if err := u.checkActive(p, p.OldSHA256); err != nil {
		return err
	}
	gate, err := u.publisher()
	if err != nil {
		u.note(logPublisherTrustInvalid)
		return err
	}
	ctx, cancel := clock.WithTimeout(u.ctx, min(4*time.Minute, deadline.Sub(u.clock.Now())))
	defer cancel()
	// With publisher pins, authenticate the offered version and digest for
	// this platform before any executable byte is requested.
	var rotation []byte
	if gate.required() {
		if u.proof == nil {
			u.note(logPublisherUnavailable)
			return errPublisherProof
		}
		raw, err := u.proof(ctx, t)
		if err != nil {
			u.note(logPublisherUnavailable)
			return errors.Join(errPublisherProof, err)
		}
		var code string
		rotation, code, err = gate.verify(raw, t, u.version)
		u.note(code)
		if err != nil {
			return err
		}
	} else {
		u.note(logPublisherUnpinned)
	}
	image, err := u.download(ctx, t)
	if err != nil {
		return err
	}
	if len(image) > agentrelease.MaxBinary || linuxDigest(image) != t.SHA256 {
		if u.log != nil {
			u.log("update_digest_mismatch")
		}
		return errLinuxUpdateDigest
	}
	// The download may have taken several minutes.
	if err := u.checkActive(p, p.OldSHA256); err != nil {
		return err
	}
	if !u.clock.Now().Before(deadline) {
		return errors.New("agent update expired before staging")
	}
	// A recovery statement is authenticated by the recovery key on its own,
	// so record it even if this particular update is later rolled back.
	if rotation != nil {
		if err := linuxAtomic(u.path(publisherRotationFile), rotation, 0600); err != nil {
			return err
		}
		u.note(logPublisherRotationSaved)
	}
	if err := u.save(p); err != nil {
		return err
	}
	if err := linuxAtomic(u.image(p, updateNext), image, 0700); err != nil {
		return err
	}
	p.Phase = updatePrepared
	if err := u.save(p); err != nil {
		return err
	}
	return linuxAtomic(u.path("update-ready"), nil, 0600)
}

func (u linuxUpdater) poll() (updatePoll, error) {
	p, err := u.load()
	if errors.Is(err, os.ErrNotExist) {
		id, err := linuxReadPrivate(u.path("update-refusal-id"), 80)
		if errors.Is(err, os.ErrNotExist) {
			return updatePoll{}, nil
		}
		if err != nil || !updateIDPattern.Match(id) {
			return updatePoll{}, errors.New("invalid local update refusal")
		}
		return updatePoll{ID: string(id), RollbackRefused: true}, nil
	}
	if err != nil {
		return updatePoll{}, err
	}
	switch p.Phase {
	case updateStaging:
		return updatePoll{Paused: true}, u.clean(p)
	case updatePrepared:
		if _, err := os.Lstat(u.path("update-ready")); errors.Is(err, os.ErrNotExist) {
			return updatePoll{Paused: true}, linuxAtomic(u.path("update-ready"), nil, 0600)
		}
		return updatePoll{Paused: true}, nil
	case updateRollback:
		return updatePoll{Paused: true}, nil
	case updateTrial, updateCommitted, updateRolledBack:
		version, digest := p.NextVersion, p.NewSHA256
		if p.Phase == updateRolledBack {
			version, digest = p.PreviousVersion, p.OldSHA256
		}
		if version != u.version {
			return updatePoll{Paused: true}, nil
		}
		if err := u.checkActive(p, digest); err != nil {
			return updatePoll{}, err
		}
		if p.Phase == updateCommitted || p.Phase == updateRolledBack {
			// A terminal plan is written before the watchdog updates its protected
			// images and local trust (or records the refused digest on rollback).
			// Wait for that publication before reporting the terminal outcome.
			if _, err := os.Lstat(u.path("update-ready")); !errors.Is(err, os.ErrNotExist) {
				return updatePoll{Paused: true}, err
			}
		}
		return updatePoll{ID: p.ID, Committed: p.Phase == updateCommitted, RolledBack: p.Phase == updateRolledBack}, nil
	default:
		return updatePoll{}, errors.New("invalid agent update state")
	}
}

func (u linuxUpdater) checkActive(p updatePlan, digest string) error {
	if got, err := linuxImageDigest(u.image(p, updateActive)); err != nil || got != digest {
		return errors.New("installed agent image does not match the update plan")
	}
	return nil
}

func (u linuxUpdater) acknowledge(poll updatePoll) error {
	if poll.RollbackRefused {
		return linuxRemove(u.path("update-refusal-id"))
	}
	p, err := u.load()
	if err != nil || p.ID != poll.ID {
		return errors.New("agent update acknowledgement no longer matches the plan")
	}
	if !poll.Committed && !poll.RolledBack {
		// Match updateMachine.advance even if the clock stepped back during
		// the poll. A restarted watchdog trusts an existing acknowledgement.
		now := u.clock.Now()
		if p.Phase != updateTrial || !now.Before(p.Deadline) || now.Before(p.Deadline.Add(-updateTrialTime-time.Minute)) {
			return nil
		}
		return linuxAtomic(u.path("update-ack"), []byte(p.ID), 0600)
	}
	if _, err := os.Lstat(u.path("update-ready")); errors.Is(err, os.ErrNotExist) {
		return u.clean(p)
	}
	return nil
}

func (u linuxUpdater) clean(p updatePlan) error {
	for _, slot := range []updateSlot{updatePrevious, updateNext, updateRejected} {
		if err := linuxRemove(u.image(p, slot)); err != nil {
			return err
		}
	}
	return errors.Join(linuxRemove(u.path("update-ack")), linuxRemove(u.path("update-plan.json")))
}

func (u linuxUpdater) watch() error {
	ctx := u.ctx
	if _, err := os.Lstat(u.path("update-ready")); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	for ctx.Err() == nil {
		done, err := u.watchStep()
		if err != nil || done {
			return err
		}
		_ = u.clock.Sleep(ctx, 2*time.Second)
	}
	return nil
}

func (u linuxUpdater) watchStep() (bool, error) {
	p, err := u.load()
	if err != nil {
		return false, err
	}
	if !linuxVersionIncreases(p.PreviousVersion, p.NextVersion) {
		return false, errors.New("agent update is not a newer release")
	}
	var trust linuxConfig
	if u.protected == nil {
		return false, errors.New("trusted agent paths are unavailable")
	}
	if err := linuxLoadJSON(u.protected.config, &trust); err != nil {
		return false, err
	}
	alreadyPublished := p.Phase == updateCommitted && trust.InstalledDigest == p.NewSHA256 && trust.InstalledVersion == p.NextVersion
	if !alreadyPublished && (trust.InstalledDigest != p.OldSHA256 || trust.InstalledVersion != p.PreviousVersion) {
		return false, errors.New("update plan does not match the installed trusted release")
	}
	if p.Phase == updateCommitted && !alreadyPublished &&
		(!slices.Contains(trust.UpdateDigests, p.NewSHA256) || trust.UpdateVersions[p.NewSHA256] != p.NextVersion) {
		return false, errors.New("replacement is outside local trust")
	}
	machine := updateMachine{
		save:   u.save,
		digest: func(slot updateSlot) (string, error) { return linuxImageDigest(u.image(p, slot)) },
		move:   func(from, to updateSlot) error { return u.copyVerified(p, from, to) },
		stop:   func() error { return u.serviceCommand("stop") },
		start: func() error {
			ctx, cancel := clock.WithTimeout(u.ctx, requestBudget)
			defer cancel()
			if u.run(ctx, []string{linuxSystemctl, "--no-ask-password", "is-active", "--quiet", linuxServiceName}) == nil {
				return nil
			}
			return u.serviceCommand("start")
		},
		acknowledged: func() (bool, error) {
			ack, err := linuxReadPrivate(u.path("update-ack"), 80)
			if errors.Is(err, os.ErrNotExist) {
				return false, nil
			}
			return string(ack) == p.ID, err
		},
	}
	if (p.Phase == updatePrepared || p.Phase == updateTrial) &&
		(!slices.Contains(trust.UpdateDigests, p.NewSHA256) || trust.UpdateVersions[p.NewSHA256] != p.NextVersion) {
		p.Phase = updateRollback
		if err := u.save(p); err != nil {
			return false, err
		}
	}
	done, err := machine.advance(p, u.clock.Now())
	if err != nil {
		return false, err
	}
	if done {
		if p.Phase == updateRolledBack {
			if err := u.checkActive(p, p.OldSHA256); err != nil {
				return false, err
			}
			if err := linuxAtomic(u.path("update-refused"), []byte(p.NewSHA256), 0600); err != nil {
				return false, err
			}
		} else if err := u.protected.publish(u.image(p, updateActive), p, trust); err != nil {
			return false, err
		}
		return true, linuxRemove(u.path("update-ready"))
	}
	return false, nil
}

// Verify the specific bytes published at the protected destination. Hashing a
// staged pathname and renaming it later would let the writable state swap it.
func (u linuxUpdater) copyVerified(p updatePlan, from, to updateSlot) error {
	expected := p.NewSHA256
	if from == updatePrevious || to == updatePrevious {
		expected = p.OldSHA256
	}
	image, err := linuxReadImage(u.image(p, from), 0700)
	if err != nil || linuxDigest(image) != expected {
		return errLinuxUpdateDigest
	}
	return linuxAtomic(u.image(p, to), image, 0700)
}

// Publish only an image whose exact digest matched the locally approved trial.
// The daemon serves during the trial while these root-owned entry points keep
// the previous executable. Repeating publication after a crash is idempotent.
func (paths linuxInstalledImages) publish(active string, p updatePlan, trust linuxConfig) error {
	image, err := linuxReadImage(active, 0700)
	if err != nil || linuxDigest(image) != p.NewSHA256 {
		return errLinuxUpdateDigest
	}
	version := trust.UpdateVersions[p.NewSHA256]
	if trust.InstalledDigest == p.NewSHA256 {
		version = trust.InstalledVersion
	}
	if version == "" || version != p.NextVersion {
		return errors.New("agent update version is outside local trust")
	}
	if err := linuxAtomic(paths.cli, image, 0755); err != nil {
		return err
	}
	if err := linuxAtomic(paths.watchdog, image, 0700); err != nil {
		return err
	}
	trust.InstalledDigest, trust.InstalledVersion = p.NewSHA256, version
	trust.UpdateDigests = nil
	trust.UpdateVersions = nil
	return linuxWriteJSON(paths.config, trust)
}

func (u linuxUpdater) serviceCommand(action string) error {
	ctx, cancel := clock.WithTimeout(u.ctx, 40*time.Second)
	defer cancel()
	return u.run(ctx, []string{linuxSystemctl, "--no-ask-password", action, linuxServiceName})
}
