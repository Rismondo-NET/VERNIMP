package updater

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/agentrelease"
	"github.com/Rismondo-NET/VERNIMP/internal/app"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/installer"
	"github.com/Rismondo-NET/VERNIMP/internal/netguard"
	"github.com/Rismondo-NET/VERNIMP/internal/updates"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

const daemon = "vernimpd.service"
const regularBackup = "vernimpd-backup.service"
const timer = "vernimpd-backup.timer"

var shaRE = regexp.MustCompile(`^[0-9a-f]{64}$`)
var releaseName = regexp.MustCompile(`^(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})(-dev\.[0-9a-f]{40})?$`)

func validVersionName(v string) bool { return releaseName.MatchString(v) }

// releaseSource is the GitHub access of the prepare step.
type releaseSource interface {
	Release(ctx context.Context, version string, id int64, token vault.Secret) (updates.Candidate, error)
	Download(ctx context.Context, c updates.Candidate, token vault.Secret, w io.Writer) error
}

type managedHost struct {
	inst         installerAPI
	sys          unitSystem
	cfg          app.Config
	clk          clock.Clock
	timing       Timing
	paths        paths
	arch         string
	source       func(repository string) (releaseSource, error)
	nonce        func() string
	trust        func() (updates.Trust, error)
	saveRotation func(*updates.Rotation) error
	// saveSignature records the verified detached signature beside the
	// staged release so the server can relay it to agents.
	saveSignature func(version string, proof *updates.Signature) error
	stageRelease  func(tree, version, manifest string) error
	// report describes this executable in every status file root writes; nil
	// (a test host, or an executable that could not be read) writes the status
	// exactly as before reports existed.
	report *Report
}

func newManagedHost(h *installer.UpdateHost, sys unitSystem, clk clock.Clock, t Timing) managedHost {
	m := managedHost{inst: h, sys: sys, cfg: h.Config, clk: clk, timing: t, paths: defaultPaths(), arch: runtime.GOARCH, nonce: randomNonce}
	m.report = selfReport()
	m.trust, m.saveRotation, m.saveSignature = updates.LoadTrust, h.WriteReleaseRotation, h.WriteReleaseSignature
	m.source = func(repository string) (releaseSource, error) {
		return updates.NewGitHub(repository, clk, &netguard.Guard{})
	}
	return m
}

func randomNonce() string {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		panic("no system randomness")
	}
	return hex.EncodeToString(b)
}

// Run is one invocation of the root updater: it resumes an unfinished update or
// consumes at most one request.
func Run(ctx context.Context, clk clock.Clock) error {
	h, err := installer.OpenUpdateHost(ctx, clk)
	if err != nil {
		return err
	}
	defer h.Close()
	sys, ok := any(h).(unitSystem)
	if !ok {
		return ErrNoUnitControl
	}
	t, err := loadTiming(defaultPaths().update)
	if err != nil {
		return err
	}
	return runHost(ctx, newManagedHost(h, sys, clk, t))
}

func (h managedHost) journal() (State, bool, error) {
	state := State{Status: updates.Status{Installed: h.inst.Version(), State: updates.Ready}, InstalledManifest: h.inst.CurrentManifest(), Instance: h.inst.Instance()}
	raw, err := h.inst.ReadJournal()
	if errors.Is(err, fs.ErrNotExist) {
		return state, false, nil
	}
	if err != nil {
		return state, false, err
	}
	var read State
	if json.Unmarshal(raw, &read) != nil || !validJournal(read) {
		return state, true, errors.New("invalid root update journal")
	}
	return read, true, nil
}

// reconcile checks the journal against the installer inventory. While a
// transaction is in flight the two must agree, except for the single record of
// skew that a crash inside commit can leave. At rest (no phase, or only an
// interrupted preparation) a journal that names another release or another
// installation is a leftover of an uninstall; the installer inventory is
// authoritative and the journal is rewritten from it. Nothing prepared against
// the old base survives that.
func (h managedHost) reconcile(state State) (State, bool, error) {
	// A restore can replace the instance without changing a single release
	// file. Older journals without an instance still use the release proof.
	foreign := state.Instance != "" && state.Instance != h.inst.Instance()
	same := !foreign && h.inst.Version() == state.Installed && h.inst.CurrentManifest() == state.InstalledManifest
	if same {
		return state, false, nil
	}
	if state.Phase == "" || state.Phase == PhasePrepare {
		fresh := State{Status: updates.Status{Installed: h.inst.Version(), State: updates.Ready, RequestID: state.RequestID, ChangedAt: h.clk.Now().UTC()}, InstalledManifest: h.inst.CurrentManifest(), Instance: h.inst.Instance(), Repository: state.Repository}
		if state.Instance == fresh.Instance {
			fresh.History = state.History
			fresh.Archives, fresh.FailedArchives = state.Archives, state.FailedArchives
		}
		return fresh, true, nil
	}
	if !foreign && state.Phase == PhaseCommit && state.Candidate != nil && h.inst.Version() == state.Candidate.Version && h.inst.CurrentManifest() == state.Manifest {
		return state, false, nil
	}
	return state, false, errors.New("installer inventory differs from update journal")
}

func runHost(ctx context.Context, h managedHost) error {
	state, have, err := h.journal()
	if err != nil {
		return err
	}
	if have {
		var adopted bool
		if state, adopted, err = h.reconcile(state); err != nil {
			return err
		}
		if adopted {
			if err := h.Save(state); err != nil {
				return err
			}
		}
	}
	machine := Machine{Host: h, Clock: h.clk}
	if have {
		if err := h.status(state); err != nil {
			return err
		}
	}
	if state.Phase != "" {
		// A transaction in flight resumes whatever the data directory identity
		// says: refusing here would leave a stopped daemon with nothing able to
		// continue or roll back. Every resumed step acts through root-owned files
		// and the service-UID helpers only.
		return machine.Apply(ctx, state, nil)
	}
	if err := h.inst.CheckUpdateLayout(); err != nil {
		return err
	}
	h.cleanStaging()
	r, err := consume(filepath.Join(h.paths.update, updates.Inbox), h.inst.UID())
	if err != nil {
		return err
	}
	if r == nil {
		return nil
	}
	defer r.Token.Zero()
	if r.Action == updates.TenantConversion {
		starter, ok := h.inst.(interface {
			StartTenantConversion(context.Context, string) error
		})
		if !ok || r.Version != h.inst.Version() || !state.Status.CanConvert(r.Version) {
			return errors.New("tenant conversion unavailable")
		}
		return starter.StartTenantConversion(ctx, r.ID)
	}
	if r.Action == "prepare" && r.HasToken {
		// The request is consumed, so its token is too: whether the preparation
		// runs, fails or is refused below (no repository configured, a release
		// that is not newer, a prepared release still waiting), the credential
		// does not stay on tmpfs for the next request to find.
		defer func() { _ = removeOwned(h.paths.runtime, updates.TokenFile, h.inst.UID()) }()
	} else {
		// A token that no request claims is an orphan of an earlier crash.
		_ = removeOwned(h.paths.runtime, updates.TokenFile, h.inst.UID())
	}
	repository := h.repository(*r)
	if repository == "" {
		return nil
	}
	if r.Action == "install" && state.Repository != repository {
		return errors.New("prepared repository differs from root configuration; cancel and prepare again")
	}
	if r.Action == "prepare" {
		state.Repository = repository
	}
	if !have {
		state.Instance = h.inst.Instance()
	}
	return machine.Apply(ctx, state, r)
}

// repository is where this request may load from: the repository of the
// root-owned configuration, or the public one when an administrator chose it in
// the console. The service cannot name any other source.
func (h managedHost) repository(r updates.Request) string {
	if r.PublicSource {
		return updates.PublicRepository
	}
	return h.cfg.UpdateRepository
}

func validJournal(s State) bool {
	if s.Installed == "" || !shaRE.MatchString(s.InstalledManifest) || s.RequestID != "" && !jobID.MatchString(s.RequestID) {
		return false
	}
	if s.Candidate != nil && (!s.Candidate.Valid() || !shaRE.MatchString(s.Manifest)) {
		return false
	}
	if s.State == updates.Prepared && s.Candidate == nil {
		return false
	}
	if _, ok := phases[s.Phase]; ok {
		return s.Candidate != nil && s.Previous != "" && shaRE.MatchString(s.PreviousManifest) && jobID.MatchString(s.RequestID)
	}
	return s.Phase == "" || s.Phase == PhasePrepare || s.Phase == PhaseRecovery
}

func (h managedHost) Save(s State) error {
	b, err := json.Marshal(s)
	if err != nil {
		return err
	}
	if err = h.inst.WriteJournal(b); err != nil {
		return err
	}
	return h.status(s)
}

func (h managedHost) status(s State) error {
	b, err := marshalStatus(s.Status, s.PublisherProof, h.report)
	if err != nil {
		return err
	}
	return h.inst.WriteStatus(b)
}

// cleanStaging removes the attempt directories of earlier preparations. At rest
// no preparation is in flight, so every attempt directory is a leftover (a
// failed one is kept only until the next run, for diagnosis). Staging is
// root-only, so nothing here follows a service-controlled path.
func (h managedHost) cleanStaging() {
	entries, err := os.ReadDir(h.paths.staging)
	if err != nil {
		return
	}
	for _, e := range entries {
		if e.IsDir() && len(e.Name()) > len("attempt-") && e.Name()[:len("attempt-")] == "attempt-" {
			_ = os.RemoveAll(filepath.Join(h.paths.staging, e.Name()))
		}
	}
}

func (h managedHost) Prepare(ctx context.Context, r updates.Request) (updates.Candidate, string, error) {
	var empty updates.Candidate
	token := r.Token
	repository := h.repository(r)
	if updates.IsPublicRepository(repository) {
		// The public repository is prepared anonymously. A token file that an
		// older daemon queued is not read; Run removes it with the request.
		token = vault.Secret{}
	} else if r.HasToken {
		raw, err := readOwned(h.paths.runtime, updates.TokenFile, h.inst.UID(), 1024, true)
		if err != nil {
			return empty, "", updates.ErrPrepareToken
		}
		token = vault.NewSecret(raw)
		defer token.Zero()
		if token.IsZero() || !updates.ValidToken(token) {
			return empty, "", updates.ErrPrepareToken
		}
	}
	g, err := h.source(repository)
	if err != nil {
		return empty, "", updates.ErrSource
	}
	trust, err := h.releaseTrust()
	if err != nil {
		return empty, "", err
	}
	c, err := g.Release(ctx, r.Version, r.ReleaseID, token)
	if err != nil {
		return empty, "", err
	}
	if !c.Valid() {
		return empty, "", updates.ErrRelease
	}
	if err := trust.VerifyMetadata(c.Identity(), c.Proof); err != nil {
		return empty, "", err
	}
	stage, err := os.MkdirTemp(h.paths.staging, "attempt-")
	if err != nil {
		return empty, "", errors.Join(updates.ErrPrepareStaging, err)
	}
	f, err := os.OpenFile(filepath.Join(stage, "release.tar.gz"), os.O_CREATE|os.O_EXCL|os.O_RDWR, 0600)
	if err != nil {
		return empty, "", errors.Join(updates.ErrPrepareStaging, err)
	}
	defer f.Close()
	if err = g.Download(ctx, c, token, f); err != nil {
		return empty, "", err
	}
	if err = f.Sync(); err != nil {
		return empty, "", errors.Join(updates.ErrPrepareStaging, err)
	}
	if _, err = f.Seek(0, 0); err != nil {
		return empty, "", errors.Join(updates.ErrPrepareStaging, err)
	}
	digest := sha256.New()
	n, err := io.Copy(digest, io.LimitReader(f, c.Size+1))
	if err != nil {
		return empty, "", errors.Join(updates.ErrPrepareStaging, err)
	}
	if n != c.Size || hex.EncodeToString(digest.Sum(nil)) != c.Digest {
		return empty, "", updates.ErrAsset
	}
	if _, err = f.Seek(0, 0); err != nil {
		return empty, "", errors.Join(updates.ErrPrepareStaging, err)
	}
	tree := filepath.Join(stage, "tree")
	if err = os.Mkdir(tree, 0700); err != nil {
		return empty, "", errors.Join(updates.ErrPrepareStaging, err)
	}
	b, err := installer.ExtractRelease(f, tree, h.arch)
	closeErr := f.Close()
	if err != nil {
		if updates.PrepareCause(err) == updates.PrepareFailed {
			return empty, "", errors.Join(updates.ErrPrepareContents, err)
		}
		return empty, "", err
	}
	if closeErr != nil {
		_ = b.Close()
		return empty, "", errors.Join(updates.ErrPrepareStaging, closeErr)
	}
	if err = matchRelease(b, c); err != nil {
		_ = b.Close()
		return empty, "", updates.ErrRelease
	}
	hash := b.Digest()
	if err = b.Close(); err != nil {
		return empty, "", errors.Join(updates.ErrPrepareStaging, err)
	}
	if err := trust.Verify(c.Identity(), hash, c.Proof); err != nil {
		return empty, "", err
	}
	stageRelease := h.stageRelease
	if stageRelease == nil {
		stageRelease = h.stageVerifiedRelease
	}
	if err := stageRelease(tree, c.Version, hash); err != nil {
		return empty, "", errors.Join(updates.ErrPrepareStaging, err)
	}
	if c.Proof != nil && h.saveSignature != nil {
		if err := h.saveSignature(c.Version, c.Proof); err != nil {
			return empty, "", errors.Join(updates.ErrPrepareStaging, err)
		}
	}
	// Commit recovery policy independently of application/data rollback. A
	// later release cannot resurrect the replaced publisher after this point.
	if c.Proof != nil && c.Proof.Generation > trust.Generation() {
		if err := h.saveRotation(c.Proof.Rotation); err != nil {
			return empty, "", errors.Join(updates.ErrPrepareStaging, err)
		}
	}
	// The archive (up to 512 MiB) has done its work: the verified tree is the
	// release. Remove the whole attempt directory.
	if err = os.RemoveAll(stage); err != nil {
		return empty, "", errors.Join(updates.ErrPrepareStaging, err)
	}
	return c, hash, nil
}

func (h managedHost) stageVerifiedRelease(tree, version, manifest string) error {
	if err := filepath.WalkDir(tree, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			return syncDir(p)
		}
		return nil
	}); err != nil {
		return err
	}
	if err := os.Chmod(tree, 0755); err != nil {
		return err
	}
	dst := filepath.Join(h.paths.releases, version)
	if _, err := os.Lstat(dst); err == nil {
		existing, err := installer.VerifyRelease(dst, h.arch)
		if err != nil {
			return err
		}
		defer existing.Close()
		if existing.Digest() != manifest {
			return errors.New("a different release already occupies the target version")
		}
		return nil
	} else if !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return durableMove(tree, dst)
}

// matchRelease is the package requirement of a prepared release. The platform
// updater never takes a release built from uncommitted changes, on any
// installation, lab or not: releases on GitHub are always clean, and a dirty
// build is only ever installed by hand with the installer on a lab installation.
func matchRelease(b *installer.Bundle, c updates.Candidate) error {
	if b.Version != c.Version || b.Commit != c.Commit || b.Files["vernimp-updater"] == "" || b.Dirty {
		return updates.ErrRelease
	}
	return nil
}

func (h managedHost) Step(ctx context.Context, s State) (string, error) {
	var archive string
	var err error
	if s.Phase == PhaseBackup {
		archive, err = h.backup(ctx, s)
	} else {
		err = h.step(ctx, s)
	}
	if err != nil && (s.Phase == PhaseUndoStop || s.Phase == PhaseUndoLink || s.Phase == PhaseUndoData || s.Phase == PhaseUndoStart || s.Phase == PhaseUndoReady || s.Phase == PhaseUndoRelease || s.Phase == PhaseAbortStart || s.Phase == PhaseAbortReady || s.Phase == PhaseAbortRelease) && ctx.Err() == nil {
		// Leaving the old version running after an unconfirmed restore defeats
		// the recovery boundary. Even when stop is uncertain the hold remains.
		err = errors.Join(err, h.inst.Hold(true), h.inst.AllowBoot(false), h.inst.Control(ctx, "stop", daemon))
	}
	if err == nil && s.Phase == PhaseBackup {
		return archive, nil
	}
	return "", err
}

// recordedArchive says that name is a pre-update archive a helper reports and
// root records: the single archive of one database, or the receipt of a set.
func recordedArchive(name string) bool {
	return name == "before.vbackup" || name == setReceiptFile
}

// setArchive is the transaction's Archive for a restore or an inspection: the
// set receipt when the journal recorded one, otherwise empty, as before sets.
func setArchive(recorded string) string {
	if recorded == setReceiptFile {
		return recorded
	}
	return ""
}

// backup runs the backup helper and returns the archive it reports.
func (h managedHost) backup(ctx context.Context, s State) (string, error) {
	t := transaction{ID: s.RequestID, Instance: h.inst.Instance(), Version: s.Previous, Action: actionBackup, Retain: true, Keep: retained(s)}
	res, err := h.runHelper(ctx, installer.UpdateBackup, t, h.timing.Backup)
	if err != nil {
		return "", err
	}
	return res.Archive, nil
}

// awaitReady waits for the health probe. A start that is slow but alive (the
// daemon unit is active or still activating when the time is up) gets one more
// round when more is true: nothing may be given up on the way back.
func (h managedHost) awaitReady(ctx context.Context, version string, drained bool, limit time.Duration, more bool) error {
	wait := func() error {
		return boundedWait(ctx, h.clk, limit, h.timing.Poll, func() bool {
			observed, err := h.inst.CheckReady(ctx, version, true)
			return err == nil && (!drained || observed)
		})
	}
	err := wait()
	if err == nil || !more || ctx.Err() != nil {
		return err
	}
	if st, e := h.sys.UnitStatus(ctx, daemon); e == nil && (st.Active == "active" || st.Active == "activating") {
		return wait()
	}
	return err
}

// BoundedWait re-observes state on each poll. An installer shutdown is not a
// terminal failure; the durable intent is still available on the next start.
func BoundedWait(ctx context.Context, clk clock.Clock, limit time.Duration, check func() bool) error {
	return boundedWait(ctx, clk, limit, time.Second, check)
}

func boundedWait(ctx context.Context, clk clock.Clock, limit, poll time.Duration, check func() bool) error {
	if poll <= 0 {
		poll = time.Second
	}
	until := clk.Now().Add(limit)
	for {
		if check() {
			return nil
		}
		if !clk.Now().Before(until) {
			return errors.New("update observation timed out")
		}
		if err := clk.Sleep(ctx, poll); err != nil {
			return err
		}
	}
}

// activate makes version the installed release: the current link and the
// systemd units of that release. Both are idempotent, and a rollback or an
// abort calls it for the previous release, which puts the old units back.
func (h managedHost) activate(ctx context.Context, version, manifest string) error {
	if err := h.inst.Switch(version, manifest); err != nil {
		return err
	}
	return h.installUnits(ctx, version, manifest)
}

func (h managedHost) step(ctx context.Context, s State) error {
	switch s.Phase {
	case PhaseHold:
		if err := h.verifyPrepared(s); err != nil {
			return err
		}
		return h.inst.Hold(true)
	case PhaseDrain:
		return h.awaitReady(ctx, s.Previous, true, h.timing.Drain, false)
	case PhaseStop:
		if err := h.inst.AllowBoot(false); err != nil {
			return err
		}
		return errors.Join(h.inst.Control(ctx, "stop", timer), h.inst.Control(ctx, "stop", regularBackup), h.inst.Control(ctx, "stop", daemon))
	case PhaseBackup:
		_, err := h.backup(ctx, s)
		return err
	case PhaseSwitch:
		if err := h.verifyPrepared(s); err != nil {
			return err
		}
		return h.activate(ctx, s.Candidate.Version, s.Manifest)
	case PhaseStart, PhaseUndoStart, PhaseAbortStart:
		if s.Phase == PhaseAbortStart {
			if err := h.inst.Control(ctx, "stop", installer.UpdateBackup); err != nil {
				return err
			}
			// Whatever stopped the update, the previous release and its units are
			// what must start. This is also the whole undo of a failed switch.
			if err := h.activate(ctx, s.Previous, s.PreviousManifest); err != nil {
				return err
			}
		}
		if err := h.inst.AllowBoot(true); err != nil {
			return err
		}
		return h.inst.Control(ctx, "start", daemon)
	case PhaseReady:
		return h.awaitReady(ctx, s.Candidate.Version, false, h.timing.Ready, false)
	case PhaseCommit:
		return h.inst.CommitVersion(s.Candidate.Version, s.Manifest)
	case PhaseRelease, PhaseUndoRelease, PhaseAbortRelease:
		if err := h.inst.Control(ctx, "start", timer); err != nil {
			return err
		}
		return h.inst.Hold(false)
	case PhasePrune:
		if err := h.inst.RefreshUpdater(); err != nil {
			return err
		}
		h.retain(s)
		return nil
	case PhaseUndoStop:
		if err := h.inst.AllowBoot(false); err != nil {
			return err
		}
		return h.inst.Control(ctx, "stop", daemon)
	case PhaseUndoLink:
		return h.activate(ctx, s.Previous, s.PreviousManifest)
	case PhaseUndoData:
		if !recordedArchive(s.Archive) {
			return errors.New("no recorded backup for undo")
		}
		t := transaction{ID: s.RequestID, Instance: h.inst.Instance(), Version: s.Previous, Action: actionRestore, Archive: setArchive(s.Archive)}
		_, err := h.runHelper(ctx, installer.UpdateRestore, t, h.timing.Restore)
		return err
	case PhaseUndoReady, PhaseAbortReady:
		return h.awaitReady(ctx, s.Previous, false, h.timing.RollbackReady, true)
	}
	return errors.New("unknown update step")
}

func (h managedHost) verifyPrepared(s State) error {
	if s.Candidate == nil {
		return updates.ErrRelease
	}
	trust, err := h.releaseTrust()
	if err != nil {
		return err
	}
	return trust.Verify(s.Candidate.Identity(), s.Manifest, s.PublisherProof)
}

func (h managedHost) releaseTrust() (updates.Trust, error) {
	trust, err := h.trust()
	if err != nil || trust.Development() && !h.inst.Lab() {
		return updates.Trust{}, updates.ErrTrust
	}
	return trust, nil
}

// retained lists the transaction directories the next backup keeps: the
// archives of the last committed updates and the last failed ones.
func retained(s State) []string {
	keep := slices.Clone(s.Archives[max(0, len(s.Archives)-keepReleases):])
	return append(keep, s.FailedArchives[max(0, len(s.FailedArchives)-keepFailed):]...)
}

// retain removes what an update that has just committed no longer needs: the
// release trees other than the installed one and the two kept previous ones. A
// tree that cannot be removed is left for the next update, not retried here: the
// hold is already released and the update is done.
func (h managedHost) retain(s State) {
	entries, err := os.ReadDir(h.paths.releases)
	if err != nil {
		return
	}
	keep := slices.Clone(s.History[max(0, len(s.History)-keepReleases):])
	keep = append(keep, s.Candidate.Version, s.Installed)
	var prune []string
	for _, e := range entries {
		name := e.Name()
		if signed, ok := strings.CutSuffix(name, agentrelease.SignatureFile("")); ok && e.Type().IsRegular() {
			// The recorded signature goes with its release, or alone when
			// the release tree is already gone.
			name = signed
		} else if !e.IsDir() {
			continue
		}
		if validVersionName(name) && !slices.Contains(keep, name) && !slices.Contains(prune, name) {
			prune = append(prune, name)
		}
	}
	for _, name := range prune {
		_ = h.inst.Prune(name)
	}
}

var errHelperRunning = errors.New("the offline helper unit did not finish within its time limit")
var errHelperSkipped = errors.New("systemd did not run the offline helper unit, or it left no result (a condition that did not hold starts nothing)")
var errHelperFailed = errors.New("the offline helper unit failed")
var errHelperResult = errors.New("the offline helper did not leave a valid, fresh result")

// runningState reports whether systemd says that the unit is at work.
func runningState(active string) bool {
	switch active {
	case "activating", "active", "deactivating", "reloading", "refreshing":
		return true
	}
	return false
}

// runHelper starts one of the two helper units and waits for it. What proves
// success is the result file, never the unit's own record of the run: a finished
// oneshot that nothing references is unloaded by systemd within moments, and an
// unloaded unit has lost its exit status and its invocation and reads as if it
// had never run (Result=success, no InvocationID, ConditionResult=no). So the
// unit status is used for two things only: to see that the helper is still at
// work, and to see that it failed (a failed unit is kept loaded). A run that
// ended without a failure is a success if and only if the helper left a result
// that carries this transaction's nonce, says OK and is not older than this
// start. A helper that systemd skipped, because its condition did not hold,
// writes no result and so never counts.
func (h managedHost) runHelper(ctx context.Context, unit string, t transaction, limit time.Duration) (helperResult, error) {
	var none helperResult
	before, err := h.sys.UnitStatus(ctx, unit)
	if err != nil || before.Fragment != h.paths.units+"/"+unit {
		return none, errors.New("could not confirm the managed systemd unit")
	}
	// A run left over from an earlier, interrupted attempt would read an older
	// transaction. Let it end; two helpers must never overlap.
	if st, err := h.waitEnded(ctx, unit, limit); err != nil {
		return none, err
	} else {
		before = st
	}
	t.Nonce = h.nonce()
	raw, err := json.Marshal(t)
	if err != nil {
		return none, err
	}
	if err = h.inst.WriteTransaction(raw); err != nil {
		return none, err
	}
	if err = removeOwned(h.paths.runtime, updates.HelperResultFile, h.inst.UID()); err != nil {
		return none, err
	}
	started := h.clk.Now()
	if err = h.sys.StartUnit(ctx, unit); err != nil {
		return none, err
	}
	deadline, grace := started.Add(limit), started.Add(h.timing.Grace)
	for {
		st, err := h.sys.UnitStatus(ctx, unit)
		if err == nil {
			switch {
			case runningState(st.Active):
				// still at work
			case st.Active == "failed" && (before.Active != "failed" || st.Invocation != before.Invocation):
				return none, errHelperFailed
			case st.Active == "inactive" || st.Active == "failed":
				// Ended, or not started yet (the status is still the earlier one).
				if st.Active == "inactive" && st.Invocation != "" && st.Invocation != before.Invocation && (st.Result != "success" || st.ExecStatus != 0) {
					return none, errHelperFailed
				}
				res, rerr := h.readResult(t, started)
				if rerr == nil {
					if t.Action == actionBackup && !recordedArchive(res.Archive) {
						return none, errHelperResult
					}
					return res, nil
				}
				if !errors.Is(rerr, errAbsent) {
					return none, rerr
				}
				if !h.clk.Now().Before(grace) {
					if st.Condition == "no" {
						return none, errHelperSkipped
					}
					return none, errHelperResult
				}
			}
		}
		if !h.clk.Now().Before(deadline) {
			return none, errHelperRunning
		}
		if err := h.clk.Sleep(ctx, h.timing.Poll); err != nil {
			return none, err
		}
	}
}

// waitEnded waits until the unit is not running, at most limit, and returns
// its status then.
func (h managedHost) waitEnded(ctx context.Context, unit string, limit time.Duration) (UnitStatus, error) {
	deadline := h.clk.Now().Add(limit)
	for {
		st, err := h.sys.UnitStatus(ctx, unit)
		if err != nil {
			return st, err
		}
		if st.Active == "inactive" || st.Active == "failed" {
			return st, nil
		}
		if !h.clk.Now().Before(deadline) {
			return st, errHelperRunning
		}
		if err := h.clk.Sleep(ctx, h.timing.Poll); err != nil {
			return st, err
		}
	}
}

// readResult reads and checks the helper's result file. The file is
// service-written: root opens it only through the guarded reader, takes the
// bytes, and compares each claim with what root itself wrote or observed.
func (h managedHost) readResult(t transaction, since time.Time) (helperResult, error) {
	var res helperResult
	raw, err := readOwned(h.paths.runtime, updates.HelperResultFile, h.inst.UID(), 16<<10, true)
	if errors.Is(err, errAbsent) {
		return res, errAbsent
	}
	if err != nil {
		return res, errHelperResult
	}
	defer clear(raw)
	if json.Unmarshal(raw, &res) != nil {
		return res, errHelperResult
	}
	now := h.clk.Now()
	if !res.OK || res.ID != t.ID || res.Action != t.Action || res.Nonce != t.Nonce || res.FinishedAt.Before(since.Add(-5*time.Second)) || res.FinishedAt.After(now.Add(5*time.Minute)) {
		return res, errHelperResult
	}
	return res, nil
}
