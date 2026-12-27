package updater

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/installer"
	"github.com/Rismondo-NET/VERNIMP/internal/updates"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

type fakeSource struct {
	candidate updates.Candidate
	archive   []byte
	token     string
	releases  int
	err       error
}

func (f *fakeSource) Release(_ context.Context, version string, id int64, token vault.Secret) (updates.Candidate, error) {
	f.releases++
	f.token = string(token.Reveal())
	if f.err != nil {
		return updates.Candidate{}, f.err
	}
	if version != f.candidate.Version || id != f.candidate.ReleaseID {
		return updates.Candidate{}, updates.ErrRelease
	}
	return f.candidate, nil
}

func (f *fakeSource) Download(_ context.Context, _ updates.Candidate, token vault.Secret, w io.Writer) error {
	_, err := w.Write(f.archive)
	return err
}

// releaseArchive builds the real release archive of a fixture tree.
func releaseArchive(t *testing.T, version string, units map[string]string) (archive []byte, manifest string, c updates.Candidate) {
	t.Helper()
	root := t.TempDir()
	manifest = makeRelease(t, root, version, units)
	b, err := installer.VerifyRelease(filepath.Join(root, version), "amd64")
	must(t, err)
	defer b.Close()
	var buf bytes.Buffer
	must(t, b.Archive(&buf))
	c = updates.Candidate{Version: version, ReleaseID: 7, AssetID: 12, Commit: strings.Repeat("a", 40), Digest: fmt.Sprintf("%x", sha256.Sum256(buf.Bytes())), Size: int64(buf.Len())}
	if updates.ValidVersion(version) {
		c.Proof = signCandidate(c, manifest)
	}
	return buf.Bytes(), manifest, c
}

func withSource(h *managedHost, f *fakeSource) {
	h.source = func(string) (releaseSource, error) { return f, nil }
}

func TestPrepareStagesVerifiesAndRemovesTheArchive(t *testing.T) {
	if runtime.GOOS != "linux" {
		return // root-side file handling; it runs on Linux (CI and WSL)
	}
	h, _, _ := testHost(t)
	archive, manifest, c := releaseArchive(t, "2.0.0", nil)
	src := &fakeSource{candidate: c, archive: archive}
	withSource(&h, src)
	got, digest, err := h.Prepare(t.Context(), updates.Request{ID: "update_p", Action: "prepare", Version: "2.0.0", ReleaseID: 7})
	if err != nil || got != c || digest != manifest {
		t.Fatalf("%+v %q %v", got, digest, err)
	}
	if b, err := installer.VerifyRelease(filepath.Join(h.paths.releases, "2.0.0"), "amd64"); err != nil || b.Digest() != manifest {
		t.Fatalf("the prepared tree does not verify: %v", err)
	}
	if left, _ := os.ReadDir(h.paths.staging); len(left) != 0 {
		t.Fatalf("the staging attempt (with the archive) was kept: %v", left)
	}
	// Preparing the same release again is the same result.
	if _, again, err := h.Prepare(t.Context(), updates.Request{ID: "update_p2", Action: "prepare", Version: "2.0.0", ReleaseID: 7}); err != nil || again != manifest {
		t.Fatalf("second prepare: %q %v", again, err)
	}
}

func TestPrepareRefusesAReleaseBuiltFromUncommittedChangesOnAnyInstallation(t *testing.T) {
	if runtime.GOOS != "linux" {
		return // root-side file handling; it runs on Linux (CI and WSL)
	}
	version := "2.0.0-dev." + strings.Repeat("a", 40) + "+dirty"
	h, _, _ := testHost(t)
	archive, _, c := releaseArchive(t, version, nil)
	withSource(&h, &fakeSource{candidate: c, archive: archive})
	_, _, err := h.Prepare(t.Context(), updates.Request{ID: "update_p", Action: "prepare", Version: version, ReleaseID: 7})
	if !errors.Is(err, updates.ErrRelease) {
		t.Fatalf("the updater prepared a release built from uncommitted changes: %v", err)
	}
	if _, statErr := os.Lstat(filepath.Join(h.paths.releases, version)); statErr == nil {
		t.Fatal("a refused dirty release was left in the release directory")
	}
}

func TestPrepareRefusesAReleaseThatDoesNotMatchTheTagCommitOrOccupiedVersion(t *testing.T) {
	if runtime.GOOS != "linux" {
		return // root-side file handling; it runs on Linux (CI and WSL)
	}
	h, _, _ := testHost(t)
	archive, manifest, c := releaseArchive(t, "2.0.0", nil)
	c.Commit = strings.Repeat("f", 40)
	c.Proof = signCandidate(c, manifest)
	withSource(&h, &fakeSource{candidate: c, archive: archive})
	if _, _, err := h.Prepare(t.Context(), updates.Request{ID: "update_p", Action: "prepare", Version: "2.0.0", ReleaseID: 7}); !errors.Is(err, updates.ErrRelease) {
		t.Fatalf("accepted a manifest from another commit: %v", err)
	}
	if _, err := os.Lstat(filepath.Join(h.paths.releases, "2.0.0")); err == nil {
		t.Fatal("a refused release was moved into place")
	}
	// A different release already occupies the version.
	makeRelease(t, h.paths.releases, "2.0.0", map[string]string{"vernimpd.service": "[Service]\nExecStart=/other\n"})
	archive, _, c = releaseArchive(t, "2.0.0", nil)
	withSource(&h, &fakeSource{candidate: c, archive: archive})
	if _, _, err := h.Prepare(t.Context(), updates.Request{ID: "update_p", Action: "prepare", Version: "2.0.0", ReleaseID: 7}); err == nil {
		t.Fatal("replaced a different release at the same version")
	}
	// A failed attempt is cleaned at the next run, not kept for ever.
	if left, _ := os.ReadDir(h.paths.staging); len(left) == 0 {
		t.Fatal("expected the failed attempt to remain until the next run")
	}
	h.cleanStaging()
	if left, _ := os.ReadDir(h.paths.staging); len(left) != 0 {
		t.Fatalf("staging not cleaned: %v", left)
	}
}

func TestPrepareTakesTheTokenFromTheRuntimeDirectoryOnceAndOnlyWhenTheRequestSaysSo(t *testing.T) {
	if runtime.GOOS != "linux" {
		return // root-side file handling; it runs on Linux (CI and WSL)
	}
	h, _, _ := testHost(t)
	archive, _, c := releaseArchive(t, "2.0.0", nil)
	src := &fakeSource{candidate: c, archive: archive}
	withSource(&h, src)
	token := filepath.Join(h.paths.runtime, updates.TokenFile)
	must(t, os.WriteFile(token, []byte("github_pat_example"), 0o600))
	r := updates.Request{ID: "update_p", Action: "prepare", Version: "2.0.0", ReleaseID: 7, HasToken: true}
	if _, _, err := h.Prepare(t.Context(), r); err != nil || src.token != "github_pat_example" {
		t.Fatalf("token %q: %v", src.token, err)
	}
	if _, err := os.Lstat(token); !os.IsNotExist(err) {
		t.Fatal("the token stayed in the runtime directory")
	}
	// The request says there is a token, and there is none.
	src.releases = 0
	if _, _, err := h.Prepare(t.Context(), r); err == nil || src.releases != 0 {
		t.Fatalf("went on without the token the request announced (%d GitHub calls): %v", src.releases, err)
	}
	// A hostile token entry.
	outside := filepath.Join(t.TempDir(), "elsewhere")
	must(t, os.WriteFile(outside, []byte("github_pat_other"), 0o600))
	must(t, os.Symlink(outside, token))
	if _, _, err := h.Prepare(t.Context(), r); err == nil || src.releases != 0 {
		t.Fatalf("followed a link to a token: %v", err)
	}
	if _, err := os.Lstat(token); !os.IsNotExist(err) {
		t.Fatal("the refused link was left in the runtime directory")
	}
	if b, err := os.ReadFile(outside); err != nil || string(b) != "github_pat_other" {
		t.Fatal("the file behind the link changed")
	}
	// No token announced: none is read, even if a file is there.
	must(t, os.WriteFile(token, []byte("github_pat_orphan"), 0o600))
	if _, _, err := h.Prepare(t.Context(), updates.Request{ID: "update_p", Action: "prepare", Version: "2.0.0", ReleaseID: 7}); err != nil || src.token != "" {
		t.Fatalf("read an orphan token %q: %v", src.token, err)
	}
}

// ---- Run: the journal, the installer inventory and the inbox

func journalOf(t *testing.T, mutate func(*State)) State {
	t.Helper()
	s := stepState("")
	s.State, s.Candidate, s.Manifest, s.Previous, s.PreviousManifest, s.Archive = updates.Ready, nil, "", "", "", ""
	s.PublisherProof = nil
	s.RequestID = ""
	s.InstalledManifest = strings.Repeat("c", 64)
	s.Instance = "inst_test"
	s.Repository = "owner/repo"
	if mutate != nil {
		mutate(&s)
	}
	return s
}

func putJournal(t *testing.T, inst *fakeInstaller, s State) {
	t.Helper()
	b, err := json.Marshal(s)
	must(t, err)
	inst.journal = b
}

func journalNow(t *testing.T, inst *fakeInstaller) State {
	t.Helper()
	var s State
	must(t, json.Unmarshal(inst.journal, &s))
	return s
}

func queue(t *testing.T, h managedHost, r updates.Request) {
	t.Helper()
	must(t, updates.Queue(filepath.Join(h.paths.update, updates.Inbox), h.paths.runtime, r))
}

func inboxHas(h managedHost) bool {
	_, err := os.Lstat(filepath.Join(h.paths.update, updates.Inbox, updates.RequestFile))
	return err == nil
}

func repoHost(t *testing.T) (managedHost, *fakeInstaller, *fakeSystem) {
	h, inst, sys := testHost(t)
	h.cfg.UpdateRepository = "owner/repo"
	return h, inst, sys
}

func TestRunWithoutAJournalOrARequestChangesNothing(t *testing.T) {
	if runtime.GOOS != "linux" {
		return // root-side file handling; it runs on Linux (CI and WSL)
	}
	h, inst, _ := repoHost(t)
	if err := runHost(t.Context(), h); err != nil || inst.journal != nil {
		t.Fatalf("journal %q: %v", inst.journal, err)
	}
}

func TestRunPreparesARequestedReleaseAndRecordsIt(t *testing.T) {
	if runtime.GOOS != "linux" {
		return // root-side file handling; it runs on Linux (CI and WSL)
	}
	h, inst, _ := repoHost(t)
	archive, manifest, c := releaseArchive(t, "2.0.0", nil)
	src := &fakeSource{candidate: c, archive: archive}
	withSource(&h, src)
	putJournal(t, inst, journalOf(t, nil))
	queue(t, h, updates.Request{ID: "update_p", Action: "prepare", Version: "2.0.0", ReleaseID: 7})
	must(t, runHost(t.Context(), h))
	got := journalNow(t, inst)
	if got.State != updates.Prepared || got.Manifest != manifest || got.Candidate == nil || got.Repository != "owner/repo" || got.Phase != "" {
		t.Fatalf("%+v", got)
	}
	if inboxHas(h) {
		t.Fatal("the request was not consumed")
	}
}

func TestRunRefusesAnInstallOfAnotherRepositoryOrAnUnpreparedRelease(t *testing.T) {
	if runtime.GOOS != "linux" {
		return // root-side file handling; it runs on Linux (CI and WSL)
	}
	h, inst, _ := repoHost(t)
	archive, manifest, c := releaseArchive(t, "2.0.0", nil)
	_ = archive
	prepared := journalOf(t, func(s *State) { s.State, s.Candidate, s.Manifest = updates.Prepared, &c, manifest })
	manifest = strings.Repeat("d", 64)
	prepared.Manifest = manifest
	prepared.Repository = "owner/other"
	putJournal(t, inst, prepared)
	queue(t, h, updates.Request{ID: "update_i", Action: "install", Version: "2.0.0", ReleaseID: 7})
	if err := runHost(t.Context(), h); err == nil || !strings.Contains(err.Error(), "repository") {
		t.Fatalf("installed a release prepared from another repository: %v", err)
	}
	if got := journalNow(t, inst); got.Phase != "" || strings.Contains(inst.log(), "Hold true") {
		t.Fatalf("the update started: %+v", got)
	}
}

func TestRunDoesNotConsumeARequestWhenTheDataDirectoryIsNotIdentified(t *testing.T) {
	if runtime.GOOS != "linux" {
		return // root-side file handling; it runs on Linux (CI and WSL)
	}
	h, inst, _ := repoHost(t)
	inst.layout = errors.New("the recorded data directory cannot be identified")
	putJournal(t, inst, journalOf(t, nil))
	queue(t, h, updates.Request{ID: "update_p", Action: "prepare", Version: "2.0.0", ReleaseID: 7})
	if err := runHost(t.Context(), h); err == nil {
		t.Fatal("went on with an unidentified data directory")
	}
	if !inboxHas(h) {
		t.Fatal("the request was consumed although nothing was done")
	}
}

// Finding 1, updater side: a transaction in flight resumes or rolls back whatever
// the data directory identity says. Refusing would strand a stopped daemon.
func TestRunResumesATransactionInFlightEvenWhenTheDataIdentityFails(t *testing.T) {
	if runtime.GOOS != "linux" {
		return // root-side file handling; it runs on Linux (CI and WSL)
	}
	h, inst, _ := repoHost(t)
	inst.layout = errors.New("the recorded data directory cannot be identified")
	inst.held, inst.stopped = true, true
	s := stepState(PhaseAbortRelease)
	s.Instance = "inst_test"
	putJournal(t, inst, s)
	must(t, runHost(t.Context(), h))
	if got := journalNow(t, inst); got.State != updates.Failed || got.Phase != "" || inst.held {
		t.Fatalf("%+v held=%t\n%s", got, inst.held, inst.log())
	}
	if strings.Contains(inst.log(), "CheckUpdateLayout") {
		t.Fatal("the identity was consulted before resuming")
	}
}

func TestRunInFlightJournalMustAgreeWithTheInstallerInventory(t *testing.T) {
	if runtime.GOOS != "linux" {
		return // root-side file handling; it runs on Linux (CI and WSL)
	}
	h, inst, _ := repoHost(t)
	inst.manifest = strings.Repeat("e", 64) // the installer says another release is installed
	putJournal(t, inst, stepState(PhaseDrain))
	if err := runHost(t.Context(), h); err == nil || !strings.Contains(err.Error(), "differs") {
		t.Fatalf("resumed over an inventory that disagrees: %v", err)
	}
	if strings.Contains(inst.log(), "Hold") || strings.Contains(inst.log(), "Control") {
		t.Fatalf("a step ran:\n%s", inst.log())
	}
}

func TestRunToleratesTheOneRecordOfSkewACrashInsideCommitLeaves(t *testing.T) {
	if runtime.GOOS != "linux" {
		return // root-side file handling; it runs on Linux (CI and WSL)
	}
	h, inst, _ := repoHost(t)
	s := stepState(PhaseCommit)
	inst.version, inst.manifest = s.Candidate.Version, s.Manifest // commit wrote the inventory, not the journal
	inst.held = true
	putJournal(t, inst, s)
	must(t, runHost(t.Context(), h))
	if got := journalNow(t, inst); got.State != updates.Complete || got.Installed != "2.0.0" || len(got.Archives) != 1 {
		t.Fatalf("%+v", got)
	}
}

func TestManualRecoveryRefusesAnotherInstance(t *testing.T) {
	h, inst, _ := repoHost(t)
	s := stepState(PhaseRecovery)
	s.State, s.Instance = updates.Recovery, "inst_replaced"
	putJournal(t, inst, s)
	if err := recoverWith(t.Context(), h, strings.NewReader(""), io.Discard, "status", ""); err == nil || !strings.Contains(err.Error(), "instance") {
		t.Fatal("manual recovery considered another server's journal", err)
	}
	if inst.writes != 0 || inst.log() != "" {
		t.Fatal("foreign recovery reached the installation", inst.log())
	}
}

func TestReconcileSameReleaseAfterReplacement(t *testing.T) {
	h, inst, _ := repoHost(t)
	s := stepState(PhaseDrain)
	s.Instance = "inst_replaced"
	if _, _, err := h.reconcile(s); err == nil {
		t.Fatal("resumed an update from another instance with an identical release")
	}
	s.Phase, s.State = "", updates.Prepared
	s.History, s.Archives = []string{"0.9.0"}, []string{"update_old"}
	got, changed, err := h.reconcile(s)
	must(t, err)
	if !changed || got.Instance != inst.instance || got.State != updates.Ready || got.Candidate != nil || len(got.History)+len(got.Archives) != 0 {
		t.Fatal("replaced instance's prepared update or history survived")
	}
}

func TestRunAdoptsAJournalLeftByAnUninstallAndRefusesItsStaleCandidate(t *testing.T) {
	if runtime.GOOS != "linux" {
		return // root-side file handling; it runs on Linux (CI and WSL)
	}
	h, inst, _ := repoHost(t)
	archive, manifest, c := releaseArchive(t, "2.0.0", nil)
	_ = archive
	// The journal says: 1.0.0 installed, 2.0.0 prepared. The host was uninstalled
	// and reinstalled with another release of another instance.
	putJournal(t, inst, journalOf(t, func(s *State) {
		s.State, s.Candidate, s.Manifest, s.Instance = updates.Prepared, &c, manifest, "inst_gone"
		s.History = []string{"0.9.0"}
	}))
	inst.version, inst.manifest, inst.instance = "3.0.0", strings.Repeat("9", 64), "inst_new"
	queue(t, h, updates.Request{ID: "update_i", Action: "install", Version: "2.0.0", ReleaseID: 7})
	err := runHost(t.Context(), h)
	got := journalNow(t, inst)
	if got.Installed != "3.0.0" || got.InstalledManifest != strings.Repeat("9", 64) || got.Instance != "inst_new" || got.Candidate != nil || got.State != updates.Ready || len(got.History) != 0 {
		t.Fatalf("the leftover journal was not replaced by the inventory: %+v", got)
	}
	if err == nil {
		t.Fatal("installed a release older than the reinstalled one")
	}
	if strings.Contains(inst.log(), "Hold true") {
		t.Fatal("an update started from a stale journal")
	}
	// The reinstalled host can now update: a newer release prepares.
	archive, manifest, c = releaseArchive(t, "4.0.0", nil)
	withSource(&h, &fakeSource{candidate: c, archive: archive})
	queue(t, h, updates.Request{ID: "update_p", Action: "prepare", Version: "4.0.0", ReleaseID: 7})
	must(t, runHost(t.Context(), h))
	if got := journalNow(t, inst); got.State != updates.Prepared || got.Manifest != manifest {
		t.Fatalf("a reinstalled host could not prepare an update: %+v", got)
	}
}

func TestRunInRecoveryRefusesAndSaysHowToRecover(t *testing.T) {
	if runtime.GOOS != "linux" {
		return // root-side file handling; it runs on Linux (CI and WSL)
	}
	h, inst, _ := repoHost(t)
	s := stepState(PhaseRecovery)
	s.State, s.Cause, s.Failed = updates.Recovery, "update_recovery_required", PhaseUndoData
	putJournal(t, inst, s)
	err := runHost(t.Context(), h)
	if err == nil || !strings.Contains(err.Error(), "recover") {
		t.Fatalf("%v", err)
	}
	if strings.Contains(inst.log(), "Control") || strings.Contains(inst.log(), "Hold") {
		t.Fatalf("recovery state was changed by a plain run:\n%s", inst.log())
	}
}

func TestRunIgnoresRequestsWithoutAConfiguredRepositoryAndRemovesOrphanTokens(t *testing.T) {
	if runtime.GOOS != "linux" {
		return // root-side file handling; it runs on Linux (CI and WSL)
	}
	h, inst, _ := testHost(t) // no repository
	putJournal(t, inst, journalOf(t, nil))
	queue(t, h, updates.Request{ID: "update_p", Action: "prepare", Version: "2.0.0", ReleaseID: 7})
	must(t, runHost(t.Context(), h))
	if inboxHas(h) || journalNow(t, inst).State != updates.Ready {
		t.Fatal("a request was acted on without a configured repository")
	}
	h, inst, _ = repoHost(t)
	archive, manifest, c := releaseArchive(t, "2.0.0", nil)
	_ = archive
	putJournal(t, inst, journalOf(t, func(s *State) { s.State, s.Candidate, s.Manifest = updates.Prepared, &c, manifest }))
	orphan := filepath.Join(h.paths.runtime, updates.TokenFile)
	must(t, os.WriteFile(orphan, []byte("github_pat_orphan"), 0o600))
	queue(t, h, updates.Request{ID: "update_c", Action: "cancel", Version: "2.0.0", ReleaseID: 7})
	must(t, runHost(t.Context(), h))
	if _, err := os.Lstat(orphan); !os.IsNotExist(err) {
		t.Fatal("an unclaimed token was left in the runtime directory")
	}
}

// A prepare request carries its read token in the runtime directory. Whatever
// becomes of the request, it is consumed, and so is the token: a request that
// is refused must not leave the credential on tmpfs.
func TestARefusedPrepareRequestConsumesItsToken(t *testing.T) {
	if runtime.GOOS != "linux" {
		return // root-side file handling; it runs on Linux (CI and WSL)
	}
	_, _, c := releaseArchive(t, "2.0.0", nil)
	for name, tc := range map[string]struct {
		repo    bool
		journal func(*State)
		version string
	}{
		"no repository configured":    {false, nil, "2.0.0"},
		"a release that is not newer": {true, nil, "1.0.0"},
		"a prepared release waits":    {true, func(s *State) { s.State, s.Candidate, s.Manifest = updates.Prepared, &c, strings.Repeat("d", 64) }, "2.0.0"},
	} {
		t.Run(name, func(t *testing.T) {
			h, inst, _ := testHost(t)
			if tc.repo {
				h.cfg.UpdateRepository = "owner/repo"
			}
			putJournal(t, inst, journalOf(t, tc.journal))
			token := filepath.Join(h.paths.runtime, updates.TokenFile)
			queue(t, h, updates.Request{ID: "update_p", Action: "prepare", Version: tc.version, ReleaseID: 7, Token: vault.NewSecret([]byte("github_pat_example"))})
			if _, err := os.Lstat(token); err != nil {
				t.Fatalf("the token was not queued: %v", err)
			}
			_ = runHost(t.Context(), h) // refused; the error does not matter here
			if inboxHas(h) {
				t.Fatal("the request was not consumed")
			}
			if _, err := os.Lstat(token); !os.IsNotExist(err) {
				t.Fatal("a refused prepare request left its token in the runtime directory")
			}
		})
	}
}
