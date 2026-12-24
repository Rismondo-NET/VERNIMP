package updater

import (
	"context"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/updates"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

// anonymousSource records every token the prepare step hands to GitHub.
type anonymousSource struct {
	*fakeSource
	downloads []string
}

func (a *anonymousSource) Download(ctx context.Context, c updates.Candidate, token vault.Secret, w io.Writer) error {
	a.downloads = append(a.downloads, string(token.Reveal()))
	return a.fakeSource.Download(ctx, c, token, w)
}

// An older daemon may still queue a token for the public repository. Root
// prepares it anonymously, never reads the token file and removes it with the
// consumed request; tag-commit, digest and signature checks stay in force.
func TestThePublicRepositoryIsPreparedAnonymouslyAndAQueuedTokenIsDiscardedUnread(t *testing.T) {
	if runtime.GOOS != "linux" {
		return // root-side file handling; it runs on Linux (CI and WSL)
	}
	h, inst, _ := testHost(t)
	h.cfg.UpdateRepository = "rismondo-net/VERNIMP"
	archive, manifest, c := releaseArchive(t, "2.0.0", nil)
	src := &anonymousSource{fakeSource: &fakeSource{candidate: c, archive: archive}}
	h.source = func(string) (releaseSource, error) { return src, nil }

	// Prepare directly: the token file is not read even though the request
	// announces it.
	token := filepath.Join(h.paths.runtime, updates.TokenFile)
	must(t, os.WriteFile(token, []byte("github_pat_legacy"), 0o600))
	r := updates.Request{ID: "update_p", Action: "prepare", Version: "2.0.0", ReleaseID: 7, HasToken: true}
	if _, _, err := h.Prepare(t.Context(), r); err != nil || src.token != "" || len(src.downloads) != 1 || src.downloads[0] != "" {
		t.Fatalf("public prepare used a token (release %q, downloads %q): %v", src.token, src.downloads, err)
	}
	if b, err := os.ReadFile(token); err != nil || string(b) != "github_pat_legacy" {
		t.Fatalf("Prepare touched the token file: %q %v", b, err)
	}
	must(t, os.Remove(token))
	h.cleanStaging()
	must(t, os.RemoveAll(filepath.Join(h.paths.releases, "2.0.0")))

	// Through Run: the queued token is consumed with the request.
	src.releases, src.downloads = 0, nil
	putJournal(t, inst, journalOf(t, func(s *State) { s.Repository = h.cfg.UpdateRepository }))
	queue(t, h, updates.Request{ID: "update_q", Action: "prepare", Version: "2.0.0", ReleaseID: 7, Token: vault.NewSecret([]byte("github_pat_legacy"))})
	if _, err := os.Lstat(token); err != nil {
		t.Fatalf("the legacy token was not queued: %v", err)
	}
	must(t, runHost(t.Context(), h))
	got := journalNow(t, inst)
	if got.State != updates.Prepared || got.Manifest != manifest || got.Repository != h.cfg.UpdateRepository || src.releases != 1 || src.token != "" {
		t.Fatalf("public run: %+v (release token %q)", got, src.token)
	}
	if len(src.downloads) != 1 || src.downloads[0] != "" {
		t.Fatalf("public run downloaded with a token: %q", src.downloads)
	}
	if _, err := os.Lstat(token); !os.IsNotExist(err) {
		t.Fatal("the legacy token stayed in the runtime directory")
	}
}

// A private fork keeps its token: the public rule matches only the canonical
// repository.
func TestAPrivateForkIsStillPreparedWithItsToken(t *testing.T) {
	if runtime.GOOS != "linux" {
		return // root-side file handling; it runs on Linux (CI and WSL)
	}
	h, _, _ := testHost(t)
	h.cfg.UpdateRepository = "Rismondo-NET/VERNIMP-fork"
	archive, _, c := releaseArchive(t, "2.0.0", nil)
	src := &anonymousSource{fakeSource: &fakeSource{candidate: c, archive: archive}}
	h.source = func(string) (releaseSource, error) { return src, nil }
	must(t, os.WriteFile(filepath.Join(h.paths.runtime, updates.TokenFile), []byte("github_pat_fork"), 0o600))
	r := updates.Request{ID: "update_p", Action: "prepare", Version: "2.0.0", ReleaseID: 7, HasToken: true}
	if _, _, err := h.Prepare(t.Context(), r); err != nil || src.token != "github_pat_fork" || len(src.downloads) != 1 || src.downloads[0] != "github_pat_fork" {
		t.Fatalf("private fork prepare (release %q, downloads %q): %v", src.token, src.downloads, err)
	}
}

// An administrator chose the public repository in the console. Root accepts
// that source by its flag, whatever its own configuration names, and no other.
func TestTheConsoleCanChooseOnlyThePublicRepository(t *testing.T) {
	if runtime.GOOS != "linux" {
		return // root-side file handling; it runs on Linux (CI and WSL)
	}
	for _, configured := range []string{"", "owner/repo"} {
		h, inst, _ := testHost(t)
		h.cfg.UpdateRepository = configured
		archive, manifest, c := releaseArchive(t, "2.0.0", nil)
		var asked []string
		src := &anonymousSource{fakeSource: &fakeSource{candidate: c, archive: archive}}
		h.source = func(repository string) (releaseSource, error) {
			asked = append(asked, repository)
			return src, nil
		}
		putJournal(t, inst, journalOf(t, nil))
		queue(t, h, updates.Request{ID: "update_p", Action: "prepare", Version: "2.0.0", ReleaseID: 7, PublicSource: true})
		must(t, runHost(t.Context(), h))
		got := journalNow(t, inst)
		if got.State != updates.Prepared || got.Manifest != manifest || got.Repository != updates.PublicRepository || len(asked) != 1 || asked[0] != updates.PublicRepository || src.token != "" {
			t.Fatalf("%q: %+v from %q", configured, got, asked)
		}
		// Without the flag the release was prepared from another source.
		queue(t, h, updates.Request{ID: "update_i", Action: "install", Version: "2.0.0", ReleaseID: 7})
		if err := runHost(t.Context(), h); configured != "" && (err == nil || !strings.Contains(err.Error(), "repository")) {
			t.Fatalf("%q: installed from another repository: %v", configured, err)
		}
		if got := journalNow(t, inst); got.Phase != "" || strings.Contains(inst.log(), "Hold true") {
			t.Fatalf("%q: the update started: %+v", configured, got)
		}
	}
}
