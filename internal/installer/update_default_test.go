package installer

import (
	"slices"
	"strings"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/updates"
)

// updatesOffHost is an installation without an update repository: what an
// installer before the public default left, and what update_repository ""
// still installs. Neither has a settings record or the key in the file.
func updatesOffHost(t *testing.T) *fakeHost {
	t.Helper()
	d, _ := testRelease(t, "amd64")
	h := fresh(t)
	giveAnswers(h, `{"update_repository":""}`)
	_, err := runHost(h, "", "install", "--release", d, "--answers", answersPath)
	require(t, err)
	wantUpdatesOff(t, h)
	return h
}

func wantUpdatesOff(t *testing.T, h *fakeHost) {
	t.Helper()
	if _, ok := h.files[settingsPath]; ok {
		t.Fatal("an installation without a repository gained a settings record")
	}
	if strings.Contains(configText(h), "update_repository") {
		t.Fatal("an installation without a repository has one in its configuration", configText(h))
	}
	if got := configured(t, h); got.UpdateRepository != "" {
		t.Fatalf("configuration has update_repository %q, want none", got.UpdateRepository)
	}
}

// sourceLine is the preflight line that names the update source.
func sourceLine(t *testing.T, out string) string {
	t.Helper()
	var found []string
	for line := range strings.Lines(out) {
		if strings.Contains(line, "installation: update_repository ") {
			found = append(found, strings.TrimSpace(line))
		}
	}
	if len(found) == 0 {
		t.Fatalf("no update source line:\n%s", out)
	}
	for _, line := range found[1:] {
		if line != found[0] {
			t.Fatalf("the update source is reported differently: %q", found)
		}
	}
	return found[0]
}

func TestNewInstallDefaultsToThePublicRepository(t *testing.T) {
	t.Parallel()
	d, _ := testRelease(t, "amd64")
	public := serverSettings{UpdateRepository: updates.PublicRepository}
	want := "INFO: New installation: update_repository " + showRepository(updates.PublicRepository) + "."

	// On a terminal, without answers.
	h := fresh(t)
	out, err := runHost(h, "", "preflight", "--release", d)
	require(t, err)
	if line := sourceLine(t, out); !strings.HasPrefix(line, want) || !strings.Contains(line, "need no token") || strings.Contains(out, "read token") || len(h.writes) != 0 {
		t.Fatal(out, h.writes)
	}
	preview := sourceLine(t, out)
	out, err = runHost(h, "\n\n\n", "install", "--release", d)
	require(t, err)
	if sourceLine(t, out) != preview || strings.Contains(out, "read token") {
		t.Fatalf("install reported %q, preflight %q", sourceLine(t, out), preview)
	}
	wantSettings(t, h, public)
	if out, err := runHost(h, "", "status"); err != nil || strings.Contains(out, "Drift") {
		t.Fatal(err, out)
	}
	// Running install again keeps it.
	_, err = runHost(h, "", "install", "--release", d)
	require(t, err)
	wantSettings(t, h, public)

	// The answers decide when they name update_repository; the preview is what
	// is installed.
	for name, test := range map[string]struct {
		answers string
		want    serverSettings
		hint    string
		token   bool
	}{
		"key absent":       {`{"listen":"127.0.0.1:8443"}`, public, "need no token", false},
		"explicit empty":   {`{"update_repository":""}`, serverSettings{}, "stays off", false},
		"explicit public":  {`{"update_repository":"` + updates.PublicRepository + `"}`, public, "need no token", false},
		"explicit private": {`{"update_repository":" Example-Org/Product "}`, serverSettings{UpdateRepository: repository}, "release read token", true},
		"with devices":     {`{"device_allow_cidrs":["10.20.0.1/32"]}`, serverSettings{UpdateRepository: updates.PublicRepository, DeviceAllowCIDRs: []string{deviceAddress}}, "need no token", false},
	} {
		t.Run(name, func(t *testing.T) {
			h := fresh(t)
			giveAnswers(h, test.answers)
			out, err := runHost(h, "", "preflight", "--release", d, "--answers", answersPath)
			require(t, err)
			preview := sourceLine(t, out)
			if !strings.Contains(preview, "New installation: update_repository "+showRepository(test.want.UpdateRepository)+".") ||
				!strings.Contains(preview, test.hint) || strings.Contains(out, "read token") != test.token || len(h.writes) != 0 {
				t.Fatal(out, h.writes)
			}
			out, err = runHost(h, "", "install", "--release", d, "--answers", answersPath)
			require(t, err)
			if sourceLine(t, out) != preview {
				t.Fatalf("install reported %q, preflight %q", sourceLine(t, out), preview)
			}
			if test.want.empty() {
				wantUpdatesOff(t, h)
				return
			}
			wantSettings(t, h, test.want)
		})
	}
}

// An installation that has no repository keeps none: a newer installer does
// not give it the default when it resumes, reinstalls or reconfigures.
func TestUnsetUpdateRepositoryStaysOff(t *testing.T) {
	t.Parallel()
	d, _ := testRelease(t, "amd64")
	h := updatesOffHost(t)
	_, err := runHost(h, "", "install", "--release", d)
	require(t, err)
	wantUpdatesOff(t, h)
	if out, err := runHost(h, "", "status"); err != nil || strings.Contains(out, "Drift") {
		t.Fatal(err, out)
	}
	// Reinstalling on the retained configuration.
	_, err = runHost(h, "", "uninstall")
	require(t, err)
	out, err := runHost(h, "", "install", "--release", d)
	require(t, err)
	if strings.Contains(out, "New installation:") || strings.Contains(out, updates.PublicRepository) {
		t.Fatal("a reinstall previewed the default", out)
	}
	wantUpdatesOff(t, h)
	// Another setting changes alone.
	_, err = applyAnswers(h, `{"device_allow_cidrs":["10.20.0.1/32"]}`)
	require(t, err)
	wantSettings(t, h, serverSettings{DeviceAllowCIDRs: []string{deviceAddress}})
}

// An install stopped after its intent resumes with the recorded source, and
// its preflight says which one.
func TestResumedInstallKeepsTheRecordedSource(t *testing.T) {
	t.Parallel()
	d, _ := testRelease(t, "amd64")
	for name, test := range map[string]struct {
		answers string
		want    serverSettings
	}{
		"default": {`{"listen":"127.0.0.1:8443"}`, serverSettings{UpdateRepository: updates.PublicRepository}},
		// Also what an installer before the default left: no record.
		"opted out":    {`{"update_repository":""}`, serverSettings{}},
		"other source": {`{"update_repository":"Example-Org/Product"}`, serverSettings{UpdateRepository: repository}},
	} {
		t.Run(name, func(t *testing.T) {
			done := fresh(t)
			giveAnswers(done, test.answers)
			_, err := runHost(done, "", "install", "--release", d, "--answers", answersPath)
			require(t, err)
			intent := slices.Index(done.writes, "write "+statePath)
			if intent < 0 {
				t.Fatal("no intent", done.writes)
			}
			h := fresh(t)
			giveAnswers(h, test.answers)
			h.fail, h.after, h.dies = intent+1, true, true
			if _, err := runHost(h, "", "install", "--release", d, "--answers", answersPath); err == nil {
				t.Fatal("not interrupted")
			}
			h.fail, h.dies = 0, false
			out, err := runHost(h, "", "preflight", "--release", d)
			require(t, err)
			if line := sourceLine(t, out); !strings.Contains(line, "Recorded installation: update_repository "+showRepository(test.want.UpdateRepository)+".") {
				t.Fatal(out)
			}
			_, err = runHost(h, "", "install", "--release", d)
			require(t, err)
			if test.want.empty() {
				wantUpdatesOff(t, h)
				return
			}
			wantSettings(t, h, test.want)
		})
	}
}

// The public repository is read without a token, so changing to it does not
// ask for one.
func TestTokenNoteOnlyForOtherRepositories(t *testing.T) {
	t.Parallel()
	h := namedHost(t)
	out, err := applyAnswers(h, `{"update_repository":"Example-Org/Product"}`)
	require(t, err)
	if !strings.Contains(out, "read token") {
		t.Fatal(out)
	}
	out, err = applyAnswers(h, `{"update_repository":"`+updates.PublicRepository+`"}`)
	require(t, err)
	if strings.Contains(out, "token") {
		t.Fatal(out)
	}
	wantSettings(t, h, serverSettings{UpdateRepository: updates.PublicRepository})
	out, err = applyAnswers(h, `{"update_repository":""}`)
	require(t, err)
	if strings.Contains(out, "token") {
		t.Fatal(out)
	}
	wantSettings(t, h, serverSettings{})
}
