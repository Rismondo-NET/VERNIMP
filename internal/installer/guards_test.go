package installer

import (
	"bytes"
	"errors"
	"io/fs"
	"path"
	"slices"
	"strings"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/updates"
)

// Tests in this file exist so that removing one guard fails one test. Each
// names the guard it holds.

const quarantineOf = defaultData + ".vernimp-purge"

// releaseVersion is a release with another version and, optionally, commit.
func releaseVersion(t *testing.T, version, commit string) string {
	t.Helper()
	d, m := testRelease(t, "amd64")
	m.Version = version
	if commit != "" {
		m.Commit = commit
	}
	m.Files["VERSION"] = digest([]byte(version + "\n"))
	writeTestFile(t, d, "VERSION", []byte(version+"\n"))
	writeTestFile(t, d, manifestName, jsonFile(m))
	return d
}

func removedHost(t *testing.T) (*fakeHost, string) {
	t.Helper()
	d, _ := testRelease(t, "amd64")
	h := fresh(t)
	installHost(t, h, d)
	_, err := runHost(h, "", "uninstall")
	require(t, err)
	return h, d
}

// atAction runs fn on a host prepared by prepare and again with an interruption
// at the nth occurrence of action in fn's own writes. It returns the interrupted host.
func interruptedAt(t *testing.T, prepare func() *fakeHost, run func(*fakeHost) error, action string, after bool) *fakeHost {
	t.Helper()
	baseline := prepare()
	offset := len(baseline.writes)
	require(t, run(baseline))
	idx := slices.Index(baseline.writes[offset:], action)
	if idx < 0 {
		t.Fatalf("%q not among %v", action, baseline.writes[offset:])
	}
	h := prepare()
	h.fail, h.after = len(h.writes)+idx+1, after
	if err := run(h); !errors.Is(err, errInterrupt) {
		t.Fatalf("want interruption at %q: %v", action, err)
	}
	h.fail = 0
	return h
}

func purge(h *fakeHost) error {
	_, err := runHost(h, fakeID+"\n", "uninstall", "--purge")
	return err
}

func preparedRemoved(t *testing.T) func() *fakeHost {
	d, _ := testRelease(t, "amd64")
	return func() *fakeHost {
		h := fresh(t)
		installHost(t, h, d)
		_, err := runHost(h, "", "uninstall")
		require(t, err)
		return h
	}
}

func mustRefusePurge(t *testing.T, h *fakeHost, want string) {
	t.Helper()
	before := len(h.writes)
	err := purge(h)
	if err == nil || !strings.Contains(err.Error(), want) {
		t.Fatalf("want a refusal containing %q: %v", want, err)
	}
	for _, w := range h.writes[before:] {
		if strings.HasPrefix(w, "clear data") || strings.HasPrefix(w, "rename data") || strings.HasPrefix(w, "remove "+defaultData) || strings.HasPrefix(w, "remove "+quarantineOf) {
			t.Fatalf("a refused purge still did %q", w)
		}
	}
	if h.files[statePath].data == nil {
		t.Fatal("state was removed")
	}
}

// Finding 3: a journal left by an earlier installer's uninstall.
func TestIdleUpdaterJournalAfterUninstallDoesNotBlockNewerRelease(t *testing.T) {
	t.Parallel()
	newer := releaseVersion(t, "1.2.4", "")
	idle := []byte(`{"phase":"","installed":"1.2.3"}`)
	t.Run("a second uninstall removes it", func(t *testing.T) {
		h, _ := removedHost(t)
		// A journal on a real host implies its directory.
		require(t, h.mkdir(optDir, 0o755, rootOwner))
		require(t, h.write(UpdaterJournal, idle, 0o600, rootOwner))
		_, err := runHost(h, "", "uninstall")
		require(t, err)
		if _, err := h.inspect(UpdaterJournal); !errors.Is(err, fs.ErrNotExist) || recordedState(t, h).Phase != removed {
			t.Fatal("idle journal survived the second uninstall", err)
		}
	})
	t.Run("the newer release installs over it", func(t *testing.T) {
		h, _ := removedHost(t)
		// A journal on a real host implies its directory.
		require(t, h.mkdir(optDir, 0o755, rootOwner))
		require(t, h.write(UpdaterJournal, idle, 0o600, rootOwner))
		out, err := runHost(h, "", "preflight", "--release", newer)
		if err != nil || strings.Contains(out, "STOP") {
			t.Fatalf("preflight is blocked by an idle journal: %v\n%s", err, out)
		}
		installHost(t, h, newer)
		if _, err := h.inspect(UpdaterJournal); !errors.Is(err, fs.ErrNotExist) || recordedState(t, h).Version != "1.2.4" {
			t.Fatal("not installed or journal kept", err)
		}
	})
	t.Run("a journal in flight still blocks both", func(t *testing.T) {
		h, _ := removedHost(t)
		require(t, h.write(UpdaterJournal, []byte(`{"phase":"stop"}`), 0o600, rootOwner))
		before := len(h.writes)
		if _, err := runHost(h, "", "uninstall"); err == nil || !strings.Contains(err.Error(), "update is unfinished") {
			t.Fatal("uninstall retired an update in flight", err)
		}
		if _, err := runHost(h, "", "install", "--release", newer); err == nil || len(h.writes) != before {
			t.Fatal("install went past an update in flight", err)
		}
		if h.files[UpdaterJournal].data == nil {
			t.Fatal("journal removed")
		}
	})
}

// Finding 4.2: install.go checkInstallRelease after uninstall.
func TestAfterUninstallOnlyAStrictlyNewerReleaseInstalls(t *testing.T) {
	t.Parallel()
	commitA, commitB := strings.Repeat("a", 40), strings.Repeat("b", 40)
	for _, tc := range []struct {
		name, installed, candidate, commit string
		want                               string
	}{
		{"older version", "1.2.3", "1.2.2", "", "older version cannot replace"},
		{"older minor", "1.2.3", "1.1.9", "", "older version cannot replace"},
		{"same version, other manifest", "1.2.3", "1.2.3", commitB, "strictly newer"},
		{"development after final", "1.2.3", "1.2.3-dev." + commitA, commitA, "strictly newer"},
		{"other development of the same version", "1.2.3-dev." + commitA, "1.2.3-dev." + commitB, commitB, "strictly newer"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			first := releaseVersion(t, tc.installed, commitA)
			h := fresh(t)
			installHost(t, h, first)
			_, err := runHost(h, "", "uninstall")
			require(t, err)
			cand := releaseVersion(t, tc.candidate, tc.commit)
			before, state := len(h.writes), h.files[statePath].data
			if _, err := runHost(h, "", "install", "--release", cand); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("want %q: %v", tc.want, err)
			}
			if len(h.writes) != before || !bytes.Equal(state, h.files[statePath].data) {
				t.Fatal("a refused release changed the host")
			}
		})
	}
	t.Run("a final version replaces its development build", func(t *testing.T) {
		h := fresh(t)
		installHost(t, h, releaseVersion(t, "1.2.3-dev."+commitA, commitA))
		_, err := runHost(h, "", "uninstall")
		require(t, err)
		installHost(t, h, releaseVersion(t, "1.2.3", commitB))
		if recordedState(t, h).Version != "1.2.3" {
			t.Fatal("final build not installed")
		}
	})
}

// Finding 4.3: checkRemoved's absence checks.
func TestNewerReleaseNeedsEverythingFromTheOldOneGone(t *testing.T) {
	t.Parallel()
	newer := releaseVersion(t, "1.2.4", "")
	for _, tc := range []struct {
		name  string
		alter func(*fakeHost)
	}{
		{"current link", func(h *fakeHost) {
			h.files[current] = fakeEntry{fileState: fileState{mode: fs.ModeSymlink, target: "releases/1.2.3"}}
		}},
		{"purge quarantine", func(h *fakeHost) { h.files[quarantineOf] = fakeEntry{fileState: fileState{mode: fs.ModeDir | 0o700}} }},
		{"updater journal in flight", func(h *fakeHost) {
			require(h.t, h.write(UpdaterJournal, []byte(`{"phase":"switch"}`), 0o600, rootOwner))
		}},
		{"queued request", func(h *fakeHost) {
			h.files[path.Join(updates.Directory, updates.Inbox)] = fakeEntry{fileState: fileState{mode: fs.ModeDir | 0o700, owner: serviceOwner}}
			h.files[path.Join(updates.Directory, updates.Inbox, updates.RequestFile)] = fakeEntry{data: []byte("x")}
		}},
		{"target release directory", func(h *fakeHost) {
			h.files[path.Join(releases, "1.2.4")] = fakeEntry{fileState: fileState{mode: fs.ModeDir | 0o755}}
		}},
		{"running unit", func(h *fakeHost) {
			u := h.states[units[0]]
			u.active = "active"
			h.states[units[0]] = u
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h, _ := removedHost(t)
			tc.alter(h)
			before := len(h.writes)
			if _, err := runHost(h, "", "install", "--release", newer); err == nil || len(h.writes) != before {
				t.Fatalf("install went ahead (%v) with writes %v", err, h.writes[before:])
			}
			if out, err := runHost(h, "", "preflight", "--release", newer); err == nil || !strings.Contains(out, "STOP") {
				t.Fatalf("preflight did not stop: %v\n%s", err, out)
			}
		})
	}
}

// Finding 4.4: checkUnrecordedData, the guard against adopting foreign content.
func TestResumeDoesNotAdoptADirectoryWithForeignContent(t *testing.T) {
	t.Parallel()
	d, _ := testRelease(t, "amd64")
	baseline := fresh(t)
	installHost(t, baseline, d)
	// Stop right after the first state record: intent saved, no identity yet.
	stop := slices.Index(baseline.writes, "write "+statePath) + 1
	crash := func(t *testing.T) *fakeHost {
		h := fresh(t)
		h.fail, h.after = stop, true
		if _, err := runHost(h, "\n\n\n", "install", "--release", d); !errors.Is(err, errInterrupt) {
			t.Fatal("did not stop after the intent", err)
		}
		h.fail = 0
		if s := recordedState(t, h); s.Phase != pending || s.DataIdentity != "" {
			t.Fatalf("not at the unrecorded stage: %+v", s)
		}
		return h
	}
	dir := func(own owner, mode fs.FileMode) fakeEntry {
		return fakeEntry{fileState: fileState{mode: fs.ModeDir | mode, owner: own, dev: 1, ino: 99}}
	}
	for _, tc := range []struct {
		name  string
		alter func(*fakeHost)
	}{
		{"foreign file", func(h *fakeHost) {
			h.files[defaultData] = dir(rootOwner, 0o700)
			h.files[path.Join(defaultData, "old.db")] = fakeEntry{data: []byte("somebody else's data")}
		}},
		{"service-owned directory", func(h *fakeHost) { h.files[defaultData] = dir(serviceOwner, 0o700) }},
		{"loose mode", func(h *fakeHost) { h.files[defaultData] = dir(rootOwner, 0o755) }},
		{"not a directory", func(h *fakeHost) { h.files[defaultData] = fakeEntry{data: []byte("file")} }},
	} {
		t.Run("refuses "+tc.name, func(t *testing.T) {
			h := crash(t)
			tc.alter(h)
			before := len(h.writes)
			if _, err := runHost(h, "\n\n\n", "install", "--release", d); !errors.Is(err, errDataIdentity) {
				t.Fatalf("resume adopted the directory: %v", err)
			}
			for _, w := range h.writes[before:] {
				if strings.HasPrefix(w, "mkdir "+defaultData) || strings.HasPrefix(w, "meta "+defaultData) || strings.HasPrefix(w, "write "+defaultData) || strings.HasPrefix(w, "remove "+defaultData) {
					t.Fatalf("resume touched the directory before refusing: %s", w)
				}
			}
		})
	}
	for _, tc := range []struct {
		name  string
		alter func(*fakeHost)
	}{
		{"empty root directory", func(h *fakeHost) { h.files[defaultData] = dir(rootOwner, 0o700) }},
		{"our own marker only", func(h *fakeHost) {
			h.files[defaultData] = dir(rootOwner, 0o700)
			h.files[path.Join(defaultData, dataMarker)] = fakeEntry{fileState: fileState{mode: 0o600, owner: rootOwner, links: 1}, data: []byte(strings.Repeat("c", 32))}
		}},
	} {
		t.Run("accepts "+tc.name, func(t *testing.T) {
			h := crash(t)
			tc.alter(h)
			installHost(t, h, d)
			if recordedState(t, h).Phase != installed {
				t.Fatal("resume did not finish")
			}
		})
	}
}

// Finding 4.5: finishDataPurge after the data-cleared checkpoint.
func TestPurgeFinishRequiresTheRecordedEmptyQuarantine(t *testing.T) {
	t.Parallel()
	prepare := preparedRemoved(t)
	for _, tc := range []struct {
		name  string
		alter func(*fakeHost)
	}{
		{"another inode", func(h *fakeHost) {
			e := h.files[quarantineOf]
			e.ino += 5
			h.files[quarantineOf] = e
		}},
		{"another inode, marker already gone", func(h *fakeHost) {
			e := h.files[quarantineOf]
			e.ino += 5
			h.files[quarantineOf] = e
			delete(h.files, path.Join(quarantineOf, dataMarker))
		}},
		{"owner changed", func(h *fakeHost) {
			e := h.files[quarantineOf]
			e.owner = serviceOwner
			h.files[quarantineOf] = e
		}},
		{"mode changed", func(h *fakeHost) {
			e := h.files[quarantineOf]
			e.mode = fs.ModeDir | 0o750
			h.files[quarantineOf] = e
		}},
		{"extra content", func(h *fakeHost) {
			h.files[path.Join(quarantineOf, "late.db")] = fakeEntry{data: []byte("new data")}
		}},
		{"marker replaced by another file", func(h *fakeHost) {
			delete(h.files, path.Join(quarantineOf, dataMarker))
			h.files[path.Join(quarantineOf, "late.db")] = fakeEntry{data: []byte("new data")}
		}},
		{"another marker", func(h *fakeHost) {
			m := h.files[path.Join(quarantineOf, dataMarker)]
			m.data = []byte(strings.Repeat("e", 32))
			h.files[path.Join(quarantineOf, dataMarker)] = m
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := cleared(t, prepare)
			tc.alter(h)
			before := len(h.writes)
			if err := purge(h); err == nil {
				t.Fatal("purge finished on a directory it did not record")
			}
			for _, w := range h.writes[before:] {
				if strings.HasPrefix(w, "remove "+quarantineOf) {
					t.Fatalf("removed from the quarantine: %s", w)
				}
			}
			if len(h.files[path.Join(quarantineOf, "late.db")].data) == 0 && tc.name == "extra content" {
				t.Fatal("extra content deleted")
			}
		})
	}
}

// Finding 4.6 and 4.8: states that would let purge or its abandonment act on data.
func TestPurgeLayoutAndAbandonGuardsEachStandAlone(t *testing.T) {
	t.Parallel()
	prepare := preparedRemoved(t)
	t.Run("data directory present after the checkpoint", func(t *testing.T) {
		h := cleared(t, prepare)
		moveBack(h)
		mustRefusePurge(t, h, "unexpected directories")
	})
	t.Run("abandon after the checkpoint", func(t *testing.T) {
		h := cleared(t, prepare)
		moveBack(h)
		if _, err := runHost(h, "", "uninstall"); err == nil || !strings.Contains(err.Error(), "no longer be abandoned") {
			t.Fatalf("abandoned a purge whose data was cleared: %v", err)
		}
	})
	before := func(t *testing.T) *fakeHost {
		return interruptedAt(t, prepare, purge, "rename data", false)
	}
	t.Run("abandon with a quarantine present", func(t *testing.T) {
		h := before(t)
		h.files[quarantineOf] = fakeEntry{fileState: fileState{mode: fs.ModeDir | 0o700}}
		if _, err := runHost(h, "", "uninstall"); err == nil || !strings.Contains(err.Error(), "no longer be abandoned") {
			t.Fatalf("abandoned beside a quarantine: %v", err)
		}
	})
	t.Run("abandon after the data was replaced", func(t *testing.T) {
		h := before(t)
		e := h.files[defaultData]
		e.ino += 3
		h.files[defaultData] = e
		if _, err := runHost(h, "", "uninstall"); err == nil || !strings.Contains(err.Error(), "no longer be abandoned") {
			t.Fatalf("abandoned a purge on replaced data: %v", err)
		}
	})
	t.Run("abandon is possible before the rename", func(t *testing.T) {
		h := before(t)
		_, err := runHost(h, "", "uninstall")
		require(t, err)
		if recordedState(t, h).Phase != removed {
			t.Fatal("not abandoned")
		}
	})
}

func cleared(t *testing.T, prepare func() *fakeHost) *fakeHost {
	t.Helper()
	baseline := prepare()
	offset := len(baseline.writes)
	require(t, purge(baseline))
	idx := slices.Index(baseline.writes[offset:], "clear data")
	h := prepare()
	h.fail, h.after = len(h.writes)+idx+2, true // the state save after the clear
	if err := purge(h); !errors.Is(err, errInterrupt) {
		t.Fatal(err)
	}
	h.fail = 0
	if s := recordedState(t, h); !s.DataCleared || s.Phase != purging {
		t.Fatalf("checkpoint not saved: %+v", s)
	}
	return h
}

// moveBack puts the cleared quarantine back at the live data path.
func moveBack(h *fakeHost) {
	for n, e := range h.files {
		if n == quarantineOf || strings.HasPrefix(n, quarantineOf+"/") {
			h.files[defaultData+strings.TrimPrefix(n, quarantineOf)] = e
			delete(h.files, n)
		}
	}
}

// Finding 4.1: both quarantine identity checks before clearQuarantine.
func TestPurgeResumeChecksTheQuarantineBeforeDeleting(t *testing.T) {
	t.Parallel()
	prepare := preparedRemoved(t)
	for _, tc := range []struct {
		name  string
		alter func(*fakeHost)
	}{
		{"replaced directory", func(h *fakeHost) {
			e := h.files[quarantineOf]
			e.ino += 5
			h.files[quarantineOf] = e
		}},
		{"other marker", func(h *fakeHost) {
			m := h.files[path.Join(quarantineOf, dataMarker)]
			m.data = []byte(strings.Repeat("f", 32))
			h.files[path.Join(quarantineOf, dataMarker)] = m
		}},
		{"marker removed", func(h *fakeHost) { delete(h.files, path.Join(quarantineOf, dataMarker)) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := interruptedAt(t, prepare, purge, "rename data", true)
			if _, ok := h.files[quarantineOf]; !ok {
				t.Fatal("no quarantine to resume")
			}
			tc.alter(h)
			h.files[path.Join(quarantineOf, "precious.db")] = fakeEntry{data: []byte("kept")}
			mustRefusePurge(t, h, "")
			if string(h.files[path.Join(quarantineOf, "precious.db")].data) != "kept" || h.files[path.Join(quarantineOf, dbName)].data == nil {
				t.Fatal("the quarantine's content was deleted")
			}
		})
	}
}

// Finding 4.7: the identity check on the "already installed" no-op.
func TestAlreadyInstalledChecksTheDataIdentity(t *testing.T) {
	t.Parallel()
	d, _ := testRelease(t, "amd64")
	h := fresh(t)
	installHost(t, h, d)
	data := h.files[defaultData]
	data.ino += 1000
	h.files[defaultData] = data
	out, err := runHost(h, "", "install", "--release", d)
	if !errors.Is(err, errDataIdentity) || strings.Contains(out, "already installed") {
		t.Fatalf("install claimed an unidentified directory is fine: %v\n%s", err, out)
	}
}
