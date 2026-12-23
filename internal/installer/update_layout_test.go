package installer

import (
	"errors"
	"io/fs"
	"path"
	"strings"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/updates"
)

func TestUpdaterMigratesOldCommitVersionRecordWithoutLogin(t *testing.T) {
	t.Parallel()
	d, _ := testRelease(t, "amd64")
	h := fresh(t)
	installHost(t, h, d)
	s := recordedState(t, h)
	data := h.files[defaultData]
	delete(h.files, path.Join(defaultData, dataMarker))

	// The previous updater decodes and rewrites the original struct at
	// CommitVersion, before it refreshes the installed updater executable.
	// Keep this old schema separate so new fields cannot leak into the fixture.
	type oldInstallState struct {
		Version      string   `json:"version"`
		Manifest     string   `json:"manifest_sha256"`
		Phase        string   `json:"phase"`
		Instance     string   `json:"instance_id,omitempty"`
		DataIdentity string   `json:"data_identity,omitempty"`
		Forced       bool     `json:"forced_unsupported"`
		Answers      Answers  `json:"answers"`
		Files        []string `json:"release_files,omitempty"`
	}
	legacy := oldInstallState{s.Version, s.Manifest, s.Phase, s.Instance, legacyID(data.fileState), s.Forced, s.Answers, s.Files}
	legacy.Version, legacy.Manifest, legacy.Files = "1.2.4", strings.Repeat("a", 64), []string{"VERSION", "vernimp-updater", "vernimpd"}
	require(t, h.write(statePath, jsonFile(legacy), 0o600, rootOwner))
	require(t, h.write(UpdaterJournal, []byte(`{"phase":"","installed":"1.2.4"}`), 0o600, rootOwner))
	c := &command{host: h}
	loaded, err := c.state()
	require(t, err)
	u := &UpdateHost{cmd: c, state: loaded}
	require(t, u.CheckUpdateLayout())
	got := recordedState(t, h)
	if got.Version != legacy.Version || got.Manifest != legacy.Manifest || got.Instance != legacy.Instance || !strings.HasPrefix(got.DataIdentity, "marker:") {
		t.Fatalf("old CommitVersion inventory not preserved and migrated: %+v", got)
	}
	data.dev++
	h.files[defaultData] = data
	loaded, err = c.state()
	require(t, err)
	u.state = loaded
	require(t, u.CheckUpdateLayout())
}

func TestUpdaterDoesNotLetDeletedMarkerBlockJournalRecovery(t *testing.T) {
	t.Parallel()
	d, _ := testRelease(t, "amd64")
	h := fresh(t)
	installHost(t, h, d)
	marker := path.Join(defaultData, dataMarker)
	delete(h.files, marker)
	c := &command{host: h}
	s, err := c.state()
	require(t, err)
	u := &UpdateHost{cmd: c, state: s}
	for _, tc := range []struct {
		name, journal string
		own           owner
		mode          fs.FileMode
		allowed       bool
	}{
		{"absent", "", rootOwner, 0o600, false},
		{"idle", `{"phase":""}`, rootOwner, 0o600, false},
		{"malformed", `{"phase":`, rootOwner, 0o600, false},
		{"world-writable", `{"phase":"rollback_data"}`, rootOwner, 0o666, false},
		{"service-owned", `{"phase":"rollback_data"}`, serviceOwner, 0o600, false},
		{"root resume", `{"phase":"stop"}`, rootOwner, 0o600, true},
		{"root rollback", `{"phase":"rollback_data"}`, rootOwner, 0o600, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			delete(h.files, UpdaterJournal)
			if tc.journal != "" {
				require(t, h.write(UpdaterJournal, []byte(tc.journal), tc.mode, tc.own))
			}
			before := len(h.writes)
			err := u.CheckUpdateLayout()
			if (tc.allowed && err != nil) || (!tc.allowed && !errors.Is(err, errDataIdentity)) || len(h.writes) != before {
				t.Fatalf("unexpected layout decision or write: %v", err)
			}
		})
	}
}

func TestRemovedInstallDoesNotAdoptQueuedUpdateRequest(t *testing.T) {
	t.Parallel()
	d, _ := testRelease(t, "amd64")
	h := fresh(t)
	installHost(t, h, d)
	request := path.Join(updates.Directory, updates.Inbox, updates.RequestFile)
	h.files[request] = fakeEntry{fileState: fileState{mode: 0o600, owner: serviceOwner, links: 1}, data: []byte("untrusted stale request fixture")}
	_, err := runHost(h, "", "uninstall")
	require(t, err)
	before := len(h.writes)
	if _, err := runHost(h, "", "install", "--release", d); err == nil || len(h.writes) != before || h.files[request].data == nil {
		t.Fatal("retained request was consumed, deleted or allowed into new install", err)
	}
}
