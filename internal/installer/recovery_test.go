package installer

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"io"
	"io/fs"
	"os"
	"path"
	"slices"
	"strings"
	"testing"
)

func recordedState(t *testing.T, h *fakeHost) installState {
	t.Helper()
	var s installState
	require(t, decode(h.files[statePath].data, &s))
	return s
}

func TestDataIdentitySurvivesDeviceRenumbering(t *testing.T) {
	t.Parallel()
	d, _ := testRelease(t, "amd64")
	for _, cmd := range []string{"repair", "resume", "purge"} {
		t.Run(cmd, func(t *testing.T) {
			h := fresh(t)
			if cmd == "resume" {
				h.probeError = errors.New("readiness interrupted")
				if _, err := runHost(h, "\n\n\n", "install", "--release", d); err == nil || recordedState(t, h).Phase != initialized {
					t.Fatalf("did not reach interrupted install: %v", err)
				}
				h.probeError = nil
			} else {
				installHost(t, h, d)
			}
			if cmd == "purge" {
				_, err := runHost(h, "", "uninstall")
				require(t, err)
			}
			before := recordedState(t, h)
			data, marker := h.files[defaultData], h.files[path.Join(defaultData, dataMarker)]
			data.dev++
			h.files[defaultData] = data
			switch cmd {
			case "repair":
				_, err := runHost(h, "", "repair")
				require(t, err)
			case "resume":
				installHost(t, h, d)
			case "purge":
				_, err := runHost(h, fakeID+"\n", "uninstall", "--purge")
				require(t, err)
				if _, err := h.inspect(defaultData); !errors.Is(err, fs.ErrNotExist) {
					t.Fatal("purge did not remove the verified directory", err)
				}
			}
			ino, token, ok := dataIdentity(before.DataIdentity)
			if !ok || ino != data.ino || token != string(marker.data) || len(token) != 32 || marker.owner != rootOwner || marker.mode != 0o600 || marker.links != 1 {
				t.Fatal("marker not recorded securely")
			}
			if cmd != "purge" && (recordedState(t, h).DataIdentity != before.DataIdentity || h.initCount != 1) {
				t.Fatal("identity changed or instance reinitialized")
			}
		})
	}
}

func TestDataIdentityRefusesReplacementAndUnsafeMarker(t *testing.T) {
	t.Parallel()
	d, _ := testRelease(t, "amd64")
	h := fresh(t)
	installHost(t, h, d)
	markerPath := path.Join(defaultData, dataMarker)
	original, token := h.files[defaultData], h.files[markerPath]
	for _, fault := range []string{"inode", "different marker", "missing marker", "owner", "mode", "hard link", "symlink"} {
		t.Run(fault, func(t *testing.T) {
			data, marker := original, token
			switch fault {
			case "inode":
				data.ino++
			case "different marker":
				marker.data = bytes.Clone(token.data)
				marker.data[0] = '0'
				if token.data[0] == '0' {
					marker.data[0] = '1'
				}
			case "owner":
				marker.owner = serviceOwner
			case "mode":
				marker.mode = 0o644
			case "hard link":
				marker.links++
			case "symlink":
				marker.mode = fs.ModeSymlink
			}
			h.files[defaultData], h.files[markerPath] = data, marker
			if fault == "missing marker" {
				delete(h.files, markerPath)
			}
			before := len(h.writes)
			if _, err := runHost(h, "", "repair"); !errors.Is(err, errDataIdentity) || len(h.writes) != before {
				t.Fatalf("repair accepted ambiguous data: %v", err)
			}
		})
	}
}

func TestLegacyDataIdentityUpgradesOnlyAfterMatching(t *testing.T) {
	t.Parallel()
	d, _ := testRelease(t, "amd64")
	for _, args := range [][]string{{"repair"}, {"install", "--release", d}} {
		t.Run(args[0], func(t *testing.T) {
			h := fresh(t)
			installHost(t, h, d)
			s := recordedState(t, h)
			f := h.files[statePath]
			data := h.files[defaultData]
			s.DataIdentity = legacyID(data.fileState)
			f.data = jsonFile(s)
			h.files[statePath] = f
			delete(h.files, path.Join(defaultData, dataMarker))
			data.dev++
			h.files[defaultData] = data
			if _, err := runHost(h, "", args...); !errors.Is(err, errDataIdentity) {
				t.Fatal("legacy state without matching device was adopted", err)
			}
			data.dev--
			h.files[defaultData] = data
			_, err := runHost(h, "", args...)
			require(t, err)
			if !strings.HasPrefix(recordedState(t, h).DataIdentity, "marker:") || h.initCount != 1 {
				t.Fatal("legacy state not upgraded")
			}
		})
	}
}

func TestRemovedAndAbandonedPendingCanInstallNewerRelease(t *testing.T) {
	t.Parallel()
	old, _ := testRelease(t, "amd64")
	newDir, m := testRelease(t, "amd64")
	m.Version = "1.2.4"
	m.Files["VERSION"] = digest([]byte(m.Version + "\n"))
	writeTestFile(t, newDir, "VERSION", []byte(m.Version+"\n"))
	extra := "web/static/new.txt"
	m.Files[extra] = digest([]byte("new inventory"))
	writeTestFile(t, newDir, extra, []byte("new inventory"))
	writeTestFile(t, newDir, manifestName, jsonFile(m))
	for _, point := range []string{"installed", "before init", "after init"} {
		t.Run(point, func(t *testing.T) {
			h := fresh(t)
			if point == "installed" {
				installHost(t, h, old)
				h.hasAdmin = true
			} else {
				baseline := fresh(t)
				installHost(t, baseline, old)
				h.fail = slices.Index(baseline.writes, "first init") + 1
				h.after = point == "after init"
				if _, err := runHost(h, "\n\n\n", "install", "--release", old); !errors.Is(err, errInterrupt) || recordedState(t, h).Phase != pending {
					t.Fatalf("did not reach pending: %v", err)
				}
				h.fail = 0
				if _, err := runHost(h, "", "install", "--release", newDir); err == nil || !strings.Contains(err.Error(), "different release") {
					t.Fatal("changed release without uninstall", err)
				}
			}
			oldState := recordedState(t, h)
			key := h.files[keyPath].data
			if point == "installed" {
				require(t, h.write(UpdaterJournal, []byte(`{"phase":"","installed":"1.2.3"}`), 0o600, rootOwner))
			}
			_, err := runHost(h, "", "uninstall")
			require(t, err)
			if _, err := h.inspect(UpdaterJournal); !errors.Is(err, fs.ErrNotExist) {
				t.Fatal("old updater journal survived uninstall", err)
			}
			before := len(h.writes)
			_, err = runHost(h, "", "preflight", "--release", newDir)
			require(t, err)
			if len(h.writes) != before {
				t.Fatal("preflight mutated host")
			}
			// Interrupt after writing the new intent. Only the new archive may resume.
			h.fail, h.after = before+1, true
			if _, err := runHost(h, "", "install", "--release", newDir); !errors.Is(err, errInterrupt) {
				t.Fatalf("did not interrupt after recording new intent: %v", err)
			}
			h.fail = 0
			if _, err := runHost(h, "", "install", "--release", old); err == nil || !strings.Contains(err.Error(), "different release") {
				t.Fatal("old media resumed new intent", err)
			}
			installHost(t, h, newDir)
			s := recordedState(t, h)
			if s.Version != m.Version || s.Phase != installed || s.Instance != fakeID || s.DataIdentity != oldState.DataIdentity || !slices.Contains(s.Files, extra) || h.initCount != 1 || (key != nil && !bytes.Equal(h.files[keyPath].data, key)) {
				t.Fatalf("wrong replacement state: %+v, init count %d", s, h.initCount)
			}
		})
	}
}

func TestFailedPurgeCanBeAbandonedOnlyBeforeRename(t *testing.T) {
	t.Parallel()
	d, _ := testRelease(t, "amd64")
	for _, after := range []bool{false, true} {
		h := fresh(t)
		installHost(t, h, d)
		_, err := runHost(h, "", "uninstall")
		require(t, err)
		h.fail, h.after = len(h.writes)+3, after
		if _, err := runHost(h, fakeID+"\n", "uninstall", "--purge"); !errors.Is(err, errInterrupt) {
			t.Fatal("expected interruption at rename", err)
		}
		h.fail = 0
		_, err = runHost(h, "", "uninstall")
		if after {
			if err == nil || !strings.Contains(err.Error(), "no longer be abandoned") {
				t.Fatal("abandoned quarantine", err)
			}
		} else {
			require(t, err)
			if recordedState(t, h).Phase != removed || h.files[defaultData+"/"+dbName].data == nil || h.files[keyPath].data == nil {
				t.Fatal("abandon lost retained data or did not return to removed")
			}
		}
	}
}

func TestPurgeResumesThroughMarkerRemoval(t *testing.T) {
	t.Parallel()
	d, _ := testRelease(t, "amd64")
	prepare := func(t *testing.T) *fakeHost {
		h := fresh(t)
		installHost(t, h, d)
		_, err := runHost(h, "", "uninstall")
		require(t, err)
		return h
	}
	baseline := prepare(t)
	offset := len(baseline.writes)
	_, err := runHost(baseline, fakeID+"\n", "uninstall", "--purge")
	require(t, err)
	for idx, action := range baseline.writes[offset:] {
		t.Run(action, func(t *testing.T) {
			for _, after := range []bool{false, true} {
				h := prepare(t)
				h.fail, h.after = len(h.writes)+idx+1, after
				if _, err := runHost(h, fakeID+"\n", "uninstall", "--purge"); !errors.Is(err, errInterrupt) {
					t.Fatalf("want interruption (after=%t): %v", after, err)
				}
				h.fail = 0
				_, err := runHost(h, fakeID+"\n", "uninstall", "--purge")
				require(t, err)
				for _, p := range []string{statePath, keyPath, defaultData, defaultData + ".vernimp-purge"} {
					if _, err := h.inspect(p); !errors.Is(err, fs.ErrNotExist) {
						t.Errorf("purge left %s: %v", p, err)
					}
				}
			}
		})
	}
}

func TestStatusReportsRepairableDriftWithoutWriting(t *testing.T) {
	t.Parallel()
	d, _ := testRelease(t, "amd64")
	h := fresh(t)
	installHost(t, h, d)
	cfg := h.files[configPath]
	cfg.mode, cfg.owner = 0o644, serviceOwner
	h.files[configPath] = cfg
	u := h.files[unitDir+units[0]]
	u.data = append(bytes.Clone(u.data), '#')
	h.files[unitDir+units[0]] = u
	r := path.Join(releases, testVersion, "vernimpd")
	binary := h.files[r]
	binary.mode = 0o644
	h.files[r] = binary
	before := len(h.writes)
	out, err := runHost(h, "", "status")
	if err == nil || len(h.writes) != before {
		t.Fatal("status did not fail read-only", err)
	}
	for _, want := range []string{configPath + ": mode", configPath + ": owner", unitDir + units[0] + ": content differs", r + ": mode"} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in %s", want, out)
		}
	}
	_, err = runHost(h, "", "repair")
	require(t, err)
	_, err = runHost(h, "", "status")
	require(t, err)
}

func TestPurgeRejectsPipedConfirmationBeforeWriting(t *testing.T) {
	t.Parallel()
	d, _ := testRelease(t, "amd64")
	h := fresh(t)
	installHost(t, h, d)
	_, err := runHost(h, "", "uninstall")
	require(t, err)
	r, w, err := os.Pipe()
	require(t, err)
	defer r.Close()
	_, err = io.WriteString(w, fakeID+"\n")
	require(t, err)
	require(t, w.Close())
	c := command{host: h, in: bufio.NewScanner(r), stdin: r, out: io.Discard, clk: fakeClock()}
	before := len(h.writes)
	if err := c.run(context.Background(), []string{"uninstall", "--purge"}); err == nil || !strings.Contains(err.Error(), "piped input is refused") || len(h.writes) != before {
		t.Fatal("piped purge input not refused before writes", err)
	}
}
