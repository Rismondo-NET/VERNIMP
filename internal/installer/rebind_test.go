package installer

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"strings"
	"testing"
)

func stopAll(h *fakeHost) {
	for _, name := range units {
		u := h.states[name]
		u.active = "inactive"
		h.states[name] = u
	}
}

// restoredHost is an installed instance whose data directory then got a new
// inode (a Proxmox restore or a storage move) while the services are stopped.
func restoredHost(t *testing.T) (*fakeHost, string) {
	t.Helper()
	d, _ := testRelease(t, "amd64")
	h := fresh(t)
	installHost(t, h, d)
	stopAll(h)
	data := h.files[defaultData]
	data.ino += 1000
	h.files[defaultData] = data
	return h, d
}

func markerToken(h *fakeHost) string { return string(h.files[path.Join(defaultData, dataMarker)].data) }

func rebindOK(t *testing.T, h *fakeHost) string {
	t.Helper()
	out, err := runHost(h, fakeID+"\n", "repair", "--rebind-data")
	if err != nil {
		t.Fatalf("rebind failed: %v\n%s", err, out)
	}
	return out
}

func TestRebindAfterInodeChange(t *testing.T) {
	t.Parallel()
	h, d := restoredHost(t)
	old := markerToken(h)
	if _, err := runHost(h, "", "repair"); !errors.Is(err, errDataIdentity) || !strings.Contains(err.Error(), "repair --rebind-data") {
		t.Fatalf("repair did not refuse and name the command: %v", err)
	}
	rebindOK(t, h)
	s := recordedState(t, h)
	ino, token, ok := dataIdentity(s.DataIdentity)
	if !ok || ino != h.files[defaultData].ino || token == old || token != markerToken(h) || h.initCount != 1 {
		t.Fatalf("identity not rebound to the new inode with a fresh marker: %+v", s)
	}
	if m := h.files[path.Join(defaultData, dataMarker)]; m.owner != rootOwner || m.mode != 0o600 || m.links != 1 {
		t.Fatalf("marker not private: %+v", m)
	}
	rec, err := (&command{host: h}).readRebind()
	require(t, err)
	if len(rec.Events) != 1 || rec.Events[0].State != rebindDone || rec.Events[0].MarkerBefore != "present" || rec.Events[0].Instance != fakeID || rec.Events[0].Inode != ino {
		t.Fatalf("rebind not recorded: %+v", rec)
	}
	if f := h.files[rebindPath]; f.owner != rootOwner || f.mode != 0o600 {
		t.Fatal("record is not private")
	}
	require(t, h.control(t.Context(), "start", units[0])) // as the rebind asks
	for _, args := range [][]string{{"repair"}, {"install", "--release", d}, {"status"}} {
		out, err := runHost(h, "", args...)
		require(t, err)
		if args[0] == "status" && !strings.Contains(out, "Data rebind") {
			t.Fatal("status does not show the rebind", out)
		}
	}
}

func TestRebindMarkerMissingOrUnusable(t *testing.T) {
	t.Parallel()
	for _, fault := range []string{"missing", "service-owned", "wrong token"} {
		t.Run(fault, func(t *testing.T) {
			h, _ := restoredHost(t)
			p := path.Join(defaultData, dataMarker)
			m := h.files[p]
			switch fault {
			case "missing":
				delete(h.files, p)
			case "service-owned":
				m.owner = serviceOwner
				h.files[p] = m
			case "wrong token":
				m.data = []byte(strings.Repeat("0", 32))
				h.files[p] = m
			}
			rebindOK(t, h)
			s := recordedState(t, h)
			if _, token, _ := dataIdentity(s.DataIdentity); token != markerToken(h) || h.files[p].owner != rootOwner {
				t.Fatal("marker not replaced")
			}
			// A directory with a lost marker, not a new inode, is also bound.
			_, err := runHost(h, "", "repair")
			require(t, err)
		})
	}
	t.Run("marker lost with the same inode", func(t *testing.T) {
		d, _ := testRelease(t, "amd64")
		h := fresh(t)
		installHost(t, h, d)
		stopAll(h)
		delete(h.files, path.Join(defaultData, dataMarker))
		if _, err := runHost(h, "", "repair"); !errors.Is(err, errDataIdentity) {
			t.Fatal("lost marker not refused", err)
		}
		rebindOK(t, h)
		_, err := runHost(h, "", "repair")
		require(t, err)
	})
}

func TestRebindRefusesWrongDatabase(t *testing.T) {
	t.Parallel()
	for _, fault := range []string{"different database, matching marker", "different database, forged marker", "no database", "database without instance"} {
		t.Run(fault, func(t *testing.T) {
			h, _ := restoredHost(t)
			p := path.Join(defaultData, dbName)
			db := h.files[p]
			switch fault {
			case "different database, matching marker":
				db.data = []byte("database fixture instance=inst_ffeeddcc")
				h.files[p] = db
			case "different database, forged marker":
				db.data = []byte("database fixture instance=inst_ffeeddcc")
				h.files[p] = db
				m := h.files[path.Join(defaultData, dataMarker)]
				m.data = []byte(strings.Repeat("a", 32))
				h.files[path.Join(defaultData, dataMarker)] = m
			case "no database":
				delete(h.files, p)
			case "database without instance":
				db.data = []byte("not a vernimp database")
				h.files[p] = db
			}
			before, state := len(h.writes), h.files[statePath].data
			if _, err := runHost(h, fakeID+"\n", "repair", "--rebind-data"); err == nil || !strings.Contains(err.Error(), "Nothing was changed") {
				t.Fatalf("rebind accepted a directory that does not hold the instance's database: %v", err)
			}
			if len(h.writes) != before || !bytes.Equal(state, h.files[statePath].data) {
				t.Fatal("refusal wrote something")
			}
		})
	}
}

func TestRebindRefusals(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, want, in string
		alter          func(*fakeHost)
	}{
		{"wrong typed id", "did not match", "inst_00000000\n", nil},
		{"no input", "did not match", "", nil},
		{"running service", "not confirmed stopped", fakeID + "\n", func(h *fakeHost) {
			u := h.states[units[0]]
			u.active = "active"
			h.states[units[0]] = u
		}},
		{"running updater unit", "not confirmed stopped", fakeID + "\n", func(h *fakeHost) {
			u := h.states[UpdaterPath]
			u.active = "active"
			h.states[UpdaterPath] = u
		}},
		{"directory is a link", "missing or not a real directory", fakeID + "\n", func(h *fakeHost) {
			e := h.files[defaultData]
			e.mode = fs.ModeSymlink
			h.files[defaultData] = e
		}},
		{"group writable directory", "unexpected ownership or mode", fakeID + "\n", func(h *fakeHost) {
			e := h.files[defaultData]
			e.mode = fs.ModeDir | 0o770
			h.files[defaultData] = e
		}},
		{"foreign owner", "unexpected ownership or mode", fakeID + "\n", func(h *fakeHost) {
			e := h.files[defaultData]
			e.owner = owner{1234, 1234}
			h.files[defaultData] = e
		}},
		{"untrusted parent", "untrusted", fakeID + "\n", func(h *fakeHost) { h.untrusted = true }},
		{"update in flight", "update is unfinished", fakeID + "\n", func(h *fakeHost) {
			require(h.t, h.write(UpdaterJournal, []byte(`{"phase":"stop"}`), 0o600, rootOwner))
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h, _ := restoredHost(t)
			if tc.alter != nil {
				tc.alter(h)
			}
			before := len(h.writes)
			state := h.files[statePath].data
			if _, err := runHost(h, tc.in, "repair", "--rebind-data"); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("want a refusal containing %q: %v", tc.want, err)
			}
			if len(h.writes) != before || !bytes.Equal(state, h.files[statePath].data) {
				t.Fatalf("refusal wrote something: %v", h.writes[before:])
			}
		})
	}
	t.Run("no instance recorded", func(t *testing.T) {
		h := fresh(t)
		if _, err := runHost(h, fakeID+"\n", "repair", "--rebind-data"); err == nil {
			t.Fatal("rebind without an installation")
		}
	})
}

func TestRebindNeedsTerminalAndTakesNoArgument(t *testing.T) {
	t.Parallel()
	h, _ := restoredHost(t)
	r, w, err := os.Pipe()
	require(t, err)
	defer r.Close()
	_, err = io.WriteString(w, fakeID+"\n")
	require(t, err)
	require(t, w.Close())
	c := command{host: h, in: bufio.NewScanner(r), stdin: r, out: io.Discard, clk: fakeClock()}
	before := len(h.writes)
	if err := c.run(context.Background(), []string{"repair", "--rebind-data"}); err == nil || !strings.Contains(err.Error(), "piped input is refused") || len(h.writes) != before {
		t.Fatalf("piped confirmation not refused before any write: %v", err)
	}
	for _, args := range [][]string{{"repair", "--rebind-data=" + fakeID}, {"repair", "--rebind-data", fakeID}, {"status", "--rebind-data"}} {
		if err := c.run(context.Background(), args); err == nil || len(h.writes) != before {
			t.Fatalf("%v accepted", args)
		}
	}
}

func TestRebindIsIdempotentAcrossACrash(t *testing.T) {
	t.Parallel()
	baseline, _ := restoredHost(t)
	offset := len(baseline.writes)
	rebindOK(t, baseline)
	steps := baseline.writes[offset:]
	if len(steps) < 3 {
		t.Fatalf("unexpectedly few steps: %v", steps)
	}
	for idx, action := range steps {
		for _, after := range []bool{false, true} {
			t.Run(fmt.Sprintf("%02d %s after=%t", idx+1, action, after), func(t *testing.T) {
				h, _ := restoredHost(t)
				h.fail, h.after = len(h.writes)+idx+1, after
				if _, err := runHost(h, fakeID+"\n", "repair", "--rebind-data"); !errors.Is(err, errInterrupt) {
					t.Fatalf("want interruption: %v", err)
				}
				h.fail = 0
				// Whatever the crash left, no command acts on the unbound directory.
				if _, err := runHost(h, "", "repair"); err == nil {
					if s := recordedState(t, h); s.DataIdentity != fmt.Sprintf("marker:%d:%s", h.files[defaultData].ino, markerToken(h)) {
						t.Fatal("repair passed on an unbound directory")
					}
				}
				rebindOK(t, h)
				s := recordedState(t, h)
				ino, token, ok := dataIdentity(s.DataIdentity)
				if !ok || ino != h.files[defaultData].ino || token != markerToken(h) {
					t.Fatalf("not bound after resume: %+v", s)
				}
				rec, err := (&command{host: h}).readRebind()
				require(t, err)
				if len(rec.Events) != 1 || rec.Events[0].State != rebindDone || rec.Events[0].Marker != token {
					t.Fatalf("record not complete and single: %+v", rec)
				}
				if _, err := runHost(h, "", "repair"); err != nil {
					t.Fatal(err)
				}
			})
		}
	}
}

func TestRebindAbandonsAnAttemptForAChangedDirectory(t *testing.T) {
	t.Parallel()
	h, _ := restoredHost(t)
	h.fail, h.after = len(h.writes)+1, true // the journal entry is written, then the crash
	_, err := runHost(h, fakeID+"\n", "repair", "--rebind-data")
	if !errors.Is(err, errInterrupt) {
		t.Fatal(err)
	}
	h.fail = 0
	data := h.files[defaultData]
	data.ino += 7 // moved again before the retry
	h.files[defaultData] = data
	rebindOK(t, h)
	rec, err := (&command{host: h}).readRebind()
	require(t, err)
	if len(rec.Events) != 2 || rec.Events[0].State != rebindAbandoned || rec.Events[1].State != rebindDone || rec.Events[0].Marker == rec.Events[1].Marker {
		t.Fatalf("unfinished attempt not abandoned: %+v", rec)
	}
}

func TestRebindIntactDirectoryChangesNothing(t *testing.T) {
	t.Parallel()
	d, _ := testRelease(t, "amd64")
	h := fresh(t)
	installHost(t, h, d)
	stopAll(h)
	before := len(h.writes)
	out, err := runHost(h, fakeID+"\n", "repair", "--rebind-data")
	require(t, err)
	if len(h.writes) != before || !strings.Contains(out, "nothing to rebind") {
		t.Fatal("an intact directory was rewritten", out)
	}
}

func TestRebindAfterUninstallAllowsNewerRelease(t *testing.T) {
	t.Parallel()
	old, _ := testRelease(t, "amd64")
	newDir, m := testRelease(t, "amd64")
	m.Version = "1.2.4"
	m.Files["VERSION"] = digest([]byte(m.Version + "\n"))
	writeTestFile(t, newDir, "VERSION", []byte(m.Version+"\n"))
	writeTestFile(t, newDir, manifestName, jsonFile(m))
	h := fresh(t)
	installHost(t, h, old)
	_, err := runHost(h, "", "uninstall")
	require(t, err)
	data := h.files[defaultData]
	data.ino += 1000
	h.files[defaultData] = data
	if out, err := runHost(h, "", "install", "--release", newDir); err == nil || !strings.Contains(out, "repair --rebind-data") {
		t.Fatalf("newer release not refused with the command named: %v\n%s", err, out)
	}
	rebindOK(t, h)
	installHost(t, h, newDir)
	if recordedState(t, h).Version != m.Version {
		t.Fatal("newer release not installed after the rebind")
	}
}

func TestPurgeRefusalNamesRebind(t *testing.T) {
	t.Parallel()
	h, _ := restoredHost(t)
	_, err := runHost(h, "", "uninstall")
	if err == nil {
		// Plain uninstall retains data and does not need the identity.
		_, err = runHost(h, fakeID+"\n", "uninstall", "--purge")
	}
	if !errors.Is(err, errDataIdentity) || !strings.Contains(err.Error(), "repair --rebind-data") {
		t.Fatalf("purge of an unbound directory not refused with the command named: %v", err)
	}
}

func TestUpdaterRefusalNamesRebind(t *testing.T) {
	t.Parallel()
	h, _ := restoredHost(t)
	c := &command{host: h}
	s, err := c.state()
	require(t, err)
	u := &UpdateHost{cmd: c, state: s}
	if err := u.CheckUpdateLayout(); !errors.Is(err, errDataIdentity) || !strings.Contains(err.Error(), "repair --rebind-data") {
		t.Fatalf("updater not refused with the command named: %v", err)
	}
	rebindOK(t, h)
	s, err = c.state()
	require(t, err)
	u.state = s
	require(t, u.CheckUpdateLayout())
}

func TestRebindOnlyForAnInstanceWithData(t *testing.T) {
	t.Parallel()
	for _, phase := range []string{pending, removing, purging} {
		t.Run(phase, func(t *testing.T) {
			h, _ := restoredHost(t)
			s := recordedState(t, h)
			s.Phase = phase
			if phase == pending {
				s.Instance = ""
			}
			f := h.files[statePath]
			f.data = jsonFile(s)
			h.files[statePath] = f
			before := len(h.writes)
			if _, err := runHost(h, fakeID+"\n", "repair", "--rebind-data"); err == nil || len(h.writes) != before {
				t.Fatalf("rebind in phase %s: %v", phase, err)
			}
		})
	}
}

// Each guard below is checked by nothing later in the command, so it has a test
// of its own (the review of M5-IF3, finding 6).

func TestRebindRefusesEachGuardOnItsOwn(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, want string
		alter      func(*fakeHost)
	}{
		{"the data directory's parent is not root-controlled", "untrusted", func(h *fakeHost) { h.untrustedUnder = defaultData }},
		{"something is mounted at the data directory", "a mount exists", func(h *fakeHost) { h.mounted = map[string]bool{defaultData: true} }},
		{"a unit resolves outside the installer-managed path", "outside the installer-managed unit path", func(h *fakeHost) {
			delete(h.files, unitDir+units[0])
			h.states[units[0]] = unitState{active: "inactive", fragment: "/usr/lib/systemd/system/" + units[0]}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h, _ := restoredHost(t)
			tc.alter(h)
			before := len(h.writes)
			state := h.files[statePath].data
			if out, err := runHost(h, fakeID+"\n", "repair", "--rebind-data"); err == nil || !strings.Contains(err.Error(), tc.want) || strings.Contains(out, "Type instance ID") {
				t.Fatalf("want a refusal containing %q before the prompt: %v\n%s", tc.want, err, out)
			}
			if len(h.writes) != before || !bytes.Equal(state, h.files[statePath].data) {
				t.Fatalf("refusal wrote something: %v", h.writes[before:])
			}
		})
	}
}

// The identity is verified again after the marker is written and before the
// state is saved: a marker the service swapped in at that moment is not bound.
func TestRebindChecksTheIdentityAgainBeforeSavingIt(t *testing.T) {
	t.Parallel()
	h, _ := restoredHost(t)
	marker := path.Join(defaultData, dataMarker)
	h.afterMarker = func() {
		m := h.files[marker]
		m.owner = serviceOwner // the service replaced it as the marker was published
		h.files[marker] = m
	}
	recorded := h.files[statePath].data
	if _, err := runHost(h, fakeID+"\n", "repair", "--rebind-data"); !errors.Is(err, errDataIdentity) {
		t.Fatalf("a marker the trusted owner does not own was bound: %v", err)
	}
	if !bytes.Equal(recorded, h.files[statePath].data) {
		t.Fatal("the state was saved for an unverified marker")
	}
	rec, err := (&command{host: h}).readRebind()
	require(t, err)
	if len(rec.Events) != 1 || rec.Events[0].State != rebindStarted {
		t.Fatalf("the record does not show an unfinished attempt: %+v", rec)
	}
}

func TestRebindRecordMustBeRootsPrivateFileWithValidEvents(t *testing.T) {
	t.Parallel()
	event := rebindEvent{State: rebindDone, Started: "2026-12-09T00:00:00Z", Instance: fakeID, Inode: 5, Marker: strings.Repeat("a", 32), MarkerBefore: "present"}
	for _, tc := range []struct {
		name  string
		alter func(*fakeEntry)
	}{
		{"owned by the service account", func(e *fakeEntry) { e.owner = serviceOwner }},
		{"readable by others", func(e *fakeEntry) { e.mode = 0o644 }},
		{"a second link", func(e *fakeEntry) { e.links = 2 }},
		{"not a regular file", func(e *fakeEntry) { e.mode = fs.ModeSymlink | 0o600 }},
		{"not valid JSON", func(e *fakeEntry) { e.data = []byte("{") }},
		{"an unknown state", func(e *fakeEntry) {
			e.data = jsonFile(rebindRecord{Events: []rebindEvent{withState(event, "finished")}})
		}},
		{"an instance ID of another shape", func(e *fakeEntry) {
			e.data = jsonFile(rebindRecord{Events: []rebindEvent{withInstance(event, "../x")}})
		}},
		{"a marker of another shape", func(e *fakeEntry) { e.data = jsonFile(rebindRecord{Events: []rebindEvent{withMarker(event, "short")}}) }},
		{"an event without an inode", func(e *fakeEntry) { e.data = jsonFile(rebindRecord{Events: []rebindEvent{withInode(event, 0)}}) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h, _ := restoredHost(t)
			e := fakeEntry{fileState: fileState{mode: 0o600, owner: rootOwner, links: 1}, data: jsonFile(rebindRecord{Events: []rebindEvent{event}})}
			tc.alter(&e)
			h.files[rebindPath] = e
			before := len(h.writes)
			if out, err := runHost(h, fakeID+"\n", "repair", "--rebind-data"); err == nil || !strings.Contains(err.Error(), "data rebind record") || strings.Contains(out, "Type instance ID") {
				t.Fatalf("a bad record did not stop the rebind before the prompt: %v\n%s", err, out)
			}
			if len(h.writes) != before {
				t.Fatalf("refusal wrote something: %v", h.writes[before:])
			}
			if out, _ := runHost(h, "", "status"); !strings.Contains(out, "Data rebind record unavailable") {
				t.Fatalf("status does not say the record is unusable:\n%s", out)
			}
		})
	}
	t.Run("a valid record is accepted", func(t *testing.T) {
		h, _ := restoredHost(t)
		h.files[rebindPath] = fakeEntry{fileState: fileState{mode: 0o600, owner: rootOwner, links: 1}, data: jsonFile(rebindRecord{Events: []rebindEvent{event}})}
		rebindOK(t, h)
	})
}

func withState(e rebindEvent, v string) rebindEvent    { e.State = v; return e }
func withInstance(e rebindEvent, v string) rebindEvent { e.Instance = v; return e }
func withMarker(e rebindEvent, v string) rebindEvent   { e.Marker = v; return e }
func withInode(e rebindEvent, v uint64) rebindEvent    { e.Inode = v; return e }
