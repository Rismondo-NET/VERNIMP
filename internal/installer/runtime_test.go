package installer

import (
	"bytes"
	"io/fs"
	"path"
	"strings"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/updates"
)

// The updater's runtime directory lives in /dev/shm. The installer creates it
// and a tmpfiles.d entry recreates it at boot, so another local user cannot take
// its name (review of M6-UF, finding 8).

func installedWithUpdater(t *testing.T) (*fakeHost, string) {
	t.Helper()
	d, _ := testRelease(t, "amd64")
	h := fresh(t)
	installHost(t, h, d)
	return h, d
}

func TestInstallCreatesTheUpdateRuntimeDirectoryAndItsBootEntry(t *testing.T) {
	t.Parallel()
	h, _ := installedWithUpdater(t)
	dir := h.files[updates.Runtime]
	if !dir.mode.IsDir() || chmodBits(dir.mode) != 0o700 || dir.owner != serviceOwner {
		t.Fatalf("runtime directory is not the service account's private directory: %+v", dir.fileState)
	}
	entry := h.files[tmpfilesPath]
	if entry.owner != rootOwner || entry.mode != 0o644 || !bytes.Equal(entry.data, tmpfilesEntry()) {
		t.Fatalf("boot entry missing or wrong: %+v %q", entry.fileState, entry.data)
	}
	if want := "d /dev/shm/vernimp-update 0700 vernimp vernimp -\n"; !strings.Contains(string(entry.data), want) {
		t.Fatalf("the entry does not name the directory EnsureRuntime checks (owner, mode 0700): %q", entry.data)
	}
	if out, err := runHost(h, "", "status"); err != nil || strings.Contains(out, "Drift") {
		t.Fatalf("a fresh installation reports drift: %v\n%s", err, out)
	}
	before := len(h.writes)
	_, err := runHost(h, "", "repair")
	for _, w := range h.writes[before:] {
		if strings.Contains(w, updates.Runtime) || strings.Contains(w, tmpfilesPath) {
			t.Fatalf("repair of a correct installation rewrote the runtime entry or directory: %v", h.writes[before:])
		}
	}
	require(t, err)
}

func TestStatusReportsAMissingOrWrongRuntimeEntry(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, want string
		alter      func(*fakeHost)
	}{
		{"boot entry missing", tmpfilesPath + ": missing", func(h *fakeHost) { delete(h.files, tmpfilesPath) }},
		{"boot entry changed", tmpfilesPath + ": content differs", func(h *fakeHost) {
			e := h.files[tmpfilesPath]
			e.data = []byte("d /dev/shm/vernimp-update 0755 root root -\n")
			h.files[tmpfilesPath] = e
		}},
		{"boot entry writable by others", tmpfilesPath + ": mode", func(h *fakeHost) {
			e := h.files[tmpfilesPath]
			e.mode = 0o666
			h.files[tmpfilesPath] = e
		}},
		{"directory missing", updates.Runtime + ": missing", func(h *fakeHost) { delete(h.files, updates.Runtime) }},
		{"directory with the wrong mode", updates.Runtime + ": has owner", func(h *fakeHost) {
			e := h.files[updates.Runtime]
			e.mode = fs.ModeDir | 0o755
			h.files[updates.Runtime] = e
		}},
		{"directory owned by another user", updates.Runtime + ": is owned by uid 1234", func(h *fakeHost) {
			e := h.files[updates.Runtime]
			e.owner = owner{1234, 1234}
			h.files[updates.Runtime] = e
		}},
		{"directory on a disk", updates.Runtime + ": is not on memory-backed storage", func(h *fakeHost) { h.runtimeNotMemory = true }},
		{"a file at the directory's name", updates.Runtime + ": is not a real directory", func(h *fakeHost) {
			h.files[updates.Runtime] = fakeEntry{fileState: fileState{mode: 0o600, owner: owner{1234, 1234}, links: 1}}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h, _ := installedWithUpdater(t)
			tc.alter(h)
			before := len(h.writes)
			out, err := runHost(h, "", "status")
			if err == nil || !strings.Contains(out, "Drift: "+tc.want) || len(h.writes) != before {
				t.Fatalf("status did not report %q (err %v, wrote %v):\n%s", tc.want, err, h.writes[before:], out)
			}
		})
	}
}

func TestRepairRestoresTheRuntimeEntryAndDirectory(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name  string
		alter func(*fakeHost)
	}{
		{"boot entry missing", func(h *fakeHost) { delete(h.files, tmpfilesPath) }},
		{"boot entry changed", func(h *fakeHost) {
			e := h.files[tmpfilesPath]
			e.data = []byte("stale")
			h.files[tmpfilesPath] = e
		}},
		{"directory missing (a reboot without the entry)", func(h *fakeHost) { delete(h.files, updates.Runtime) }},
		{"directory with the wrong mode", func(h *fakeHost) {
			e := h.files[updates.Runtime]
			e.mode = fs.ModeDir | 0o750
			h.files[updates.Runtime] = e
		}},
		{"directory left root's by an interrupted run", func(h *fakeHost) {
			e := h.files[updates.Runtime]
			e.owner = rootOwner
			h.files[updates.Runtime] = e
		}},
		{"tmpfiles.d missing altogether", func(h *fakeHost) {
			delete(h.files, tmpfilesPath)
			delete(h.files, path.Dir(tmpfilesPath))
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h, _ := installedWithUpdater(t)
			h.files[path.Join(updates.Runtime, updates.TokenFile)] = fakeEntry{fileState: fileState{mode: 0o600, owner: serviceOwner, links: 1}, data: []byte("kept")}
			tc.alter(h)
			if _, err := runHost(h, "", "repair"); err != nil {
				t.Fatal(err)
			}
			if out, err := runHost(h, "", "status"); err != nil || strings.Contains(out, "Drift") {
				t.Fatalf("still drifting after repair: %v\n%s", err, out)
			}
			if string(h.files[path.Join(updates.Runtime, updates.TokenFile)].data) != "kept" && tc.name != "directory missing (a reboot without the entry)" {
				t.Fatal("repair touched what is inside the directory")
			}
		})
	}
}

func TestSquattedRuntimeDirectoryIsRefusedNotDeleted(t *testing.T) {
	t.Parallel()
	squat := func(h *fakeHost) fakeEntry {
		e := fakeEntry{fileState: fileState{mode: fs.ModeDir | 0o700, owner: owner{1234, 1234}, dev: 2, ino: 77}}
		h.files[updates.Runtime] = e
		h.files[path.Join(updates.Runtime, "token")] = fakeEntry{fileState: fileState{mode: 0o600, owner: owner{1234, 1234}, links: 1}, data: []byte("theirs")}
		return e
	}
	check := func(t *testing.T, h *fakeHost, err error, before int, squatted fakeEntry) {
		t.Helper()
		if err == nil || !strings.Contains(err.Error(), updates.Runtime) || !strings.Contains(err.Error(), "rm -r "+updates.Runtime) || !strings.Contains(err.Error(), "will not delete") {
			t.Fatalf("not refused loudly with what to remove: %v", err)
		}
		if h.files[updates.Runtime].fileState != squatted.fileState || string(h.files[path.Join(updates.Runtime, "token")].data) != "theirs" {
			t.Fatal("the squatted directory or its contents were touched")
		}
		if len(h.writes) != before {
			t.Fatalf("a refusal wrote something: %v", h.writes[before:])
		}
	}
	t.Run("repair", func(t *testing.T) {
		h, _ := installedWithUpdater(t)
		delete(h.files, tmpfilesPath)
		squatted := squat(h)
		before := len(h.writes)
		_, err := runHost(h, "", "repair")
		check(t, h, err, before, squatted)
		if _, ok := h.files[tmpfilesPath]; ok {
			t.Fatal("the boot entry was written next to a directory that is not ours")
		}
	})
	t.Run("install", func(t *testing.T) {
		d, _ := testRelease(t, "amd64")
		h := fresh(t)
		squatted := squat(h)
		before := len(h.writes)
		out, err := runHost(h, "\n\n\n", "install", "--release", d)
		if err == nil || !strings.Contains(out, "STOP: "+updates.Runtime) || !strings.Contains(out, "rm -r "+updates.Runtime) || len(h.writes) != before {
			t.Fatalf("install did not refuse in preflight, before writing anything (%v): %v\n%s", h.writes[before:], err, out)
		}
		if h.files[updates.Runtime].fileState != squatted.fileState || string(h.files[path.Join(updates.Runtime, "token")].data) != "theirs" {
			t.Fatal("install touched the squatted directory")
		}
		// Once the operator has removed it, the same install resumes and finishes.
		delete(h.files, updates.Runtime)
		delete(h.files, path.Join(updates.Runtime, "token"))
		if _, err := runHost(h, "\n\n\n", "install", "--release", d); err != nil {
			t.Fatal(err)
		}
		if h.files[updates.Runtime].owner != serviceOwner {
			t.Fatal("the resumed install did not create the directory")
		}
	})
	t.Run("a link or a file", func(t *testing.T) {
		h, _ := installedWithUpdater(t)
		link := fakeEntry{fileState: fileState{mode: fs.ModeSymlink, owner: owner{1234, 1234}, target: "/etc"}}
		h.files[updates.Runtime] = link
		delete(h.files, path.Join(updates.Runtime, "token"))
		before := len(h.writes)
		_, err := runHost(h, "", "repair")
		if err == nil || !strings.Contains(err.Error(), "is not a real directory") || h.files[updates.Runtime].fileState != link.fileState || len(h.writes) != before {
			t.Fatalf("a link was accepted or touched: %v", err)
		}
	})
	t.Run("on a disk", func(t *testing.T) {
		h, _ := installedWithUpdater(t)
		h.runtimeNotMemory = true
		before := len(h.writes)
		if _, err := runHost(h, "", "repair"); err == nil || !strings.Contains(err.Error(), "memory-backed") || len(h.writes) != before {
			t.Fatalf("a directory on disk was accepted: %v", err)
		}
	})
}

func TestUninstallAndPurgeLeaveNoRuntimeEntryOrDirectory(t *testing.T) {
	t.Parallel()
	for _, purge := range []bool{false, true} {
		name := "uninstall"
		if purge {
			name = "purge"
		}
		t.Run(name, func(t *testing.T) {
			h, _ := installedWithUpdater(t)
			stopAll(h)
			h.files[path.Join(updates.Runtime, updates.TokenFile)] = fakeEntry{fileState: fileState{mode: 0o600, owner: serviceOwner, links: 1}, data: []byte("token")}
			h.files[path.Join(updates.Runtime, updates.HelperResultFile)] = fakeEntry{fileState: fileState{mode: 0o600, owner: serviceOwner, links: 1}, data: []byte("{}")}
			args := []string{"uninstall"}
			in := ""
			if purge {
				args, in = append(args, "--purge"), fakeID+"\n"
			}
			if out, err := runHost(h, in, args...); err != nil {
				t.Fatalf("%v\n%s", err, out)
			}
			for p := range h.files {
				if p == tmpfilesPath || p == updates.Runtime || strings.HasPrefix(p, updates.Runtime+"/") {
					t.Fatalf("%s was left behind", p)
				}
			}
		})
	}
	t.Run("a directory that is not ours is left and reported", func(t *testing.T) {
		h, _ := installedWithUpdater(t)
		stopAll(h)
		theirs := fakeEntry{fileState: fileState{mode: fs.ModeDir | 0o700, owner: owner{1234, 1234}, dev: 2, ino: 77}}
		h.files[updates.Runtime] = theirs
		out, err := runHost(h, "", "uninstall")
		if err != nil || h.files[updates.Runtime].fileState != theirs.fileState || !strings.Contains(out, "Left \""+updates.Runtime+"\"") {
			t.Fatalf("a foreign directory was removed or not reported: %v\n%s", err, out)
		}
		if _, ok := h.files[tmpfilesPath]; ok {
			t.Fatal("the boot entry was left")
		}
	})
}
