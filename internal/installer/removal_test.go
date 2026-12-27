package installer

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"maps"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/updates"
)

func switchRelease(t *testing.T, h *fakeHost, version string, commit bool) string {
	t.Helper()
	u, err := openUpdateHost(t.Context(), fakeClock(), h)
	require(t, err)
	defer u.Close()
	var log bytes.Buffer
	u.cmd.out = &log
	manifest := prepareSignedRelease(t, u, version)
	require(t, u.Switch(version, manifest))
	if commit {
		require(t, u.CommitVersion(version, manifest))
	} else {
		require(t, u.Switch(u.Version(), u.CurrentManifest()))
	}
	return log.String()
}

func prepareSignedRelease(t *testing.T, u *UpdateHost, version string) string {
	t.Helper()
	dir := releaseVersion(t, version, "")
	b, err := VerifyRelease(dir, "amd64")
	require(t, err)
	defer b.Close()
	require(t, u.cmd.placeRelease(b))
	archive, _ := testArchive(t, dir, "amd64")
	raw, err := ReadReleaseMetadata(archive + ".sig.json")
	require(t, err)
	proof, err := updates.ParseSignature(raw)
	require(t, err)
	_, trust := testMediaKeys()
	require(t, trust.Verify(proof.ReleaseIdentity, b.Digest(), proof))
	require(t, u.WriteReleaseSignature(version, proof))
	return b.Digest()
}

func TestPreparedReleaseWithoutSwitch(t *testing.T) {
	const candidate = "1.2.4"
	dir, _ := testRelease(t, "amd64")
	for _, step := range []string{"cancelled", "switch failed"} {
		t.Run(step, func(t *testing.T) {
			h := fresh(t)
			installHost(t, h, dir)
			u, err := openUpdateHost(t.Context(), fakeClock(), h)
			require(t, err)
			pin := prepareSignedRelease(t, u, candidate)
			if step == "switch failed" {
				h.refuses = func(action string) bool { return action == "link "+current }
				if err := u.Switch(candidate, pin); !errors.Is(err, errInterrupt) {
					t.Fatal("expected the switch to fail", err)
				}
				h.refuses = nil
			}
			require(t, u.Close())
			if h.files[current].target != "releases/"+testVersion {
				t.Fatal("candidate became active")
			}
			switchRelease(t, h, "1.2.5", true)
			t.Run("retention", func(t *testing.T) {
				retained := removalCopy(t, h)
				u, err := openUpdateHost(t.Context(), fakeClock(), retained)
				require(t, err)
				defer u.Close()
				require(t, u.Prune(candidate))
				if _, ok := retained.files[releases+"/"+candidate]; ok || retained.files[releaseSignaturePath(candidate)].data != nil {
					t.Fatal("prepared release or signature survived retention")
				}
			})
			t.Run("purge", func(t *testing.T) {
				out, err := runHost(h, fakeID+"\n", "uninstall", "--purge")
				require(t, err)
				nothingLeft(t, h, out)
				installHost(t, h, dir)
			})
		})
	}
}

func TestPurgeReleaseHistory(t *testing.T) {
	h := fresh(t)
	d, _ := testRelease(t, "amd64")
	installHost(t, h, d)
	switchRelease(t, h, "1.2.4", true)
	switchRelease(t, h, "1.2.5", false)
	if recordedState(t, h).Version != "1.2.4" || h.files[current].target != "releases/1.2.4" {
		t.Fatal("rollback did not restore the committed release")
	}
	out, err := runHost(h, fakeID+"\n", "uninstall", "--purge")
	require(t, err)
	for _, name := range []string{optDir, configDir, defaultData} {
		if _, err := h.inspect(name); !errors.Is(err, fs.ErrNotExist) {
			t.Fatalf("purge left %s after an update and rollback\n%s", name, out)
		}
	}
	installHost(t, h, d)
	if h.initCount != 2 {
		t.Fatal("a fresh installation did not initialize a new database")
	}
}

func TestPurgeLeavesReplacedSignature(t *testing.T) {
	h := fresh(t)
	d, _ := testRelease(t, "amd64")
	installHost(t, h, d)
	name := releaseSignaturePath(testVersion)
	require(t, h.write(name, []byte("{}"), 0644, rootOwner))
	out, err := runHost(h, fakeID+"\n", "uninstall", "--purge")
	require(t, err)
	if string(h.files[name].data) != "{}" || !strings.Contains(out, name) {
		t.Fatal("the replaced signature must stay and be named", out)
	}
	if _, ok := h.files[path.Join(releases, testVersion)]; ok {
		t.Fatal("an unrelated signature blocked removal of a recorded release")
	}
}

func TestUninstallTenantAdvice(t *testing.T) {
	h, _ := upgradeFixture(t, "1.2.4")
	for _, args := range [][]string{{"uninstall"}, {"uninstall", "--purge"}} {
		out, err := runHost(h.fakeHost, fakeID+"\n", args...)
		if err == nil || !strings.Contains(err.Error(), "separate tenants") || !strings.Contains(err.Error(), "systemctl") || len(h.writes) != 0 || strings.Contains(out, "Type instance ID") {
			t.Fatalf("expected a safe next step before any changes, got %v, %q, %v", err, out, h.writes)
		}
	}
}

type unreadableDrop struct{ *fakeHost }

func (h unreadableDrop) inspect(name string) (fileState, error) {
	if name == tenantDrop {
		return fileState{}, fs.ErrPermission
	}
	return h.fakeHost.inspect(name)
}

func TestUninstallCannotInspectTenantDrop(t *testing.T) {
	h := unreadableDrop{fresh(t)}
	err := (&command{host: h, out: io.Discard}).uninstall(t.Context(), true)
	if err == nil || strings.Contains(err.Error(), "separate tenants") || len(h.writes) != 0 {
		t.Fatal("an unreadable service file was treated as proof of tenants", err)
	}
	wantAll(t, err.Error(), tenantDrop, "nothing was removed", "sudo systemctl cat vernimpd.service")
}

func updatedHost(t *testing.T) *fakeHost {
	t.Helper()
	h := fresh(t)
	d, _ := testRelease(t, "amd64")
	installHost(t, h, d)
	switchRelease(t, h, "1.2.4", true)
	switchRelease(t, h, "1.2.5", true)
	return h
}

func removalCopy(t *testing.T, h *fakeHost) *fakeHost {
	t.Helper()
	copy := *h
	copy.t, copy.files, copy.states, copy.writes = t, maps.Clone(h.files), maps.Clone(h.states), nil
	return &copy
}

func TestPurgeReleaseGuards(t *testing.T) {
	base := updatedHost(t)
	old := path.Join(releases, testVersion)
	sig := releaseSignaturePath(testVersion)
	const good = releases + "/1.2.4"
	const active = releases + "/1.2.5"
	for _, test := range []struct {
		name, kept string
		change     func(*testing.T, *fakeHost)
	}{
		{"unrecorded intact copy", releases + "/1.2.6", func(t *testing.T, h *fakeHost) {
			b, err := VerifyRelease(releaseVersion(t, "1.2.6", ""), "amd64")
			require(t, err)
			defer b.Close()
			require(t, (&command{host: h}).placeRelease(b))
		}},
		{"locally repackaged", old, func(t *testing.T, h *fakeHost) {
			var m manifest
			require(t, decode(h.files[old+"/"+manifestName].data, &m))
			const name = "web/static/local.txt"
			data := []byte("belongs to the administrator")
			require(t, h.write(old+"/"+name, data, 0644, rootOwner))
			m.Files[name] = digest(data)
			require(t, h.write(old+"/"+manifestName, jsonFile(m), 0644, rootOwner))
			// Its own manifest passes. Only the independent record disagrees.
			b, err := h.installedBundle(old, "amd64")
			require(t, err)
			require(t, b.Close())
		}},
		{"file changed", old, func(t *testing.T, h *fakeHost) {
			require(t, h.write(old+"/VERSION", []byte("other"), 0644, rootOwner))
		}},
		{"partial with changed content", old, func(t *testing.T, h *fakeHost) {
			delete(h.files, old+"/VERSION")
			require(t, h.write(old+"/web/static/index.html", []byte("keep"), 0644, rootOwner))
		}},
		{"partial without manifest", old, func(t *testing.T, h *fakeHost) {
			delete(h.files, old+"/"+manifestName)
		}},
		{"partial with foreign directory", old, func(t *testing.T, h *fakeHost) {
			delete(h.files, old+"/VERSION")
			require(t, h.mkdir(old+"/web/static/keep", 0755, rootOwner))
		}},
		{"current changed", active, func(t *testing.T, h *fakeHost) {
			require(t, h.write(active+"/web/static/index.html", []byte("other"), 0644, rootOwner))
		}},
		{"link instead of directory", old, func(t *testing.T, h *fakeHost) {
			h.files[old] = fakeEntry{fileState: fileState{mode: fs.ModeSymlink, target: good}}
		}},
		{"nested link", old, func(t *testing.T, h *fakeHost) {
			h.files[old+"/web/static/link"] = fakeEntry{fileState: fileState{mode: fs.ModeSymlink, target: good}}
		}},
		{"writable directory", old, func(t *testing.T, h *fakeHost) {
			require(t, h.metadata(old+"/web", 0775, rootOwner))
		}},
		{"another owner", old, func(t *testing.T, h *fakeHost) {
			require(t, h.metadata(old+"/VERSION", 0644, serviceOwner))
		}},
		{"mode changed", old, func(t *testing.T, h *fakeHost) {
			require(t, h.metadata(old+"/vernimpd", 0644, rootOwner))
		}},
		{"signature replaced", sig, func(t *testing.T, h *fakeHost) {
			require(t, h.write(sig, h.files[releaseSignaturePath("1.2.4")].data, 0644, rootOwner))
		}},
		{"busy tree", old, func(t *testing.T, h *fakeHost) {
			h.mounted = map[string]bool{old: true}
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			h := removalCopy(t, base)
			test.change(t, h)
			before := maps.Clone(h.files)
			out, err := runHost(h, fakeID+"\n", "uninstall", "--purge")
			require(t, err)
			for name, was := range before {
				if name == test.kept || strings.HasPrefix(name, test.kept+"/") {
					if now, ok := h.files[name]; !ok || was.fileState != now.fileState || !bytes.Equal(was.data, now.data) {
						t.Errorf("changed %q", name)
					}
				}
			}
			wantAll(t, out, test.kept, "sudo ls -la -- "+releases)
			for _, name := range []string{good, releaseSignaturePath("1.2.4"), keyPath, configPath, defaultData, statePath, historyPath} {
				if _, exists := h.files[name]; exists {
					t.Errorf("a problem with %s blocked removal of %s", test.kept, name)
				}
			}
		})
	}
}

func TestPurgeWithoutTrustedHistory(t *testing.T) {
	base := updatedHost(t)
	for _, mode := range []string{"missing", "damaged", "unsafe name", "wrong owner", "linked", "duplicate version"} {
		t.Run(mode, func(t *testing.T) {
			h := removalCopy(t, base)
			f := h.files[historyPath]
			switch mode {
			case "damaged":
				f.data = []byte("{")
			case "unsafe name":
				f.data = jsonFile(releaseHistory{"../other": {Manifest: digest(nil)}})
			case "wrong owner":
				f.owner = serviceOwner
			case "linked":
				f.mode, f.target = fs.ModeSymlink, statePath
			case "duplicate version":
				f.data = bytes.Replace(f.data, []byte("{"), []byte("{\n  \"1.2.3\": {}, "), 1)
			}
			h.files[historyPath] = f
			if mode == "missing" {
				delete(h.files, historyPath)
			}
			out, err := runHost(h, fakeID+"\n", "uninstall", "--purge")
			require(t, err)
			for _, name := range []string{releases + "/1.2.3", releases + "/1.2.4", releaseSignaturePath("1.2.5")} {
				if _, exists := h.files[name]; !exists || !strings.Contains(out, name) {
					t.Errorf("unproven %q must stay and be named: %s", name, out)
				}
			}
			if mode != "missing" && (!strings.Contains(out, historyPath) || !bytes.Equal(h.files[historyPath].data, f.data)) {
				t.Fatal("bad record lost or not reported")
			}
			for _, name := range []string{releases + "/1.2.5", statePath, defaultData, keyPath} {
				if _, exists := h.files[name]; exists {
					t.Errorf("optional history blocked removing %q", name)
				}
			}
		})
	}
	for _, mode := range []string{"missing", "damaged"} {
		t.Run("installation record "+mode, func(t *testing.T) {
			h := removalCopy(t, base)
			if mode == "missing" {
				delete(h.files, statePath)
			} else {
				h.files[statePath] = fakeEntry{fileState: h.files[statePath].fileState, data: []byte("{")}
			}
			_, err := runHost(h, fakeID+"\n", "uninstall", "--purge")
			if (mode == "damaged") != (err != nil) || len(h.writes) != 0 {
				t.Fatal("history alone must never authorize removal", err, h.writes)
			}
		})
	}
}

func TestPurgeAfterUpdateResumes(t *testing.T) {
	base := updatedHost(t)
	finished := removalCopy(t, base)
	run := func(h *fakeHost) (string, error) { return runHost(h, fakeID+"\n", "uninstall", "--purge") }
	_, err := run(finished)
	require(t, err)
	for name, entry := range base.files {
		if strings.HasPrefix(name, releases+"/") && entry.mode.IsRegular() && !slices.Contains(finished.writes, "remove "+name) {
			t.Fatalf("interruption test never reached file %s", name)
		}
	}
	for idx, action := range finished.writes {
		t.Run(action, func(t *testing.T) {
			h := removalCopy(t, base)
			h.fail, h.after, h.dies = idx+1, true, true
			if _, err := run(h); !errors.Is(err, errInterrupt) {
				t.Fatalf("interruption after %s: %v", action, err)
			}
			h.fail, h.dies = 0, false
			out, err := run(h)
			require(t, err)
			nothingLeft(t, h, out)
			if _, ok := h.files[optDir]; ok {
				t.Fatalf("release survived retry after %s: %s", action, out)
			}
		})
	}
}

func TestPurgeInterruptedInsideRelease(t *testing.T) {
	base := updatedHost(t)
	dir, _ := testRelease(t, "amd64")
	for _, version := range []string{testVersion, recordedState(t, base).Version} {
		t.Run(version, func(t *testing.T) {
			h := removalCopy(t, base)
			root := releases + "/" + version + "/"
			// A power loss after three unlinks, with the manifest still present.
			for _, name := range []string{"VERSION", "vernimpd", "deploy/install.sh"} {
				delete(h.files, root+name)
			}
			out, err := runHost(h, fakeID+"\n", "uninstall", "--purge")
			require(t, err)
			nothingLeft(t, h, out)
			installHost(t, h, dir)
		})
	}
}

func TestPurgeRetriesFailedReleaseWrite(t *testing.T) {
	base := updatedHost(t)
	dir, _ := testRelease(t, "amd64")
	root := releases + "/" + testVersion
	for _, target := range []string{root + "/web/static/index.html", root + "/web", root + "/" + manifestName, root} {
		t.Run(target, func(t *testing.T) {
			h := removalCopy(t, base)
			h.refuses = func(action string) bool { return action == "remove "+target }
			if _, err := runHost(h, fakeID+"\n", "uninstall", "--purge"); err == nil || !strings.Contains(err.Error(), "uninstall --purge") {
				t.Fatal("expected instructions for retrying the interrupted release", err)
			}
			for _, name := range []string{root + "/VERSION", keyPath, defaultData, releases + "/1.2.4"} {
				if _, ok := h.files[name]; ok {
					t.Fatal("did not continue removal", name)
				}
			}
			for _, name := range []string{target, historyPath, statePath, removalTool} {
				if _, ok := h.files[name]; !ok {
					t.Fatal("lost proof or tool needed for retry", name)
				}
			}
			if _, ok := h.files[root+"/"+manifestName]; ok != (target != root) {
				t.Fatal("manifest must go after all children and before the release directory")
			}
			h.refuses = nil
			out, err := runHost(h, fakeID+"\n", "uninstall", "--purge")
			require(t, err)
			nothingLeft(t, h, out)
			installHost(t, h, dir)
		})
	}
}

func TestPurgeAndFreshInstallWithHistoryScratchFile(t *testing.T) {
	h := fresh(t)
	dir, _ := testRelease(t, "amd64")
	require(t, h.mkdir(configDir, 0750, rootOwner))
	tmp := writeTemp(historyPath)
	require(t, h.write(tmp, []byte("{"), 0600, rootOwner))
	installHost(t, h, dir)
	require(t, h.write(tmp, []byte("{"), 0600, rootOwner))
	out, err := runHost(h, fakeID+"\n", "uninstall", "--purge")
	require(t, err)
	nothingLeft(t, h, out)
	if _, ok := h.files[tmp]; ok {
		t.Fatal("history scratch file survived purge")
	}
	// A file planted by another account at that name is not ours to remove.
	h = fresh(t)
	require(t, h.mkdir(configDir, 0750, rootOwner))
	require(t, h.write(tmp, []byte("foreign"), 0600, serviceOwner))
	installHost(t, h, dir)
	out, err = runHost(h, fakeID+"\n", "uninstall", "--purge")
	require(t, err)
	if string(h.files[tmp].data) != "foreign" || !strings.Contains(out, tmp) {
		t.Fatal("lost or failed to report the foreign scratch file")
	}
}

// Frozen from v0.1.50, internal/installer/install.go. The nested types and
// the semantic checks in state() are unchanged. Keep this independent of
// future additions to installState: the old decoder rejects new fields.
type installState0150 struct {
	PreparingTenant bool           `json:"preparing_tenant,omitempty"`
	Version         string         `json:"version"`
	Manifest        string         `json:"manifest_sha256"`
	Phase           string         `json:"phase"`
	Instance        string         `json:"instance_id,omitempty"`
	DataIdentity    string         `json:"data_identity,omitempty"`
	DataCleared     bool           `json:"purge_data_cleared,omitempty"`
	Forced          bool           `json:"forced_unsupported"`
	AllowDirty      bool           `json:"allow_dirty,omitempty"`
	Answers         Answers        `json:"answers"`
	Files           []string       `json:"release_files,omitempty"`
	Firewall        *firewallRule  `json:"firewall,omitempty"`
	Unfinished      []string       `json:"unfinished,omitempty"`
	Restore         *restoreRecord `json:"restore,omitempty"`
	Prepared        string         `json:"restore_prepared,omitempty"`
	Units           []formerUnit   `json:"units_to_return,omitempty"`
}

func read0150(t *testing.T, h *fakeHost) installState0150 {
	t.Helper()
	raw, err := h.readTrusted(statePath, maxManifest, rootPrivate("unsafe installation record"))
	require(t, err)
	var old installState0150
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	require(t, d.Decode(&old))
	if d.Decode(new(any)) != io.EOF || !bytes.Equal(jsonFile(old), raw) {
		t.Fatal("0.1.50 cannot read and rewrite the installation record without loss")
	}
	_, err = (&command{host: h}).state()
	require(t, err)
	return old
}

func TestReleaseHistoryCompatibility0150(t *testing.T) {
	h := fresh(t)
	dir := releaseVersion(t, "0.1.50", "")
	installHost(t, h, dir)
	before := read0150(t, h)
	delete(h.files, historyPath) // The 0.1.50 installer has no history.
	switchRelease(t, h, "0.1.51", false)
	if after := read0150(t, h); after.Version != "0.1.50" || after.Manifest != before.Manifest || !slices.Equal(after.Files, before.Files) {
		t.Fatal("failed upgrade changed the inventory 0.1.50 reads")
	}
	// A maintenance command from 0.1.50 can write its own state again.
	require(t, h.write(statePath, jsonFile(before), 0600, rootOwner))
	switchRelease(t, h, "0.1.51", true)
	after := read0150(t, h)
	pins, err := (&command{host: h}).releaseHistory()
	require(t, err)
	if after.Version != "0.1.51" || pins["0.1.50"].Manifest != before.Manifest || pins["0.1.50"].Signature != "" || pins["0.1.51"].Manifest != after.Manifest {
		t.Fatal("the switch lost the old manifest, adopted an old signature or missed the new release")
	}
	key := h.files[keyPath].data
	_, err = runHost(h, "", "uninstall")
	require(t, err)
	if read0150(t, h).Phase != removed || h.files[releases+"/0.1.50/vernimpd"].data == nil || h.files[historyPath].data == nil {
		t.Fatal("ordinary uninstall lost the retained release or its inventory")
	}
	installHost(t, h, releaseVersion(t, "0.1.52", ""))
	if h.initCount != 1 || !bytes.Equal(h.files[keyPath].data, key) || read0150(t, h).Instance != before.Instance {
		t.Fatal("reinstall lost the original key or data")
	}
	out, err := runHost(h, fakeID+"\n", "uninstall", "--purge")
	require(t, err)
	if _, ok := h.files[releases+"/0.1.50"]; ok || h.files[releaseSignaturePath("0.1.50")].data == nil || !strings.Contains(out, releaseSignaturePath("0.1.50")) {
		t.Fatal("expected only the unrecorded signature from 0.1.50 to remain", out)
	}
}

func TestFreshInstallDoesNotAdoptPreviousReleaseHistory(t *testing.T) {
	h := fresh(t)
	require(t, h.mkdir(configDir, 0750, rootOwner))
	previous := releaseHistory{"1.0.0": {Manifest: digest(nil)}}
	require(t, h.write(historyPath, jsonFile(previous), 0600, rootOwner))
	dir, _ := testRelease(t, "amd64")
	installHost(t, h, dir)
	pins, err := (&command{host: h}).releaseHistory()
	require(t, err)
	if len(pins) != 1 || pins[testVersion].Manifest != recordedState(t, h).Manifest || pins[testVersion].Signature == "" {
		t.Fatal("fresh installation adopted an old release or lost its own record")
	}
}

func TestHistoryFailuresLeaveMaintenanceAvailable(t *testing.T) {
	dir, _ := testRelease(t, "amd64")
	const next = "1.2.4"
	for _, fault := range []string{"damaged", "wrong owner", "unwritable"} {
		for _, action := range []string{"install", "commit", "rollback", "tenant upgrade", "signature", "repair and restore"} {
			t.Run(fault+"/"+action, func(t *testing.T) {
				h := fresh(t)
				var tenant *tenantFixture
				var backup *fakeBackup
				var args []string
				switch action {
				case "install":
					require(t, h.mkdir(configDir, 0750, rootOwner))
				case "tenant upgrade":
					tenant, args = upgradeFixture(t, next)
					h = tenant.fakeHost
				case "repair and restore":
					h, backup = replacement(t)
				default:
					installHost(t, h, dir)
				}
				f := fakeEntry{fileState: fileState{mode: 0600, owner: rootOwner, links: 1}, data: jsonFile(releaseHistory{"1.0.0": {Manifest: digest(nil)}})}
				switch fault {
				case "damaged":
					f.data = []byte("{")
				case "wrong owner":
					f.owner = serviceOwner
				case "unwritable":
					h.refuses = func(action string) bool { return action == "write "+historyPath }
				}
				h.files[historyPath] = f
				var out string
				var err error
				version := testVersion
				switch action {
				case "install":
					out, err = runHost(h, "\n\n\n", "install", "--release", dir)
					require(t, err)
					if h.initCount != 1 || h.states[units[0]].active != "active" {
						t.Fatal("fresh installation did not start")
					}
				case "commit", "rollback":
					out = switchRelease(t, h, next, action == "commit")
					if action == "commit" {
						version = next
					}
				case "repair and restore":
					delete(h.files, current)
					out, err = runHost(h, "", "repair")
					require(t, err)
					_, err = runHost(h, restoreYes, "restore", "--archive", lostFile)
					require(t, err)
					restoredCompletely(t, h, backup)
				case "tenant upgrade":
					out, err = tenant.upgrade(args)
					require(t, err)
					version = next
					if _, ok := h.files[tenantUpgradeJournal]; ok || !tenant.committed {
						t.Fatal("tenant upgrade did not commit")
					}
				case "signature":
					name := releaseSignaturePath(testVersion)
					proof, err := updates.ParseSignature(h.files[name].data)
					require(t, err)
					delete(h.files, name)
					var log bytes.Buffer
					require(t, (&command{host: h, out: &log}).recordReleaseSignature(testVersion, proof))
					out = log.String()
				}
				wantAll(t, out, historyPath, "older releases", "sudo ls -la -- "+releases)
				if strings.Count(out, historyPath) != 1 {
					t.Fatal("expected one warning per operation", out)
				}
				if got := h.files[historyPath]; got.fileState != f.fileState || !bytes.Equal(got.data, f.data) {
					t.Fatal("changed the unreadable or unwritable history")
				}
				if s := recordedState(t, h); s.Version != version || s.Phase != installed || h.files[current].target != "releases/"+version || h.files[releaseSignaturePath(version)].data == nil {
					t.Fatal("history failure changed the outcome of", action)
				}
				if action == "rollback" || action == "commit" {
					other := next
					if action == "commit" {
						other = testVersion
					}
					u, err := openUpdateHost(t.Context(), fakeClock(), h)
					require(t, err)
					u.cmd.out = io.Discard
					if u.Prune(other) == nil || h.files[releases+"/"+other+"/vernimpd"].data == nil {
						t.Fatal("pruned the unrecorded candidate")
					}
					require(t, u.Close())
					report, err := runHost(h, fakeID+"\n", "uninstall", "--purge")
					require(t, err)
					if h.files[releases+"/"+other+"/vernimpd"].data == nil || !strings.Contains(report, releases+"/"+other) {
						t.Fatal("purge removed or failed to name the unrecorded release")
					}
				}
			})
		}
	}
}

func TestHistoryWriteFailureAtSwitchOrResumedCommit(t *testing.T) {
	dir, _ := testRelease(t, "amd64")
	b, err := VerifyRelease(releaseVersion(t, "1.2.4", ""), "amd64")
	require(t, err)
	defer b.Close()
	for _, step := range []string{"switch", "resumed commit"} {
		t.Run(step, func(t *testing.T) {
			h := fresh(t)
			installHost(t, h, dir)
			u, err := openUpdateHost(t.Context(), fakeClock(), h)
			require(t, err)
			defer u.Close()
			var log bytes.Buffer
			u.cmd.out = &log
			require(t, u.cmd.placeRelease(b))
			before := h.files[historyPath].data
			h.refuses = func(action string) bool { return action == "write "+historyPath }
			if step == "switch" {
				require(t, u.Switch(b.Version, b.Digest()))
			} else {
				// The previous updater switched without recording a history.
				require(t, h.link(current, "releases/"+b.Version))
			}
			require(t, u.CommitVersion(b.Version, b.Digest()))
			wantAll(t, log.String(), historyPath, "older releases")
			if recordedState(t, h).Version != b.Version || !bytes.Equal(h.files[historyPath].data, before) {
				t.Fatal("lost the update or changed history after a failed write")
			}
		})
	}
}

func TestHistoryOnlyRecordsPublishedFiles(t *testing.T) {
	h := fresh(t)
	dir, _ := testRelease(t, "amd64")
	installHost(t, h, dir)
	u, err := openUpdateHost(t.Context(), fakeClock(), h)
	require(t, err)
	defer u.Close()
	candidate := releaseVersion(t, "1.2.4", "")
	b, err := VerifyRelease(candidate, "amd64")
	require(t, err)
	defer b.Close()
	require(t, u.cmd.placeRelease(b))
	archive, _ := testArchive(t, candidate, "amd64")
	raw, err := ReadReleaseMetadata(archive + ".sig.json")
	require(t, err)
	proof, err := updates.ParseSignature(raw)
	require(t, err)
	h.refuses = func(action string) bool { return action == "write "+releaseSignaturePath(b.Version) }
	if err := u.WriteReleaseSignature(b.Version, proof); !errors.Is(err, errInterrupt) {
		t.Fatal("lost the signature write failure", err)
	}
	pins, err := u.cmd.releaseHistory()
	require(t, err)
	if pins[b.Version].Manifest != b.Digest() || pins[b.Version].Signature != "" {
		t.Fatal("lost proof of the placed tree or claimed an unpublished signature")
	}
	h.refuses = func(action string) bool { return action == "link "+current }
	require(t, u.WriteReleaseSignature(b.Version, proof))
	if err := u.Switch(b.Version, b.Digest()); !errors.Is(err, errInterrupt) {
		t.Fatal("lost the switch failure", err)
	}
	pins, err = u.cmd.releaseHistory()
	require(t, err)
	if pins[b.Version].Signature != digest(raw) || pins[b.Version].Manifest != b.Digest() {
		t.Fatal("lost the signed, placed release after a failed switch")
	}
	// A resumed update from an older updater may have no manifest pin.
	pins[b.Version] = releasePin{Signature: digest(raw)}
	require(t, h.write(historyPath, jsonFile(pins), 0600, rootOwner))
	if err := u.Prune(b.Version); err == nil || h.files[releases+"/"+b.Version+"/vernimpd"].data == nil {
		t.Fatal("pruned a release without a recorded manifest")
	}
	h.refuses = func(action string) bool { return action == "write "+statePath }
	if err := u.CommitVersion(b.Version, b.Digest()); !errors.Is(err, errInterrupt) {
		t.Fatal("lost the inventory write failure", err)
	}
	pins, err = u.cmd.releaseHistory()
	require(t, err)
	if pins[b.Version].Manifest != "" {
		t.Fatal("a failed commit marked an unswitched release active")
	}
	h.refuses = nil
	require(t, u.Switch(b.Version, b.Digest()))
	require(t, u.CommitVersion(b.Version, b.Digest()))
	require(t, u.Prune(testVersion))
	if _, ok := h.files[releases+"/"+testVersion]; ok || h.files[releaseSignaturePath(testVersion)].data != nil {
		t.Fatal("retention did not remove the recorded release and signature")
	}
}

func TestPurgeBusySignatureAndRetry(t *testing.T) {
	h := updatedHost(t)
	sig := releaseSignaturePath(testVersion)
	h.refuses = func(action string) bool { return action == "remove "+sig }
	h.atWrite = func(action string) bool { return action == "rename data" }
	if _, err := runHost(h, fakeID+"\n", "uninstall", "--purge"); !errors.Is(err, errInterrupt) {
		t.Fatal("expected interruption after handling the releases", err)
	}
	h.dies, h.fail = false, 0
	out, err := runHost(h, fakeID+"\n", "uninstall", "--purge")
	if !errors.Is(err, errReleaseInterrupted) {
		t.Fatal("a signature that stayed was not reported", err)
	}
	wantAll(t, out, sig)
	if h.files[sig].data == nil || h.files[releases+"/1.2.4/vernimpd"].data != nil || h.files[keyPath].data != nil {
		t.Fatal("a busy signature blocked removal of another release or the key")
	}
	// The records stay, so the same command finishes once the file is free.
	h.refuses = nil
	out, err = runHost(h, fakeID+"\n", "uninstall", "--purge")
	require(t, err)
	wantAll(t, out, "Purged managed data")
	for name := range h.files {
		if name == optDir || strings.HasPrefix(name, optDir+"/") || name == historyPath || name == statePath {
			t.Errorf("left %q", name)
		}
	}
}

func TestPurgeCanResumeWithChangedCurrentRelease(t *testing.T) {
	h := updatedHost(t)
	dir := path.Join(releases, recordedState(t, h).Version)
	require(t, h.write(dir+"/web/static/index.html", []byte("local edit"), 0644, rootOwner))
	h.atWrite = func(action string) bool { return action == "rename data" }
	if _, err := runHost(h, fakeID+"\n", "uninstall", "--purge"); !errors.Is(err, errInterrupt) {
		t.Fatal(err)
	}
	if own, there, err := (&command{host: h}).ownRemovalTool(); err != nil || !there || !own {
		t.Fatal("a changed web page stranded the purge without its recovery program", err)
	}
	h.dies, h.fail = false, 0
	require(t, h.write(dir+"/vernimp-installer", []byte("replaced installer"), 0755, rootOwner))
	out, err := runHost(h, fakeID+"\n", "uninstall", "--purge")
	require(t, err)
	wantAll(t, out, dir, "Purged managed data")
	if strings.Contains(out, "original verified archive") {
		t.Fatal("retry failed to recognize the saved installer")
	}
	if string(h.files[dir+"/web/static/index.html"].data) != "local edit" {
		t.Fatal("lost the changed release")
	}
}

func TestRemovalToolWriteFailureKeepsTheInstalledServer(t *testing.T) {
	for _, file := range []string{removalRecord, removalTool} {
		for _, action := range [][]string{{"uninstall"}, {"uninstall", "--purge"}} {
			t.Run(strings.Join(action, " ")+"/"+path.Base(file), func(t *testing.T) {
				h, _ := replacement(t)
				old := []byte("older installer")
				require(t, h.write(removalRecord, []byte(digest(old)+"\n"), 0600, rootOwner))
				require(t, h.write(removalTool, old, 0755, rootOwner))
				h.refuses = func(w string) bool { return w == "write "+file }
				_, err := runHost(h, fakeID+"\n", action...)
				if !errors.Is(err, errInterrupt) || !strings.Contains(err.Error(), removalTool) {
					t.Errorf("no recovery path on write failure: %v", err)
				}
				if h.states[units[0]].active != "active" || recordedState(t, h).Phase != installed || h.files[current].target == "" {
					t.Fatal("stopped the server before securing the removal tool")
				}
				h.refuses = nil
				_, err = runHost(h, fakeID+"\n", action...)
				require(t, err)
			})
		}
	}
}

func TestRemovalNeverRecommendsAnUnsafeFallback(t *testing.T) {
	h, _ := replacement(t)
	old := []byte("older installer")
	require(t, h.write(removalRecord, []byte(digest(old)+"\n"), 0600, rootOwner))
	require(t, h.write(removalTool, old, 0755, serviceOwner))
	require(t, h.write(path.Join(releases, testVersion, "vernimp-installer"), []byte("damaged"), 0755, rootOwner))
	out, err := runHost(h, "", "uninstall")
	require(t, err)
	if strings.Contains(out, "sudo "+removalTool) || strings.Contains(out, "uses it if") || !strings.Contains(out, "original verified archive") {
		t.Fatal("unsafe fallback recommended to root", out)
	}
}

// An ordinary uninstall leaves its removal tool. When a newer version was then
// installed but never finished, its own uninstall replaces that tool: an older
// installer may not understand the newer record.
func TestUninstallReplacesAnOlderRemovalTool(t *testing.T) {
	h := fresh(t)
	dir, _ := testRelease(t, "amd64")
	installHost(t, h, dir)
	current := h.files[path.Join(releases, testVersion, "vernimp-installer")].data
	older := []byte("installer of an earlier version")
	require(t, h.write(removalRecord, []byte(digest(older)+"\n"), 0o600, rootOwner))
	require(t, h.write(removalTool, older, 0o755, rootOwner))
	_, err := runHost(h, "", "uninstall")
	require(t, err)
	own, _, err := (&command{host: h}).ownRemovalTool()
	require(t, err)
	if !own || !bytes.Equal(h.files[removalTool].data, current) {
		t.Fatal("the older removal tool stayed")
	}
}

// The fake host copies only ordinary files to its verifier. Exercise the
// actual Linux path checks with the test account as the trusted owner.
func testLinuxRecordedRelease(t *testing.T) {
	dir, m := testRelease(t, runtime.GOARCH)
	own := owner{os.Geteuid(), os.Getegid()}
	h := newHost().withTrust(filepath.Dir(dir), own.uid)
	for _, name := range []string{"", "deploy", "web", "web/static", "web/brand"} {
		require(t, os.Chmod(filepath.Join(dir, name), 0755))
	}
	for name := range m.Files {
		require(t, os.Chmod(filepath.Join(dir, name), executable(name)))
	}
	require(t, os.Chmod(filepath.Join(dir, manifestName), 0644))
	check := func() error {
		_, err := checkedRelease(h, dir, testVersion, digest(jsonFile(m)), own)
		return err
	}
	require(t, check())
	if _, err := checkedRelease(h, dir, testVersion, digest(jsonFile(m)), owner{own.uid + 1, own.gid}); err == nil {
		t.Fatal("accepted a different owner")
	}
	file := filepath.Join(dir, "web/static/index.html")
	outside := filepath.Join(t.TempDir(), "outside")
	require(t, os.Rename(file, outside))
	require(t, os.Symlink(outside, file))
	if check() == nil {
		t.Fatal("followed a nested symlink")
	}
	require(t, os.Remove(file))
	require(t, os.Link(outside, file))
	if check() == nil {
		t.Fatal("accepted a hard link")
	}
	require(t, os.Remove(file))
	require(t, os.Rename(outside, file))
	require(t, check())
	parent := filepath.Dir(file)
	require(t, os.Rename(parent, outside))
	require(t, os.Symlink(outside, parent))
	if check() == nil {
		t.Fatal("followed a directory symlink")
	}
	if data, err := os.ReadFile(filepath.Join(outside, "index.html")); err != nil || digest(data) != m.Files["web/static/index.html"] {
		t.Fatal("target changed", err)
	}
}

// F209 a: the current installer cannot be verified, and an older removal tool is
// saved. The removal keeps that one and says so.
func TestUninstallSaysWhenItKeepsAnOlderRemovalTool(t *testing.T) {
	dir, _ := testRelease(t, "amd64")
	for _, why := range []string{"missing", "replaced"} {
		t.Run(why, func(t *testing.T) {
			h := fresh(t)
			installHost(t, h, dir)
			older := []byte("installer of an earlier version")
			require(t, h.write(removalRecord, []byte(digest(older)+"\n"), 0o600, rootOwner))
			require(t, h.write(removalTool, older, 0o755, rootOwner))
			current := path.Join(releases, testVersion, "vernimp-installer")
			if why == "missing" {
				delete(h.files, current)
			} else {
				require(t, h.write(current, []byte("replaced installer"), 0o755, rootOwner))
			}
			out, err := runHost(h, "", "uninstall")
			require(t, err)
			wantAll(t, out, "keeps the removal tool of an earlier installation", "verified archive")
			if !bytes.Equal(h.files[removalTool].data, older) {
				t.Fatal("lost the saved tool")
			}
		})
	}
}

// F209 b: a repeated removal leaves an identical saved tool as it is.
func TestUninstallKeepsAnIdenticalRemovalTool(t *testing.T) {
	h := fresh(t)
	dir, _ := testRelease(t, "amd64")
	installHost(t, h, dir)
	current := h.files[path.Join(releases, testVersion, "vernimp-installer")].data
	require(t, h.write(removalRecord, []byte(digest(current)+"\n"), 0o600, rootOwner))
	require(t, h.write(removalTool, current, 0o755, rootOwner))
	h.writes = nil
	_, err := runHost(h, "", "uninstall")
	require(t, err)
	for _, w := range h.writes {
		if strings.HasSuffix(w, " "+removalTool) || strings.HasSuffix(w, " "+removalRecord) {
			t.Fatalf("the identical removal tool was changed: %q", h.writes)
		}
	}
	if !bytes.Equal(h.files[removalTool].data, current) {
		t.Fatal("the removal tool is gone")
	}
}

// A saved tool with the same content but another owner or mode is not the tool
// the removal relies on: it is written anew, root-owned and executable.
func TestUninstallRewritesAnIdenticalRemovalToolWithAnotherOwnerOrMode(t *testing.T) {
	for _, c := range []struct {
		name  string
		mode  fs.FileMode
		owner owner
	}{{"mode", 0o644, rootOwner}, {"owner", 0o755, serviceOwner}} {
		t.Run(c.name, func(t *testing.T) {
			h := fresh(t)
			dir, _ := testRelease(t, "amd64")
			installHost(t, h, dir)
			current := h.files[path.Join(releases, testVersion, "vernimp-installer")].data
			require(t, h.write(removalRecord, []byte(digest(current)+"\n"), 0o600, rootOwner))
			require(t, h.write(removalTool, current, c.mode, c.owner))
			h.writes = nil
			_, err := runHost(h, "", "uninstall")
			require(t, err)
			if !slices.Contains(h.writes, "write "+removalTool) {
				t.Fatalf("the removal tool was not written anew: %q", h.writes)
			}
			if f := h.files[removalTool]; !bytes.Equal(f.data, current) || f.owner != rootOwner || f.mode.Perm() != 0o755 {
				t.Fatalf("removal tool = owner %v mode %v", f.owner, f.mode)
			}
		})
	}
}
