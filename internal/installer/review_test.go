package installer

import (
	"path"
	"slices"
	"strings"
	"testing"
)

func TestRecordedReleaseAnswersAndUninstallBlockInstall(t *testing.T) {
	t.Parallel()
	d, m := testRelease(t, "amd64")
	h := fresh(t)
	installHost(t, h, d)
	writes := len(h.writes)
	other, newer := testRelease(t, "amd64")
	newer.Commit = strings.Repeat("b", 40)
	writeTestFile(t, other, manifestName, jsonFile(newer))
	older, old := testRelease(t, "amd64")
	old.Version = "1.2.2"
	old.Files["VERSION"] = digest([]byte(old.Version + "\n"))
	writeTestFile(t, older, "VERSION", []byte(old.Version+"\n"))
	writeTestFile(t, older, manifestName, jsonFile(old))
	for _, bad := range []string{other, older} {
		if _, err := runHost(h, "", "install", "--release", bad); err == nil || !strings.Contains(err.Error(), "different release") || len(h.writes) != writes {
			t.Fatal("different or older release was not refused", err)
		}
		if _, err := runHost(h, "", "preflight", "--release", bad); err == nil || len(h.writes) != writes {
			t.Fatal("preflight accepted different media", err)
		}
	}
	giveAnswers(h, `{"data_dir":"/srv/different"}`)
	if _, err := runHost(h, "", "install", "--release", d, "--answers", answersPath); err == nil || !strings.Contains(err.Error(), "answers differ") || len(h.writes) != writes {
		t.Fatal("different answers accepted", err)
	}
	state := h.files[statePath]
	var s installState
	require(t, decode(state.data, &s))
	if s.Version != m.Version {
		t.Fatal("wrong recorded version")
	}
	for _, phase := range []string{removing, purging} {
		s.Phase = phase
		state.data = jsonFile(s)
		h.files[statePath] = state
		if _, err := runHost(h, "", "install", "--release", d); err == nil || !strings.Contains(err.Error(), "uninstall is unfinished") || len(h.writes) != writes {
			t.Fatal("unfinished uninstall was not refused", err)
		}
	}
}

func TestForeignUnitAndLockedLayoutAreRefused(t *testing.T) {
	t.Parallel()
	d, _ := testRelease(t, "amd64")
	h := fresh(t)
	h.atLock = func() { h.files[optDir] = fakeEntry{} }
	if _, err := runHost(h, "\n\n\n", "install", "--release", d); err == nil || !strings.Contains(err.Error(), "not confirmed absent") || len(h.writes) != 0 {
		t.Fatal("changed layout claimed under lock", err)
	}
	h = fresh(t)
	installHost(t, h, d)
	delete(h.files, unitDir+units[0])
	h.states[units[0]] = unitState{load: "loaded", active: "inactive", fragment: "/usr/lib/systemd/system/vernimpd.service"}
	before := len(h.writes)
	for _, cmd := range []string{"repair", "uninstall"} {
		if _, err := runHost(h, "", cmd); err == nil || !strings.Contains(err.Error(), "outside the installer-managed") || len(h.writes) != before {
			t.Fatalf("%s accepted foreign systemd fragment: %v", cmd, err)
		}
	}
}

func TestUninstallLeavesUnmanagedReleaseContent(t *testing.T) {
	t.Parallel()
	d, _ := testRelease(t, "amd64")
	h := fresh(t)
	installHost(t, h, d)
	dir := path.Join(releases, testVersion)
	other := []string{optDir + "/notes.txt", releases + "/my-other-release", dir + "/web/static/notes"}
	for _, p := range other {
		h.files[p] = fakeEntry{data: []byte("keep")}
	}
	out, err := runHost(h, "", "uninstall")
	require(t, err)
	for _, p := range other {
		if string(h.files[p].data) != "keep" || !strings.Contains(out, p) {
			t.Errorf("foreign file not preserved or reported: %s", p)
		}
	}
	for _, p := range []string{current, dir + "/vernimpd", dir + "/" + manifestName} {
		if _, ok := h.files[p]; ok {
			t.Errorf("managed file left: %s", p)
		}
	}
}

func TestUninstallRecoversLegacyInventoryBeforeDeleting(t *testing.T) {
	t.Parallel()
	d, _ := testRelease(t, "amd64")
	h := fresh(t)
	installHost(t, h, d)
	f := h.files[statePath]
	var state installState
	require(t, decode(f.data, &state))
	state.Files = nil
	f.data = jsonFile(state)
	h.files[statePath] = f
	_, err := runHost(h, "", "uninstall")
	require(t, err)
	if _, ok := h.files[releases]; ok {
		t.Fatal("legacy release could not be removed from its pinned manifest")
	}
}

func TestStatusReportsPartialStateWhileRepairRefuses(t *testing.T) {
	t.Parallel()
	d, _ := testRelease(t, "amd64")
	h := fresh(t)
	installHost(t, h, d)
	h.untrusted = true
	delete(h.files, current)
	before := len(h.writes)
	out, err := runHost(h, "", "status")
	if err == nil || !strings.Contains(out, "Installation state unavailable") || !strings.Contains(out, "Current link: absent") || !strings.Contains(out, units[2]+": load=") || strings.Contains(out, "Instance ID:") {
		t.Fatal("status did not separate trustworthy results from unavailable state", err, out)
	}
	if _, err := runHost(h, "", "repair"); err == nil || len(h.writes) != before {
		t.Fatal("repair touched state behind an untrusted parent", err)
	}
}

func TestRetainedAdministratorAndCommandFlagDiagnostic(t *testing.T) {
	t.Parallel()
	d, _ := testRelease(t, "amd64")
	h := fresh(t)
	installHost(t, h, d)
	_, err := runHost(h, "", "uninstall")
	require(t, err)
	h.hasAdmin = true
	out, err := runHost(h, "", "install", "--release", d)
	require(t, err)
	if strings.Contains(out, "Use the first-administrator token") || !strings.Contains(out, "already has an administrator") || !strings.Contains(out, "No setup token was issued") || h.initCount != 1 {
		t.Fatal("reinstall misreported retained administrator", out)
	}
	if _, err := runHost(h, "", "repair", "--release=."); err == nil || !strings.Contains(err.Error(), "repair does not accept --release") {
		t.Fatal("missing command and flag diagnostic", err)
	}
}

func TestForcedUnsupportedMarkerAndCustomAccountHome(t *testing.T) {
	t.Parallel()
	d, _ := testRelease(t, "amd64")
	for _, force := range []bool{false, true} {
		h := fresh(t)
		giveAnswers(h, `{"data_dir":"/srv/app-data"}`)
		args := []string{"install", "--release", d, "--answers", answersPath}
		if force {
			h.facts.distro = "unsupported"
			args = append(args, "--force-unsupported")
		}
		_, err := runHost(h, "", args...)
		require(t, err)
		if !slices.Contains(h.writes, "useradd /srv/app-data") {
			t.Fatal("account did not receive selected data directory")
		}
		st, exists := h.files[forcedPath]
		if exists != force || exists && (st.owner != (owner{0, serviceOwner.gid}) || st.mode != 0o640 || !strings.Contains(string(st.data), "--force-unsupported")) {
			t.Fatal("incorrect override marker")
		}
	}
}
