package installer

import (
	"context"
	"errors"
	"io/fs"
	"path"
	"slices"
	"strings"
	"testing"
)

func updateHostOn(t *testing.T) (*fakeHost, *UpdateHost) {
	t.Helper()
	d, _ := testRelease(t, "amd64")
	h := fresh(t)
	installHost(t, h, d)
	c := &command{host: h}
	s, err := c.state()
	require(t, err)
	return h, &UpdateHost{cmd: c, state: s}
}

const goodShow = "LoadState=loaded\nActiveState=inactive\nResult=success\nFragmentPath=/etc/systemd/system/vernimp-update-backup.service\nConditionResult=yes\nInvocationID=0123456789abcdef0123456789abcdef\nExecMainStatus=0\n"

func TestUnitStatusIsParsedFromEveryRequiredProperty(t *testing.T) {
	t.Parallel()
	got, err := parseUnitStatus(goodShow)
	if err != nil || got != (UnitStatus{Load: "loaded", Active: "inactive", Result: "success", Fragment: "/etc/systemd/system/vernimp-update-backup.service", Condition: "yes", Invocation: "0123456789abcdef0123456789abcdef"}) {
		t.Fatalf("%+v %v", got, err)
	}
	failed, err := parseUnitStatus(strings.Replace(strings.Replace(goodShow, "ActiveState=inactive", "ActiveState=failed", 1), "ExecMainStatus=0", "ExecMainStatus=3", 1))
	if err != nil || failed.Active != "failed" || failed.ExecStatus != 3 {
		t.Fatalf("%+v %v", failed, err)
	}
	skipped, err := parseUnitStatus(strings.Replace(goodShow, "ConditionResult=yes", "ConditionResult=no", 1))
	if err != nil || skipped.Condition != "no" {
		t.Fatalf("a condition-skipped unit must say so: %+v %v", skipped, err)
	}
	for name, bad := range map[string]string{
		"empty":                  "",
		"a missing property":     strings.Replace(goodShow, "ConditionResult=yes\n", "", 1),
		"no invocation property": strings.Replace(goodShow, "InvocationID=0123456789abcdef0123456789abcdef\n", "", 1),
		"a text exit status":     strings.Replace(goodShow, "ExecMainStatus=0", "ExecMainStatus=x", 1),
		"a negative status":      strings.Replace(goodShow, "ExecMainStatus=0", "ExecMainStatus=-1", 1),
		"an oversized status":    strings.Replace(goodShow, "ExecMainStatus=0", "ExecMainStatus=4096", 1),
	} {
		if _, err := parseUnitStatus(bad); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
	// A repeated property does not override the first one.
	twice, err := parseUnitStatus(goodShow + "Result=exit-code\n")
	if err != nil || twice.Result != "success" {
		t.Fatalf("%+v %v", twice, err)
	}
}

func TestUpdateHostReportsOnlyManagedUnits(t *testing.T) {
	t.Parallel()
	h, u := updateHostOn(t)
	ctx := context.Background()
	for _, name := range units {
		if _, err := u.UnitStatus(ctx, name); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	for _, name := range []string{"sshd.service", "../vernimpd.service", "", "vernimpd.service --now"} {
		if _, err := u.UnitStatus(ctx, name); err == nil {
			t.Errorf("reported %q", name)
		}
	}
	st, err := u.UnitStatus(ctx, UpdateBackup)
	if err != nil || st.Fragment != unitDir+UpdateBackup || st.Load != "loaded" || st.Condition != "yes" {
		t.Fatalf("%+v %v", st, err)
	}
	h.statusError = errors.New("manager unreachable")
	if _, err := u.UnitStatus(ctx, UpdateBackup); err == nil {
		t.Fatal("an unreadable status was taken for a status")
	}
}

func TestOnlyTheUpdateHelpersStartWithoutWaiting(t *testing.T) {
	t.Parallel()
	h, u := updateHostOn(t)
	ctx := context.Background()
	before := len(h.writes)
	for _, name := range []string{UpdateBackup, UpdateRestore} {
		if err := u.StartUnit(ctx, name); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
	}
	if got := h.writes[before:]; len(got) != 2 || got[0] != "start --no-block "+UpdateBackup || got[1] != "start --no-block "+UpdateRestore {
		t.Fatalf("the starts were %v", got)
	}
	// The status then shows a new invocation each time.
	a, _ := u.UnitStatus(ctx, UpdateBackup)
	if a.Invocation != "run-1" {
		t.Fatalf("invocation %q", a.Invocation)
	}
	before = len(h.writes)
	for _, name := range []string{"vernimpd.service", units[1], UpdaterService, "sshd.service", ""} {
		if err := u.StartUnit(ctx, name); err == nil {
			t.Errorf("started %q", name)
		}
	}
	if len(h.writes) != before {
		t.Fatalf("a refused start still touched the host: %v", h.writes[before:])
	}
}

// A blocking start would be cut at the host command limit; the helpers are
// never started that way any more. Stopping them, and starting the daemon, stay
// as they were.
func TestControlNoLongerStartsAnUpdateHelperAndKeepsTheRest(t *testing.T) {
	t.Parallel()
	h, u := updateHostOn(t)
	ctx := context.Background()
	for _, name := range []string{UpdateBackup, UpdateRestore} {
		before := len(h.writes)
		if err := u.Control(ctx, "start", name); err == nil || len(h.writes) != before {
			t.Fatalf("%s: %v", name, err)
		}
		if err := u.Control(ctx, "stop", name); err != nil {
			t.Fatalf("stop %s: %v", name, err)
		}
	}
	require(t, u.Control(ctx, "start", "vernimpd.service"))
	if h.states["vernimpd.service"].active != "active" {
		t.Fatal("the daemon was not started")
	}
}

func TestReloadUnitsAsksSystemdToReadTheUnitsAgain(t *testing.T) {
	t.Parallel()
	h, u := updateHostOn(t)
	before := len(h.writes)
	require(t, u.ReloadUnits(context.Background()))
	if got := h.writes[before:]; len(got) != 1 || got[0] != "daemon-reload " {
		t.Fatalf("%v", got)
	}
	h.fail, h.after = len(h.writes)+1, false
	if err := u.ReloadUnits(context.Background()); !errors.Is(err, errInterrupt) {
		t.Fatalf("a failed reload was not reported: %v", err)
	}
}

func TestRenderUnitIsTheOneRenderingForInstallerAndUpdater(t *testing.T) {
	t.Parallel()
	data := []byte("[Service]\nWorkingDirectory=/var/lib/vernimp\nStateDirectory=vernimp\nStateDirectoryMode=0750\nExecStart=/opt/vernimp/current/vernimpd-backup -out /var/lib/vernimp/backups x\n")
	got, err := RenderUnit("vernimpd-backup.service", data, "/srv/vernimp")
	if err != nil || !strings.Contains(string(got), "WorkingDirectory=/srv/vernimp\n") || !strings.Contains(string(got), "ReadWritePaths=/srv/vernimp\n") || !strings.Contains(string(got), "-out /srv/vernimp/backups ") {
		t.Fatalf("%s %v", got, err)
	}
	same, err := RenderUnit("vernimpd-backup.service", data, defaultData)
	if err != nil || string(same) != string(data) {
		t.Fatalf("the default data directory changes nothing: %s %v", same, err)
	}
}

func TestUninstallRemovesTheUpdateStagingTreeAndAJournalAtRest(t *testing.T) {
	t.Parallel()
	d, _ := testRelease(t, "amd64")
	h := fresh(t)
	installHost(t, h, d)
	require(t, h.write(UpdaterJournal, []byte(`{"phase":"","installed":"1.2.3"}`), 0o600, rootOwner))
	require(t, h.mkdir(UpdateStaging, 0o700, rootOwner))
	for _, dir := range []string{"attempt-1", "attempt-1/tree", "attempt-2"} {
		require(t, h.mkdir(path.Join(UpdateStaging, dir), 0o700, rootOwner))
	}
	for _, f := range []string{"attempt-1/release.tar.gz", "attempt-1/tree/vernimpd", "attempt-2/release.tar.gz"} {
		require(t, h.write(path.Join(UpdateStaging, f), []byte("x"), 0o600, rootOwner))
	}
	_, err := runHost(h, "", "uninstall")
	require(t, err)
	for p := range h.files {
		if strings.HasPrefix(p, UpdateStaging) {
			t.Errorf("staging leftover %s", p)
		}
	}
	if _, err := h.inspect(UpdaterJournal); !errors.Is(err, fs.ErrNotExist) {
		t.Fatal("the journal at rest survived", err)
	}
	// A later install is not blocked by either.
	d2, _ := testRelease(t, "amd64")
	installHost(t, h, d2)
}

// Observed on the lab container (2026-12-10): a host that never prepared an
// update has no staging tree; uninstall retired the empty /opt/vernimp and
// then failed removing the absent staging tree, leaving the phase "removing".
func TestUninstallWithoutAStagingTreeFinishesAndAllowsANewerRelease(t *testing.T) {
	t.Parallel()
	d, _ := testRelease(t, "amd64")
	h := fresh(t)
	installHost(t, h, d)
	if _, ok := h.files[UpdateStaging]; ok {
		delete(h.files, UpdateStaging)
	}
	_, err := runHost(h, "", "uninstall")
	require(t, err)
	if recordedState(t, h).Phase != removed {
		t.Fatal("uninstall did not record removed:", recordedState(t, h).Phase)
	}
	if names, _ := h.entries(optDir); !slices.Equal(slices.Sorted(slices.Values(names)), []string{path.Base(removalRecord), path.Base(removalTool)}) {
		t.Fatal("more than the tool that removes the kept data stayed in /opt/vernimp", names)
	}
	d2, _ := testRelease(t, "amd64")
	installHost(t, h, d2)
}

func TestUninstallRefusesWhileAnUpdateIsInFlightAndKeepsItsFiles(t *testing.T) {
	t.Parallel()
	d, _ := testRelease(t, "amd64")
	h := fresh(t)
	installHost(t, h, d)
	require(t, h.write(UpdaterJournal, []byte(`{"phase":"stop"}`), 0o600, rootOwner))
	require(t, h.mkdir(UpdateStaging, 0o700, rootOwner))
	require(t, h.mkdir(path.Join(UpdateStaging, "attempt-1"), 0o700, rootOwner))
	require(t, h.write(path.Join(UpdateStaging, "attempt-1/release.tar.gz"), []byte("x"), 0o600, rootOwner))
	if _, err := runHost(h, "", "uninstall"); err == nil {
		t.Fatal("uninstalled under an unfinished update")
	}
	if _, ok := h.files[path.Join(UpdateStaging, "attempt-1/release.tar.gz")]; !ok {
		t.Fatal("staging was removed under an unfinished update")
	}
}
