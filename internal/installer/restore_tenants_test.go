package installer

import (
	"errors"
	"fmt"
	"io/fs"
	"path"
	"strings"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/backup"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

const (
	lostSet     = "/root/lost-set"
	tenantFiles = defaultData + "/tenants/tenant-a/1"
)

// startRecords are the files a rebuilt installation needs outside its data.
func startRecords() map[string]string {
	return map[string]string{
		tenantRoot + "/authority/in-use.json":   "in use",
		tenantRoot + "/history/progress-a.json": "progress",
		tenantRoot + "/first/first.json":        "first",
		tenantRoot + "/records/restored.json":   "restored",
		tenantRoot + "/state/restart/ready":     "ready",
		tenantConversionDir + "/backup/kept":    "conversion",
	}
}

func (b *fakeBackup) unpackTenants(h *fakeHost, run restoreRun) {
	if b.tenants == nil {
		return
	}
	put := func(root, name, data string) {
		for dir := path.Dir(name); dir != "/"; dir = path.Dir(dir) {
			h.files[path.Join(root, dir)] = fakeEntry{fileState: fileState{mode: fs.ModeDir | 0o700, owner: rootOwner}}
		}
		h.files[path.Join(root, name)] = fakeEntry{fileState: fileState{mode: 0o600, owner: rootOwner, links: 1}, data: []byte(data)}
	}
	put(run.dir, strings.TrimPrefix(tenantFiles, defaultData)+"/tenant.db", "tenant a")
	for name, data := range startRecords() {
		put(run.records, name, data)
	}
	for _, name := range tenantLocalDirs() { // also those without a file
		put(run.records, tenantRoot+"/"+name+"/x", "")
		delete(h.files, path.Join(run.records, tenantRoot, name, "x"))
	}
}

// replacementOfTenants is a freshly installed server beside the backup folder
// of a lost one with separate tenants.
func replacementOfTenants(t *testing.T) (*fakeHost, *fakeBackup) {
	t.Helper()
	h, b := replacement(t)
	b.Set = true
	b.tenants = []backup.RestoredTenant{{Tenant: store.Tenant{ID: "tenant-a", Name: "Tenant A", State: "active"}}}
	h.backups = map[string]*fakeBackup{lostSet: b}
	h.files["/srv"] = fakeEntry{fileState: fileState{mode: fs.ModeDir | 0o755}}
	return h, b
}

const tenantsYes = lostKey + "\n\n" // the key, yes

func tenantsComplete(t *testing.T, h *fakeHost, b *fakeBackup) {
	t.Helper()
	for _, name := range []string{"vernimpd-backup.timer", UpdaterPath} { // its own backups, and updates by hand
		if u := h.states[name]; u.active == "active" || u.enabled == "enabled" {
			t.Errorf("%s is on: %+v", name, u)
		}
	}
	shared := owner{0, serviceOwner.gid}
	want := map[string]struct {
		mode  fs.FileMode
		owner owner
	}{
		tenantRoot: {0o750, shared}, tenantBackupRoot: {0o750, shared}, tenantConversionDir: {0o700, serviceOwner},
		tenantLocalMarker: {0o644, rootOwner}, tenantDropDir: {0o755, rootOwner}, tenantDrop: {0o644, rootOwner},
		tenantFiles: {0o700, serviceOwner}, tenantFiles + "/tenant.db": {0o600, serviceOwner},
	}
	for name, data := range startRecords() {
		want[name] = want[tenantFiles+"/tenant.db"]
		if string(h.files[name].data) != data {
			t.Errorf("%s holds %q", name, h.files[name].data)
		}
	}
	for _, name := range tenantLocalDirs() {
		want[tenantRoot+"/"+name] = want[tenantFiles]
	}
	for name, w := range want {
		if e, ok := h.files[name]; !ok || e.mode.Perm() != w.mode || e.owner != w.owner {
			t.Errorf("%s: there %t, mode %v, owner %v", name, ok, e.mode.Perm(), e.owner)
		}
	}
	if string(h.files[tenantDrop].data) != tenantDropText(true) || string(h.files[tenantLocalMarker].data) != tenantLocalContent {
		t.Error("the unit or its marker is not the installer's")
	}
	// What is common to every restore, with the timers as they are elsewhere.
	timer := h.states[units[2]]
	h.states[units[2]] = unitState{active: "active", enabled: "enabled"}
	restoredCompletely(t, h, b)
	h.states[units[2]] = timer
}

func TestALostServerWithSeparateTenantsIsBackWithOneCommand(t *testing.T) {
	t.Parallel()
	h, b := replacementOfTenants(t)
	b.tenants = append(b.tenants, backup.RestoredTenant{Tenant: store.Tenant{ID: "tenant-b", Name: "Tenant B", State: "suspended"}},
		backup.RestoredTenant{Tenant: store.Tenant{ID: "tenant-c", Name: "Tenant C", State: "active"}, Problem: "its archive is missing"})
	old := h.files[keyPath].data
	out, err := runHost(h, tenantsYes, "restore", "--archive", lostSet)
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	tenantsComplete(t, h, b)
	formerKept(t, h, old)
	wantAll(t, out, "Tenant A: complete", "Tenant B: complete, suspended", "Tenant C: NOT RESTORED: its archive is missing", "cannot be added later",
		"may come back", "takes some minutes", "An administrator of\neach tenant", "must not run again")
	if question := strings.Index(out, "Restore this backup now?"); question < strings.Index(out, "Tenant C: NOT") || strings.Contains(out, ledgerName) {
		t.Error("the tenants were not shown before the question, or a list of deleted keys was asked for:\n" + out)
	}
	if !strings.Contains(out, "intact copy of the archive") {
		t.Error("no advice about the missing archive:\n" + out)
	}
	// Nothing can be fetched for a tenant that an earlier restore left out.
	h, b = replacementOfTenants(t)
	b.tenants = append(b.tenants, backup.RestoredTenant{Tenant: store.Tenant{ID: "tenant-c", Name: "Tenant C", State: "active"}, Problem: backup.LeftOut})
	out, err = runHost(h, tenantsYes, "restore", "--archive", lostSet)
	require(t, err)
	wantAll(t, out, "Tenant C: NOT RESTORED: it was left out by an earlier restore", "cannot be added later")
	if strings.Contains(out, "intact copy") {
		t.Error("advice that cannot help:\n" + out)
	}
	h.backups["/root/other"] = b
	if _, err := runHost(h, tenantsYes, "restore", "--archive", lostSet); err == nil || !strings.Contains(err.Error(), "Install VERNIMP on a new server") {
		t.Error("a server with separate tenants was offered as a target:", err)
	}
}

func TestARestoreOfTenantsIsRefusedBeforeAnythingChanges(t *testing.T) {
	t.Parallel()
	folder := fakeEntry{fileState: fileState{mode: fs.ModeDir | 0o755}}
	for name, tc := range map[string]struct {
		with func(*testing.T, *fakeHost, *fakeBackup)
		in   string
		want string
	}{
		"older release": {with: func(_ *testing.T, _ *fakeHost, b *fakeBackup) { b.ServerVersion = "0.1.1" }, want: "Install 0.1.1 on a new server"},
		"newer release": {with: func(_ *testing.T, _ *fakeHost, b *fakeBackup) { b.ServerVersion = "99.1.2" }, want: "Install 99.1.2 on a new server"},
		"other folder": {with: func(t *testing.T, h *fakeHost, _ *fakeBackup) {
			s := recordedState(t, h)
			s.Answers.DataDir = "/opt/data/vernimp"
			require(t, (&command{host: h}).save(&s))
		}, want: "need the standard data folder"},
		"same instance": {with: func(_ *testing.T, _ *fakeHost, b *fakeBackup) { b.InstanceID = fakeID }, want: "from before its tenants were separated"},
		"start records": {with: func(_ *testing.T, h *fakeHost, _ *fakeBackup) { h.files[tenantRoot] = folder }, want: tenantRoot + " is left"},
		"evidence":      {with: func(_ *testing.T, h *fakeHost, _ *fakeBackup) { h.files[tenantConversionDir] = folder }, want: tenantConversionDir + " is left"},
		"marker":        {with: func(_ *testing.T, h *fakeHost, _ *fakeBackup) { h.files[tenantLocalMarker] = fakeEntry{} }, want: tenantLocalMarker + " is left"},
		"own settings": {with: func(_ *testing.T, h *fakeHost, _ *fakeBackup) {
			h.files[tenantDropDir], h.files[tenantDropDir+"/own.conf"] = folder, fakeEntry{}
		}, want: "settings of your own"},
		"damaged": {with: func(_ *testing.T, _ *fakeHost, b *fakeBackup) {
			b.err = errors.New("the platform is damaged. An older complete backup is there")
		}, want: "An older complete backup"},
		"answered no":    {in: lostKey + "\nn\n", want: "stopped"},
		"tenants stayed": {with: func(_ *testing.T, h *fakeHost, _ *fakeBackup) { h.files[tenantDrop] = fakeEntry{} }, want: "Install VERNIMP on a new server"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			h, b := replacementOfTenants(t)
			if tc.with != nil {
				tc.with(t, h, b)
			}
			before, in := snapshot(h), tc.in
			if in == "" {
				in = tenantsYes
			}
			out, err := runHost(h, in, "restore", "--archive", lostSet)
			if err == nil || !strings.Contains(err.Error(), tc.want) || !strings.Contains(err.Error(), "Nothing was changed") {
				t.Fatalf("%v\n%s", err, out)
			}
			sameSnapshot(t, before, snapshot(h))
		})
	}
}

// As TestARestoreInterruptedAnywhereIsFinishedByTheSameCommand, for a folder.
func TestARestoreOfTenantsInterruptedAnywhereIsFinished(t *testing.T) {
	t.Parallel()
	baseline, _ := replacementOfTenants(t)
	_, err := runHost(baseline, tenantsYes, "restore", "--archive", lostSet)
	require(t, err)
	if len(baseline.writes) < 50 {
		t.Fatal("too few steps", baseline.writes)
	}
	for i, action := range baseline.writes {
		for _, how := range []struct{ after, dies bool }{{false, true}, {true, true}, {false, false}, {true, false}} {
			t.Run(fmt.Sprintf("%02d %s after=%t dies=%t", i+1, action, how.after, how.dies), func(t *testing.T) {
				t.Parallel()
				h, b := replacementOfTenants(t)
				old, before := h.files[keyPath].data, snapshot(h)
				h.fail, h.after, h.dies = i+1, how.after, how.dies
				_, err := runHost(h, tenantsYes, "restore", "--archive", lostSet)
				if err == nil {
					t.Fatal("not interrupted")
				}
				h.fail, h.dies = 0, false
				bothKept(t, h, old, b)
				if strings.Contains(err.Error(), "Nothing was changed") {
					unchanged(t, h, before)
				}
				s, in := recordedState(t, h), tenantsYes
				if s.Restore != nil {
					in = "y\n" + fakeID + "\n"
				}
				out, err := runHost(h, in, "restore", "--archive", lostSet)
				if s.Instance == lostID && s.Restore == nil {
					// Only the last words were lost, and this server is no target any more.
					if err == nil || !strings.Contains(err.Error(), "with separate tenants") {
						t.Fatalf("%v\n%s", err, out)
					}
				} else if err != nil {
					t.Fatalf("%v\n%s\n%q", err, out, h.writes)
				}
				tenantsComplete(t, h, b)
				formerKept(t, h, old)
			})
		}
	}
}
