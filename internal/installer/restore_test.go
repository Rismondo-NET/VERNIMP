package installer

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"io/fs"
	"math/big"
	"net"
	"net/netip"
	"path"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/backup"
	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/erasure"
	"github.com/Rismondo-NET/VERNIMP/internal/updates"
)

const (
	lostID     = "inst_10570000000000000000beef"
	lostKey    = "/media/key/kek"
	lostFile   = "/root/lost.vbackup"
	restoreYes = lostKey + "\n\n\n" // the key, no ledger, yes
)

// fakeBackup is an archive on a fake host, with what its restore yields.
type fakeBackup struct {
	backup.Manifest
	ca, key []byte
	err     error
	silent  bool // the restored server does not answer
	entered func()
	hosts   []string
	tenants []backup.RestoredTenant // of a folder
}

func (h *fakeHost) backupManifest(_ context.Context, name string) (backup.Manifest, error) {
	b, ok := h.backups[name]
	if !ok || h.gone[name] {
		return backup.Manifest{}, fmt.Errorf("the file does not exist: %w", fs.ErrNotExist)
	}
	return b.Manifest, nil
}

func (h *fakeHost) restoreData(_ context.Context, run restoreRun) (restoredData, error) {
	b := h.backups[run.archive]
	if b.entered != nil {
		b.entered()
	}
	if !bytes.Equal(h.files[run.key].data, b.key) {
		return restoredData{}, cause.With(errors.New("authentication"), "backup_archive_authentication_failed", nil)
	}
	if b.err != nil {
		return restoredData{}, b.err
	}
	if (run.records != "") != (b.tenants != nil) {
		h.t.Error("the kind of the backup was mistaken")
	}
	err := h.mutate("unpack backup", func() {
		for _, name := range []string{dbName, dbName + ".audit-anchor", dbName + ".lock"} {
			h.files[path.Join(run.dir, name)] = fakeEntry{fileState: fileState{mode: 0o600, owner: run.service, links: 1}, data: []byte("restored instance=" + b.InstanceID)}
		}
		b.unpackTenants(h, run)
	})
	return restoredData{Manifest: b.Manifest, ca: b.ca, hosts: b.hosts, tenants: b.tenants}, err
}

// servedBackup is the backup whose data stand at the data directory.
func (h *fakeHost) servedBackup() *fakeBackup {
	for _, b := range h.backups {
		if string(h.files[path.Join(defaultData, dbName)].data) == "restored instance="+b.InstanceID {
			return b
		}
	}
	return nil
}

func (b *fakeBackup) health(h *fakeHost, a Answers, ca []byte, v string) (bool, error) {
	if b.silent || !bytes.Equal(ca, b.ca) || !bytes.Equal(h.files[keyPath].data, b.key) || h.files[defaultData].owner != serviceOwner ||
		h.files[current].target != "releases/"+v || h.states[units[0]].active != "active" {
		return false, errors.New("the restored server does not answer")
	}
	return false, nil
}

func testCA(t *testing.T, limits func(*x509.Certificate)) []byte {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require(t, err)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test CA"}, IsCA: true, BasicConstraintsValid: true,
		NotBefore: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC), NotAfter: time.Date(2036, 1, 1, 0, 0, 0, 0, time.UTC)}
	limits(tpl)
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, key.Public(), key)
	require(t, err)
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

// replacement is a freshly installed server beside the backup of a lost one.
func replacement(t *testing.T) (*fakeHost, *fakeBackup) {
	t.Helper()
	d, _ := testRelease(t, "amd64")
	h := fresh(t)
	installHost(t, h, d)
	b := &fakeBackup{Manifest: backup.Manifest{InstanceID: lostID, ServerVersion: recordedState(t, h).Version, CreatedAt: time.Date(2026, 12, 8, 22, 15, 0, 0, time.UTC)},
		hosts: []string{"old.example.test"}, ca: testCA(t, func(*x509.Certificate) {}), key: bytes.Repeat([]byte{7}, 32)}
	h.backups = map[string]*fakeBackup{lostFile: b}
	h.files[lostKey] = fakeEntry{fileState: fileState{mode: 0o644, owner: owner{1000, 1000}, links: 1}, data: b.key}
	h.writes = nil
	return h, b
}

func snapshot(h *fakeHost) map[string]string {
	files := map[string]string{}
	for name, e := range h.files {
		files[name] = fmt.Sprintf("%v %v %s %x", e.mode, e.owner, e.target, e.data)
	}
	for name, u := range h.states {
		files["unit "+name] = u.active + " " + u.enabled
	}
	return files
}

func sameSnapshot(t *testing.T, before, after map[string]string) {
	t.Helper()
	for name, was := range before {
		if after[name] != was {
			t.Errorf("%s changed: %.80s, was %.80s", name, after[name], was)
		}
	}
	for name := range after {
		if _, ok := before[name]; !ok {
			t.Errorf("%s is new", name)
		}
	}
}

func asideFolders(h *fakeHost) (names []string) {
	for name := range h.files {
		if strings.HasPrefix(name, defaultData+asideSuffix) && !strings.Contains(strings.TrimPrefix(name, defaultData+asideSuffix), "/") {
			names = append(names, name)
		}
	}
	return names
}

// formerKept checks that the folder of the only restore holds the data and the
// key this server had before, and nothing of the restored ones.
func formerKept(t *testing.T, h *fakeHost, key []byte) string {
	t.Helper()
	aside := asideFolders(h)
	if len(aside) != 1 || h.files[aside[0]].mode.Perm() != 0o700 || h.files[aside[0]].owner != rootOwner {
		t.Fatal("set aside:", aside)
	}
	if e := h.files[aside[0]+"/kek"]; !bytes.Equal(e.data, key) || e.mode.Perm() != 0o600 || !strings.Contains(string(h.files[aside[0]+"/data/"+dbName].data), fakeID) {
		t.Error("the former data and key are not complete in " + aside[0])
	}
	for name := range h.files {
		if strings.HasPrefix(name, aside[0]+"/new") || strings.HasPrefix(name, aside[0]+"/check") {
			t.Error("left behind:", name)
		}
	}
	return aside[0]
}

// restoredCompletely checks what every finished restore must leave.
func restoredCompletely(t *testing.T, h *fakeHost, b *fakeBackup) {
	t.Helper()
	s := recordedState(t, h)
	if s.Phase != installed || s.Instance != b.InstanceID || s.Restore != nil || s.Prepared != "" || len(s.Unfinished) != 0 {
		t.Errorf("recorded: %+v", s)
	}
	c := command{host: h}
	require(t, c.checkDataIdentity(defaultData, &s))
	for name, want := range map[string]struct {
		mode  fs.FileMode
		owner owner
	}{
		keyPath: {0o600, rootOwner}, caPath: {0o644, rootOwner}, defaultData: {0o750, serviceOwner}, defaultData + "/" + dataMarker: {0o600, rootOwner},
		defaultData + "/" + dbName: {0o600, serviceOwner}, defaultData + "/" + dbName + ".audit-anchor": {0o600, serviceOwner},
		defaultData + "/" + dbName + ".lock": {0o600, serviceOwner}, defaultData + "/backups": {0o750, serviceOwner},
	} {
		if e, ok := h.files[name]; !ok || e.mode.Perm() != want.mode || e.owner != want.owner {
			t.Errorf("%s: there %t, mode %v, owner %v", name, ok, e.mode.Perm(), e.owner)
		}
	}
	if !bytes.Equal(h.files[keyPath].data, b.key) || !bytes.Equal(h.files[caPath].data, b.ca) {
		t.Error("the key or the CA certificate is not that of the backup")
	}
	if _, there := h.files[setupLinkPath]; there {
		t.Error("the setup link of the former installation is still there")
	}
	for _, name := range []string{units[0], units[2]} {
		if u := h.states[name]; u.active != "active" || u.enabled != "enabled" {
			t.Errorf("%s is %+v", name, u)
		}
	}
}

func TestALostServerIsBackWithOneCommand(t *testing.T) {
	t.Parallel()
	h, b := replacement(t)
	before, old := recordedState(t, h), h.files[keyPath].data
	out, err := runHost(h, restoreYes, "restore", "--archive", lostFile)
	require(t, err)
	restoredCompletely(t, h, b)
	wantAll(t, out, "8 Dec 2026, 22:15 UTC", lostID, "old.example.test", "VERNIMP "+before.Version, before.Answers.Listen,
		"no administrator yet", "You can delete that folder once the restored server is fine", "must not run again", "Sign in with your previous account", "review", "https://")
	if after := recordedState(t, h); after.Answers.Listen != before.Answers.Listen {
		t.Error("the server lost its own address")
	}
	if folder := formerKept(t, h, old); strings.Count(out, folder) != 2 {
		t.Error("the folder is not named before and after:\n" + out)
	}
	if strings.Contains(out, string(b.key)) {
		t.Error("the key was shown")
	}
}

// The link at the end must be one a browser accepts.
func TestANameTheRestoredCACannotSignIsNotOffered(t *testing.T) {
	t.Parallel()
	for _, covered := range []bool{true, false} {
		h, _ := replacement(t)
		s := recordedState(t, h)
		h.own = []localAddress{{ip: netip.MustParseAddr(serverAddress)}}
		h.dns = map[string]nameAnswer{serverName: {asked: true, dns: []netip.Addr{netip.MustParseAddr(serverAddress)}}}
		s.Answers.Listen, s.Answers.AllowedHosts = serverAddress+":8443", []string{serverAddress, serverName}
		require(t, h.write(configPath, jsonFile(s.Answers.config()), 0640, owner{0, serviceOwner.gid}))
		c := command{host: h}
		require(t, c.save(&s))
		if !covered {
			h.withoutCertificate = []string{serverName}
		}
		out, err := runHost(h, restoreYes, "restore", "--archive", lostFile)
		if err != nil {
			t.Fatalf("%v\n%s", err, out)
		}
		if named := strings.Contains(out, "https://"+serverName); named != covered {
			t.Errorf("covered=%t:\n%s", covered, out)
		}
		if !covered {
			wantAll(t, out, "https://"+serverAddress+":8443", "There is no certificate for "+serverName)
		}
	}
}

func TestAUsedServerIsSetAsideAfterItsInstanceIDWasTyped(t *testing.T) {
	t.Parallel()
	h, b := replacement(t)
	h.hasAdmin = true
	old := h.files[keyPath].data
	before := snapshot(h)
	for _, typed := range []string{"\n", "y\n", lostID + "\n"} {
		out, err := runHost(h, lostKey+"\n\n"+typed, "restore", "--archive", lostFile)
		if err == nil || !strings.Contains(err.Error(), "did not match") || !strings.Contains(err.Error(), "Nothing was changed") {
			t.Fatalf("%q: %v\n%s", typed, err, out)
		}
		sameSnapshot(t, before, snapshot(h))
	}
	out, err := runHost(h, lostKey+"\n\n"+fakeID+"\n", "restore", "--archive", lostFile)
	require(t, err)
	restoredCompletely(t, h, b)
	aside := formerKept(t, h, old)
	if strings.Count(out, aside) != 2 {
		t.Error("the folder is not named before and after:\n" + out)
	}
	stopAll(h)
	out, err = runHost(h, lostID+"\n", "uninstall", "--purge")
	require(t, err)
	wantAll(t, out, aside, "data, local backups and key from before a restore", "Look into it before you decide")
}

// People copy the backup into the data folder of the new server. It is never
// deleted, also when it moves away between two runs of the command.
func TestAnArchiveInTheDataFolderIsKept(t *testing.T) {
	t.Parallel()
	for _, name := range []string{"backups/lost.vbackup", "lost.vbackup"} {
		h, b := replacement(t)
		inside := path.Join(defaultData, name)
		h.files[inside] = fakeEntry{fileState: fileState{mode: 0o600, owner: rootOwner, links: 1}, data: []byte("the only backup")}
		h.backups = map[string]*fakeBackup{inside: b}
		b.silent = true
		out, err := runHost(h, restoreYes, "restore", "--archive", inside)
		if err == nil || len(asideFolders(h)) != 1 {
			t.Fatalf("%v\n%s", err, out)
		}
		b.silent = false
		h.gone = map[string]bool{inside: true}
		out, err = runHost(h, "y\n", "restore", "--archive", inside)
		require(t, err)
		restoredCompletely(t, h, b)
		kept := path.Join(asideFolders(h)[0], "data", name)
		if string(h.files[kept].data) != "the only backup" || !strings.Contains(out, asideFolders(h)[0]) {
			t.Errorf("%s was not kept\n%s", name, out)
		}
	}
}

func TestRestoreRefusesChangedConsoleNamesBeforeExchange(t *testing.T) {
	h, _ := replacement(t)
	editConfig(t, h, installedHosts, `"allowed_hosts": ["127.0.0.1", "other.example.test"]`)
	before := snapshot(h)
	_, err := runHost(h, restoreYes, "restore", "--archive", lostFile)
	if err == nil || !strings.Contains(err.Error(), "allowed_hosts") {
		t.Fatalf("restore ignored a hand edit to console names: %v", err)
	}
	sameSnapshot(t, before, snapshot(h))
}

func TestRestoreServiceStartFailureNamesTheRecoveryPoint(t *testing.T) {
	h, b := replacement(t)
	h.refuses = func(action string) bool { return action == "start "+units[0] }
	old := h.files[keyPath].data
	_, err := runHost(h, restoreYes, "restore", "--archive", lostFile)
	if !errors.Is(err, errInterrupt) || !strings.Contains(err.Error(), formerKept(t, h, old)) || !strings.Contains(err.Error(), "systemctl status") {
		t.Fatalf("start failure gives no way to inspect the service and find the former data: %v", err)
	}
	h.refuses = nil
	_, err = runHost(h, "y\n", "restore", "--archive", lostFile)
	require(t, err)
	restoredCompletely(t, h, b)
}

func TestRestoreRefusesChangedDatabaseBeforeExchange(t *testing.T) {
	for _, resume := range []bool{false, true} {
		t.Run(fmt.Sprint(resume), func(t *testing.T) {
			h, b := replacement(t)
			answer := restoreYes
			if resume {
				interruptAfter(t, h, answer, func(w string) bool { return w == "stop "+units[0] })
				answer = "y\n"
			}
			original := h.files[configPath]
			editConfig(t, h, defaultData+"/"+dbName, "/srv/other/server.db")
			before := snapshot(h)
			_, err := runHost(h, answer, "restore", "--archive", lostFile)
			if err == nil || !strings.Contains(err.Error(), defaultData+"/"+dbName) {
				t.Fatalf("restore used a different database than the service: %v", err)
			}
			sameSnapshot(t, before, snapshot(h))
			h.files[configPath] = original
			_, err = runHost(h, answer, "restore", "--archive", lostFile)
			require(t, err)
			restoredCompletely(t, h, b)
		})
	}
}

func TestRestoreLeavesUpdateProtectionAlone(t *testing.T) {
	for _, file := range []string{updates.HoldFile, "stopped"} {
		t.Run(file, func(t *testing.T) {
			h, _ := replacement(t)
			marker := path.Join(updates.Directory, file)
			require(t, h.write(marker, nil, 0o644, rootOwner))
			before := snapshot(h)
			_, err := runHost(h, restoreYes, "restore", "--archive", lostFile)
			checkOrphanMarker(t, err, marker)
			sameSnapshot(t, before, snapshot(h))
		})
	}
	h, _ := replacement(t)
	interruptAfter(t, h, restoreYes, func(w string) bool { return w == "rename data" })
	s := recordedState(t, h)
	marker := path.Join(updates.Directory, updates.HoldFile)
	require(t, h.write(UpdaterJournal, []byte(`{"phase":""}`), 0o600, rootOwner))
	require(t, h.write(marker, nil, 0o644, rootOwner))
	before := snapshot(h)
	_, err := runHost(h, "y\n", "restore", "--archive", lostFile)
	checkOrphanMarker(t, err, marker)
	wantAll(t, err.Error(), s.Answers.DataDir, s.Restore.Folder, "before choosing")
	sameSnapshot(t, before, snapshot(h))
}

func checkOrphanMarker(t *testing.T, err error, marker string) {
	t.Helper()
	if err == nil || strings.Contains(err.Error(), "recover status") {
		t.Fatalf("restore needs a way out with no active journal: %v", err)
	}
	wantAll(t, err.Error(), marker, UpdaterJournal, "no active", "offline", "inventory", "verified backup", "clean replacement", "cannot resume", "even if you know")
}

func TestRestoreChecksUpdateProtectionBeforeReturningUnits(t *testing.T) {
	for _, file := range []string{updates.HoldFile, "stopped"} {
		t.Run(file, func(t *testing.T) {
			h, _, _ := givenUp(t, "start "+units[0])
			h.refuses = nil
			marker := path.Join(updates.Directory, file)
			require(t, h.write(marker, nil, 0o644, rootOwner))
			before := snapshot(h)
			h.writes = nil
			_, err := runHost(h, restoreYes, "restore", "--archive", lostFile)
			if err == nil || !strings.Contains(err.Error(), marker) || len(h.writes) != 0 {
				t.Fatalf("restore wrote %v before refusing: %v", h.writes, err)
			}
			sameSnapshot(t, before, snapshot(h))
		})
	}
}

func TestRestoreDoesNotOfferAnotherInstancesPreparedUpdate(t *testing.T) {
	h, b := replacement(t)
	status := path.Join(updates.Directory, updates.StatusFile)
	require(t, h.write(status, jsonFile(updates.Status{State: updates.Prepared}), 0o640, owner{0, serviceOwner.gid}))
	require(t, h.write(UpdaterJournal, []byte(`{"phase":"","instance":"inst_previous"}`), 0o600, rootOwner))
	h.refuses = func(action string) bool { return action == "remove "+status }
	_, err := runHost(h, restoreYes, "restore", "--archive", lostFile)
	if !errors.Is(err, errInterrupt) || !strings.Contains(err.Error(), status) || h.states[units[0]].active == "active" {
		t.Fatalf("the replacement started with a stale status or no diagnosis: %v", err)
	}
	h.refuses = nil
	_, err = runHost(h, "y\n", "restore", "--archive", lostFile)
	require(t, err)
	restoredCompletely(t, h, b)
	for _, file := range []string{status, UpdaterJournal} {
		if _, ok := h.files[file]; ok {
			t.Errorf("the old instance's update survived in %s", file)
		}
	}
}

func TestRestoreDoesNotCarryAQueuedUpdateAcrossInstances(t *testing.T) {
	h, b := replacement(t)
	request := path.Join(updates.Directory, updates.Inbox, updates.RequestFile)
	b.entered = func() {
		h.files[request] = fakeEntry{fileState: fileState{mode: 0600, owner: serviceOwner, links: 1}}
	}
	before := snapshot(h)
	_, err := runHost(h, restoreYes, "restore", "--archive", lostFile)
	if err == nil || !strings.Contains(err.Error(), "update request") || !strings.Contains(err.Error(), "Platform updates") {
		t.Fatalf("previous server's request survived the exchange: %v", err)
	}
	if _, ok := h.files[request]; !ok {
		t.Fatal("the queued request was lost")
	}
	delete(h.files, request)
	sameSnapshot(t, before, snapshot(h))
	b.entered = nil
	_, err = runHost(h, restoreYes, "restore", "--archive", lostFile)
	require(t, err)
	restoredCompletely(t, h, b)
}

func TestARestoreIsRefusedBeforeAnythingChanges(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		with func(*fakeHost, *fakeBackup)
		in   string
		args []string
		want string
	}{
		"no archive named": {args: []string{"restore"}, want: "--archive FILE"},
		"archive missing":  {args: []string{"restore", "--archive", "/root/other"}, want: "/root/other"},
		"newer release":    {with: func(_ *fakeHost, b *fakeBackup) { b.ServerVersion = "99.1.2" }, want: "Update this server to 99.1.2 or later"},
		"newer data": {with: func(_ *fakeHost, b *fakeBackup) {
			b.err = cause.With(errors.New("schema"), "backup_schema_unsupported", nil)
		}, want: "Update this server to"},
		"wrong key":   {with: func(_ *fakeHost, b *fakeBackup) { b.key = bytes.Repeat([]byte{8}, 32) }, want: "the key does not belong to this backup"},
		"cut archive": {with: func(_ *fakeHost, b *fakeBackup) { b.err = errors.New("the backup archive is incomplete") }, want: "incomplete"},
		"legacy archive": {with: func(_ *fakeHost, b *fakeBackup) {
			b.err = cause.With(errors.New("use -unauthenticated-archive"), "backup_archive_unauthenticated", nil)
		}, want: "an authenticated backup"},
		"damaged ledger": {with: func(h *fakeHost, b *fakeBackup) { b.err = erasure.ErrLedger; h.files["/root/l"] = h.files[lostKey] }, in: lostKey + "\n/root/l\n", want: "keys deleted after the backup can return"},
		"answered no":    {in: lostKey + "\n\nn\n", want: "stopped"},
		"no key":         {in: "\n/missing\n/etc\n" + configPath + "\n", want: "could not read input"},
		"no name the CA signs for": {with: func(_ *fakeHost, b *fakeBackup) {
			b.ca = testCA(t, func(c *x509.Certificate) {
				_, private, _ := net.ParseCIDR("192.0.2.0/24")
				c.PermittedDNSDomains, c.PermittedIPRanges = b.hosts, []*net.IPNet{private}
			})
		}, want: installerCommand + " reconfigure\nType there as console host names: 127.0.0.1,old.example.test"},
		"tenants":           {with: func(h *fakeHost, _ *fakeBackup) { h.files[tenantDrop] = fakeEntry{} }, want: "“Restore an archive” in the runbook"},
		"a disk of its own": {with: func(h *fakeHost, _ *fakeBackup) { h.mounted = map[string]bool{defaultData: true} }, want: "The server is lost"},
		"another program":   {with: func(h *fakeHost, _ *fakeBackup) { h.foreignTool = true }, want: installerCommand + " restore"},
		"not installed": {with: func(h *fakeHost, _ *fakeBackup) {
			for name := range h.files {
				delete(h.files, name)
			}
		}, want: "Install it first"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			h, b := replacement(t)
			if tc.with != nil {
				tc.with(h, b)
			}
			before := snapshot(h)
			in, args := tc.in, tc.args
			if in == "" {
				in = restoreYes
			}
			if args == nil {
				args = []string{"restore", "--archive", lostFile}
			}
			out, err := runHost(h, in, args...)
			if err == nil || !strings.Contains(err.Error(), tc.want) || !strings.Contains(err.Error(), "Nothing was changed") {
				t.Fatalf("%v\n%s", err, out)
			}
			sameSnapshot(t, before, snapshot(h))
		})
	}
}

// Every single change fails once, before or after its effect. Either the process
// or the machine ends there, or the command goes on with the error. The same
// command then finishes, and nothing has to be cleaned up by hand.
func TestARestoreInterruptedAnywhereIsFinishedByTheSameCommand(t *testing.T) {
	t.Parallel()
	for _, used := range []bool{false, true} {
		start := func(t *testing.T) (*fakeHost, *fakeBackup, string) {
			h, b := replacement(t)
			if h.hasAdmin = used; used {
				return h, b, lostKey + "\n\n" + fakeID + "\n"
			}
			return h, b, restoreYes
		}
		baseline, _, in := start(t)
		_, err := runHost(baseline, in, "restore", "--archive", lostFile)
		require(t, err)
		if len(baseline.writes) < 20 {
			t.Fatal("too few steps", baseline.writes)
		}
		for i, action := range baseline.writes {
			for _, how := range []struct{ after, dies bool }{{false, true}, {true, true}, {false, false}, {true, false}} {
				t.Run(fmt.Sprintf("used=%t %02d %s after=%t dies=%t", used, i+1, action, how.after, how.dies), func(t *testing.T) {
					t.Parallel()
					h, b, in := start(t)
					old, before := h.files[keyPath].data, snapshot(h)
					h.fail, h.after, h.dies = i+1, how.after, how.dies
					_, err := runHost(h, in, "restore", "--archive", lostFile)
					if err == nil {
						t.Fatal("not interrupted")
					}
					h.fail, h.dies = 0, false
					bothKept(t, h, old, b)
					if strings.Contains(err.Error(), "Nothing was changed") {
						unchanged(t, h, before)
					}
					if s := recordedState(t, h); s.Restore != nil {
						for _, other := range []string{"install", "repair", "setup-link", "reconfigure"} {
							if _, err := runHost(h, "", other); err == nil || !strings.Contains(err.Error(), installerCommand+" restore --archive FILE") {
								t.Errorf("%s says %v", other, err)
							}
						}
						if out, _ := runHost(h, "", "status"); !strings.Contains(out, "Unfinished restore") {
							t.Error("status does not name it")
						}
					}
					if s := recordedState(t, h); s.Restore != nil {
						in = "y\n" + fakeID + "\n" // the ID is asked again, if at all: the server may have run since
					}
					complete := recordedState(t, h).Instance == lostID && recordedState(t, h).Restore == nil
					out, err := runHost(h, in, "restore", "--archive", lostFile)
					if complete {
						// Only the last words were lost. A second restore is a decision.
						formerKept(t, h, old)
						if err == nil || !strings.Contains(out, "This server already is that instance") {
							t.Fatalf("%v\n%s", err, out)
						}
					} else if err != nil {
						t.Fatalf("%v\n%s\n%q", err, out, h.writes)
					}
					restoredCompletely(t, h, b)
					formerKept(t, h, old)
				})
			}
		}
	}
}

// After a cut between the two renames someone starts the service: systemd
// makes an empty data directory.
func TestAnEmptyDataDirectoryIsNotInTheWay(t *testing.T) {
	t.Parallel()
	h, b := replacement(t)
	h.hasAdmin = true
	in := lostKey + "\n\n" + fakeID + "\n"
	probe, _ := replacement(t)
	probe.hasAdmin = true
	_, err := runHost(probe, in, "restore", "--archive", lostFile)
	require(t, err)
	for i, w := range probe.writes {
		if w == "rename data" {
			h.fail = i + 1
			break
		}
	}
	h.after, h.dies = true, true
	if _, err := runHost(h, in, "restore", "--archive", lostFile); err == nil {
		t.Fatal("not interrupted")
	}
	h.fail, h.dies = 0, false
	h.files[defaultData] = fakeEntry{fileState: fileState{mode: fs.ModeDir | 0o750, owner: serviceOwner}}
	_, err = runHost(h, "y\n", "restore", "--archive", lostFile)
	require(t, err)
	restoredCompletely(t, h, b)
}

// The database of a server is damaged and its own backup goes back onto it:
// its key and its own list of deleted keys are proposed. A key deleted after the
// question is noticed, in the same run and in a continued one.
func TestTheOwnBackupComesBackWithTheOwnKeyAndDeletedKeys(t *testing.T) {
	t.Parallel()
	live := path.Join(defaultData, ledgerName)
	in := "\n\n" + fakeID + "\n"
	own := func(t *testing.T) (*fakeHost, *fakeBackup) {
		h, b := replacement(t)
		h.hasAdmin = true
		b.InstanceID, b.key = fakeID, h.files[keyPath].data
		h.files[live] = fakeEntry{fileState: fileState{mode: 0o600, owner: serviceOwner, links: 1}, data: []byte("one\n")}
		return h, b
	}
	set := func(h *fakeHost, mode fs.FileMode, list string) {
		h.files[live] = fakeEntry{fileState: fileState{mode: mode, owner: serviceOwner, links: 1}, data: []byte(list)}
	}
	for _, tc := range []struct {
		name      string
		mode      fs.FileMode
		list      string
		continued bool
		want      string
	}{
		{"deleted meanwhile", 0o600, "one\ntwo\n", false, "deleted on this server"},
		{"deleted after an interruption", 0o600, "one\ntwo\n", true, "deleted on this server"},
		{"unreadable", fs.ModeSymlink, "", false, "cannot be read"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			h, b := own(t)
			if tc.continued {
				interruptAfter(t, h, in, func(w string) bool { return w == "stop "+units[0] })
				if s := recordedState(t, h); s.Phase != restoring {
					t.Fatal("the restore was not confirmed:", s.Phase)
				}
				require(t, h.control(t.Context(), "start", units[0]))
				set(h, tc.mode, tc.list)
			} else {
				b.entered = func() { set(h, tc.mode, tc.list) }
			}
			again := in
			if tc.continued {
				again = "y\n" + fakeID + "\n"
			}
			out, err := runHost(h, again, "restore", "--archive", lostFile)
			if err == nil || !strings.Contains(err.Error(), tc.want) || !strings.Contains(err.Error(), "Nothing was changed") {
				t.Fatalf("%v\n%s", err, out)
			}
			s := recordedState(t, h)
			if s.Phase != installed || s.Restore != nil || s.Prepared != "" || len(asideFolders(h)) != 0 || h.states[units[0]].active != "active" || h.states[units[2]].enabled != "enabled" {
				t.Fatalf("the server is not as it was: %+v, %v", s, asideFolders(h))
			}
			b.entered = nil
			set(h, 0o600, "one\ntwo\n")
			out, err = runHost(h, in, "restore", "--archive", lostFile)
			require(t, err)
			wantAll(t, out, "["+keyPath+"]", "["+live+"]", "This server already is that instance")
			restoredCompletely(t, h, b)
			if e := h.files[live]; string(e.data) != "one\ntwo\n" || e.owner != serviceOwner {
				t.Errorf("the list of deleted keys is %q of %v", e.data, e.owner)
			}
		})
	}
}

// bothKept checks that no error cost a database or a key: those this server had,
// and once their folder is recorded, the restored ones.
func bothKept(t *testing.T, h *fakeHost, key []byte, b *fakeBackup) {
	t.Helper()
	var former, formerKey, restored, restoredKey bool
	for name, e := range h.files {
		switch {
		case path.Base(name) == dbName:
			former = former || strings.Contains(string(e.data), fakeID)
			restored = restored || strings.Contains(string(e.data), b.InstanceID)
		case path.Base(name) == path.Base(keyPath) && name != lostKey:
			formerKey = formerKey || bytes.Equal(e.data, key)
			restoredKey = restoredKey || bytes.Equal(e.data, b.key)
		}
	}
	if !former || !formerKey || recordedState(t, h).Restore != nil && (!restored || !restoredKey) {
		t.Errorf("former data %t and key %t, restored data %t and key %t", former, formerKey, restored, restoredKey)
	}
}

// unchanged compares with before. Only a prepared folder that could not be
// deleted may be left, on record.
func unchanged(t *testing.T, h *fakeHost, before map[string]string) {
	t.Helper()
	after := snapshot(h)
	if prepared := recordedState(t, h).Prepared; prepared != "" {
		after[statePath] = before[statePath]
		for name := range after {
			if name == prepared || strings.HasPrefix(name, prepared+"/") {
				delete(after, name)
			}
		}
	}
	sameSnapshot(t, before, after)
}

// interruptAfter ends a restore right after the first change that matches.
func interruptAfter(t *testing.T, h *fakeHost, in string, match func(string) bool) {
	t.Helper()
	h.atWrite = func(name string) bool { return match(name) }
	out, err := runHost(h, in, "restore", "--archive", lostFile)
	if err == nil || h.atWrite != nil {
		t.Fatalf("not interrupted: %v\n%s", err, out)
	}
	h.fail, h.after, h.dies = 0, false, false
}

// The yes was given for a server nobody used. Whether that is still so is read
// from the stopped database, whatever the console said and whenever it was.
func TestAServerThatIsInUseByNowNeedsItsInstanceID(t *testing.T) {
	t.Parallel()
	confirmed := func(w string) bool { return w == "stop "+units[0] }
	for name, tc := range map[string]struct {
		interrupted bool
		happens     func(*fakeHost)
	}{
		"administrator meanwhile":             {false, func(h *fakeHost) { h.hasAdmin = true }},
		"administrator after an interruption": {true, func(h *fakeHost) { h.hasAdmin = true }},
		"changes not in the database file": {false, func(h *fakeHost) {
			h.files[path.Join(defaultData, dbName+"-wal")] = fakeEntry{fileState: fileState{mode: 0o600, owner: serviceOwner, links: 1}}
		}},
		"unreadable database": {true, func(h *fakeHost) {
			e := h.files[path.Join(defaultData, dbName)]
			e.data = []byte("damaged")
			h.files[path.Join(defaultData, dbName)] = e
		}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			h, b := replacement(t)
			old := h.files[keyPath].data
			in := restoreYes
			if tc.interrupted {
				interruptAfter(t, h, restoreYes, confirmed)
				tc.happens(h)
				in = "y\n"
			} else {
				h.atWrite = func(w string) bool {
					if confirmed(w) {
						tc.happens(h)
						h.atWrite = nil
					}
					return false
				}
			}
			for _, typed := range []string{"", "y\n"} {
				out, err := runHost(h, in+typed, "restore", "--archive", lostFile)
				if err == nil || !strings.Contains(err.Error(), "Nothing was changed") || !strings.Contains(out, "Type the instance ID of this server, "+fakeID) {
					t.Fatalf("%v\n%s", err, out)
				}
				if s := recordedState(t, h); s.Phase != installed || s.Restore != nil || len(asideFolders(h)) != 0 || h.states[units[0]].active != "active" {
					t.Fatalf("the server is not as it was: %+v", s)
				}
				in = lostKey + "\n\n"
				h.hasAdmin = true // from here on the console says so too
			}
			_, err := runHost(h, lostKey+"\n\n"+fakeID+"\n", "restore", "--archive", lostFile)
			require(t, err)
			restoredCompletely(t, h, b)
			if name != "unreadable database" {
				formerKept(t, h, old)
			}
		})
	}
}

// Folders of other people are never touched, however much they look like ours.
func TestForeignFoldersStay(t *testing.T) {
	t.Parallel()
	h, b := replacement(t)
	before := map[string]fakeEntry{}
	for _, name := range []string{defaultData + ".vernimp-restore", defaultData + asideSuffix + "20261209-000000-0a1b2c3d", path.Dir(defaultData) + "/" + databaseScratch} {
		before[name] = fakeEntry{fileState: fileState{mode: fs.ModeDir | 0o700, owner: rootOwner}}
		before[name+"/kek"] = fakeEntry{fileState: fileState{mode: 0o600, owner: rootOwner, links: 1}, data: []byte("the only copy")}
	}
	for name, e := range before {
		h.files[name] = e
	}
	_, err := runHost(h, restoreYes, "restore", "--archive", lostFile)
	require(t, err)
	restoredCompletely(t, h, b)
	stopAll(h)
	_, err = runHost(h, lostID+"\n", "uninstall", "--purge")
	require(t, err)
	for name, e := range before {
		if got := h.files[name]; got.fileState != e.fileState || !bytes.Equal(got.data, e.data) {
			t.Error("changed:", name)
		}
	}
}

// A recorded restore needs no archive. Whatever is named, also its own one, the
// command says which restore is open and goes on only after a yes.
func TestAnUnfinishedRestoreIsContinuedOnlyAfterAYes(t *testing.T) {
	t.Parallel()
	h, b := replacement(t)
	interruptAfter(t, h, restoreYes, func(w string) bool { return w == "rename data" })
	before := snapshot(h)
	for _, archive := range []string{lostFile, "/root/missing"} {
		for _, in := range []string{"\n", "n\n", ""} {
			out, err := runHost(h, in, "restore", "--archive", archive)
			if err == nil || !strings.Contains(err.Error(), "not finished") {
				t.Fatalf("%v\n%s", err, out)
			}
			wantAll(t, out, "8 Dec 2026, 22:15 UTC", lostID, "The one you named is not used", "[y/N]")
			sameSnapshot(t, before, snapshot(h))
		}
	}
	_, err := runHost(h, "y\n", "restore", "--archive", "/root/missing")
	require(t, err)
	restoredCompletely(t, h, b)
}

// The version that counts is that of the archive that was checked, not of a
// header read before.
func TestTheVersionOfTheCheckedArchiveCounts(t *testing.T) {
	t.Parallel()
	h, b := replacement(t)
	before := snapshot(h)
	b.entered = func() { b.ServerVersion = "99.1.2" }
	out, err := runHost(h, restoreYes, "restore", "--archive", lostFile)
	if err == nil || !strings.Contains(err.Error(), "Update this server to 99.1.2 or later") {
		t.Fatalf("%v\n%s", err, out)
	}
	sameSnapshot(t, before, snapshot(h))
}

// A rename can succeed and still report an error, because the folders are
// synchronized after it. Neither database may be lost then.
func TestAMoveThatReportsAnErrorLosesNothing(t *testing.T) {
	t.Parallel()
	for nth := 1; nth <= 2; nth++ {
		for _, happened := range []bool{false, true} {
			t.Run(fmt.Sprintf("move %d, happened=%t", nth, happened), func(t *testing.T) {
				t.Parallel()
				h, b := replacement(t)
				h.hasAdmin = true
				old, before := h.files[keyPath].data, snapshot(h)
				h.failMove, h.after = nth, happened
				out, err := runHost(h, lostKey+"\n\n"+fakeID+"\n", "restore", "--archive", lostFile)
				if err == nil {
					t.Fatal("no error")
				}
				in := "y\n"
				if nth == 1 && !happened { // the way back
					if !strings.Contains(err.Error(), "Nothing was changed") {
						t.Fatalf("%v\n%s", err, out)
					}
					sameSnapshot(t, before, snapshot(h))
					in = lostKey + "\n\n" + fakeID + "\n"
				} else if strings.Contains(err.Error(), "Nothing was changed") || h.states[units[0]].active == "active" || recordedState(t, h).Phase != restoring {
					t.Fatalf("%v\n%s", err, out)
				}
				if out, err := runHost(h, in, "restore", "--archive", lostFile); err != nil {
					t.Fatalf("%v\n%s", err, out)
				}
				restoredCompletely(t, h, b)
				formerKept(t, h, old)
			})
		}
	}
}

// The recorded restore needs its folder. It is deleted only after the state no
// longer names that restore.
func TestAFolderIsKeptUntilTheStateIsSaved(t *testing.T) {
	t.Parallel()
	h, b := replacement(t)
	old := h.files[keyPath].data
	interruptAfter(t, h, restoreYes, func(w string) bool { return w == "stop "+units[0] })
	h.hasAdmin = true
	h.refuses = func(w string) bool { return w == "write "+statePath }
	out, err := runHost(h, "y\nwrong\n", "restore", "--archive", lostFile)
	if err == nil || strings.Contains(err.Error(), "Nothing was changed") {
		t.Fatalf("%v\n%s", err, out)
	}
	h.refuses = nil
	if out, err := runHost(h, "y\n"+fakeID+"\n", "restore", "--archive", lostFile); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	restoredCompletely(t, h, b)
	formerKept(t, h, old)
}

// A server that was stopped, or whose backup timer somebody switched off, is
// that way again after a restore that was given up, also in a second run.
func TestAGivenUpRestoreLeavesTheUnitsAsTheyWere(t *testing.T) {
	t.Parallel()
	for _, interrupted := range []bool{false, true} {
		h, _ := replacement(t)
		h.states[units[0]] = unitState{active: "inactive", enabled: "disabled"}
		h.states[units[2]] = unitState{active: "active", enabled: "disabled"}
		h.states[UpdaterPath] = unitState{active: "active", enabled: "enabled-runtime"}
		h.files[path.Join(defaultData, dbName+".lock")] = fakeEntry{fileState: fileState{mode: 0o600, owner: serviceOwner, links: 1}}
		before := snapshot(h)
		in := lostKey + "\n\n" + fakeID + "\n"
		if interrupted {
			interruptAfter(t, h, in, func(w string) bool { return w == "stop "+units[2] })
			in = "y\n"
		}
		h.dbBusy = true
		out, err := runHost(h, in, "restore", "--archive", lostFile)
		if err == nil || !strings.Contains(err.Error(), "still uses the data") || !strings.Contains(err.Error(), "Nothing was changed") {
			t.Fatalf("%v\n%s", err, out)
		}
		sameSnapshot(t, before, snapshot(h))
	}
}

// givenUp has a server whose restore was given up and one of whose units then
// could not be switched on again.
func givenUp(t *testing.T, refused string) (*fakeHost, *fakeBackup, map[string]string) {
	t.Helper()
	h, b := replacement(t)
	h.states[UpdaterPath] = unitState{active: "active", enabled: "enabled-runtime"}
	h.files[path.Join(defaultData, dbName+".lock")] = fakeEntry{fileState: fileState{mode: 0o600, owner: serviceOwner, links: 1}}
	before := snapshot(h)
	h.dbBusy, h.refuses = true, func(w string) bool { return w == refused }
	_, name, _ := strings.Cut(refused, " ")
	out, err := runHost(h, lostKey+"\n\n\n", "restore", "--archive", lostFile)
	if err == nil || !strings.Contains(err.Error(), name+" could not be switched on again") || !strings.Contains(err.Error(), "Nothing was changed in the data") {
		t.Fatalf("%s: %v\n%s", refused, err, out)
	}
	if s := recordedState(t, h); s.Phase != installed || s.Restore != nil || len(s.Units) == 0 || s.Prepared != "" {
		t.Fatalf("%s: %+v", refused, s)
	}
	if out, err := runHost(h, "", "status"); err != nil || !strings.Contains(out, "not every unit it stopped is back") {
		t.Fatalf("%v\n%s", err, out)
	}
	return h, b, before
}

// A unit that cannot be switched on again stays on record, also after a second
// restore that is given up, and comes back exactly as it was.
func TestAUnitThatStaysOffIsNotForgotten(t *testing.T) {
	t.Parallel()
	for _, refused := range []string{"enable " + units[2], "start " + units[0]} {
		h, _, before := givenUp(t, refused)
		in := lostKey + "\n\n\n"
		if refused == "start "+units[0] {
			in = lostKey + "\n\n" + fakeID + "\n" // a server that does not answer counts as used
		}
		out, err := runHost(h, in, "restore", "--archive", lostFile)
		if err == nil || !strings.Contains(err.Error(), "could not be switched on again") || len(recordedState(t, h).Units) == 0 {
			t.Fatalf("%s: %v\n%s", refused, err, out)
		}
		h.refuses = nil
		if out, err := runHost(h, "", "repair"); err != nil || strings.Count(out, "Nothing is left to switch on") != 1 {
			t.Fatalf("%s: %v\n%s", refused, err, out)
		}
		sameSnapshot(t, before, snapshot(h))
	}
}

// Only what is outstanding is tried again. What came back belongs to the
// administrator, who can have stopped it since.
func TestAStoppedServerStaysStopped(t *testing.T) {
	t.Parallel()
	for _, refused := range []string{"enable " + units[2], "enable " + units[0]} {
		h, _, before := givenUp(t, refused)
		if open := recordedState(t, h).Units; !slices.Equal(open, []formerUnit{{Name: strings.TrimPrefix(refused, "enable "), Enabled: "enabled"}}) {
			t.Fatalf("%s: %+v", refused, open)
		}
		server := h.states[units[0]]
		server.active = "inactive"
		h.states[units[0]] = server
		h.writes = nil
		if out, err := runHost(h, "", "restore", "--archive", "/missing"); err == nil || !strings.Contains(out, "could not be switched on again") {
			t.Fatalf("%s: %v\n%s", refused, err, out)
		}
		h.refuses = nil
		if out, err := runHost(h, "", "restore", "--archive", "/missing"); err == nil || !strings.Contains(out, "Nothing is left to switch on") {
			t.Fatalf("%s: %v\n%s", refused, err, out)
		}
		if slices.ContainsFunc(h.writes, func(w string) bool { return strings.HasPrefix(w, "start ") }) || h.states[units[0]].active != "inactive" || len(recordedState(t, h).Units) != 0 {
			t.Fatalf("%s: %q", refused, h.writes)
		}
		server.enabled, server.active = "enabled", "active"
		h.states[units[0]] = server
		sameSnapshot(t, before, snapshot(h))
	}
}

// A second restore that is given up brings back what the first one left off,
// and leaves everything else as it was just before the second.
func TestGivingUpTwiceKeepsBothStates(t *testing.T) {
	t.Parallel()
	h, _, _ := givenUp(t, "enable "+units[2])
	h.states[UpdaterPath] = unitState{active: "inactive", enabled: "disabled"}
	out, err := runHost(h, lostKey+"\n\n\n", "restore", "--archive", lostFile)
	if err == nil || !strings.Contains(err.Error(), units[2]+" could not be switched on again") {
		t.Fatalf("%v\n%s", err, out)
	}
	h.refuses = nil
	if out, err = runHost(h, lostKey+"\n\n\n", "restore", "--archive", lostFile); err == nil || !strings.Contains(err.Error(), "Nothing was changed") {
		t.Fatalf("%v\n%s", err, out)
	}
	for name, want := range map[string]string{units[0]: "active enabled", units[2]: "active enabled", UpdaterPath: "inactive disabled"} {
		if u := h.states[name]; u.active+" "+u.enabled != want {
			t.Errorf("%s: %+v", name, u)
		}
	}
	if open := recordedState(t, h).Units; len(open) != 0 {
		t.Fatalf("%+v", open)
	}
}

// What can mend a server that does not start is never refused because of it.
func TestAServerThatStaysOffCanBeMended(t *testing.T) {
	t.Parallel()
	refused := "start " + units[0]

	h, _, _ := givenUp(t, refused)
	names := append(recordedState(t, h).Answers.AllowedHosts, "new.example.test")
	out, err := applyAnswers(h, `{"allowed_hosts":["`+strings.Join(names, `","`)+`"]}`)
	if err != nil || strings.Count(out, units[0]+" could not be switched on again") != 2 || !slices.Equal(recordedState(t, h).Answers.AllowedHosts, names) || len(recordedState(t, h).Units) == 0 {
		t.Fatalf("%v\n%s", err, out)
	}
	h.refuses = nil
	if out, err = runHost(h, "", "repair"); err != nil || len(recordedState(t, h).Units) != 0 || h.states[units[0]].active != "active" {
		t.Fatalf("%v\n%s", err, out)
	}

	h, b, _ := givenUp(t, refused)
	h.dbBusy = false
	h.refuses = func(w string) bool { return w == refused && h.servedBackup() == nil }
	if out, err = runHost(h, lostKey+"\n\n"+fakeID+"\n", "restore", "--archive", lostFile); err != nil || !strings.Contains(out, "could not be switched on again") {
		t.Fatalf("%v\n%s", err, out)
	}
	restoredCompletely(t, h, b)
	if s := recordedState(t, h); len(s.Units) != 0 {
		t.Fatalf("%+v", s)
	}
}

// What the refusal tells to type is accepted by the command it names, and the
// restore then works.
func TestTheSuggestedNamesAreAccepted(t *testing.T) {
	t.Parallel()
	h, b := replacement(t)
	s := recordedState(t, h)
	b.ca = testCA(t, func(c *x509.Certificate) {
		_, private, _ := net.ParseCIDR("192.0.2.0/24")
		c.PermittedDNSDomains, c.PermittedIPRanges = b.hosts, []*net.IPNet{private}
	})
	_, err := runHost(h, restoreYes, "restore", "--archive", lostFile)
	if err == nil {
		t.Fatal("not refused")
	}
	_, names, _ := strings.Cut(err.Error(), "console host names: ")
	names, _, _ = strings.Cut(names, "\n")
	hosts := strings.Split(names, ",")
	require(t, consoleNameRule(s.Answers.Listen, hosts, false))
	if !slices.Contains(hosts, "old.example.test") || len(slices.Compact(slices.Sorted(slices.Values(hosts)))) != len(hosts) {
		t.Error("suggested:", hosts)
	}
	if out, err := reconfigureHost(h, names+"\n\n\n\nyes\n", reconfigureRequest{terminal: true}); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if got := recordedState(t, h).Answers.AllowedHosts; !slices.Equal(got, hosts) {
		t.Fatal("recorded:", got)
	}
	if out, err := runHost(h, restoreYes, "restore", "--archive", lostFile); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	restoredCompletely(t, h, b)
}

// Restored data that do not start leave a complete installation: the same
// command tries again, another backup can take its place, and it can be removed,
// also with interruptions and a new installation afterwards.
func TestARestoredServerThatDoesNotStart(t *testing.T) {
	t.Parallel()
	broken := func(t *testing.T) (*fakeHost, *fakeBackup, []byte) {
		h, b := replacement(t)
		old := h.files[keyPath].data
		b.silent = true
		h.log = []string{"cannot listen"}
		out, err := runHost(h, restoreYes, "restore", "--archive", lostFile)
		if err == nil || !strings.Contains(err.Error(), "Run the same command again") || !strings.Contains(err.Error(), formerKept(t, h, old)) {
			t.Fatalf("%v\n%s", err, out)
		}
		wantAll(t, out, "cannot listen")
		return h, b, old
	}
	t.Run("again", func(t *testing.T) {
		t.Parallel()
		h, b, old := broken(t)
		b.silent = false
		_, err := runHost(h, "y\n", "restore", "--archive", lostFile)
		require(t, err)
		restoredCompletely(t, h, b)
		formerKept(t, h, old)
	})
	t.Run("another backup", func(t *testing.T) {
		t.Parallel()
		h, first, _ := broken(t)
		other := *first
		other.InstanceID, other.silent, other.CreatedAt = "inst_20570000000000000000beef", false, first.CreatedAt.Add(-time.Hour)
		h.backups["/root/other.vbackup"] = &other
		_, err := runHost(h, "\n"+lostKey+"\n\n"+lostID+"\n", "restore", "--archive", "/root/other.vbackup")
		require(t, err)
		restoredCompletely(t, h, &other)
		if len(asideFolders(h)) != 2 {
			t.Error("set aside:", asideFolders(h))
		}
	})
	d, _ := testRelease(t, "amd64")
	for _, purge := range []bool{false, true} {
		args := []string{"uninstall", "--purge"}[:1+map[bool]int{true: 1}[purge]]
		remove := func(h *fakeHost) (string, error) { return runHost(h, lostID+"\n", args...) }
		baseline, _, _ := broken(t)
		start := len(baseline.writes)
		out, err := remove(baseline)
		require(t, err)
		wantAll(t, out, asideFolders(baseline)[0])
		for i, action := range baseline.writes[start:] {
			for _, how := range []struct{ after, dies bool }{{false, true}, {true, true}, {false, false}, {true, false}} {
				t.Run(fmt.Sprintf("removed, purge=%t, %02d %s after=%t dies=%t", purge, i+1, action, how.after, how.dies), func(t *testing.T) {
					t.Parallel()
					h, b, old := broken(t)
					h.fail, h.after, h.dies = start+i+1, how.after, how.dies
					out, err := remove(h)
					// Without a purge, a signature that cannot be removed is named and stops nothing.
					if name, removal := strings.CutPrefix(action, "remove "); removal && !purge && !how.dies && strings.HasSuffix(name, ".sig.json") {
						require(t, err)
						wantAll(t, out, path.Base(name), "injected interruption")
					} else if err == nil {
						t.Fatal("not interrupted")
					}
					h.fail, h.dies = 0, false
					if out, err := remove(h); err != nil {
						t.Fatalf("%v\n%s", err, out)
					}
					if len(h.files) > 0 {
						formerKept(t, h, old)
					}
					b.silent = false
					if out, err := runHost(h, "\n\n\n", "install", "--release", d); err != nil {
						t.Fatalf("no new installation: %v\n%s", err, out)
					}
				})
			}
		}
	}
}

// A restore that ended while it was preparing leaves one folder, which status
// names and the next restore or removal deletes.
func TestAPreparedFolderIsNotLeftBehind(t *testing.T) {
	t.Parallel()
	for _, next := range []string{"restore", "uninstall", "purge"} {
		h, _ := replacement(t)
		interruptAfter(t, h, restoreYes, func(w string) bool { return w == "unpack backup" })
		prepared := recordedState(t, h).Prepared
		if folders := asideFolders(h); len(folders) != 1 || folders[0] != prepared {
			t.Fatal("prepared:", prepared, folders)
		}
		out, err := runHost(h, "", "status")
		require(t, err)
		wantAll(t, out, prepared)
		switch next {
		case "restore":
			_, err = runHost(h, restoreYes, "restore", "--archive", lostFile)
		case "uninstall":
			_, err = runHost(h, "", "uninstall")
		default:
			_, err = runHost(h, fakeID+"\n", "uninstall", "--purge")
		}
		require(t, err)
		if _, there := h.files[prepared]; there {
			t.Errorf("%s left %s", next, prepared)
		}
	}
}

// The service started, but that could not be written down. A later command never
// starts it on its own: somebody can have stopped it since.
func TestAnUnknownStartIsAskedAbout(t *testing.T) {
	t.Parallel()
	const refusedArchive = "/missing"
	unknown := func(t *testing.T) *fakeHost {
		h, _ := replacement(t)
		h.files[path.Join(defaultData, dbName+".lock")] = fakeEntry{fileState: fileState{mode: 0o600, owner: serviceOwner, links: 1}}
		h.dbBusy = true
		h.refuses = func(w string) bool {
			return w == "write "+statePath && slices.Contains(h.writes, "start "+units[0])
		}
		out, err := runHost(h, lostKey+"\n\n\n", "restore", "--archive", lostFile)
		if err == nil || !strings.Contains(err.Error(), "the result for "+units[0]+" could not be recorded") {
			t.Fatalf("%v\n%s", err, out)
		}
		if u := h.states[units[0]]; u.active != "active" {
			t.Fatalf("the service was not started: %+v", u)
		}
		if open := recordedState(t, h).Units; len(open) == 0 || open[0].Name != units[0] || !open[0].Trying {
			t.Fatalf("on record: %+v", open)
		}
		h.refuses, h.dbBusy, h.writes = nil, false, nil
		return h
	}
	stop := func(h *fakeHost) {
		u := h.states[units[0]]
		u.active = "inactive"
		h.states[units[0]] = u
	}
	next := func(h *fakeHost, in string) (string, bool) {
		out, _ := runHost(h, in, "restore", "--archive", refusedArchive)
		return out, slices.Contains(h.writes, "start "+units[0])
	}
	for _, tc := range []struct {
		name, in      string
		stopped       bool
		starts, asked bool
	}{
		{name: "it runs"},
		{name: "stopped, no", in: "n\n", stopped: true, asked: true},
		{name: "stopped, enter", in: "\n", stopped: true, asked: true},
		{name: "stopped, yes", in: "y\n", stopped: true, asked: true, starts: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := unknown(t)
			if tc.stopped {
				stop(h)
			}
			out, started := next(h, tc.in)
			if started != tc.starts || strings.Contains(out, "Switch it on again?") != tc.asked {
				t.Fatalf("started %t\n%s", started, out)
			}
			if open := recordedState(t, h).Units; len(open) != 0 {
				t.Fatalf("still on record: %+v", open)
			}
		})
	}
	t.Run("nobody answers", func(t *testing.T) {
		h := unknown(t)
		stop(h)
		if out, started := next(h, ""); started || !strings.Contains(out, units[0]+" was left as it is") {
			t.Fatalf("started %t\n%s", started, out)
		}
		if open := recordedState(t, h).Units; len(open) == 0 || !open[0].Trying {
			t.Fatalf("on record: %+v", open)
		}
	})
	t.Run("the start cannot be announced", func(t *testing.T) {
		h, _, _ := givenUp(t, "start "+units[0])
		h.writes = nil
		h.refuses = func(w string) bool { return w == "write "+statePath }
		if out, started := next(h, ""); started || !strings.Contains(out, "was not switched on again, because that could not be recorded") {
			t.Fatalf("started %t\n%s", started, out)
		}
		h.refuses = nil
		if _, started := next(h, ""); !started || len(recordedState(t, h).Units) != 0 {
			t.Fatal("a start that never happened was not repeated")
		}
	})
}
