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
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/app"
	"github.com/Rismondo-NET/VERNIMP/internal/backup"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/logging"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

// realDataHost is a fake host whose key and database are real: the server is
// initialized, started, backed up and restored with the code of the product.
type realDataHost struct {
	*fakeHost
	token      vault.Secret
	keyVersion uint32 // of a server whose configuration sets one
}

// onDisk copies the key and the data directory of the host into a real folder.
func (h *realDataHost) onDisk(cfg app.Config) (app.Config, string) {
	dir := h.t.TempDir()
	for name, e := range h.files {
		if rel, ok := strings.CutPrefix(name, defaultData+"/"); ok && e.mode.IsRegular() && !strings.Contains(rel, "/") {
			require(h.t, os.WriteFile(filepath.Join(dir, rel), e.data, 0o600))
		}
	}
	key := filepath.Join(h.t.TempDir(), "kek")
	if e, ok := h.files[keyPath]; ok {
		require(h.t, os.WriteFile(key, e.data, 0o600))
	}
	if h.keyVersion != 0 {
		cfg.KEKVersion = h.keyVersion
	}
	cfg.Database, cfg.KEKFile, cfg.KEKSourceFile = filepath.Join(dir, dbName), key, ""
	return cfg, dir
}

func (h *realDataHost) back(dir, to string, u owner) {
	entries, err := os.ReadDir(dir)
	require(h.t, err)
	for _, gone := range []string{"-wal", "-shm"} {
		delete(h.files, path.Join(to, dbName+gone))
	}
	for _, e := range entries {
		if e.Type().IsRegular() && e.Name() != dataMarker {
			raw, err := os.ReadFile(filepath.Join(dir, e.Name()))
			require(h.t, err)
			h.files[path.Join(to, e.Name())] = fakeEntry{fileState: fileState{mode: 0o600, owner: u, links: 1}, data: raw}
		}
	}
}

func (h *realDataHost) config() app.Config {
	var cfg app.Config
	require(h.t, decode(h.files[configPath].data, &cfg))
	return cfg
}

func (h *realDataHost) initialize(ctx context.Context, cfg app.Config, run initRun) (app.InitIdentity, vault.Secret, error) {
	var id app.InitIdentity
	disk, dir := h.onDisk(cfg)
	err := app.Init(ctx, disk, app.InitOptions{Stdout: io.Discard, Token: &h.token, Log: logging.New(io.Discard, 0), Clock: run.clk, Version: run.version, Identity: &id, Euid: func() int { return -1 }})
	if err != nil {
		return id, h.token, err
	}
	h.back(dir, defaultData, rootOwner)
	h.back(filepath.Dir(disk.KEKFile), path.Dir(keyPath), rootOwner)
	return id, h.token, nil
}

// serve starts the server on the data of this host.
func (h *realDataHost) serve(ctx context.Context, clk clock.Clock, use func(*app.App)) error {
	cfg, dir := h.onDisk(h.config())
	cfg.Listen, cfg.WorkerListen = "127.0.0.1:0", ""
	a, err := app.New(ctx, cfg, app.Options{Offline: true, Clock: clk, Log: logging.New(io.Discard, 0), Version: "1.2.3", HostResolvers: func() []string { return nil }})
	if err != nil {
		return err
	}
	use(a)
	if err := a.Close(); err != nil {
		return err
	}
	h.back(dir, defaultData, serviceOwner)
	return nil
}

func (h *realDataHost) health(ctx context.Context, clk clock.Clock, _ Answers, ca []byte, _ string) (bootstrap bool, err error) {
	if h.states[units[0]].active != "active" {
		return false, errors.New("the service does not run")
	}
	var otherCA error
	err = h.serve(ctx, clk, func(a *app.App) {
		if !bytes.Equal(bytes.TrimSpace(ca), bytes.TrimSpace(a.CA.CertificatePEM())) {
			otherCA = errors.New("another CA")
		}
		var people int
		require(h.t, a.DB.SQL().QueryRow(`SELECT count(*) FROM users`).Scan(&people))
		bootstrap = people == 0
	})
	if err = errors.Join(err, otherCA); err != nil {
		h.t.Log("the server does not answer:", err)
	}
	return bootstrap, err
}

// databaseInstance looks into the real database of the stopped server.
func (h *realDataHost) databaseInstance(ctx context.Context, dir string, expected fileState, scratch string) (string, int, error) {
	if _, _, err := h.fakeHost.databaseInstance(ctx, dir, expected, scratch); errors.Is(err, errDataIdentity) {
		return "", 0, err
	}
	name := filepath.Join(h.t.TempDir(), dbName)
	require(h.t, os.WriteFile(name, h.files[path.Join(dir, dbName)].data, 0o600))
	return readInstance(ctx, name)
}

func (h *realDataHost) backupManifest(ctx context.Context, name string) (backup.Manifest, error) {
	return backup.ReadManifest(ctx, name)
}

func (h *realDataHost) restoreData(ctx context.Context, run restoreRun) (restoredData, error) {
	dir := h.t.TempDir()
	key := filepath.Join(h.t.TempDir(), "key")
	require(h.t, os.WriteFile(key, h.files[run.key].data, 0o600))
	if e, ok := h.files[path.Join(run.dir, ledgerName)]; ok {
		require(h.t, os.WriteFile(filepath.Join(dir, ledgerName), e.data, 0o600))
	}
	place := run.dir
	run.dir, run.key = dir, key
	r, err := restoreInto(ctx, run, func(*os.File) error { return nil })
	if err == nil {
		h.back(dir, place, run.service)
	}
	return r, err
}

func (h *realDataHost) run(clk clock.Clock, in string, args ...string) (string, error) {
	var out bytes.Buffer
	c := command{host: h, in: bufio.NewScanner(strings.NewReader(in)), out: &out, clk: clk, verbose: true}
	err := c.run(context.Background(), args)
	return out.String(), err
}

func realInstallation(t *testing.T, clk clock.Clock, keyVersion uint32) *realDataHost {
	t.Helper()
	d, _ := testRelease(t, "amd64")
	h := &realDataHost{fakeHost: fresh(t), keyVersion: keyVersion}
	archive, sum := testArchive(t, d, "amd64")
	out, err := h.run(clk, "\n\n\ny\n", "install", "--release", d, "--archive", archive, "--expect-sha256", sum, "--allow-unsigned-development")
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	return h
}

// Install, work, back up, lose the server, install a new one, restore with one
// command, and sign in with the account of the lost server.
func TestALostServerComesBackWithItsAccounts(t *testing.T) {
	t.Parallel()
	for name, version := range map[string]uint32{"ordinary": 0, "another key version": 2} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			lostServerComesBack(t, version)
		})
	}
}

func lostServerComesBack(t *testing.T, keyVersion uint32) {
	ctx, clk := t.Context(), fakeClock()
	const user = "operator"
	password := vault.SecretString(strings.Repeat("invented ", 4))

	lost := realInstallation(t, clk, keyVersion)
	require(t, lost.serve(ctx, clk, func(a *app.App) {
		_, err := a.Auth.Bootstrap(ctx, lost.token, user, password)
		require(t, err)
	}))
	lostID, lostCA := recordedState(t, lost.fakeHost).Instance, lost.files[caPath].data
	cfg, _ := lost.onDisk(lost.config())
	media := t.TempDir()
	rec, err := backup.Create(ctx, backup.CreateOptions{Database: cfg.Database, Out: media, Clock: clk, ServerVersion: "1.2.3", KEKFile: cfg.KEKFile, KEKVersion: cfg.KEKVersion})
	require(t, err)
	archive := filepath.Join(media, rec.Name)
	raw, err := os.ReadFile(archive)
	require(t, err)
	cut := filepath.Join(media, "cut.vbackup")
	require(t, os.WriteFile(cut, raw[:len(raw)-700], 0o600))
	clk.Advance(48 * time.Hour)

	h := realInstallation(t, clk, 0)
	fresh := recordedState(t, h.fakeHost).Instance
	h.files[lostKey] = fakeEntry{fileState: fileState{mode: 0o600, owner: rootOwner, links: 1}, data: lost.files[keyPath].data}
	h.files["/media/key/other"] = fakeEntry{fileState: fileState{mode: 0o600, owner: rootOwner, links: 1}, data: h.files[keyPath].data}
	h.files["/media/key/short"] = fakeEntry{fileState: fileState{mode: 0o600, owner: rootOwner, links: 1}, data: []byte("cut")}
	if fresh == lostID {
		t.Fatal("both servers are the same instance")
	}
	before, formerKey := snapshot(h.fakeHost), h.files[keyPath].data
	for name, tc := range map[string]struct{ archive, in, want string }{
		"another key": {archive, "/media/key/other\n\n\n", "the key does not belong to this backup"},
		"short key":   {archive, "/media/key/short\n\n\n", "the original key file"},
		"cut archive": {cut, restoreYes, "incomplete"},
	} {
		if out, err := h.run(clk, tc.in, "restore", "--archive", tc.archive); err == nil || !strings.Contains(err.Error(), tc.want) || !strings.Contains(err.Error(), "Nothing was changed") {
			t.Fatalf("%s: %v\n%s", name, err, out)
		}
		sameSnapshot(t, before, snapshot(h.fakeHost))
	}

	answers := restoreYes
	if keyVersion != 0 {
		// Without the version of the lost server its key does not fit.
		if _, err := h.run(clk, restoreYes, "restore", "--archive", archive); err == nil || !strings.Contains(err.Error(), "kek_version") {
			t.Fatalf("the key version is not named: %v", err)
		}
		var cfg map[string]any
		require(t, decode(h.files[configPath].data, &cfg))
		cfg["kek_version"] = keyVersion
		e := h.files[configPath]
		e.data = jsonFile(cfg)
		h.files[configPath] = e
		answers = lostKey + "\n\n" + fresh + "\n" // this simulated server reads the file at each question
	}
	out, err := h.run(clk, answers, "restore", "--archive", archive)
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	wantAll(t, out, lostID, "9 Dec 2026", "Sign in with your previous account")
	if s := recordedState(t, h.fakeHost); s.Instance != lostID || s.Phase != installed || s.Restore != nil {
		t.Errorf("recorded: %+v", s)
	}
	if !bytes.Equal(h.files[caPath].data, lostCA) || !bytes.Equal(h.files[keyPath].data, lost.files[keyPath].data) {
		t.Error("the CA certificate or the key is not that of the lost server")
	}
	for _, name := range []string{dbName, dbName + ".audit-anchor"} {
		if e := h.files[path.Join(defaultData, name)]; e.owner != serviceOwner || e.mode != fs.FileMode(0o600) {
			t.Errorf("%s belongs to %v with %v", name, e.owner, e.mode)
		}
	}
	require(t, h.serve(ctx, clk, func(a *app.App) {
		if _, err := a.Auth.Login(ctx, user, password, "restore-test"); err != nil {
			t.Error("the previous account cannot sign in:", err)
		}
		if waits, err := backup.Quarantined(ctx, a.DB.SQL()); err != nil || !waits {
			t.Error("the restored server does not wait for its review", err)
		}
	}))
	if folder := asideFolders(h.fakeHost); len(folder) != 1 || !strings.Contains(out, folder[0]) || !bytes.Equal(h.files[folder[0]+"/kek"].data, formerKey) {
		t.Error("the former data and key are not kept:", folder)
	}
}

// Follow the runbook on one machine, with two fixture releases. The newer
// installation and its backups are set aside together before installing the
// earlier release. Only the pre-update snapshot can go back.
func TestReturnToAnEarlierRelease(t *testing.T) {
	ctx, clk := t.Context(), fakeClock()
	const newer = "1.2.4"
	h := realInstallation(t, clk, 0)
	password := vault.SecretString(strings.Repeat("invented ", 4))
	require(t, h.serve(ctx, clk, func(a *app.App) {
		_, err := a.Auth.Bootstrap(ctx, h.token, "operator", password)
		require(t, err)
	}))
	id := recordedState(t, h.fakeHost).Instance
	cfg, _ := h.onDisk(h.config())
	media := filepath.Join(t.TempDir(), "vernimp."+newer, "update_fixture")
	require(t, os.MkdirAll(media, 0o700))
	take := func(version string) string {
		rec, err := backup.Create(ctx, backup.CreateOptions{Database: cfg.Database, Out: media, Clock: clk, ServerVersion: version, KEKFile: cfg.KEKFile, KEKVersion: cfg.KEKVersion})
		require(t, err)
		return filepath.Join(media, rec.Name)
	}
	before := filepath.Join(media, "before.vbackup")
	require(t, os.Rename(take(testVersion), before))
	switchRelease(t, h.fakeHost, newer, true)
	after := take(newer)
	run := func(in string, args ...string) string {
		t.Helper()
		out, err := h.run(clk, in, args...)
		if err != nil {
			t.Fatalf("%s: %v\n%s", args[0], err, out)
		}
		return out
	}
	wantAll(t, run("", "status"), newer, "installed")
	wantAll(t, run("", "uninstall"), "The console no longer runs")
	for _, dir := range []string{configDir, optDir, defaultData} {
		require(t, h.moveData(dir, dir+"."+newer))
	}
	d, _ := testRelease(t, "amd64")
	archive, sum := testArchive(t, d, "amd64")
	run("\n\n\ny\n", "install", "--release", d, "--archive", archive, "--expect-sha256", sum, "--allow-unsigned-development")
	const answers = configDir + "." + newer + "/kek\n\n\n"
	fresh := snapshot(h.fakeHost)
	if _, err := h.run(clk, answers, "restore", "--archive", after); err == nil || !strings.Contains(err.Error(), "Update this server to "+newer) {
		t.Fatalf("accepted a newer backup or gave no way forward: %v", err)
	}
	sameSnapshot(t, fresh, snapshot(h.fakeHost))
	wantAll(t, run(answers, "restore", "--archive", before), id, "Sign in with your previous account")
	if s := recordedState(t, h.fakeHost); s.Instance != id || s.Version != testVersion || s.Phase != installed {
		t.Fatal("wrong installation after going back")
	}
	restored := snapshot(h.fakeHost)
	for _, file := range []string{configDir + "." + newer + "/kek", defaultData + "." + newer + "/" + dbName} {
		if restored[file] != fresh[file] || len(h.files[file].data) == 0 {
			t.Fatalf("lost the saved copy of %s", file)
		}
	}
	require(t, h.serve(ctx, clk, func(a *app.App) {
		_, err := a.Auth.Login(ctx, "operator", password, "rollback-test")
		require(t, err)
		if waits, err := backup.Quarantined(ctx, a.DB.SQL()); err != nil || !waits {
			t.Fatal("returned to service without review", err)
		}
	}))
}
