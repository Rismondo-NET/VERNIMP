package installer

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/app"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/dbfixture"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

func TestNativePlatformBoundary(t *testing.T) {
	t.Parallel()
	prod := newHost()
	if runtime.GOOS == "windows" {
		if prod.info(context.Background()).root {
			t.Fatal("Windows must not enable privileged host actions")
		}
		if err := prod.prepareInit(app.Config{}, io.Discard, fakeClock()); !errors.Is(err, errors.ErrUnsupported) {
			t.Fatal("Windows native initialization did not refuse", err)
		}
	} else {
		t.Run("root-controlled parents", testLinuxTrustedParentsAndProductionRoot)
		t.Run("the opened file is what is judged", testLinuxReadTrustedJudgesTheOpenedFile)
		t.Run("atomic write and links", testLinuxSafeFilesAndAtomicReplacement)
		t.Run("data marker", testLinuxDataMarker)
		t.Run("purge rename", testLinuxPurgeRename)
		t.Run("recorded release", testLinuxRecordedRelease)
		t.Run("exclusive database lock", testLinuxDatabaseLockExclusiveAndNoLinks)
		t.Run("orphan preservation", testLinuxPreservesOrphanKeys)
		t.Run("marker trust rules", testLinuxMarkerTrust)
		t.Run("data directory pin", testLinuxDataDirectoryPin)
		t.Run("clear quarantine", testLinuxClearQuarantine)
		t.Run("database instance", testLinuxDatabaseInstance)
		t.Run("remove marker", testLinuxRemoveMarker)
		t.Run("marker without O_TMPFILE", testLinuxMarkerWithoutTmpfile)
	}
}

func tempLinuxHost(t *testing.T) (platformHost, owner) {
	return newHost().withTrust(t.TempDir(), os.Geteuid()), owner{os.Geteuid(), os.Getegid()}
}

func testLinuxTrustedParentsAndProductionRoot(t *testing.T) {
	h, own := tempLinuxHost(t)
	root, _ := h.trustPolicy()
	prod := newHost()
	if p, uid := prod.trustPolicy(); p != "/" || uid != 0 {
		t.Fatal("production policy is not rooted at / with uid 0")
	}
	sub := filepath.Join(root, "parent")
	require(t, os.Mkdir(sub, 0o700))
	name := filepath.Join(sub, "file")
	require(t, h.trustedParent(name))
	other := h.withTrust(root, own.uid+1)
	if other.trustedParent(name) == nil {
		t.Fatal("wrong owner passed")
	}
	require(t, os.Chmod(sub, 0o770))
	if err := h.trustedParent(name); err == nil || !strings.Contains(err.Error(), "0770") || !strings.Contains(err.Error(), "uid ") || !strings.Contains(err.Error(), "can no longer be trusted") || !strings.Contains(err.Error(), "remove group/other write permissions") {
		t.Fatal("unsafe parent not refused with observation and recovery", err)
	}
	link := filepath.Join(root, "link")
	require(t, os.Symlink(sub, link))
	if h.trustedParent(filepath.Join(link, "file")) == nil {
		t.Fatal("symlink parent passed")
	}
	if prod.trustedParent(name) == nil {
		t.Fatal("production accepted non-root-controlled temp tree")
	}
}

func testLinuxSafeFilesAndAtomicReplacement(t *testing.T) {
	h, own := tempLinuxHost(t)
	root, _ := h.trustPolicy()
	dest := filepath.Join(root, "data")
	require(t, h.write(dest, []byte("old"), 0o600, own))
	old, err := os.Open(dest)
	require(t, err)
	defer old.Close()
	require(t, h.write(dest, []byte("new"), 0o640, own))
	kept, err := io.ReadAll(old)
	require(t, err)
	now, err := h.read(dest, 3)
	require(t, err)
	st, err := h.inspect(dest)
	require(t, err)
	if string(kept) != "old" || string(now) != "new" || st.mode.Perm() != 0o640 || st.owner != own {
		t.Fatal("write did not replace inode and preserve metadata")
	}
	// Inject a rename failure after the temp has been fully written via
	// the native syscall boundary; ownership failures depend on root status.
	if err := h.writeWithRename(dest, []byte("failed write"), 0o640, own, func(from, to string) error {
		if from != writeTemp(dest) || to != dest {
			t.Fatal("unexpected rename paths", from, to)
		}
		pending, err := os.ReadFile(from)
		require(t, err)
		if string(pending) != "failed write" {
			t.Fatal("rename attempted before write")
		}
		return syscall.EIO
	}); !errors.Is(err, syscall.EIO) {
		t.Fatal("rename failure not propagated", err)
	}
	now, err = h.read(dest, 3)
	require(t, err)
	if string(now) != "new" {
		t.Fatal("failed write replaced published bytes")
	}
	if _, err := h.inspect(writeTemp(dest)); !errors.Is(err, fs.ErrNotExist) {
		t.Fatal("failed write left a temp file", err)
	}
	for _, hard := range []bool{false, true} {
		link := filepath.Join(root, "alias")
		if hard {
			require(t, os.Link(dest, link))
		} else {
			require(t, os.Symlink(dest, link))
		}
		if _, err := h.read(link, 64); err == nil || h.write(link, []byte("change"), 0o600, own) == nil || h.metadata(link, 0o600, own) == nil {
			t.Fatalf("linked file accepted (hard=%t)", hard)
		}
		require(t, os.Remove(link))
	}
}

func TestLinuxSystemdAndAccountRecordedText(t *testing.T) {
	t.Parallel()
	commandErr := errors.New("systemctl failed")
	for _, tc := range []struct {
		output string
		err    error
		want   unitState
		ok     bool
	}{
		{"ActiveState=active\nLoadState=loaded\nFragmentPath=/etc/systemd/system/vernimpd.service\nUnitFileState=enabled", nil, unitState{"loaded", "active", "enabled", unitDir + units[0]}, true},
		{"LoadState=not-found\nActiveState=inactive\nFragmentPath=\nUnitFileState=", commandErr, unitState{load: "not-found", active: "inactive"}, true},
		{"LoadState=loaded", nil, unitState{}, false}, {"LoadState=not-found\nActiveState=active", commandErr, unitState{}, false},
		{"", commandErr, unitState{}, false},
	} {
		got, err := parseUnit(tc.output, tc.err)
		if (err == nil) != tc.ok || got != tc.want {
			t.Errorf("unit parse: %+v, %v", got, err)
		}
	}
	u, g := &user.User{Uid: "991", Gid: "992"}, &user.Group{Name: account, Gid: "992"}
	const passwd = "vernimp:x:991:992::/srv/vernimp:/usr/sbin/nologin"
	got, err := parseAccount(u, g, passwd)
	require(t, err)
	if got != (owner{991, 992}) {
		t.Fatal("wrong ids")
	}
	for _, line := range []string{"other:x:991:992::/srv/vernimp:/usr/sbin/nologin", "vernimp:x:990:992::/srv/vernimp:/usr/sbin/nologin", "vernimp:x:991:992::/srv/vernimp:/bin/bash", passwd + "\n" + passwd} {
		if _, err := parseAccount(u, g, line); err == nil {
			t.Fatal("accepted unsafe passwd entry")
		}
	}
	for _, group := range []*user.Group{{Name: account, Gid: "1"}, {Name: "else", Gid: "992"}} {
		if _, err := parseAccount(u, group, passwd); err == nil {
			t.Fatal("accepted mismatched group")
		}
	}
	if _, err := parseAccount(&user.User{Uid: "0", Gid: "0"}, &user.Group{Name: account, Gid: "0"}, "vernimp:x:0:0::/srv/vernimp:/usr/sbin/nologin"); err == nil {
		t.Fatal("root service account accepted")
	}
}

func TestLinuxNativeCommandAllowlistAndEnvironment(t *testing.T) {
	t.Parallel()
	for _, prg := range []string{"systemctl", "/bin/sh", "/tmp/systemctl"} {
		if _, err := hostCommandEnvironment(prg, []string{"show"}); err == nil || !strings.Contains(err.Error(), "unapproved") {
			t.Fatal("command not refused", err)
		}
	}
	if _, err := hostCommandEnvironment("/usr/bin/systemctl", nil); err == nil {
		t.Fatal("empty argument list not refused")
	}
	env, err := hostCommandEnvironment("/usr/bin/systemctl", []string{"show", "--", units[0]})
	require(t, err)
	if !reflect.DeepEqual(env, []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL=C", "SYSTEMD_PAGER=cat", "SYSTEMD_COLORS=0"}) {
		t.Fatal("unexpected command boundary")
	}
}

func testLinuxDataMarker(t *testing.T) {
	h, own := tempLinuxHost(t)
	root, _ := h.trustPolicy()
	dir := filepath.Join(root, "data")
	const markerValue = "0123456789abcdef0123456789abcdef"
	marker := filepath.Join(dir, dataMarker)
	for _, mode := range []fs.FileMode{0o700, 0o750} {
		require(t, os.Mkdir(dir, mode))
		require(t, os.Chmod(dir, mode))
		state, err := h.inspect(dir)
		require(t, err)
		require(t, h.writeDataMarker(dir, state, markerValue))
		st, err := h.inspect(marker)
		require(t, err)
		if st.owner.uid != own.uid || st.mode != 0o600 || st.links != 1 {
			t.Fatalf("bad marker metadata: %+v", st)
		}
		got, err := h.readDataMarker(dir, state)
		if err != nil || got != markerValue {
			t.Fatal("could not read marker", err)
		}
		if err := h.writeDataMarker(dir, state, strings.Repeat("f", 32)); err == nil {
			t.Fatal("marker could be replaced")
		}
		alias := filepath.Join(root, "alias")
		require(t, os.Link(marker, alias))
		if _, err := h.readDataMarker(dir, state); err == nil {
			t.Fatal("hard-linked marker accepted")
		}
		require(t, os.Remove(marker))
		require(t, os.Symlink(alias, marker))
		if _, err := h.readDataMarker(dir, state); err == nil {
			t.Fatal("symlink marker accepted")
		}
		require(t, os.Remove(marker))
		require(t, os.Remove(alias))
		require(t, os.Remove(dir))
	}
}

func testLinuxPurgeRename(t *testing.T) {
	h, _ := tempLinuxHost(t)
	root, _ := h.trustPolicy()
	from, to := filepath.Join(root, "live"), filepath.Join(root, "quarantine")
	require(t, os.Mkdir(from, 0o700))
	require(t, os.Symlink(filepath.Join(root, "missing"), to))
	if err := h.moveData(from, to); !errors.Is(err, syscall.EEXIST) {
		t.Fatal("rename did not preserve existing destination", err)
	}
	require(t, os.Remove(to))
	require(t, h.moveData(from, to))
	if _, err := h.inspect(from); !errors.Is(err, fs.ErrNotExist) {
		t.Fatal("source was not moved", err)
	}
	st, err := h.inspect(to)
	require(t, err)
	if !st.mode.IsDir() {
		t.Fatal("destination did not receive directory")
	}
	// A restore moves the data into a private folder and the new ones out of one.
	private := filepath.Join(root, "aside")
	require(t, os.Mkdir(private, 0o700))
	inside := filepath.Join(private, "data")
	require(t, h.moveData(to, inside))
	if err := h.moveData(to, from); !errors.Is(err, fs.ErrNotExist) {
		t.Fatal("a missing folder was moved", err)
	}
	require(t, h.moveData(inside, from))
	open := filepath.Join(root, "open")
	require(t, os.Mkdir(open, 0o700))
	require(t, os.Chmod(open, 0o777))
	if err := h.moveData(from, filepath.Join(open, "data")); err == nil {
		t.Fatal("moved into a folder others may write")
	}
}

func testLinuxDatabaseLockExclusiveAndNoLinks(t *testing.T) {
	h, _ := tempLinuxHost(t)
	root, _ := h.trustPolicy()
	dir := filepath.Join(root, "data")
	require(t, os.Mkdir(dir, 0o700))
	file := filepath.Join(dir, dbName+".lock")
	require(t, os.WriteFile(file, nil, 0o600))
	held, err := h.lockData(dir)
	require(t, err)
	if again, err := h.lockData(dir); err == nil {
		again.Close()
		t.Fatal("got second lock")
	}
	require(t, held.Close())
	again, err := h.lockData(dir)
	require(t, err)
	require(t, again.Close())
	alias := filepath.Join(root, "alias")
	require(t, os.Link(file, alias))
	if held, err := h.lockData(dir); err == nil {
		held.Close()
		t.Fatal("locked hard linked file")
	}
	require(t, os.Remove(file))
	require(t, os.Symlink(alias, file))
	if held, err := h.lockData(dir); err == nil {
		held.Close()
		t.Fatal("locked symbolic link")
	}
}

func testLinuxPreservesOrphanKeys(t *testing.T) {
	h, _ := tempLinuxHost(t)
	root, _ := h.trustPolicy()
	cfg := app.Config{Database: filepath.Join(root, dbName), KEKSourceFile: filepath.Join(root, "kek")}
	live := cfg.KEKSourceFile
	key := make([]byte, 32)
	_, err := rand.Read(key)
	require(t, err)
	require(t, os.WriteFile(live, key, 0o600))
	duplicate := live + ".new-001122334455"
	temporary := live + ".new-aabbccddeeff"
	require(t, os.Link(live, duplicate))
	require(t, os.WriteFile(temporary, key, 0o600))
	var out bytes.Buffer
	clk := fakeClock()
	require(t, h.prepareInit(cfg, &out, clk))
	saved := live + ".orphan-" + clk.Now().UTC().Format("20060102T150405.000000000Z")
	for _, p := range []string{saved, saved + "-aabbccddeeff"} {
		data, err := h.read(p, 32)
		require(t, err)
		if !bytes.Equal(data, key) || !strings.Contains(out.String(), p) {
			t.Fatal("orphan not preserved and reported")
		}
	}
	for _, p := range []string{live, duplicate, temporary} {
		if _, err := h.inspect(p); !errors.Is(err, fs.ErrNotExist) {
			t.Fatal("old name retained", err)
		}
	}
	require(t, os.WriteFile(live, key, 0o600))
	if err := h.prepareInit(cfg, &out, clk); !errors.Is(err, syscall.EEXIST) {
		t.Fatal("orphan destination was overwritten", err)
	}
	require(t, os.WriteFile(cfg.Database+"-wal", nil, 0o600))
	if err := h.prepareInit(cfg, &out, clk); err == nil || !strings.Contains(err.Error(), "database artifacts") {
		t.Fatal("orphan moved despite sidecar", err)
	}
	if b, err := h.read(live, 32); err != nil || !bytes.Equal(b, key) {
		t.Fatal("key lost in refusal")
	}
}

type secretInitError struct{ value vault.Secret }

func (e secretInitError) Error() string { return string(e.value.Reveal()) }

func TestLinuxInitDiagnosticWithholdsSecret(t *testing.T) {
	t.Parallel()
	raw := make([]byte, 32)
	_, err := rand.Read(raw)
	require(t, err)
	hidden := secretInitError{vault.NewSecret(raw)}
	var terminal bytes.Buffer
	_, err = terminal.WriteString(initFailure(hidden).Error())
	require(t, err)
	if bytes.Contains(terminal.Bytes(), raw) || !strings.Contains(terminal.String(), "withheld") {
		t.Fatal("structured secret diagnostic reached output")
	}
	if got := initFailure(errors.New("database already locked")).Error(); !strings.Contains(got, "database already locked") {
		t.Fatal("lost safe diagnostic")
	}
}

func TestInstallShellForwardsArguments(t *testing.T) {
	t.Parallel()
	dir := filepath.Join(t.TempDir(), "release with spaces")
	require(t, os.MkdirAll(filepath.Join(dir, "deploy"), 0o700))
	shell, err := os.ReadFile(filepath.Join("..", "..", "deploy", "install.sh"))
	require(t, err)
	require(t, os.WriteFile(filepath.Join(dir, "deploy", "install.sh"), shell, 0o700))
	require(t, os.WriteFile(filepath.Join(dir, "vernimp-installer"), []byte("#!/bin/sh\nprintf '%s\\n' \"$@\"\n"), 0o700))
	shellPath, script := "/bin/sh", filepath.Join(dir, "deploy", "install.sh")
	wantDir, err := filepath.EvalSymlinks(dir)
	require(t, err)
	if runtime.GOOS == "windows" {
		gitExec, err := exec.Command("git", "--exec-path").Output()
		require(t, err)
		gitRoot := filepath.Join(strings.TrimSpace(string(gitExec)), "..", "..", "..")
		shellPath = filepath.Join(gitRoot, "bin", "sh.exe")
		posix, err := exec.Command(filepath.Join(gitRoot, "usr", "bin", "cygpath.exe"), "-u", wantDir).Output()
		require(t, err)
		wantDir = strings.TrimSpace(string(posix))
	}
	output, err := exec.Command(shellPath, script, "--answers", "answers with space.json", "--archive", "package with space.tar.gz").CombinedOutput()
	require(t, err)
	want := []string{"install", "--release", wantDir, "--answers", "answers with space.json", "--archive", "package with space.tar.gz", ""}
	if string(output) != strings.Join(want, "\n") {
		t.Fatalf("wrong argument vector: %q", output)
	}
}

func TestUsableMarkerRules(t *testing.T) {
	t.Parallel()
	good := fileState{mode: 0o600, owner: owner{7, 7}, links: 1}
	if !usableMarker(good, 7) {
		t.Fatal("a private single-link file of the trusted uid was refused")
	}
	for name, st := range map[string]fileState{
		"other owner": {mode: 0o600, owner: owner{8, 7}, links: 1},
		"mode 0640":   {mode: 0o640, owner: owner{7, 7}, links: 1},
		"mode 0644":   {mode: 0o644, owner: owner{7, 7}, links: 1},
		"mode 0700":   {mode: 0o700, owner: owner{7, 7}, links: 1},
		"setuid":      {mode: 0o600 | fs.ModeSetuid, owner: owner{7, 7}, links: 1},
		"two links":   {mode: 0o600, owner: owner{7, 7}, links: 2},
		"symlink":     {mode: 0o600 | fs.ModeSymlink, owner: owner{7, 7}, links: 1},
		"directory":   {mode: 0o600 | fs.ModeDir, owner: owner{7, 7}, links: 1},
	} {
		if usableMarker(st, 7) {
			t.Errorf("%s accepted", name)
		}
	}
}

func testLinuxMarkerTrust(t *testing.T) {
	h, _ := tempLinuxHost(t)
	root, _ := h.trustPolicy()
	dir := filepath.Join(root, "data")
	require(t, os.Mkdir(dir, 0o700))
	state, err := h.inspect(dir)
	require(t, err)
	marker := filepath.Join(dir, dataMarker)
	const markerValue = "0123456789abcdef0123456789abcdef"
	for _, mode := range []fs.FileMode{0o644, 0o640, 0o700, 0o666} {
		require(t, os.WriteFile(marker, []byte(markerValue), 0o600))
		require(t, os.Chmod(marker, mode))
		if _, err := h.readDataMarker(dir, state); !errors.Is(err, errDataIdentity) {
			t.Errorf("marker with mode %#o accepted: %v", mode, err)
		}
		require(t, os.Remove(marker))
	}
	if os.Geteuid() == 0 {
		// Only root can hand the file to another uid; the rule itself is also
		// tested for every uid in TestUsableMarkerRules.
		require(t, os.WriteFile(marker, []byte(markerValue), 0o600))
		require(t, os.Chown(marker, 12345, 12345))
		if _, err := h.readDataMarker(dir, state); !errors.Is(err, errDataIdentity) {
			t.Error("a marker owned by the service uid was accepted")
		}
		require(t, os.Remove(marker))
	}
	require(t, os.WriteFile(marker, []byte("not a token"), 0o600))
	if _, err := h.readDataMarker(dir, state); !errors.Is(err, errDataIdentity) {
		t.Error("malformed marker accepted")
	}
}

func testLinuxDataDirectoryPin(t *testing.T) {
	h, _ := tempLinuxHost(t)
	root, _ := h.trustPolicy()
	dir := filepath.Join(root, "data")
	require(t, os.Mkdir(dir, 0o700))
	state, err := h.inspect(dir)
	require(t, err)
	require(t, h.writeDataMarker(dir, state, "0123456789abcdef0123456789abcdef"))
	for name, wrong := range map[string]fileState{"inode": {ino: state.ino + 1, dev: state.dev}, "device": {ino: state.ino, dev: state.dev + 1}} {
		wrong.mode, wrong.owner = state.mode, state.owner
		if _, err := h.readDataMarker(dir, wrong); !errors.Is(err, errDataIdentity) {
			t.Errorf("a directory with another %s was read: %v", name, err)
		}
		if err := h.writeDataMarker(dir, wrong, strings.Repeat("a", 32)); !errors.Is(err, errDataIdentity) {
			t.Errorf("a marker was written into a directory with another %s: %v", name, err)
		}
		if err := h.removeDataMarker(dir, wrong); !errors.Is(err, errDataIdentity) {
			t.Errorf("a marker was removed from a directory with another %s: %v", name, err)
		}
	}
	if _, err := h.readDataMarker(dir, state); err != nil {
		t.Fatal("marker lost to a refusal", err)
	}
}

func testLinuxClearQuarantine(t *testing.T) {
	h, own := tempLinuxHost(t)
	root, _ := h.trustPolicy()
	outside := filepath.Join(root, "outside.txt")
	require(t, os.WriteFile(outside, []byte("keep"), 0o600))
	trusted := filepath.Join(root, "trusted")
	require(t, os.Mkdir(trusted, 0o700))
	require(t, os.WriteFile(filepath.Join(trusted, "inside"), []byte("keep"), 0o600))
	dir := filepath.Join(root, "data.vernimp-purge")
	require(t, os.Mkdir(dir, 0o750))
	require(t, os.MkdirAll(filepath.Join(dir, "backups", "deep"), 0o750))
	require(t, os.WriteFile(filepath.Join(dir, "backups", "deep", "a.vbackup"), []byte("data"), 0o600))
	require(t, os.WriteFile(filepath.Join(dir, dbName), []byte("data"), 0o600))
	require(t, os.WriteFile(filepath.Join(dir, dbName+"-wal"), []byte("data"), 0o600))
	require(t, os.WriteFile(filepath.Join(dir, dataMarker), []byte("0123456789abcdef0123456789abcdef"), 0o600))
	require(t, os.Symlink(outside, filepath.Join(dir, "link-to-file")))
	require(t, os.Symlink(trusted, filepath.Join(dir, "link-to-dir")))
	require(t, os.Symlink(root, filepath.Join(dir, "backups", "link-to-root")))
	require(t, h.clearQuarantine(dir))
	left, err := os.ReadDir(dir)
	require(t, err)
	if len(left) != 1 || left[0].Name() != dataMarker {
		t.Fatalf("clearing left %v; only the marker may remain", left)
	}
	for _, p := range []string{outside, filepath.Join(trusted, "inside")} {
		if b, err := os.ReadFile(p); err != nil || string(b) != "keep" {
			t.Fatalf("clearing followed a link and touched %s", p)
		}
	}
	st, err := h.inspect(dir)
	require(t, err)
	if st.owner != own || chmodBits(st.mode) != 0o700 {
		t.Fatalf("quarantine not locked down: %+v", st)
	}
	// Idempotent: a second pass over the cleared directory changes nothing.
	require(t, h.clearQuarantine(dir))
	if _, err := h.readDataMarker(dir, st); err != nil {
		t.Fatal("the marker did not survive the clearing", err)
	}
}

func testLinuxDatabaseInstance(t *testing.T) {
	h, _ := tempLinuxHost(t)
	root, _ := h.trustPolicy()
	dir := filepath.Join(root, "data")
	require(t, os.Mkdir(dir, 0o700))
	ctx := context.Background()
	dbPath := filepath.Join(dir, dbName)
	dbfixture.Seed(t, dbPath)
	db, err := store.Open(ctx, dbPath)
	require(t, err)
	require(t, store.CreateInstance(ctx, db.SQL(), "inst_00112233", fakeClock().Now()))
	require(t, db.Close())
	state, err := h.inspect(dir)
	require(t, err)
	names := func() []string {
		entries, err := os.ReadDir(dir)
		require(t, err)
		var n []string
		for _, e := range entries {
			n = append(n, e.Name())
		}
		return n
	}
	before := names()
	id, people, err := h.databaseInstance(ctx, dir, state, databaseCopy(dir))
	if err != nil || id != "inst_00112233" || people != 0 {
		t.Fatalf("instance not read: %q, %d accounts, %v", id, people, err)
	}
	if after := names(); !reflect.DeepEqual(before, after) {
		t.Fatalf("reading wrote files: %v -> %v", before, after)
	}
	if _, _, err := h.databaseInstance(ctx, dir, fileState{ino: state.ino + 1, dev: state.dev}, databaseCopy(dir)); !errors.Is(err, errDataIdentity) {
		t.Fatal("read through the wrong directory", err)
	}
	database := filepath.Join(dir, dbName)
	require(t, os.Rename(database, database+".real"))
	for name, prepare := range map[string]func(){
		"empty":    func() { require(t, os.WriteFile(database, nil, 0o600)) },
		"garbage":  func() { require(t, os.WriteFile(database, bytes.Repeat([]byte("not sqlite "), 500), 0o600)) },
		"symlink":  func() { require(t, os.Symlink(database+".real", database)) },
		"hardlink": func() { require(t, os.Link(database+".real", database)) },
		"missing":  func() {},
		"invalid instance": func() {
			dbfixture.Seed(t, database)
			other, err := store.Open(ctx, database)
			require(t, err)
			require(t, store.CreateInstance(ctx, other.SQL(), "bogus", fakeClock().Now()))
			require(t, other.Close())
		},
	} {
		prepare()
		if id, _, err := h.databaseInstance(ctx, dir, state, databaseCopy(dir)); err == nil {
			t.Errorf("%s database gave %q", name, id)
		}
		_ = os.Remove(database)
	}
}

func testLinuxRemoveMarker(t *testing.T) {
	h, _ := tempLinuxHost(t)
	root, _ := h.trustPolicy()
	dir := filepath.Join(root, "data")
	require(t, os.Mkdir(dir, 0o700))
	state, err := h.inspect(dir)
	require(t, err)
	marker := filepath.Join(dir, dataMarker)
	outside := filepath.Join(root, "outside")
	require(t, os.WriteFile(outside, []byte("keep"), 0o600))
	require(t, os.Symlink(outside, marker))
	require(t, h.removeDataMarker(dir, state))
	if b, err := os.ReadFile(outside); err != nil || string(b) != "keep" {
		t.Fatal("a link target was removed instead of the link")
	}
	if _, err := os.Lstat(marker); !errors.Is(err, fs.ErrNotExist) {
		t.Fatal("marker still there", err)
	}
	require(t, h.removeDataMarker(dir, state)) // already absent is fine
	require(t, os.WriteFile(marker, []byte("x"), 0o600))
	require(t, os.Link(marker, outside+"2"))
	require(t, h.removeDataMarker(dir, state))
	if _, err := os.Stat(outside + "2"); err != nil {
		t.Fatal("the other hard link was affected")
	}
}

// The no-O_TMPFILE publication path never runs on a filesystem that has
// O_TMPFILE, so it is exercised directly.
func testLinuxMarkerWithoutTmpfile(t *testing.T) {
	h, own := tempLinuxHost(t)
	root, _ := h.trustPolicy()
	dir := filepath.Join(root, "data")
	require(t, os.Mkdir(dir, 0o750))
	state, err := h.inspect(dir)
	require(t, err)
	d, err := os.Open(dir)
	require(t, err)
	defer d.Close()
	const markerValue = "0123456789abcdef0123456789abcdef"
	// A stale scratch name from an interrupted attempt is replaced.
	scratch := filepath.Join(dir, ".vernimp-write-"+dataMarker)
	require(t, os.WriteFile(scratch, []byte("stale"), 0o600))
	require(t, h.writeMarkerViaTemp(d, markerValue))
	got, err := h.readDataMarker(dir, state)
	if err != nil || got != markerValue {
		t.Fatalf("marker not published or not trusted: %q %v", got, err)
	}
	st, err := h.inspect(filepath.Join(dir, dataMarker))
	require(t, err)
	if st.owner != own || chmodBits(st.mode) != 0o600 || st.links != 1 {
		t.Fatalf("bad marker: %+v", st)
	}
	if _, err := os.Lstat(scratch); err == nil {
		t.Fatal("scratch file left behind")
	}
	// It never replaces: a second publication fails and keeps the first marker.
	if err := h.writeMarkerViaTemp(d, "ffffffffffffffffffffffffffffffff"); err == nil {
		t.Fatal("the marker was replaced")
	}
	if got, _ := h.readDataMarker(dir, state); got != markerValue {
		t.Fatal("first marker lost")
	}
	if _, err := os.Lstat(scratch); err == nil {
		t.Fatal("scratch file left after a refused publication")
	}
	// A symlink at the scratch name is not followed.
	require(t, os.Remove(filepath.Join(dir, dataMarker)))
	outside := filepath.Join(root, "outside")
	require(t, os.WriteFile(outside, []byte("keep"), 0o600))
	require(t, os.Symlink(outside, scratch))
	require(t, h.writeMarkerViaTemp(d, markerValue))
	if b, _ := os.ReadFile(outside); string(b) != "keep" {
		t.Fatal("the scratch symlink was followed")
	}
}

func testLinuxReadTrustedJudgesTheOpenedFile(t *testing.T) {
	h, _ := tempLinuxHost(t)
	root, uid := h.trustPolicy()
	name, other := filepath.Join(root, "answers"), filepath.Join(root, "other")
	require(t, os.WriteFile(name, []byte("judged"), 0o600))
	require(t, os.WriteFile(other, []byte("swapped in"), 0o600))
	require(t, os.Chmod(other, 0o666))
	var seen fileState
	accept := func(st fileState) error {
		seen = st
		return nil
	}
	// Another file takes the name between the open and the check.
	swapping := h.tune(func(u *hostTuning) {
		u.afterFileOpen = func(string) { require(t, os.Rename(other, name)) }
	})
	data, err := swapping.readTrusted(name, 64, accept)
	require(t, err)
	if string(data) != "judged" || seen.mode.Perm() != 0o600 || seen.owner.uid != uid || seen.links != 0 {
		t.Fatalf("judged something else than what was read: %q %v links=%d", data, seen.mode, seen.links)
	}
	refusal := errors.New("refused")
	refuseUnlessRegular := func(st fileState) error {
		seen = st
		if !st.mode.IsRegular() {
			return refusal
		}
		return nil
	}
	link, pipe := filepath.Join(root, "link"), filepath.Join(root, "pipe")
	require(t, os.Symlink(name, link))
	if _, err := h.readTrusted(link, 64, refuseUnlessRegular); !errors.Is(err, refusal) || seen.mode&fs.ModeSymlink == 0 {
		t.Fatal("followed a link", err, seen.mode)
	}
	if _, err := h.readTrusted(link, 64, accept); err == nil {
		t.Fatal("read through a link that the caller accepted")
	}
	mkfifo(t, pipe)
	within(t, 5*time.Second, "the read of a FIFO", func() {
		if _, err := h.readTrusted(pipe, 64, accept); err == nil {
			t.Error("read a FIFO")
		}
	})
	if _, err := h.readTrusted(name, 3, accept); err == nil {
		t.Fatal("read past the limit")
	}
	if _, err := h.readTrusted(filepath.Join(root, "absent"), 64, refuseUnlessRegular); !errors.Is(err, fs.ErrNotExist) {
		t.Fatal("a missing file", err)
	}
}
