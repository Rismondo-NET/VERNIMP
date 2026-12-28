package installer

import (
	"bufio"
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"io/fs"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/updates"
)

// The three folders that the downgrade sets aside.
var downgradeFolders = []string{configDir, optDir, defaultData}

// export writes the three folders of the simulated server below root.
func (h *fakeHost) export(root string) {
	names := make([]string, 0, len(h.files))
	for name := range h.files {
		if slices.ContainsFunc(downgradeFolders, func(d string) bool { return name == d || strings.HasPrefix(name, d+"/") }) {
			names = append(names, name)
		}
	}
	slices.Sort(names)
	for _, name := range names {
		e, to := h.files[name], filepath.Join(root, name)
		require(h.t, os.MkdirAll(filepath.Dir(to), 0o755))
		switch {
		case e.mode.IsDir():
			require(h.t, os.MkdirAll(to, 0o700))
			require(h.t, os.Chmod(to, e.mode.Perm()))
		case e.target != "":
			require(h.t, os.Symlink(e.target, to))
		default:
			require(h.t, os.WriteFile(to, e.data, 0o600))
			require(h.t, os.Chmod(to, e.mode.Perm()))
		}
	}
}

// adopt replaces the three folders of the simulated server with those below
// root. Nobody but root can restore an owner, so owners stay as recorded.
func (h *fakeHost) adopt(root string) {
	was := map[string]fakeEntry{}
	for name, e := range h.files {
		if slices.ContainsFunc(downgradeFolders, func(d string) bool { return name == d || strings.HasPrefix(name, d+"/") }) {
			was[name] = e
			delete(h.files, name)
		}
	}
	for _, folder := range downgradeFolders {
		require(h.t, filepath.WalkDir(filepath.Join(root, folder), func(p string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			info, err := d.Info()
			if err != nil {
				return err
			}
			name := strings.TrimPrefix(filepath.ToSlash(p), filepath.ToSlash(root))
			e := was[name]
			e.links = 1
			switch {
			case d.IsDir():
				e.mode = fs.ModeDir | info.Mode().Perm()
			case d.Type()&fs.ModeSymlink != 0:
				if e.target, err = os.Readlink(p); err != nil {
					return err
				}
			default:
				e.mode = info.Mode().Perm()
				if e.data, err = os.ReadFile(p); err != nil {
					return err
				}
			}
			h.files[name] = e
			return nil
		}))
	}
}

// Lose a publisher file during the removal and follow the runbook as written,
// up to the same release running again on the original data.
func TestDowngradeRecoveryReinstallsTheSameRelease(t *testing.T) {
	publisher, key, err := ed25519.GenerateKey(nil)
	require(t, err)
	recovery, _, err := ed25519.GenerateKey(nil)
	require(t, err)
	pins := jsonFile(updates.Pins{Schema: 1, Publisher: hex.EncodeToString(publisher), Recovery: hex.EncodeToString(recovery)})

	release, m := testRelease(t, "amd64")
	archive, sum := testArchive(t, release, "amd64")
	id, manifest, err := InspectSigningArchive(archive, sum, m.Version, m.Commit)
	require(t, err)
	proof, err := updates.SignRelease(id, manifest, key, nil)
	require(t, err)
	signature := filepath.Join(t.TempDir(), "release.sig.json")
	require(t, os.WriteFile(signature, jsonFile(proof), 0o600))

	// install reads the publisher files of this server, as the native one does.
	install := func(h *fakeHost) (string, error) {
		var out bytes.Buffer
		record := func(name string) []byte {
			if e, ok := h.files[name]; ok {
				return e.data
			}
			return nil
		}
		c := command{host: h, in: bufio.NewScanner(strings.NewReader("\n\n\ny\n")), out: &out, clk: fakeClock(), verbose: true,
			loadTrust: func() (updates.Trust, error) {
				return updates.TrustFromRecords(record(updates.TrustPath), record(updates.RotationPath))
			}}
		err := c.run(t.Context(), []string{"install", "--release", release, "--archive", archive, "--expect-sha256", sum, "--signature", signature})
		return out.String(), err
	}

	doc, err := os.ReadFile("../../docs/RUNBOOK.md")
	require(t, err)
	_, steps, _ := strings.Cut(strings.ReplaceAll(string(doc), "\r", ""), "### Go back from 0.1.51")
	steps, _, _ = strings.Cut(steps, "5. Install 0.1.50")
	move, repair, found := strings.Cut(steps, "\n4. Continue only after")
	script := regexp.MustCompile(`(?s)sudo sh -eu -c '([^']*)'`).FindStringSubmatch(move)
	if !found || script == nil {
		t.Fatal("missing downgrade steps")
	}
	commands := regexp.MustCompile("(?s)```sh\n(.*?)```").FindAllStringSubmatch(repair, -1)
	back := regexp.MustCompile("`(sudo mv -nT [^`]*)`").FindStringSubmatch(repair)
	if len(commands) != 2 || back == nil {
		t.Error("step 4 gives no commands that keep the installer record of the removal")
	}

	const suffix = "." + testVersion
	damages := []string{"changed", "lost", "linked"}
	if runtime.GOOS == "windows" || t.Failed() {
		damages = nil // the commands need the files and permissions of Linux
	}
	for _, damage := range damages {
		t.Run(damage, func(t *testing.T) {
			h := fresh(t)
			h.files[configDir] = fakeEntry{fileState: fileState{mode: fs.ModeDir | 0o755, owner: rootOwner, links: 1}}
			h.files[updates.TrustPath] = fakeEntry{fileState: fileState{mode: 0o644, owner: rootOwner, links: 1}, data: pins}
			if out, err := install(h); err != nil {
				t.Fatalf("%v\n%s", err, out)
			}
			instance := recordedState(t, h).Instance

			// What the administrator holds before the removal: the copy of the
			// configuration without its key, and the independent records.
			dir := t.TempDir()
			h.export(dir)
			require(t, os.CopyFS(filepath.Join(dir, "saved copy"), os.DirFS(filepath.Join(dir, configDir))))
			require(t, os.Remove(filepath.Join(dir, "saved copy", "kek")))
			require(t, os.WriteFile(filepath.Join(dir, "recorded.json"), pins, 0o600))
			if out, err := runHost(h, "", "uninstall"); err != nil {
				t.Fatalf("%v\n%s", err, out)
			}
			h.export(filepath.Join(dir, "after"))

			sh := func(flags, script string) (string, error) {
				script = strings.NewReplacer("/etc/vernimp", "./etc/vernimp", "/opt/vernimp", "./opt/vernimp", "/var/lib/vernimp", "./var/lib/vernimp", ".0.1.51", suffix).Replace(script)
				cmd := exec.Command("/bin/sh", flags, "PATH=/usr/bin:/bin\nsudo() { \"$@\"; }\n"+script)
				cmd.Dir = dir
				out, err := cmd.CombinedOutput()
				return string(out), err
			}
			// One script serves the moves and every check.
			step3 := func(checkOnly string) (string, error) {
				spoil := map[string]string{"changed": "echo changed > /etc/vernimp/release-keys.json", "lost": "rm /etc/vernimp/release-keys.json",
					"linked": "ln /etc/vernimp/release-keys.json ./second-name"}[damage]
				return sh("-euc", strings.NewReplacer("keys=REPLACE_WITH_SHA256", "keys="+digest(pins), "check_only=\n", "check_only="+checkOnly+"\n",
					"/opt/vernimp/current/vernimp-installer uninstall", "rm -r /etc/vernimp /opt/vernimp /var/lib/vernimp; cp -a ./after/. .; "+spoil).Replace(script[1]))
			}
			if out, err := step3(""); err == nil || !strings.Contains(out, "release-keys.json") {
				t.Fatalf("the damaged source passed: %v: %s", err, out)
			}
			require(t, os.Rename(filepath.Join(dir, configDir), filepath.Join(dir, "partial")))
			if out, err := step3("$src"); err == nil {
				t.Fatalf("the rejected source passed the check: %s", out)
			}
			rejected := treeOf(t, filepath.Join(dir, configDir+suffix))

			fill := strings.NewReplacer("REPLACE_WITH_FOLDER", `"./saved copy"`, "REPLACE_WITH_RECORDED_FILE", "./recorded.json")
			names := strings.SplitN(strings.TrimSpace(commands[0][1]), "\n", 2)[0] + "\n" // the variables of the same shell
			out, err := sh("-c", fill.Replace(commands[0][1]))
			if !strings.Contains(out, `"phase": "`+removed+`"`) || !strings.Contains(out, `"version": "`+testVersion+`"`) {
				t.Fatalf("the copy does not show the record of the removal: %v: %s", err, out)
			}
			// The runbook lists everything that a removal may change.
			for _, line := range regexp.MustCompile(`(?m)^(?:Only in|Files) (.*)$`).FindAllString(out, -1) {
				if !regexp.MustCompile(`(release-keys\.json|/\.install-state\.json|/\.release-history\.json) differ$|: (release-keys\.json|kek|\.release-history\.json|update)$|/update: `).MatchString(line) {
					t.Errorf("the runbook does not expect this difference: %s", line)
				}
			}
			if out, err := sh("-c", fill.Replace(names+commands[1][1])); err != nil {
				t.Fatalf("%v: %s", err, out)
			}
			if out, err := step3("/etc/vernimp.recovered"); err != nil {
				t.Fatalf("the repaired copy does not pass: %v: %s", err, out)
			}
			if out, err := sh("-c", fill.Replace(names+back[1])); err != nil {
				t.Fatalf("%v: %s", err, out)
			}
			for _, folder := range downgradeFolders[1:] {
				require(t, os.Rename(filepath.Join(dir, folder+suffix), filepath.Join(dir, folder)))
			}
			if out, err := step3("/etc/vernimp"); err != nil {
				t.Fatalf("the returned configuration does not pass: %v: %s", err, out)
			}
			if got := treeOf(t, filepath.Join(dir, configDir+suffix)); got != rejected {
				t.Errorf("the rejected source changed:\n%s\nwas:\n%s", got, rejected)
			}

			key := h.files[keyPath]
			h.adopt(dir)
			if e := h.files[keyPath]; e.mode != key.mode || !bytes.Equal(e.data, key.data) {
				t.Error("the key or its permissions changed")
			}
			if out, err := install(h); err != nil {
				t.Fatalf("the same release does not install again: %v\n%s", err, out)
			}
			if s := recordedState(t, h); s.Phase != installed || s.Instance != instance || h.states[units[0]].active != "active" || !h.states[units[2]].wanted() {
				t.Fatalf("the service is not ready: phase %s, units %v", s.Phase, h.states)
			}
		})
	}

	// Why step 4 does not return the copy from step 2.
	for _, without := range []string{"", path.Base(statePath)} {
		t.Run("copy from before the removal without "+without, func(t *testing.T) {
			h := fresh(t)
			h.files[configDir] = fakeEntry{fileState: fileState{mode: fs.ModeDir | 0o755, owner: rootOwner, links: 1}}
			h.files[updates.TrustPath] = fakeEntry{fileState: fileState{mode: 0o644, owner: rootOwner, links: 1}, data: pins}
			if out, err := install(h); err != nil {
				t.Fatalf("%v\n%s", err, out)
			}
			before := map[string]fakeEntry{}
			for name, e := range h.files {
				if strings.HasPrefix(name, configDir+"/") && path.Base(name) != without {
					before[name] = e
				}
			}
			if out, err := runHost(h, "", "uninstall"); err != nil {
				t.Fatalf("%v\n%s", err, out)
			}
			delete(h.files, statePath)
			for name, e := range before {
				h.files[name] = e
			}
			if out, err := install(h); err == nil || h.states[units[0]].active == "active" {
				t.Fatalf("this copy installs again, so step 4 could use it:\n%s", out)
			} else {
				t.Log(err)
			}
		})
	}
}

// treeOf lists every entry with its permissions and content.
func treeOf(t *testing.T, root string) string {
	t.Helper()
	var out strings.Builder
	require(t, filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		out.WriteString(strings.TrimPrefix(p, root) + " " + info.Mode().String())
		if info.Mode().IsRegular() {
			raw, err := os.ReadFile(p)
			if err != nil {
				return err
			}
			out.WriteString(" " + digest(raw))
		}
		out.WriteString("\n")
		return nil
	}))
	return out.String()
}
