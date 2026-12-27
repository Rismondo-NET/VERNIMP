package installer

import (
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"testing"
)

func TestDowngradeCarriesOnlyVerifiedPublisherTrust(t *testing.T) {
	doc, err := os.ReadFile("../../docs/RUNBOOK.md")
	require(t, err)
	_, steps, ok := strings.Cut(string(doc), "### Go back from 0.1.51")
	steps, _, end := strings.Cut(steps, "5. Install 0.1.50")
	blocks := regexp.MustCompile(`(?s)sudo sh -eu -c '([^']*)'`).FindAllStringSubmatch(steps, -1)
	if !ok || !end || len(blocks) == 0 {
		t.Fatal("missing downgrade steps")
	}
	shell := "/bin/sh"
	if runtime.GOOS == "windows" {
		git, err := exec.Command("git", "--exec-path").Output()
		require(t, err)
		shell = filepath.Join(strings.TrimSpace(string(git)), "..", "..", "..", "bin", "sh.exe")
	}
	// Use a disposable installation and stub only the actual uninstall. The
	// moves, digest comparisons and copies come straight from the runbook.
	if len(blocks) != 1 {
		t.Errorf("the downgrade must use a single publisher source, got %d blocks", len(blocks))
	}
	const keys, rotation = "release-keys.json", "release-rotation.json"
	type trial struct {
		name, pins, record string
		noPins, noRotation bool
		stopAt             string
	}
	cases := []trial{
		{name: "next release", pins: keys, record: rotation},
		{name: "older folder exists", pins: keys, record: rotation},
		{name: "wrong suffix", pins: keys, record: rotation, stopAt: "installed version"},
		{name: "missing pins", record: rotation, stopAt: keys},
		{name: "different pins", pins: "different", record: rotation, stopAt: keys},
		{name: "hard-linked pins", pins: keys, record: rotation, stopAt: keys},
		{name: "missing rotation", pins: keys, stopAt: rotation},
		{name: "unexpected rotation", pins: keys, record: rotation, noRotation: true, stopAt: rotation},
		{name: "changed source", pins: keys, record: rotation, stopAt: keys},
		{name: "lost source", pins: keys, noRotation: true, stopAt: keys},
		{name: "changed copy", pins: keys, record: rotation, stopAt: keys},
		{name: "pins only", pins: keys, noRotation: true},
		{name: "explicitly unpinned", noPins: true, noRotation: true},
	}
	if runtime.GOOS == "linux" {
		cases = append(cases, trial{name: "linked pins", record: rotation, stopAt: keys})
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			writeTestFile(t, dir, "opt/vernimp/current/VERSION", []byte("0.1.52\n"))
			require(t, os.MkdirAll(filepath.Join(dir, "var/lib/vernimp"), 0o700))
			require(t, os.MkdirAll(filepath.Join(dir, "etc/vernimp"), 0o700))
			for file, data := range map[string]string{keys: tc.pins, rotation: tc.record} {
				if data != "" {
					writeTestFile(t, dir, "etc/vernimp/"+file, []byte(data))
				}
			}
			suffix, keyHash, rotHash := ".0.1.52", digest([]byte(keys)), digest([]byte(rotation))
			if tc.noPins {
				keyHash = "none"
			}
			if tc.noRotation {
				rotHash = "none"
			}
			prefix, uninstall := "PATH=/usr/bin:$PATH\n", "touch removed"
			switch tc.name {
			case "wrong suffix":
				suffix = ".0.1.51"
			case "older folder exists":
				writeTestFile(t, dir, "etc/vernimp.0.1.51/"+keys, []byte("stale"))
			case "linked pins":
				writeTestFile(t, dir, "etc/vernimp/link-target", []byte(keys))
				require(t, os.Symlink("link-target", filepath.Join(dir, "etc/vernimp", keys)))
			case "hard-linked pins":
				require(t, os.Link(filepath.Join(dir, "etc/vernimp", keys), filepath.Join(dir, "other-name")))
			case "changed source":
				uninstall += "; echo changed > ./etc/vernimp/" + keys
			case "lost source":
				uninstall += "; mv ./etc/vernimp/" + keys + " ./lost"
			case "changed copy":
				prefix += "cp() { command cp \"$@\"; echo changed > ./etc/vernimp/" + keys + "; }\n"
			}
			adapt := strings.NewReplacer("/opt/vernimp/current/vernimp-installer uninstall", uninstall,
				"/etc/vernimp", "./etc/vernimp", "/opt/vernimp", "./opt/vernimp", "/var/lib/vernimp", "./var/lib/vernimp",
				"suffix=.0.1.51", "suffix="+suffix, "keys=REPLACE_WITH_SHA256", "keys="+keyHash, "rotation=none", "rotation="+rotHash)
			run := func(checkOnly string) (string, error) {
				body := strings.ReplaceAll(blocks[0][1], "\r", "")
				if checkOnly != "" {
					body = strings.Replace(body, "check_only=", "check_only="+checkOnly, 1)
				}
				cmd := exec.Command(shell, "-eu", "-c", prefix+adapt.Replace(body))
				cmd.Dir = dir
				out, err := cmd.CombinedOutput()
				return string(out), err
			}
			out, err := run("")
			if tc.stopAt != "" {
				if err == nil || !strings.Contains(out, tc.stopAt) {
					t.Fatalf("want stop at %s, got %v: %s", tc.stopAt, err, out)
				}
				if tc.name == "wrong suffix" {
					if _, err := os.Stat(filepath.Join(dir, "removed")); !os.IsNotExist(err) {
						t.Fatal("wrong version reached uninstall")
					}
				}
				if tc.name == "changed source" || tc.name == "lost source" {
					checkDowngradeRecovery(t, dir, suffix, tc.record, run)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected stop: %v: %s", err, out)
			}
			for file, expected := range map[string]string{keys: keyHash, rotation: rotHash} {
				data, err := os.ReadFile(filepath.Join(dir, "etc/vernimp", file))
				if expected == "none" && os.IsNotExist(err) {
					continue
				}
				if err != nil || string(data) != file {
					t.Fatalf("wrong %s after moving %s: %v", file, suffix, err)
				}
			}
		})
	}
}

// Step 4 leaves the rejected configuration aside. Check the independent
// copy both before and after the move, without running uninstall again.
func checkDowngradeRecovery(t *testing.T, dir, suffix, rotation string, run func(string) (string, error)) {
	t.Helper()
	config := filepath.Join(dir, "etc/vernimp")
	require(t, os.Rename(config, filepath.Join(dir, "partial")))
	if out, err := run("$src"); err == nil || !strings.Contains(out, "release-keys.json") {
		t.Fatalf("rejected source was not checked before return: %v: %s", err, out)
	}
	writeTestFile(t, dir, "recovered/release-keys.json", []byte("release-keys.json"))
	if rotation != "" {
		writeTestFile(t, dir, "recovered/release-rotation.json", []byte(rotation))
	}
	check := func(folder string) {
		t.Helper()
		if out, err := run(folder); err != nil || !strings.Contains(out, "Publisher settings checked") {
			t.Fatalf("could not check %s: %v: %s", folder, err, out)
		}
	}
	check("./recovered")
	require(t, os.Rename(filepath.Join(dir, "recovered"), config))
	for _, path := range []string{"opt/vernimp", "var/lib/vernimp"} {
		require(t, os.Rename(filepath.Join(dir, path+suffix), filepath.Join(dir, path)))
	}
	check("/etc/vernimp")
	writeTestFile(t, dir, "etc/vernimp/release-keys.json", []byte("changed again"))
	if out, err := run("/etc/vernimp"); err == nil || !strings.Contains(out, "release-keys.json") {
		t.Fatalf("resumed with changed pins: %v: %s", err, out)
	}
	_, err := os.Stat(config + suffix)
	require(t, err)
}
