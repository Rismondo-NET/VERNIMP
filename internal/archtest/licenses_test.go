package archtest

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"

	vernimp "github.com/Rismondo-NET/VERNIMP"
)

// VERNIMP is under AGPL-3.0-only. These tests keep out what cannot be combined
// with it, and keep the notices complete that the other licenses ask for. They
// recognize license texts; they do not replace reading a new one.

// agplText is the SHA-256 of the unchanged text of the license.
const agplText = "8486a10c4393cee1c25392769ddd3b2d6c242d6ec7928e1414efff7dfb2f07ef"

// licenseTexts lists every license text of a dependency that somebody has read
// and found compatible with the AGPL: its SHA-256, its license and one place
// where it is found. A changed or new text fails until it has been read too.
const licenseTexts = "testdata/license-texts.txt"

var (
	legalFile = regexp.MustCompile(`(?i)^(licen[cs]e|copying|notice|patents|copyright|unlicense)`)
	space     = regexp.MustCompile(`\s+`)
	// exhibitB is the notice that forbids combining MPL code with the GNU
	// licenses, also when a comment is wrapped inside it.
	exhibitB = regexp.MustCompile(`(?i)Incompatible\W+With\W+Secondary\W+Licenses`)
)

func words(s string) string { return strings.TrimSpace(space.ReplaceAllString(s, " ")) }

func textSum(text string) string { return fmt.Sprintf("%x", sha256.Sum256([]byte(words(text)))) }

func reviewedTexts(t *testing.T) map[string]string {
	t.Helper()
	reviewed := map[string]string{}
	for _, line := range strings.Split(strings.TrimSpace(readText(t, licenseTexts)), "\n") {
		if strings.HasPrefix(line, "#") {
			continue
		}
		part := strings.SplitN(strings.TrimSpace(line), "  ", 3)
		if len(part) != 3 || len(part[0]) != 64 || reviewed[part[0]] != "" {
			t.Fatalf("%s: malformed or repeated line %q", licenseTexts, line)
		}
		reviewed[part[0]] = part[1]
	}
	return reviewed
}

type linked struct{ module, dir, pkg string }

// linkedPackages lists the third-party packages below the given patterns.
func linkedPackages(t *testing.T, goos, goarch string, args ...string) []linked {
	t.Helper()
	cmd := exec.Command("go", append([]string{"list", "-deps", "-f",
		"{{with .Module}}{{if not .Main}}{{.Path}}@{{.Version}}|{{.Dir}}|{{$.Dir}}{{end}}{{end}}"}, args...)...)
	cmd.Dir = "../.."
	cmd.Env = append(cmd.Environ(), "GOOS="+goos, "GOARCH="+goarch, "CGO_ENABLED=0", "GOFLAGS=-mod=readonly")
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("go list for %s/%s: %v\n%s", goos, goarch, err, stderr.String())
	}
	var found []linked
	for _, line := range strings.Split(string(out), "\n") {
		if part := strings.Split(strings.TrimSpace(line), "|"); len(part) == 3 {
			found = append(found, linked{part[0], part[1], part[2]})
		}
	}
	if len(found) == 0 {
		t.Fatalf("go list for %s/%s names no third-party package", goos, goarch)
	}
	return found
}

func legalFiles(t *testing.T, dir string) []string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, e := range entries {
		if !e.IsDir() && legalFile.MatchString(e.Name()) && !strings.HasSuffix(e.Name(), ".go") {
			names = append(names, e.Name())
		}
	}
	return names
}

func readText(t *testing.T, path string) string {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

func TestLicenseIsTheUnchangedAGPL(t *testing.T) {
	t.Parallel()
	if sum := fmt.Sprintf("%x", sha256.Sum256([]byte(vernimp.License))); sum != agplText {
		t.Errorf("LICENSE is not the unchanged text of the AGPL: %s", sum)
	}
	if readText(t, "../../LICENSES/"+vernimp.SPDX+".txt") != vernimp.License {
		t.Error("LICENSES/ and LICENSE differ")
	}
	for path, want := range map[string]string{
		"../../NOTICE": "SPDX-License-Identifier: " + vernimp.SPDX, "../../REUSE.toml": `SPDX-License-Identifier = "` + vernimp.SPDX + `"`,
		"../../README.md": vernimp.SPDX, "../../CONTRIBUTING.md": vernimp.SPDX,
	} {
		if !strings.Contains(readText(t, path), want) {
			t.Errorf("%s does not name the license: %q", path, want)
		}
	}
}

// applicable are the legal files of a package: those of its own directory and of
// every directory above it, up to the root of its module.
func applicable(t *testing.T, p linked) map[string]string {
	t.Helper()
	texts := map[string]string{}
	for dir := p.pkg; len(dir) >= len(p.dir); dir = filepath.Dir(dir) {
		for _, name := range legalFiles(t, dir) {
			rel, err := filepath.Rel(p.dir, filepath.Join(dir, name))
			if err != nil {
				t.Fatal(err)
			}
			texts[filepath.ToSlash(rel)] = readText(t, filepath.Join(dir, name))
		}
	}
	return texts
}

// unreviewed says what is wrong with the legal files of one package.
func unreviewed(reviewed, texts map[string]string) (problems []string) {
	licensed := false
	for name, text := range texts {
		license := reviewed[textSum(text)]
		if license == "" {
			problems = append(problems, fmt.Sprintf("%s has not been reviewed: %s", name, textSum(text)))
		}
		licensed = licensed || license != "" && license != "notice"
	}
	if !licensed {
		problems = append(problems, "no reviewed license covers it")
	}
	return problems
}

// Every dependency, those of the tests included, has only license texts that
// were found compatible with the AGPL, also below the root of its module.
func TestDependenciesAreCompatibleWithTheAGPL(t *testing.T) {
	t.Parallel()
	reviewed := reviewedTexts(t)
	platforms := [][2]string{{"linux", "amd64"}, {"linux", "arm64"}, {"windows", "amd64"}}
	lists, listed := make([][]linked, len(platforms)), make([]bool, len(platforms))
	together(len(platforms), len(platforms), func(i int) {
		lists[i] = linkedPackages(t, platforms[i][0], platforms[i][1], "-test", "./...")
		listed[i] = true
	})
	if slices.Contains(listed, false) {
		t.FailNow() // linkedPackages has said why
	}
	packages, directories := map[string]bool{}, map[string]bool{}
	var files []moduleFile
	for _, p := range slices.Concat(lists...) {
		if packages[p.pkg] {
			continue
		}
		packages[p.pkg] = true
		for _, problem := range unreviewed(reviewed, applicable(t, p)) {
			t.Errorf("%s (%s): %s", p.module, p.pkg, problem)
		}
		files = append(files, unseenFiles(t, directories, p)...)
	}
	read := make([]bool, len(files))
	together(len(files), 16, func(i int) {
		if excludesGNU(reviewed, readText(t, files[i].path)) {
			t.Errorf("%s: %s excludes the GNU licenses", files[i].module, files[i].path)
		}
		read[i] = true
	})
	if len(files) == 0 || slices.Contains(read, false) {
		t.Error("not every file of the dependencies was read")
	}
}

// together calls do for 0 to n-1, at most limit of them at once, and returns
// when all have ended. A t.Fatal in do ends only that call: check its result.
func together(n, limit int, do func(int)) {
	var all sync.WaitGroup
	room := make(chan struct{}, limit)
	for i := range n {
		room <- struct{}{}
		all.Go(func() {
			defer func() { <-room }()
			do(i)
		})
	}
	all.Wait()
}

type moduleFile struct{ module, path string }

// unseenFiles: MPL code can be combined with the AGPL unless a file carries
// the notice of Exhibit B. Only the reviewed license texts may quote it. So
// every file counts in the directory of the package and those above it, each
// directory once.
func unseenFiles(t *testing.T, seen map[string]bool, p linked) (files []moduleFile) {
	t.Helper()
	for dir := p.pkg; len(dir) >= len(p.dir) && !seen[dir]; dir = filepath.Dir(dir) {
		seen[dir] = true
		entries, err := os.ReadDir(dir)
		if err != nil {
			t.Fatal(err)
		}
		for _, e := range entries {
			if !e.IsDir() {
				files = append(files, moduleFile{p.module, filepath.Join(dir, e.Name())})
			}
		}
	}
	return files
}

func excludesGNU(reviewed map[string]string, text string) bool {
	// The plain search first: the pattern is slow on the large generated files.
	if !strings.Contains(text, "econdary") && !strings.Contains(text, "ECONDARY") {
		return false
	}
	return exhibitB.MatchString(text) && reviewed[textSum(text)] == ""
}

// What a release links is named in THIRD-PARTY-NOTICES with its full texts,
// including those of code a module has copied from others.
func TestThirdPartyNoticesAreComplete(t *testing.T) {
	t.Parallel()
	notices := words(vernimp.ThirdPartyNotices)
	version := regexp.MustCompile(`(?m)^go (\S+)$`).FindStringSubmatch(readText(t, "../../go.mod"))
	if version == nil || !strings.Contains(notices, "Go "+version[1]+" runtime") {
		t.Errorf("THIRD-PARTY-NOTICES is not for the Go version of go.mod: %v", version)
	}
	servers := []string{"./cmd/vernimpd", "./cmd/vernimp-installer", "./cmd/vernimp-updater", "./cmd/vernimp-agent"}
	seen := map[string]bool{}
	var modules []string
	for _, platform := range []struct {
		goos, goarch string
		commands     []string
	}{{"linux", "amd64", servers}, {"linux", "arm64", servers}, {"windows", "amd64", []string{"./cmd/vernimp-agent"}}} {
		for _, p := range linkedPackages(t, platform.goos, platform.goarch, platform.commands...) {
			modules = append(modules, p.module)
			for name, text := range applicable(t, p) {
				heading := p.module + " — " + name
				if seen[heading] {
					continue
				}
				seen[heading] = true
				if !strings.Contains(notices, words(heading+" "+strings.Repeat("-", len([]rune(heading)))+" "+text)) {
					t.Errorf("THIRD-PARTY-NOTICES lacks the text of %q", heading)
				}
			}
		}
	}
	for _, m := range regexp.MustCompile(`(?m)^(\S+@v\S+) — (.+)$`).FindAllStringSubmatch(vernimp.ThirdPartyNotices, -1) {
		if !slices.Contains(modules, m[1]) {
			t.Errorf("THIRD-PARTY-NOTICES names %s, which no release contains", m[1])
		}
	}
	if strings.Contains(readText(t, "../../worker/windows/setup/setup.nsi"), "SetCompressor /SOLID lzma") {
		t.Error("the LZMA module of NSIS is under the Common Public License; use zlib")
	}
}

// artwork are the files of the repository that are not text. All were made for
// VERNIMP except the Lato fonts (SIL Open Font License 1.1, see REUSE.toml). Name a new one here only when its origin and license are known.
var artwork = []string{
	"docs/images/overview-dark.png", "docs/images/overview.png",
	"web/brand/apple-touch-icon.png", "web/brand/favicon-32.png", "web/brand/icon-192.png", "web/brand/icon-512.png",
	"web/brand/mark-512.png", "web/brand/mark-dark-512.png", "web/brand/sign-in-art.jpg",
	"web/static/fonts/Lato-Bold.ttf", "web/static/fonts/Lato-Regular.ttf", "web/static/fonts/Lato-Semibold.ttf",
	"worker/windows/setup/installer.ico",
}

var foreignNotice = regexp.MustCompile(`(?i)copyright (\(c\)|©|[0-9]{4})[^\n]*|SPDX-License-Identifier:[^\n]*|@license[^\n]*`)

// foreign returns what in a text claims another owner or license.
func foreign(text string) string {
	for _, m := range foreignNotice.FindAllString(text, -1) {
		if !strings.Contains(m, "the VERNIMP authors") && !strings.Contains(m, vernimp.SPDX) {
			return m
		}
	}
	return ""
}

// The repository contains no copied third-party file: every file that is not
// text is known, and no text claims another owner or license.
func TestRepositoryHoldsNoForeignFiles(t *testing.T) {
	t.Parallel()
	root := os.DirFS("../..")
	texts := []string{"LICENSE", "LICENSES/" + vernimp.SPDX + ".txt", "LICENSES/OFL-1.1.txt", "THIRD-PARTY-NOTICES", "internal/archtest/licenses_test.go"}
	known := map[string]bool{}
	files := 0
	for _, path := range repositoryFiles(t) {
		raw, err := fs.ReadFile(root, path)
		if err != nil {
			t.Fatalf("a file of the repository cannot be read; this check needs the complete checkout: %v", err)
		}
		files++
		if bytes.IndexByte(raw, 0) >= 0 {
			known[path] = true
			if !slices.Contains(artwork, path) {
				t.Errorf("%s is not text and its origin is not recorded", path)
			}
			continue
		}
		if m := foreign(string(raw)); m != "" && !slices.Contains(texts, path) {
			t.Errorf("%s carries the notice of somebody else: %q", path, m)
		}
	}
	if files < 1000 {
		t.Fatalf("only %d files were checked", files)
	}
	for _, path := range artwork {
		if !known[path] {
			t.Errorf("%s is recorded but does not exist", path)
		}
	}
}

// repositoryFiles are the tracked and the new files of the checkout.
func repositoryFiles(t *testing.T) []string {
	t.Helper()
	cmd := exec.Command("git", "ls-files", "-z", "--cached", "--others", "--exclude-standard", "--deduplicate")
	cmd.Dir = "../.."
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("git ls-files: %v", err)
	}
	return strings.Split(strings.TrimRight(string(out), "\x00"), "\x00")
}

func TestLicenseRulesCatchViolations(t *testing.T) {
	t.Parallel()
	mit, gpl := "Permission is hereby granted,\n free of charge", "GNU GENERAL PUBLIC LICENSE Version 2"
	reviewed := map[string]string{textSum(mit): "MIT", textSum("Copyright notice"): "notice"}
	for name, c := range map[string]struct {
		texts map[string]string
		bad   int
	}{
		"reviewed":                       {map[string]string{"LICENSE": "Permission is hereby granted, free of charge\n", "NOTICE": "Copyright notice"}, 0},
		"another license below the root": {map[string]string{"LICENSE": mit, "sub/COPYING": gpl}, 1},
		"another license in one file":    {map[string]string{"LICENSE": mit + "\n" + gpl}, 2},
		"only a notice":                  {map[string]string{"NOTICE": "Copyright notice"}, 1},
		"nothing":                        {nil, 1},
	} {
		if got := unreviewed(reviewed, c.texts); len(got) != c.bad {
			t.Errorf("%s: %q", name, got)
		}
	}
	for text, bad := range map[string]bool{
		"// This Source Code Form is \"Incompatible\n// With Secondary Licenses\", as defined": true, "secondary licenses": false,
	} {
		if excludesGNU(reviewed, text) != bad {
			t.Errorf("excludesGNU(%q) = %v", text, !bad)
		}
	}
	mpl := "Exhibit B - \"Incompatible With Secondary Licenses\" Notice"
	read := map[string]string{textSum(mpl): "MPL-2.0"}
	if excludesGNU(read, mpl) || !excludesGNU(read, mpl+"\nThis code is Incompatible With Secondary Licenses.") {
		t.Error("only the reviewed text of the MPL may quote Exhibit B")
	}
	for text, bad := range map[string]bool{
		"// Copyright (c) 2019 Somebody": true, "/* SPDX-License-Identifier: GPL-2.0-only */": true, "/*! @license Foo */": true,
		"Copyright 2026 the VERNIMP authors": false, "SPDX-License-Identifier: AGPL-3.0-only": false, "no notice": false,
	} {
		if (foreign(text) != "") != bad {
			t.Errorf("foreign(%q) = %q", text, foreign(text))
		}
	}
}
