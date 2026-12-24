package archtest

import (
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// A release is built from a snapshot of the sources that tools/package.ps1
// picks. A file that is compiled in and not picked breaks only the release.
func TestThePackagerPicksEveryFileOfTheBuild(t *testing.T) {
	root, err := filepath.Abs("../..")
	if err != nil {
		t.Fatal(err)
	}
	script, err := os.ReadFile(filepath.Join(root, "tools", "package.ps1"))
	if err != nil {
		t.Fatal(err)
	}
	pattern := regexp.MustCompile(`-cmatch '(\^\(cmd/\|[^']+)'`).FindSubmatch(script)
	if pattern == nil {
		t.Fatal("tools/package.ps1 no longer picks its sources with one pattern; adapt this test")
	}
	picked := regexp.MustCompile(string(pattern[1]))
	byName := map[string]bool{"LICENSE": true, "NOTICE": true, "THIRD-PARTY-NOTICES": true, "deploy/vernimp-config-test@.service": true}
	for _, goos := range []string{"linux", "windows"} {
		cmd := exec.Command("go", "list", "-deps", "-f", `{{if and .Module .Module.Main}}{{$d := .Dir}}{{range .GoFiles}}{{$d}}/{{.}}{{"\n"}}{{end}}{{range .EmbedFiles}}{{$d}}/{{.}}{{"\n"}}{{end}}{{end}}`, "./cmd/...")
		cmd.Dir = root
		cmd.Env = append(cmd.Environ(), "GOOS="+goos, "CGO_ENABLED=0")
		out, err := cmd.Output()
		if err != nil {
			t.Fatal(err)
		}
		files := strings.Fields(string(out))
		if len(files) < 100 {
			t.Fatalf("%s: go list names only %d files", goos, len(files))
		}
		for _, file := range files {
			name, err := filepath.Rel(root, file)
			if err != nil {
				t.Fatal(err)
			}
			if name = filepath.ToSlash(name); !picked.MatchString(name) && !byName[name] {
				t.Errorf("%s: %s is compiled in, and tools/package.ps1 leaves it out", goos, name)
			}
		}
	}
}
