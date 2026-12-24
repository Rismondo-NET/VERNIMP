package cause_test

import (
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/cause"
)

var scriptName = regexp.MustCompile(`(?:Clear-WorkerHold|Status-Worker|Uninstall-Worker)\.ps1`)

const codeFolder = `C:\ProgramData\VERNIMP-Worker\agent-code\`

func TestHostScriptIsACompleteCommand(t *testing.T) {
	want := `powershell -ExecutionPolicy Bypass -File "C:\ProgramData\VERNIMP-Worker\agent-code\Clear-WorkerHold.ps1" -ServiceChange`
	if got := cause.HostScript("Clear-WorkerHold", "-ServiceChange"); got != want {
		t.Errorf("got %s", got)
	}
	if got := cause.HostScript("Status-Worker"); !strings.HasSuffix(got, `agent-code\Status-Worker.ps1"`) {
		t.Errorf("got %s", got)
	}
	// The console builds the same one.
	raw, err := os.ReadFile("../../web/static/causes.js")
	if err != nil {
		t.Fatal(err)
	}
	script := strings.ReplaceAll(cause.HostScript("${name}"), `\`, `\\`)
	if !strings.Contains(string(raw), script) {
		t.Errorf("web/static/causes.js does not build %s", script)
	}
}

// Whoever names one of the scripts calls HostScript, or hostScript in the console:
// a bare name leaves a person searching for the folder.
func TestNoScriptIsNamedWithoutItsCommand(t *testing.T) {
	comment := regexp.MustCompile(`^\s*(?://|\*|/\*)`)
	for _, root := range []string{"../../internal", "../../web/static"} {
		found := 0
		err := filepath.WalkDir(root, func(path string, entry fs.DirEntry, err error) error {
			if err != nil || entry.IsDir() || strings.HasSuffix(path, "_test.go") || !strings.HasSuffix(path, ".go") && !strings.HasSuffix(path, ".js") {
				return err
			}
			raw, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			found++
			for i, line := range strings.Split(string(raw), "\n") {
				if name := scriptName.FindString(line); name != "" && !comment.MatchString(line) {
					t.Errorf("%s:%d names %s without its command", path, i+1, name)
				}
			}
			return nil
		})
		if err != nil || found == 0 {
			t.Fatalf("%s: %v (%d files)", root, err, found)
		}
	}
}

// The guides give the command too. Uninstall-Worker.ps1 runs from the downloaded folder.
func TestGuidesNameTheCompleteCommand(t *testing.T) {
	bare := regexp.MustCompile("(.{0,120})(?:Clear-WorkerHold|Status-Worker)\\.ps1")
	for _, path := range []string{"../../docs/agents/README.md", "../../docs/RUNBOOK.md"} {
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		found := 0
		for i, line := range strings.Split(string(raw), "\n") {
			for _, match := range bare.FindAllStringSubmatch(line, -1) {
				found++
				// Only an agent that runs as a scheduled task has its scripts one folder higher.
				command := `powershell -ExecutionPolicy Bypass -File "` + codeFolder
				if !strings.HasSuffix(match[1], command) && !strings.HasSuffix(match[1], strings.TrimSuffix(command, `agent-code\`)) {
					t.Errorf("%s:%d names a script without its command", path, i+1)
				}
			}
		}
		if found == 0 {
			t.Errorf("%s names no script", path)
		}
	}
}
