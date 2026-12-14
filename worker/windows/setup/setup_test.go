package setup_test

import (
	"embed"
	"os"
	"regexp"
	"strings"
	"testing"

	worker "github.com/Rismondo-NET/VERNIMP/worker/windows"
)

func TestBootstrapPayload(t *testing.T) {
	raw, err := os.ReadFile("setup.nsi")
	if err != nil {
		t.Fatal(err)
	}
	script := string(raw)
	// The package must carry every file used by a fresh install and no
	// machine-specific credentials, enrolment or private trust material.
	required := map[string]bool{
		"${AGENT}": true, "../../../web/brand/icon-192.png": true,
		"Wizard.ps1": true, "Wizard.xaml": true, "Steps.ps1": true, "Unattended.ps1": true,
	}
	for _, embedded := range []embed.FS{worker.Files, worker.SetupFiles} {
		entries, err := embedded.ReadDir(".")
		if err != nil {
			t.Fatal(err)
		}
		for _, file := range entries {
			switch file.Name() {
			case "Binary-Worker.ps1", "Export-RoleInventory.ps1", "Setup-Agent.ps1":
				continue
			}
			required["../"+file.Name()] = true
		}
	}
	for _, match := range regexp.MustCompile(`(?m)^\s*File (?:"/oname=vernimp-agent.exe" )?"([^"]+)"\s*$`).FindAllStringSubmatch(script, -1) {
		if !required[match[1]] {
			t.Errorf("unexpected setup payload %q", match[1])
		}
		delete(required, match[1])
	}
	for path := range required {
		t.Errorf("missing setup payload %q", path)
	}
	for _, expected := range []string{`Icon "installer.ico"`, "RequestExecutionLevel admin", "${IsNativeAMD64}", "CreateDirectoryW", "Sysnative", "-NoProfile", "-NonInteractive",
		`!include "Arguments.nsh"`, "nsExec::Exec", `-ArgumentFile "$INSTDIR\arguments.txt"`} {
		if !strings.Contains(script, expected) {
			t.Errorf("missing setup condition %q", expected)
		}
	}
	if strings.Contains(strings.ToLower(script), "-executionpolicy") {
		t.Error("installer must respect the local execution policy")
	}
	// Hiding a window after PowerShell starts still flashes a console.
	if !regexp.MustCompile(`(?m)^\s*nsExec::Exec [^\r\n]* -STA -File "\$INSTDIR\\Wizard\.ps1"\$R1'\s+Pop \$0`).MatchString(script) ||
		strings.Contains(script, "ExecWait ") || strings.Contains(script, "-WindowStyle") {
		t.Error("launch the interactive WPF wizard without a console and collect its exit status")
	}
	// Caller parameters are data for Unattended.ps1, never part of a command line.
	for _, line := range strings.Split(script, "\n") {
		if (strings.Contains(line, "ExecWait") || strings.Contains(line, "nsExec::")) && (strings.Contains(line, "$Arguments") || strings.Contains(line, "$CMDLINE")) {
			t.Errorf("caller parameters reach a command line: %s", strings.TrimSpace(line))
		}
	}
}
