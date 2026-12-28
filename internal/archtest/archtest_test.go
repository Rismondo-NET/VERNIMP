package archtest

import (
	"os"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/fstest"
)

var checkedRepository = sync.OnceValues(func() ([]Violation, error) {
	return Check(os.DirFS("../.."))
})

func rules(t *testing.T, found []Violation, rule string) []string {
	t.Helper()
	var out []string
	for _, v := range found {
		if v.Rule == rule {
			out = append(out, v.File)
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}

func repository(t *testing.T) []Violation {
	t.Helper()
	found, err := checkedRepository()
	if err != nil {
		t.Fatal(err)
	}
	return found
}

func clean(t *testing.T, rule ...string) {
	t.Helper()
	for _, v := range repository(t) {
		if slices.Contains(rule, v.Rule) {
			t.Error(v)
		}
	}
}

func TestClockRule(t *testing.T)        { clean(t, RuleClock) }
func TestNoSkippedTests(t *testing.T)   { clean(t, RuleSkip, RuleUnparsed) }
func TestArchitectureRule(t *testing.T) { clean(t, RuleArch) }

func TestCommandsGetAdaptersThroughBuiltin(t *testing.T) {
	const root = "github.com/Rismondo-NET/VERNIMP/internal/adapters"
	tree := fstest.MapFS{
		"cmd/server/main.go":         {Data: []byte("package main\nimport _ \"" + root + "/example\"\n")},
		"cmd/devserver/main.go":      {Data: []byte("package main\nimport _ \"" + root + "/builtin\"\n")},
		"cmd/devserver/main_test.go": {Data: []byte("package main\nimport _ \"" + root + "/example\"\n")},
		"internal/adapters/builtin/example.go": {
			Data: []byte("package builtin\nimport _ \"" + root + "/example\"\n"),
		},
	}
	found, err := Check(tree)
	if err != nil {
		t.Fatal(err)
	}
	if got, want := rules(t, found, RuleArch), []string{"cmd/server/main.go"}; !slices.Equal(got, want) {
		t.Errorf("reported %v, want %v", got, want)
	}
}
func TestSafetyRules(t *testing.T) { clean(t, RuleWrites, RuleTLS, RuleExec, RuleTestSeam) }
func TestHandlersChangeNothingExceptThroughTheService(t *testing.T) {
	clean(t, RuleEntry)
}

func TestShippedCommandsReachNoTestDoubles(t *testing.T) {
	// The rule follows cmd/; a renamed command must not leave it with nothing to follow.
	for _, dir := range []string{"cmd/vernimpd", "cmd/vernimp-installer", "cmd/vernimp-updater"} {
		if _, err := os.Stat("../../" + dir + "/main.go"); err != nil {
			t.Error(err)
		}
	}
	clean(t, RuleShipped)
}

func TestShippedRuleCatchesViolations(t *testing.T) {
	tree := fstest.MapFS{}
	add := func(path string, imports ...string) {
		body := []string{"package p"}
		for _, i := range imports {
			body = append(body, `import _ "`+module+i+`"`)
		}
		tree[path] = &fstest.MapFile{Data: []byte(strings.Join(body, "\n"))}
	}
	// Reported: indirectly, directly, through a directory the walk passes over, and
	// from a command nobody listed.
	add("cmd/vernimpd/main.go", "internal/a")
	add("internal/a/a.go", "internal/b")
	add("internal/b/b_linux.go", "internal/testutil/loopbackguard")
	add("cmd/vernimp-updater/main.go", "internal/devserver")
	add("cmd/vernimp-installer/main.go", "web")
	add("web/embed.go", "internal/testutil")
	add("cmd/later/main.go", "internal/testutil/entradouble")
	// Not reported: the development server, a test of a shipped package, and a
	// package no shipped command imports.
	add("cmd/vernimp-devserver/main.go", "internal/devserver")
	add("internal/a/a_test.go", "internal/testutil/graphdouble")
	add("internal/unused/u.go", "internal/testutil/graphdouble")

	found, err := Check(tree)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"cmd/later/main.go", "cmd/vernimp-updater/main.go", "internal/b/b_linux.go", "web/embed.go"}
	if got := rules(t, found, RuleShipped); !slices.Equal(got, want) {
		t.Errorf("reported %v, want %v", got, want)
	}
}

// Every rule must fire on a tree that breaks it; otherwise a clean result says
// nothing.
func TestRulesCatchViolations(t *testing.T) {
	tree := fstest.MapFS{}
	add := func(path, body string) { tree[path] = &fstest.MapFile{Data: []byte(body)} }
	add("internal/x/clock.go", "package x\nimport t \"time\"\nvar a = t.Now()\n")
	add("internal/clock/ok.go", "package clock\nimport \"time\"\nvar a = time.Now()\n")
	add("tools/stamp.ps1", "# Get-Date in a comment is fine\n$a = get-date\n")
	add("internal/x/skip_test.go", "package x\nimport \"testing\"\nfunc TestA(t *testing.T) { t.Skip(\"later\") }\n")
	add("internal/x/short_test.go", "package x\nimport \"testing\"\nfunc TestB(t *testing.T) { if testing.Short() { return } }\n")
	add("internal/x/env_test.go", "package x\nimport \"os\"\nvar _ = os.Getenv(\"LAB\")\n")
	add("internal/x/tag_test.go", "//go:build lab\n\npackage x\n")
	add("internal/x/only_linux_test.go", "package x\n")
	add("worker/w.Tests.ps1", "It 'imports' -Skip { }\n")
	add("internal/engine/e.go", "package engine\nimport _ \"github.com/Rismondo-NET/VERNIMP/internal/adapters\"\n")
	add("internal/engine/n.go", "package engine\n// special case for FortiOS\n")
	add("internal/deploy/d.go", "package deploy\nvar a = \"fortios\"\n")
	add("internal/lifecycle/l.go", "package lifecycle\nimport _ \"github.com/Rismondo-NET/VERNIMP/internal/adapters/fortios\"\n")
	add("internal/adapters/y/y.go", "package y\nimport \"net/http\"\nvar a = http.MethodPut\n")
	add("internal/adapters/y/write.go", "package y\nimport \"net/http\"\nvar b = http.MethodPut\n")
	add("internal/x/tls.go", "package x\nimport \"crypto/tls\"\nvar c = tls.Config{InsecureSkipVerify: true}\n")
	add("internal/x/exec.go", "package x\nimport _ \"os/exec\"\n")
	add("internal/installer/native_linux.go", "package installer\nimport _ \"os/exec\"\n")
	add("internal/installer/other.go", "package installer\nimport _ \"os/exec\"\n")
	add("web/ignored.go", "this is not Go")
	// Handlers: a read, a change through Acting, and the ways round it.
	add("internal/httpapi/ok.go", `package httpapi
func (s *Server) a(c *call) { s.Service.As(x).Issue(1); s.Service.Policy(1); s.Service.Engine.Job(1); s.Service.Approvals.Get(1); _ = s.Service.DB.SQL() }
`)
	add("internal/httpapi/direct.go", `package httpapi
func (s *Server) a(c *call) { s.Service.Issue(1, 2) }
`)
	add("internal/httpapi/engine.go", `package httpapi
func (s *Server) a(c *call) { s.Service.Engine.Retry(1, 2) }
`)
	add("internal/httpapi/deployer.go", `package httpapi
func (s *Server) a(c *call) { s.Service.Deployer.Preview(1, 2) }
`)
	add("internal/httpapi/approvals.go", `package httpapi
func (s *Server) a(c *call) { s.Service.Approvals.Admit(1) }
`)
	add("internal/httpapi/write.go", `package httpapi
import "github.com/Rismondo-NET/VERNIMP/internal/store"
func (s *Server) a(c *call) { store.SetConnectionPins(1, 2, 3, 4); store.GetDeployment(1, 2, 3) }
`)
	add("internal/httpapi/direct_test.go", `package httpapi
func (s *Server) b(c *call) { s.Service.Issue(1, 2) }
`)
	// The loopback seam of the tests: named by the guard, the environment rules
	// and the application's options, tests and test support, and nobody else.
	add("internal/netguard/seam.go", `package netguard
type Guard struct{ LoopbackForTests bool }
`)
	add("internal/app/options.go", `package app
type Options struct{ LoopbackForTests bool }
func f(o Options) bool { return o.LoopbackForTests }
`)
	add("internal/e2e/seam_test.go", `package e2e
var _ = Options{LoopbackForTests: true}
`)
	add("cmd/vernimpd/seam.go", `package main
var _ = Options{LoopbackForTests: true}
`)
	add("internal/lifecycle/seam.go", `package lifecycle
var _ = g.LoopbackForTests
`)
	add("cmd/vernimpd/names_seam.go", `package main
var _ = Options{IntuneNamesForTests: true}
`)
	add("internal/devserver/names_seam.go", `package devserver
func f() { svc.IntuneNames = true }
`)
	add("internal/app/names_key.go", `package app
var names = "intune_names_for_tests"
`)
	add("internal/app/config.go", `package app
type Config struct{ LoopbackForTests bool }
`)
	add("internal/app/key.go", `package app
var key = "loopback_for_tests"
`)
	add("internal/app/fixed_config.go", `package app
type Config struct{ FixedTestNetwork any }
`)
	add("internal/app/fixed_key.go", `package app
var key = "fixed_test_network"
`)
	add("internal/deploy/seam.go", `package deploy
var _ = d.FixedTests
`)
	add("internal/deploy/deploy.go", `package deploy
type Deployer struct{ FixedTests *FixedTestNetwork }
`)
	add("internal/lifecycle/fixed_seam.go", `package lifecycle
var _ = d.FixedTests
`)
	add("internal/e2e/fixed_seam_test.go", `package e2e
var _ = d.FixedTests
`)

	found, err := Check(tree)
	if err != nil {
		t.Fatal(err)
	}
	for rule, want := range map[string][]string{
		RuleClock: {"internal/x/clock.go", "tools/stamp.ps1"},
		RuleSkip: {"internal/x/env_test.go", "internal/x/only_linux_test.go", "internal/x/short_test.go",
			"internal/x/skip_test.go", "internal/x/tag_test.go", "worker/w.Tests.ps1"},
		RuleArch:   {"internal/deploy/d.go", "internal/engine/e.go", "internal/engine/n.go", "internal/lifecycle/l.go"},
		RuleWrites: {"internal/adapters/y/y.go"},
		RuleTLS:    {"internal/x/tls.go"},
		RuleExec:   {"internal/installer/other.go", "internal/x/exec.go"},
		RuleTestSeam: {"cmd/vernimpd/names_seam.go", "cmd/vernimpd/seam.go", "internal/app/config.go", "internal/app/fixed_config.go", "internal/app/fixed_key.go",
			"internal/app/key.go", "internal/app/names_key.go", "internal/deploy/seam.go", "internal/devserver/names_seam.go", "internal/lifecycle/fixed_seam.go", "internal/lifecycle/seam.go"},
		RuleEntry:    {"internal/httpapi/approvals.go", "internal/httpapi/deployer.go", "internal/httpapi/direct.go", "internal/httpapi/engine.go", "internal/httpapi/write.go"},
		RuleUnparsed: nil,
	} {
		if got := rules(t, found, rule); !slices.Equal(got, want) {
			t.Errorf("%s: %v, want %v", rule, got, want)
		}
	}
}

func TestWindowsAgentConstraintsKeepOtherExclusionsIllegal(t *testing.T) {
	tree := fstest.MapFS{
		"cmd/vernimp-agent/main_windows.go":     {Data: []byte("//go:build windows\n\npackage main\n")},
		"internal/agent/bridge_windows.go":      {Data: []byte("//go:build windows\n\npackage agent\nimport _ \"os/exec\"\n")},
		"internal/agent/pipe_windows_test.go":   {Data: []byte("package agent\n")},
		"internal/agent/update_windows_test.go": {Data: []byte("//go:build windows\n\npackage agent\n")},
		"internal/agent/extra_windows_test.go":  {Data: []byte("package agent\n")},
		"internal/agent/bypass_windows.go":      {Data: []byte("//go:build windows && lab\n\npackage agent\n")},
	}
	found, err := Check(tree)
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"internal/agent/bypass_windows.go", "internal/agent/extra_windows_test.go"}; !slices.Equal(rules(t, found, RuleSkip), want) {
		t.Fatalf("unexpected platform exclusion results: %v", found)
	}
	if got := rules(t, found, RuleExec); len(got) != 0 {
		t.Fatalf("the fixed Windows bridge may start its child: %v", got)
	}
}

func TestIntuneNamesOnlyForwardsTheTestOption(t *testing.T) {
	for _, path := range intuneNamesFiles {
		for _, stmt := range []string{
			"svc.IntuneNames = true",
			"other, svc.IntuneNames = false, enabled",
			"opts := Options{IntuneNames: enabled}",
			"for _, svc.IntuneNames = range flags {}",
		} {
			found := checkGo(path, []byte("package sample\nfunc f() { "+stmt+" }"))
			if len(rules(t, found, RuleTestSeam)) == 0 {
				t.Errorf("%s accepted %s", path, stmt)
			}
		}
	}
	for _, stmt := range []string{"opt.IntuneNamesForTests = true", "opt := Options{IntuneNamesForTests: true}"} {
		found := checkGo("internal/app/app.go", []byte("package app\nfunc f() { "+stmt+" }"))
		if len(rules(t, found, RuleTestSeam)) == 0 {
			t.Errorf("app accepted %s", stmt)
		}
	}
}

func TestSSHCommandAndTrustRule(t *testing.T) {
	for _, call := range []string{"s.Run", "s.Start", "s.Output", "s.CombinedOutput", "s.Shell", "s.SendRequest", "s.OpenChannel", "ssh.InsecureIgnoreHostKey"} {
		source := `package example
 import "golang.org/x/crypto/ssh"
 func attempt(s *ssh.Session){` + call + `()}
 `
		if len(rules(t, checkGo("internal/example/client.go", []byte(source)), RuleArch)) == 0 {
			t.Errorf("%s was allowed", call)
		}
	}
}
