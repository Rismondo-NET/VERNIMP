package archtest

import (
	"slices"
	"testing"
	"testing/fstest"
)

// Each case is a way round a rule that an earlier version of the check missed.
// The tree must be reported, and the neighbouring legitimate file must not be.
func TestRulesCatchKnownBypasses(t *testing.T) {
	tree := fstest.MapFS{}
	add := func(path, body string) { tree[path] = &fstest.MapFile{Data: []byte(body)} }

	// The environment read in shared test support, not only in _test files.
	add("internal/testutil/env.go", "package testutil\nimport \"os\"\nvar _ = os.Getenv(\"LAB\")\n")
	add("internal/testutil/lookup.go", "package testutil\nimport \"os\"\nvar _, _ = os.LookupEnv(\"LAB\")\n")
	add("internal/testutil/ok.go", "package testutil\nvar _ = 1\n")

	// A TestMain that never runs the tests, or exits 0 whatever happened.
	add("internal/x/main_norun_test.go", "package x\nimport \"testing\"\nfunc TestMain(m *testing.M) {}\n")
	add("internal/y/main_exit_test.go", "package y\nimport (\"os\"; \"testing\")\nfunc TestMain(m *testing.M) { m.Run(); os.Exit(0) }\n")
	add("internal/z/main_ok_test.go", "package z\nimport (\"os\"; \"testing\")\nfunc TestMain(m *testing.M) { os.Exit(m.Run()) }\n")
	// An exit code that is not the result of m.Run, and a run that cannot happen.
	add("internal/m1/main_var_test.go", "package m1\nimport (\"os\"; \"testing\")\nfunc TestMain(m *testing.M) { m.Run(); code := 0; os.Exit(code) }\n")
	add("internal/m2/main_reassigned_test.go", "package m2\nimport (\"os\"; \"testing\")\nfunc TestMain(m *testing.M) { code := m.Run(); code = 0; os.Exit(code) }\n")
	add("internal/m3/main_iffalse_test.go", "package m3\nimport (\"os\"; \"testing\")\nfunc TestMain(m *testing.M) { if false { m.Run() }; os.Exit(0) }\n")
	add("internal/m4/main_iffalse_only_test.go", "package m4\nimport \"testing\"\nfunc TestMain(m *testing.M) { if false { m.Run() } }\n")
	add("internal/m5/main_return_test.go", "package m5\nimport (\"os\"; \"testing\")\nfunc TestMain(m *testing.M) { return; os.Exit(m.Run()) }\n")
	add("internal/m6/main_funclit_test.go", "package m6\nimport (\"os\"; \"testing\")\nfunc TestMain(m *testing.M) { f := func() { m.Run() }; _ = f; os.Exit(0) }\n")
	add("internal/m7/main_cleanup_test.go", "package m7\nimport (\"os\"; \"testing\")\nfunc TestMain(m *testing.M) { setup := 1; _ = setup; code := m.Run(); os.Exit(code) }\n")
	add("internal/m8/main_early_exit_test.go", "package m8\nimport (\"os\"; \"testing\")\nfunc TestMain(m *testing.M) { if len(os.Args) > 9 { os.Exit(1) }; os.Exit(m.Run()) }\n")

	// A write method as a string, in a non-write file or through a call helper.
	add("internal/adapters/a/read.go", "package a\nfunc (c *client) get() { c.call(\"PUT\", \"/x\") }\n")
	add("internal/adapters/b/read.go", "package b\nvar m = \"po\" + \"st\"\n")
	add("internal/adapters/c/read.go", "package c\nvar m = \"GET\"\n")
	add("internal/adapters/c/write.go", "package c\nvar m = \"PUT\"\n")

	// Deadlines read the system clock.
	add("internal/p/deadline.go", "package p\nimport \"context\"\nvar _, _ = context.WithTimeout(context.Background(), 1)\n")
	add("internal/q/deadline.go", "package q\nimport c \"context\"\nvar _, _ = c.WithDeadline(c.Background(), nil)\n")
	add("internal/clock/ok.go", "package clock\nimport \"context\"\nvar _, _ = context.WithTimeout(context.Background(), 1)\n")
	add("internal/r/cancel.go", "package r\nimport \"context\"\nvar _, _ = context.WithCancel(context.Background())\n")

	// A product name split over a concatenation.
	add("internal/deploy/split.go", "package deploy\nvar a = \"forti\" + \"os\"\n")
	add("internal/engine/split.go", "package engine\nvar a = (\"Let's \" + \"Encrypt\")\n")
	add("internal/lifecycle/fine.go", "package lifecycle\nvar a = \"for\" + \"ti\"\n")

	found, err := Check(tree)
	if err != nil {
		t.Fatal(err)
	}
	for rule, want := range map[string][]string{
		RuleSkip: {"internal/m1/main_var_test.go", "internal/m2/main_reassigned_test.go", "internal/m3/main_iffalse_test.go",
			"internal/m4/main_iffalse_only_test.go", "internal/m5/main_return_test.go", "internal/m6/main_funclit_test.go",
			"internal/m8/main_early_exit_test.go", "internal/testutil/env.go", "internal/testutil/lookup.go",
			"internal/x/main_norun_test.go", "internal/y/main_exit_test.go"},
		RuleWrites: {"internal/adapters/a/read.go", "internal/adapters/b/read.go"},
		RuleClock:  {"internal/p/deadline.go", "internal/q/deadline.go"},
		RuleArch:   {"internal/deploy/split.go", "internal/engine/split.go"},
	} {
		if got := rules(t, found, rule); !slices.Equal(got, want) {
			t.Errorf("%s: %v, want %v", rule, got, want)
		}
	}
}
