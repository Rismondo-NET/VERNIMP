package archtest

import (
	"strings"
	"testing"
)

func TestFixedTenantService(t *testing.T) {
	const path = "cmd/vernimpd/tenant_daemon_linux.go"
	const src = `package main
import "os/exec"
func start(){ cmd:=exec.CommandContext(ctx, "/proc/self/exe", "tenant-service", "-config", config); cmd.Run() }`
	for _, mode := range []string{"tenant-service", "tenant-writer", "restore", "other"} {
		found := checkGo(path, []byte(strings.Replace(src, "tenant-service", mode, 1)))
		if (len(rules(t, found, RuleExec)) > 0) != (mode != "tenant-service") {
			t.Fatal("unexpected host permission")
		}
	}
}

func TestFixedTenantWriter(t *testing.T) {
	const host = "cmd/vernimpd/tenant_host_linux.go"
	const src = `package main
import "os/exec"
func start(){ cmd:=exec.CommandContext(ctx, "/proc/self/exe", "tenant-writer", "-config", config); cmd.Start() }`
	for name, wrong := range map[string]string{
		"exact":         src,
		"other file":    src,
		"other binary":  strings.Replace(src, "/proc/self/exe", "/bin/sh", 1),
		"other command": strings.Replace(src, "tenant-writer", "tenant-service", 1),
		"alias":         strings.Replace(src, "import ", "import alias ", 1),
		"reference":     src + "\nvar _ = exec.Command",
		"args":          strings.Replace(src, "cmd.Start()", "cmd.Args = nil;cmd.Start()", 1),
		"path":          strings.Replace(src, "cmd.Start()", "cmd.Path = config;cmd.Start()", 1),
	} {
		t.Run(name, func(t *testing.T) {
			path := host
			if name == "other file" {
				path = "cmd/vernimpd/main.go"
			}
			blocked := false
			for _, v := range checkGo(path, []byte(wrong)) {
				if v.Rule == RuleExec {
					blocked = true
				}
			}
			if blocked != (name != "exact") {
				t.Fatal("unexpected process rule")
			}
		})
	}
}
