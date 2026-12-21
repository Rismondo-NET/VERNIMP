package main

import (
	"context"
	"strings"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/app"
)

func TestTenantCopyCommand(t *testing.T) {
	key, name, err := parseTenantCopy([]string{"tenant-repair-stop", "-all-missing-from", "stop-2"})
	if err != nil || key != app.TenantRepairKey || name != "stop-2" {
		t.Fatal("explicit set repair rejected")
	}
	for _, args := range [][]string{
		{"tenant-export-stop", "-all-missing-from", "stop-2"},
		{"tenant-repair-stop", "-all-missing-from", "../other"},
		{"tenant-repair-stop", "-copy", "stop-2", "-all-missing-from"},
	} {
		if _, _, err := parseTenantCopy(args); err == nil {
			t.Fatal("invalid set repair accepted")
		}
	}
	for command, want := range map[string]string{"tenant-export-stop": app.TenantExportKey, "tenant-repair-stop": app.TenantRepairKey} {
		name := "stop-1_a"
		key, got, err := parseTenantCopy([]string{command, "-copy", name})
		if err != nil || key != want || got != name {
			t.Fatal("wrong credential or name")
		}
		for _, invalid := range []string{"", ".", "..", "../a", "a/b", "a\\b", "/srv/vernimp", "-config", "a\x00b", "a\n", "a ", "Example", strings.Repeat("x", 65)} {
			if _, _, err := parseTenantCopy([]string{command, "-copy", invalid}); err == nil {
				t.Fatal("unsafe name accepted")
			}
		}
		for _, bad := range [][]string{nil, {command}, {command, "-copy"}, {command, "-copy", name, "-copy", name}, {command, "-root", name}, {"tenant-check-start", "-copy", name}} {
			if _, _, err := parseTenantCopy(bad); err == nil {
				t.Fatal("unexpected arguments accepted")
			}
		}
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		if runTenantCopy(ctx, []string{command, "-copy", name}) != errTenantChild {
			t.Fatal("cancelled copy")
		}
	}
}
