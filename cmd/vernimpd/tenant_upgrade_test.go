package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestUpgradeAuthority(t *testing.T) {
	args := []string{"tenant-upgrade-stage", "1.9.9", "1.10.0", strings.Repeat("ab", 32), "before-10"}
	u, err := parseTenantUpgrade(args, args[1])
	if err != nil {
		t.Fatal(err)
	}
	for _, step := range []string{"tenant-upgrade-confirm", "tenant-upgrade-forward-only", "tenant-upgrade-rollback", "tenant-upgrade-commit"} {
		args[0] = step
		if v, err := parseTenantUpgrade(args, args[2]); err != nil || v != u {
			t.Fatal("target operation does not match stage")
		}
		if _, err := parseTenantUpgrade(args, args[1]); err == nil {
			t.Fatal("target operation ran on source")
		}
	}
	for pos, bad := range [][]string{
		{"tenant-check-start"}, {"1.10.0", "1.11.0", "1.9.9-dev.abc", "01.0.0"}, {"1.11.0", "dev"},
		{strings.Repeat("0", 64), strings.Repeat("AB", 32), strings.Repeat("zz", 32), "ab"}, {"../x", "a/b", ""},
	} {
		for _, value := range bad {
			copyArgs := append([]string(nil), args...)
			copyArgs[pos] = value
			if _, err := parseTenantUpgrade(copyArgs, args[2]); err == nil {
				t.Fatal("bad upgrade input", pos)
			}
		}
	}
	config, dir, old := supervisorFixture(t)
	old.Version, old.First, old.Previous = u.from, "", [32]byte{1}
	if err := os.WriteFile(filepath.Join(dir, supervisorReady), supervisorLine(t, old), 0600); err != nil {
		t.Fatal(err)
	}
	err = withAuthority(t.Context(), config, dir, func(a serviceAuthority) error {
		if !u.reserve(a, old) || u.reserve(a, old) || a.claim(old) || a.current(supervisorReady) || a.current(supervisorBusy) {
			t.Fatal("maintenance claim not exclusive")
		}
		yes := func() bool { return true }
		digest := [32]byte{2}
		for i := range 4 {
			other := u
			switch i {
			case 0:
				other.archive[1] ^= 1
			case 1:
				other.copy += "x"
			case 2:
				other.to = "1.11.0"
			case 3:
				other.from = "1.8.0"
			}
			if other.publish(a, old, digest, yes) {
				t.Fatal("substituted upgrade")
			}
		}
		if u.publish(a, old, old.Previous, yes) || u.publish(a, old, [32]byte{}, yes) {
			t.Fatal("invalid successor")
		}
		calls := 0
		if u.publish(a, old, digest, func() bool { calls++; return calls < 3 }) ||
			!a.current(u.claimName(), supervisorReady) || a.claim(old) {
			t.Fatal("interrupted publication released a start")
		}
		next := old
		next.Version, next.Previous = u.to, digest
		if a.claim(next) || a.retireClaim(old, next) || u.publish(a, old, [32]byte{3}, yes) ||
			!u.publish(a, old, digest, yes) || u.publish(a, old, digest, yes) || !a.claim(next) {
			t.Fatal("wrong publication or replay")
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}
