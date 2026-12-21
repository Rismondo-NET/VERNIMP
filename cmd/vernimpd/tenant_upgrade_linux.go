package main

import (
	"context"
	"os"
	"path/filepath"
	"reflect"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/app"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"golang.org/x/sys/unix"
)

// The installer holds its own lock, authenticates the archive and checks
// the extracted manifest. Independently check the executing file and
// which release the standard link names, before and after the switch.
func (u tenantUpgrade) installed(commit bool) bool {
	if commit {
		return installedRelease(u.to, u.from)
	}
	return installedRelease(u.from, u.to)
}

func installedRelease(want string, other ...string) bool {
	const base = "/opt/vernimp"
	const current = base + "/current"
	var st unix.Stat_t
	if unix.Lstat(current, &st) != nil || st.Mode&unix.S_IFMT != unix.S_IFLNK || st.Uid != 0 {
		return false
	}
	link, err := os.Readlink(current)
	if err != nil || link != "releases/"+want {
		return false
	}
	root := base + "/releases"
	for _, dir := range []string{"/opt", base, root} {
		if unix.Lstat(dir, &st) != nil || st.Mode&unix.S_IFMT != unix.S_IFDIR || st.Uid != 0 || st.Mode&0022 != 0 {
			return false
		}
	}
	var self unix.Stat_t
	if unix.Stat("/proc/self/exe", &self) != nil {
		return false
	}
	for _, v := range append([]string{want}, other...) {
		if unix.Lstat(root+"/"+v, &st) != nil || st.Mode&unix.S_IFMT != unix.S_IFDIR || st.Uid != 0 || st.Mode&0022 != 0 {
			return false
		}
		if unix.Lstat(root+"/"+v+"/vernimpd", &st) != nil || st.Mode&unix.S_IFMT != unix.S_IFREG ||
			st.Uid != 0 || st.Nlink != 1 || st.Mode&07022 != 0 || st.Mode&0111 == 0 ||
			(v == want) != (st.Dev == self.Dev && st.Ino == self.Ino) {
			return false
		}
	}
	return true
}

func runTenantUpgrade(ctx context.Context, args []string) error {
	u, err := parseTenantUpgrade(args, version)
	if err != nil || ctx == nil || ctx.Err() != nil {
		return errTenantChild
	}
	commit := args[0] != "tenant-upgrade-stage" && args[0] != "tenant-upgrade-cancel"
	if !u.installed(commit) || !operatorStorage(tenantMount) || !operatorStorage(tenantCopyMount) {
		return errTenantChild
	}
	scope, cancel := clock.WithTimeout(ctx, 30*time.Minute)
	defer cancel()
	return withAuthority(scope, tenantConfigPath, filepath.Join(tenantMount, "authority"), func(a serviceAuthority) error {
		return u.execute(scope, a, args[0], commit)
	})
}

func (u tenantUpgrade) execute(ctx context.Context, a serviceAuthority, verb string, commit bool) error {
	claim := u.claimName()
	if (verb == "tenant-upgrade-commit" || verb == "tenant-upgrade-confirm" || verb == "tenant-upgrade-forward-only") && a.current(supervisorReady) {
		next, err := a.read(supervisorReady)
		if err != nil || next.Version != u.to || !installedTenantLayout(next, a.path) {
			return errTenantChild
		}
		cfg, e := loadTenantConfig(tenantConfigPath, app.TenantUpgradeKey)
		if e != nil || !a.validStorage(tenantConfigPath, cfg, next) ||
			next.CheckUpgradeResult(ctx, cfg, clock.Real(), u.from, u.archive) != nil || !a.current(supervisorReady) ||
			!a.matches(supervisorReady, next) || !u.installed(true) {
			return errTenantChild
		}
		return nil
	}
	if verb == "tenant-upgrade-confirm" {
		return errTenantChild
	}
	name := claim
	if !commit && a.current(supervisorReady) {
		name = supervisorReady
	}
	old, err := a.read(name)
	if err != nil || !u.accepts(old) || !installedTenantLayout(old, a.path) {
		return errTenantChild
	}
	cfg, err := loadTenantConfig(tenantConfigPath, app.TenantUpgradeKey)
	if err != nil || cfg.KEKFile != app.TenantUpgradeKey {
		return errTenantChild
	}
	dir := filepath.Join(tenantCopyMount, u.copy)
	// A cancellation can precede the first export or follow a lost reply.
	// No claim remains to release. Confirm the original stop without writing.
	if verb == "tenant-upgrade-cancel" && name == supervisorReady {
		if !a.validStorage(tenantConfigPath, cfg, old) || old.CheckRestart(ctx, cfg, clock.Real()) != nil ||
			!a.current(name) || !a.matches(name, old) || !u.installed(false) || !a.validStorage(tenantConfigPath, cfg, old) {
			return errTenantChild
		}
		return nil
	}
	pin, err := os.Lstat(dir)
	if err != nil || !pin.IsDir() {
		return errTenantChild
	}
	stable := func() bool {
		if ctx.Err() != nil || !u.installed(commit) || !a.validStorage(tenantConfigPath, cfg, old) ||
			!operatorStorage(tenantCopyMount) || !separateTenantVolume(tenantCopyMount, tenantMount) ||
			!separateTenantVolume(tenantCopyMount, cfg.Database) || !separateTenantVolume(tenantCopyMount, filepath.Dir(cfg.Database)) {
			return false
		}
		now, e := loadTenantConfig(tenantConfigPath, app.TenantUpgradeKey)
		if e != nil || !reflect.DeepEqual(now, cfg) {
			return false
		}
		info, e := os.Lstat(dir)
		var d, root unix.Stat_t
		return e == nil && os.SameFile(info, pin) && unix.Lstat(dir, &d) == nil && unix.Stat(tenantCopyMount, &root) == nil &&
			d.Mode&unix.S_IFMT == unix.S_IFDIR && d.Mode&07777 == 0700 && d.Uid == uint32(os.Geteuid()) && d.Dev == root.Dev
	}
	guard := func() bool { return stable() && a.current(name) && a.matches(name, old) }
	clk := clock.Real()
	if !commit {
		if !guard() || old.CheckRestart(ctx, cfg, clk) != nil || !guard() {
			return errTenantChild
		}
		if name == supervisorReady {
			// A completed export can outlive a crash before the rename.
			// Never overwrite or resume a partial copy.
			entries, e := os.ReadDir(dir)
			if e != nil || !guard() {
				return errTenantChild
			}
			if len(entries) == 0 {
				e = old.ExportStopped(ctx, cfg, clk, dir, guard)
			} else {
				e = old.CheckStoppedCopy(ctx, cfg, clk, dir, guard)
			}
			if e != nil || !guard() || !u.reserve(a, old) {
				return errTenantChild
			}
			name = claim
		}
		if !guard() || old.CheckStoppedCopy(ctx, cfg, clk, dir, guard) != nil || !guard() {
			return errTenantChild
		}
		if verb == "tenant-upgrade-cancel" && (a.root.Rename(claim, supervisorReady) != nil ||
			!a.sync() || !a.current(supervisorReady) || !a.matches(supervisorReady, old) || !stable()) {
			return errTenantChild
		}
		return nil
	}
	if verb == "tenant-upgrade-rollback" {
		if !guard() || old.RollbackTenantSchema(ctx, cfg, clk, u.to, u.archive, guard) != nil ||
			old.CheckUpgradeSource(ctx, cfg, clk, dir, guard) != nil || !guard() {
			return errTenantChild
		}
		return nil
	}
	if !stable() || !a.matches(claim, old) {
		return errTenantChild
	}
	if verb == "tenant-upgrade-forward-only" {
		held := func() bool {
			return stable() && a.matches(claim, old) && (a.current(claim) ||
				a.current(claim, supervisorNext) || a.current(claim, supervisorReady))
		}
		if old.CheckUpgradeForwardOnly(ctx, cfg, clk, u.to, u.archive, held) != nil {
			return errTenantChild
		}
		return nil
	}
	digest, e := old.UpgradedStop(ctx, cfg, clk, u.to, u.archive)
	if e != nil && guard() {
		digest, e = old.CommitTenantUpgrade(ctx, cfg, clk, u.to, u.archive, dir, guard)
	}
	if e != nil || !stable() || old.CheckUpgradedStop(ctx, cfg, clk, u.to, u.archive, digest) != nil ||
		!u.publish(a, old, digest, stable) {
		return errTenantChild
	}
	return nil
}
