package main

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/app"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"golang.org/x/sys/unix"
)

func runTenantCopy(ctx context.Context, args []string) error {
	key, name, err := parseTenantCopy(args)
	if err != nil || ctx == nil || ctx.Err() != nil || !operatorStorage(tenantMount) || !operatorStorage(tenantCopyMount) {
		return errTenantChild
	}
	scope, cancel := clock.WithTimeout(ctx, 30*time.Minute)
	defer cancel()
	dir := filepath.Join(tenantCopyMount, name)
	return withAuthority(scope, tenantConfigPath, filepath.Join(tenantMount, "authority"), func(a serviceAuthority) error {
		if !a.current(supervisorReady) {
			return errTenantChild
		}
		l, err := a.read(supervisorReady)
		if err != nil || l.Version != version || l.First != "" || l.Previous == [32]byte{} || !installedTenantLayout(l, a.path) {
			return errTenantChild
		}
		cfg, err := loadTenantConfig(tenantConfigPath, key)
		if err != nil || cfg.KEKFile != key {
			return errTenantChild
		}
		pin, err := os.Lstat(dir)
		if err != nil || !pin.IsDir() {
			return errTenantChild
		}
		guard := func() bool {
			if scope.Err() != nil || !a.current(supervisorReady) || !a.matches(supervisorReady, l) ||
				!operatorStorage(tenantCopyMount) || !separateTenantVolume(tenantCopyMount, tenantMount) ||
				!separateTenantVolume(tenantCopyMount, filepath.Dir(cfg.Database)) {
				return false
			}
			now, e := loadTenantConfig(tenantConfigPath, key)
			if e != nil || !reflect.DeepEqual(now, cfg) {
				return false
			}
			info, e := os.Lstat(dir)
			var child, root unix.Stat_t
			if e != nil || !os.SameFile(pin, info) || unix.Lstat(dir, &child) != nil || unix.Stat(tenantCopyMount, &root) != nil ||
				child.Mode&unix.S_IFMT != unix.S_IFDIR || child.Mode&07777 != 0700 || child.Uid != uint32(os.Geteuid()) || child.Dev != root.Dev {
				return false
			}
			// Only the default cell can be missing at the configured DB path.
			// Check its existing parent on the same data volume in that case.
			storage := cfg
			if key == app.TenantRepairKey {
				if _, e := os.Lstat(cfg.Database); errors.Is(e, os.ErrNotExist) {
					storage.Database = filepath.Dir(cfg.Database)
				}
			}
			return a.validStorage(tenantConfigPath, storage, l) && separateTenantVolume(tenantCopyMount, storage.Database)
		}
		clk := clock.Real()
		if !guard() {
			return errTenantChild
		}
		switch key {
		case app.TenantExportKey:
			if l.CheckRestart(scope, cfg, clk) != nil || !guard() || l.ExportStopped(scope, cfg, clk, dir, guard) != nil {
				return errTenantChild
			}
		case app.TenantRepairKey:
			repair := l.RepairStopped
			if args[1] == repairMissing {
				repair = l.RepairMissingStopped
			}
			if repair(scope, cfg, clk, dir, guard) != nil {
				return errTenantChild
			}
		default:
			return errTenantChild
		}
		if !guard() || l.CheckRestart(scope, cfg, clk) != nil || !guard() {
			return errTenantChild
		}
		return nil
	})
}
