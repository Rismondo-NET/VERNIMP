package main

import (
	"context"
	"path/filepath"
	"reflect"
	"runtime"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/app"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
)

// Only the offline recovery unit can authorize an exact idle checkpoint.
// No caller-supplied path, digest or launch record is accepted.
func recoverTenantStop(ctx context.Context, args []string) error {
	if runtime.GOOS != "linux" || len(args) != 0 || ctx == nil || ctx.Err() != nil {
		return errTenantChild
	}
	scope, cancel := clock.WithTimeout(ctx, 30*time.Minute)
	defer cancel()
	return withAuthority(scope, tenantConfigPath, filepath.Join(tenantMount, "authority"), func(a serviceAuthority) error {
		if !a.current(supervisorBusy) {
			return errTenantChild
		}
		l, err := a.read(supervisorBusy)
		if err != nil || l.Version != version || !installedTenantLayout(l, a.path) {
			return errTenantChild
		}
		cfg, err := loadTenantConfig(tenantConfigPath, app.TenantRecoverKey)
		if err != nil || cfg.KEKFile != app.TenantRecoverKey {
			return errTenantChild
		}
		guard := func() bool {
			if scope.Err() != nil || !a.current(supervisorBusy) || !a.matches(supervisorBusy, l) ||
				!a.validStorage(tenantConfigPath, cfg, l) {
				return false
			}
			now, e := loadTenantConfig(tenantConfigPath, app.TenantRecoverKey)
			return e == nil && reflect.DeepEqual(now, cfg)
		}
		clk := clock.Real()
		digest, err := l.RecoverCheckpoint(scope, cfg, clk, guard)
		if err != nil || !guard() || l.CheckStop(scope, cfg, clk, digest) != nil || !guard() || !a.advance(l, digest) {
			return errTenantChild
		}
		return nil
	})
}
