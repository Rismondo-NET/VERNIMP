package main

import (
	"context"
	"io"
	"os"
	"path/filepath"

	"github.com/Rismondo-NET/VERNIMP/internal/app"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/splitrecovery"
	"github.com/Rismondo-NET/VERNIMP/internal/updates"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
	"golang.org/x/sys/unix"
)

func runConsoleOrder(ctx context.Context, id string) error {
	if !updates.ValidConversionID(id) {
		return errTenantChild
	}
	packet, err := io.ReadAll(io.LimitReader(os.Stdin, 16385))
	defer clear(packet)
	if err != nil || len(packet) == 0 || len(packet) > 16384 {
		return errTenantChild
	}
	s := tenantSetup{root: tenantMount, config: tenantConfigPath, installed: true, cold: filepath.Join(tenantCopyMount, id)}
	started := false
	err = withAuthority(ctx, s.config, filepath.Join(s.root, "authority"), func(a serviceAuthority) error {
		cfg, e := loadTenantConfig(s.config, app.TenantPrepareKey)
		var child, root unix.Stat_t
		if e != nil || cfg.KEKFile != app.TenantPrepareKey || !installedRelease(version) || !a.current() || !s.vacant() || !checkTenantScratch() ||
			!operatorStorage(tenantCopyMount) || !a.validStorage(s.config, cfg, s.launch("")) ||
			unix.Lstat(s.cold, &child) != nil || unix.Stat(tenantCopyMount, &root) != nil || child.Dev != root.Dev ||
			child.Mode&unix.S_IFMT != unix.S_IFDIR || child.Mode&07777 != 0700 || child.Uid != uint32(os.Geteuid()) {
			return errTenantChild
		}
		local, ok := tenantLocalStorage()
		if !ok || !local {
			return errTenantChild
		}
		started, e = app.WithConsoleOrder(ctx, cfg, clock.Real(), version, id, s.cold, packet,
			func(installation string, c app.LocalConversion, token string, confirm func(splitrecovery.Plan) (vault.Secret, error)) error {
				return a.convertTenantLocal(ctx, s.config, s.launch(installation), c, token, confirm)
			})
		return e
	})
	if err != nil && started {
		return errTenantChild
	}
	if !started {
		_, err = io.WriteString(os.Stdout, "declined\n")
	} else {
		_, err = io.WriteString(os.Stdout, "converted\n")
	}
	return err
}

// Only the installer may select local storage. A damaged or unreadable
// marker must never turn an external installation into a local one.
func tenantLocalStorage() (local, valid bool) {
	const marker = "/etc/vernimp/tenant-local"
	var st unix.Stat_t
	err := unix.Lstat(marker, &st)
	if err == unix.ENOENT {
		return false, true
	}
	if err != nil || st.Mode&unix.S_IFMT != unix.S_IFREG || st.Mode&07777 != 0644 || st.Uid != 0 || st.Nlink != 1 || st.Size != 9 {
		return false, false
	}
	p, err := filepath.EvalSymlinks(marker)
	if err != nil || p != marker {
		return false, false
	}
	b, err := os.ReadFile(marker)
	if err != nil || string(b) != "local-v1\n" {
		return false, false
	}
	return true, true
}
