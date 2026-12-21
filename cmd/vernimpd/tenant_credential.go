package main

import (
	"os"
	"path/filepath"

	"github.com/Rismondo-NET/VERNIMP/internal/app"
)

const tenantConfigPath = "/etc/vernimp/vernimpd.json"
const tenantMount = "/srv/vernimp"

// Only systemd-provided, command-specific locations are accepted. The
// independently loaded config must still identify the regular service.
// A mismatched credential must fail its key proofs, with no fallback.
func loadTenantConfig(path, key string) (app.Config, error) {
	cfg, err := app.LoadConfig(path)
	if err != nil {
		return app.Config{}, errTenantChild
	}
	return selectTenantCredential(cfg, path, key, os.Getenv("CREDENTIALS_DIRECTORY"))
}

func selectTenantCredential(cfg app.Config, path, key, directory string) (app.Config, error) {
	if cfg.KEKFile == app.TenantPrepareKey || cfg.KEKFile == app.TenantCheckKey || cfg.KEKFile == app.TenantFinalizeKey ||
		cfg.KEKFile == app.TenantExportKey || cfg.KEKFile == app.TenantRepairKey || cfg.KEKFile == app.TenantRecoverKey ||
		cfg.KEKFile == app.TenantUpgradeKey {
		return app.Config{}, errTenantChild
	}
	if cfg.KEKFile != app.TenantServiceKey {
		if path == tenantConfigPath {
			return app.Config{}, errTenantChild
		}
		return cfg, nil
	}
	if path != tenantConfigPath {
		return app.Config{}, errTenantChild
	}
	if directory == filepath.Dir(app.TenantServiceKey) && (key == app.TenantCheckKey || key == app.TenantServiceKey) {
		return cfg, nil
	}
	if directory != filepath.Dir(key) {
		return app.Config{}, errTenantChild
	}
	return cfg.WithTenantCredential(key)
}

func installedTenantLayout(l app.TenantLaunch, dir string) bool {
	want := (tenantSetup{root: tenantMount}).launch(l.Installation)
	return dir == filepath.Join(tenantMount, "authority") && l.Attempt == want.Attempt &&
		l.State == want.State && l.External == want.External && l.Records == want.Records &&
		(l.First == want.First && l.Previous == [32]byte{} || l.First == "" && l.Previous != [32]byte{})
}
