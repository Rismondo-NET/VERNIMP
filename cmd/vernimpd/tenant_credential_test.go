package main

import (
	"path/filepath"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/app"
)

func TestTenantCredentialSelection(t *testing.T) {
	cfg := app.Config{Database: "/var/lib/vernimp/vernimp.db", KEKFile: app.TenantServiceKey, KEKSourceFile: "/etc/vernimp/kek"}
	keys := []string{app.TenantServiceKey, app.TenantCheckKey, app.TenantFinalizeKey, app.TenantPrepareKey, app.TenantExportKey, app.TenantRepairKey, app.TenantRecoverKey, app.TenantUpgradeKey}
	for _, key := range keys {
		for _, dirKey := range append(keys, "/other/unit/kek", "") {
			got, err := selectTenantCredential(cfg, tenantConfigPath, key, filepath.Dir(dirKey))
			allowed := key == dirKey || key == app.TenantCheckKey && dirKey == app.TenantServiceKey
			if (err == nil) != allowed || allowed && (got.KEKFile != dirKey || got.Database != cfg.Database || got.KEKSourceFile != cfg.KEKSourceFile) {
				t.Fatal("wrong unit binding", key, dirKey)
			}
		}
		if _, err := selectTenantCredential(cfg, "/other/config", key, filepath.Dir(key)); err == nil {
			t.Fatal("unexpected configuration path")
		}
		for _, offline := range keys[1:] {
			bad := cfg
			bad.KEKFile = offline
			if _, err := selectTenantCredential(bad, tenantConfigPath, key, filepath.Dir(key)); err == nil {
				t.Fatal("offline credential in config")
			}
		}
	}
	local := app.Config{Database: filepath.Join(t.TempDir(), "state.db"), KEKFile: filepath.Join(t.TempDir(), "key")}
	got, err := selectTenantCredential(local, "local", app.TenantPrepareKey, filepath.Dir(app.TenantPrepareKey))
	if err != nil || got.KEKFile != local.KEKFile {
		t.Fatal("custom configuration changed")
	}
	if _, err := selectTenantCredential(local, tenantConfigPath, app.TenantPrepareKey, filepath.Dir(app.TenantPrepareKey)); err == nil {
		t.Fatal("installed configuration substituted")
	}
}

func TestInstalledTenantLayout(t *testing.T) {
	l := (tenantSetup{root: tenantMount}).launch("synthetic")
	if l.Attempt != "/var/lib/vernimp-conversion" {
		t.Fatal("migration archive must stay on the data volume")
	}
	dir := filepath.Join(tenantMount, "authority")
	if !installedTenantLayout(l, dir) || installedTenantLayout(l, dir+"-other") {
		t.Fatal("authority")
	}
	for _, p := range []*string{&l.Attempt, &l.State, &l.External, &l.Records, &l.First} {
		old := *p
		*p += "-other"
		if installedTenantLayout(l, dir) {
			t.Fatal("different launch path")
		}
		*p = old
	}
	l.First = ""
	if installedTenantLayout(l, dir) {
		t.Fatal("missing initial receipt")
	}
	l.Previous[0] = 1
	if !installedTenantLayout(l, dir) {
		t.Fatal("restart")
	}
	l.First = filepath.Join(tenantMount, "first")
	if installedTenantLayout(l, dir) {
		t.Fatal("restart with first-start slot")
	}
}
