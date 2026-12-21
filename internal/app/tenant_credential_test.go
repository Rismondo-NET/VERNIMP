package app

import "testing"

func TestTenantCredentialBinding(t *testing.T) {
	cfg := Config{Database: "/var/lib/vernimp/vernimp.db", KEKFile: TenantServiceKey, KEKSourceFile: "/etc/vernimp/kek"}
	l := TenantLaunch{Attempt: "/var/lib/vernimp-conversion", State: "/srv/vernimp/state", External: "/srv/vernimp/history", Records: "/srv/vernimp/records", Installation: "synthetic", Enrollment: [32]byte{1}}
	service := l.storage(cfg)
	if service.binding() == [32]byte{} {
		t.Fatal("no binding")
	}
	for _, k := range []string{TenantPrepareKey, TenantCheckKey, TenantFinalizeKey, TenantExportKey, TenantRepairKey, TenantRecoverKey, TenantUpgradeKey} {
		offline, err := cfg.WithTenantCredential(k)
		if err != nil {
			t.Fatal(err)
		}
		s := l.storage(offline)
		if s.serviceRecord() != service || s.binding() != service.binding() || s.Origin.KeyFile != k {
			t.Fatal("offline path and service identity")
		}
		if _, err := offline.WithTenantCredential(k); err == nil {
			t.Fatal("nested alias")
		}
		for _, p := range []*string{&s.Origin.Original, &s.Origin.Attempt, &s.Origin.State, &s.External, &s.Records} {
			old := *p
			*p += "-other"
			if s.serviceRecord() != s || s.binding() == service.binding() {
				t.Fatal("path substitution")
			}
			*p = old
		}
		s.Enrollment[1] = 1
		if s.binding() == service.binding() {
			t.Fatal("enrollment substitution")
		}
	}
	for _, k := range []string{"", TenantServiceKey, cfg.KEKSourceFile, TenantCheckKey + ".other"} {
		if _, err := cfg.WithTenantCredential(k); err == nil {
			t.Fatal("arbitrary key source")
		}
	}
	for _, p := range []*string{&cfg.KEKFile, &cfg.KEKSourceFile, &cfg.Database} {
		old := *p
		*p += "-other"
		if _, err := cfg.WithTenantCredential(TenantPrepareKey); err == nil {
			t.Fatal("nonstandard configuration")
		}
		*p = old
	}
}
