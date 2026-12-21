package app

import "github.com/Rismondo-NET/VERNIMP/internal/tenancy"

// The service manager gives each offline unit its own read-only copy of
// the same installation credential. Never take a path from the environment
// or the launch record. Only the installed layout has these aliases.
const (
	TenantServiceKey  = "/run/credentials/vernimpd.service/kek"
	TenantPrepareKey  = "/run/credentials/vernimp-tenant-prepare.service/kek"
	TenantCheckKey    = "/run/credentials/vernimp-tenant-check.service/kek"
	TenantFinalizeKey = "/run/credentials/vernimp-tenant-finalize.service/kek"
	TenantExportKey   = "/run/credentials/vernimp-tenant-export.service/kek"
	TenantRepairKey   = "/run/credentials/vernimp-tenant-repair.service/kek"
)

func tenantOfflineKey(path string) bool {
	return path == TenantPrepareKey || path == TenantCheckKey || path == TenantFinalizeKey ||
		path == TenantExportKey || path == TenantRepairKey
}

// WithTenantCredential selects only a fixed systemd credential. The source
// remains inaccessible to the service account and is never opened here.
func (cfg Config) WithTenantCredential(key string) (Config, error) {
	if cfg.KEKFile != TenantServiceKey || cfg.KEKSourceFile != "/etc/vernimp/kek" ||
		cfg.Database != "/var/lib/vernimp/vernimp.db" || !tenantOfflineKey(key) {
		return Config{}, tenancy.ErrUnavailable
	}
	cfg.KEKFile = key
	return cfg, nil
}

// serviceRecord is used only for the durable identity comparison. Reads
// and key proofs always use the invoking unit's own credential. Stop
// records can be produced only by the service, never by an offline check.
func (s splitRuntimeStore) serviceRecord() splitRuntimeStore {
	if s.Origin.Original == "/var/lib/vernimp/vernimp.db" && s.Origin.Attempt == "/srv/vernimp/attempt" &&
		s.Origin.State == "/srv/vernimp/state" && s.Records == "/srv/vernimp/records" &&
		s.External == "/srv/vernimp/history" && tenantOfflineKey(s.Origin.KeyFile) {
		s.Origin.KeyFile = TenantServiceKey
	}
	return s
}
