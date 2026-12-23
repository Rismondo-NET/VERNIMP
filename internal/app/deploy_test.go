package app

import (
	"encoding/json"
	"os"
	"path"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/installer/units"
)

// unitFile is a systemd unit or drop-in: section name to the lines of that
// section, in order, as key and value (a key can repeat).
type unitFile map[string][][2]string

func parseUnit(t *testing.T, path string) unitFile {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return parseUnitText(t, path, string(raw))
}

func parseUnitText(t *testing.T, path, raw string) unitFile {
	t.Helper()
	u := unitFile{}
	section := ""
	var pending string
	for n, line := range strings.Split(strings.ReplaceAll(raw, "\r\n", "\n"), "\n") {
		line = strings.TrimSpace(line)
		if pending != "" {
			line = pending + line
			pending = ""
		}
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		if strings.HasSuffix(line, `\`) {
			pending = strings.TrimSuffix(line, `\`) + " "
			continue
		}
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			section = line[1 : len(line)-1]
			continue
		}
		key, value, ok := strings.Cut(line, "=")
		if !ok || section == "" {
			t.Fatalf("%s:%d: not a directive: %q", path, n+1, line)
		}
		u[section] = append(u[section], [2]string{strings.TrimSpace(key), strings.TrimSpace(value)})
	}
	return u
}

func (u unitFile) values(section, key string) []string {
	var out []string
	for _, kv := range u[section] {
		if kv[0] == key {
			out = append(out, kv[1])
		}
	}
	return out
}

func (u unitFile) one(t *testing.T, section, key string) string {
	t.Helper()
	v := u.values(section, key)
	if len(v) != 1 {
		t.Fatalf("[%s] %s is set %d times, want once: %v", section, key, len(v), v)
	}
	return v[0]
}

const (
	unitPath      = "../../deploy/vernimpd.service"
	hardeningPath = "../../deploy/vernimpd.hardening.conf"
	examplePath   = "../../deploy/vernimpd.example.json"
)

func TestTenantSupervisorDropIn(t *testing.T) {
	t.Parallel()
	unit := parseUnit(t, unitPath)
	override := parseUnitText(t, "tenant service override", units.Tenant)
	const binary = "/opt/vernimp/current/vernimpd "
	const args = " -config /etc/vernimp/vernimpd.json -authority /srv/vernimp/authority"
	if unit.one(t, "Service", "LoadCredential") != "kek:/etc/vernimp/kek" ||
		unit.one(t, "Service", "ProtectSystem") != "strict" ||
		unit.one(t, "Service", "ExecStart") != binary+"-config /etc/vernimp/vernimpd.json -managed-updates" {
		t.Fatal("review the base service and credential binding")
	}
	// No shell, fallback executable, writable update inbox, or changes
	// to the base service's credentials, user and system call policy.
	want := unitFile{
		"Unit": {
			{"RequiresMountsFor", "/srv/vernimp"},
			{"BindsTo", "srv-vernimp.mount"},
			{"After", "srv-vernimp.mount"},
			{"AssertPathIsMountPoint", "/srv/vernimp"},
			{"StartLimitIntervalSec", "1h"},
			{"StartLimitBurst", "5"},
		},
		"Service": {
			{"ExecStart", ""},
			{"ExecStartPre", binary + "tenant-check-start" + args},
			{"ExecStart", binary + "tenant-supervisor" + args},
			{"ReadWritePaths", ""},
			{"ReadWritePaths", "/srv/vernimp/authority /srv/vernimp/history /srv/vernimp/first /srv/vernimp/records"},
			{"Restart", "on-failure"},
			{"RestartSec", "15s"},
			{"KillMode", "mixed"},
			{"TimeoutStartSec", "30min"},
			{"TimeoutStopSec", "330s"},
		},
	}
	if !reflect.DeepEqual(override, want) {
		t.Fatal("unexpected supervisor command, storage, shutdown policy or sandbox override")
	}
	// Local storage changes only where the authority must exist.
	want["Unit"] = slices.Concat(want["Unit"][:1], unitFile{"": {
		{"AssertPathIsDirectory", "/srv/vernimp/authority"},
		{"AssertPathExists", "/etc/vernimp/tenant-local"},
	}}[""], want["Unit"][4:])
	if !reflect.DeepEqual(parseUnitText(t, "local tenant service override", units.TenantLocal), want) {
		t.Fatal("the overrides of the two layouts differ in more than their storage")
	}
}

func TestServiceUnitHasTheSandboxAndNoSecret(t *testing.T) {
	t.Parallel()
	u := parseUnit(t, unitPath)
	// The directives the design verified together in the lab container.
	for key, want := range map[string]string{
		"StateDirectory": "vernimp", "ProtectSystem": "strict", "ProtectHome": "yes", "PrivateTmp": "yes", "NoNewPrivileges": "yes",
	} {
		if got := u.one(t, "Service", key); got != want {
			t.Errorf("%s=%s, want %s", key, got, want)
		}
	}
	// A fixed system user, not DynamicUser: init has to give it files before the
	// service ever runs.
	if got := u.values("Service", "DynamicUser"); len(got) != 0 {
		t.Errorf("DynamicUser is set (%v); init cannot hand a database to an id that exists only while the service runs", got)
	}
	if user := u.one(t, "Service", "User"); user == "root" || user == "" {
		t.Errorf("User=%q", user)
	}
	exampleCfg := loadExample(t)
	if u.one(t, "Service", "User") != exampleCfg.ServiceUser {
		t.Errorf("the unit runs as %s, the example configuration says service_user %s", u.one(t, "Service", "User"), exampleCfg.ServiceUser)
	}
	// Only the capability to open a low port, one system-call filter with a way
	// out that is not death, no address family beyond IP and the local socket.
	for _, key := range []string{"CapabilityBoundingSet", "AmbientCapabilities"} {
		if caps := u.values("Service", key); !slices.Equal(caps, []string{"CAP_NET_BIND_SERVICE"}) {
			t.Errorf("%s=%v, want CAP_NET_BIND_SERVICE alone", key, caps)
		}
	}
	filter := strings.Join(u.values("Service", "SystemCallFilter"), " ")
	if !strings.Contains(filter, "@system-service") || !strings.Contains(filter, "~@privileged") {
		t.Errorf("SystemCallFilter=%q", filter)
	}
	if u.one(t, "Service", "SystemCallErrorNumber") != "EPERM" {
		t.Error("a blocked system call must fail with EPERM, not kill the service")
	}
	if fams := strings.Fields(u.one(t, "Service", "RestrictAddressFamilies")); !slices.Equal(fams, []string{"AF_INET", "AF_INET6", "AF_UNIX"}) {
		t.Errorf("RestrictAddressFamilies=%v", fams)
	}
	for _, key := range []string{"NoNewPrivileges", "LockPersonality", "MemoryDenyWriteExecute", "RestrictRealtime", "RestrictSUIDSGID", "RestrictNamespaces"} {
		if got := u.one(t, "Service", key); got != "yes" {
			t.Errorf("%s=%s", key, got)
		}
	}
	if got := u.one(t, "Service", "Restart"); got != "on-failure" {
		t.Errorf("Restart=%s", got)
	}
	if !strings.HasPrefix(u.one(t, "Service", "ExecStart"), "/opt/vernimp/current/vernimpd -config /etc/vernimp/") {
		t.Errorf("ExecStart=%s", u.one(t, "Service", "ExecStart"))
	}
	if u.one(t, "Install", "WantedBy") != "multi-user.target" {
		t.Error("not wanted by multi-user.target")
	}

	// The key reaches the service as a credential, and nothing secret is in the
	// unit: no environment, no inline credential, no file of the service user.
	secretLike := regexp.MustCompile(`(?i)key|token|secret|pass|credential|kek`)
	for _, key := range []string{"Environment", "EnvironmentFile", "PassEnvironment", "SetCredential", "SetCredentialEncrypted", "ImportCredential"} {
		for _, v := range u.values("Service", key) {
			if key == "SetCredential" || key == "SetCredentialEncrypted" || secretLike.MatchString(v) {
				t.Errorf("%s=%s may carry a secret", key, v)
			}
		}
	}
	cred := u.one(t, "Service", "LoadCredential")
	id, source, ok := strings.Cut(cred, ":")
	if !ok || id == "" || !path.IsAbs(source) || strings.HasPrefix(source, "/var/lib/vernimp") {
		t.Fatalf("LoadCredential=%s: want ID:/absolute/path outside the state directory (the service must not be able to read the source itself)", cred)
	}
	// The configuration points at that credential and init writes the source.
	if want := "/run/credentials/vernimpd.service/" + id; exampleCfg.KEKFile != want {
		t.Errorf("kek_file is %s, the credential is at %s", exampleCfg.KEKFile, want)
	}
	if exampleCfg.KEKSourceFile != source {
		t.Errorf("kek_source_file is %s, LoadCredential reads %s", exampleCfg.KEKSourceFile, source)
	}
	if !strings.HasPrefix(exampleCfg.Database, "/var/lib/"+u.one(t, "Service", "StateDirectory")+"/") {
		t.Errorf("the database %s is not in the state directory", exampleCfg.Database)
	}
	if got := "-config " + "/etc/vernimp/vernimpd.json"; !strings.Contains(u.one(t, "Service", "ExecStart"), got) {
		t.Errorf("ExecStart does not name %s", got)
	}
}

func TestBackupTimerUsesSameSandboxAndKeyWithoutNetwork(t *testing.T) {
	t.Parallel()
	main := parseUnit(t, unitPath)
	u := parseUnit(t, "../../deploy/vernimpd-backup.service")
	for _, key := range []string{"User", "Group", "UMask", "WorkingDirectory", "StateDirectory", "StateDirectoryMode", "ProtectSystem", "ProtectHome", "PrivateTmp", "NoNewPrivileges", "LockPersonality", "MemoryDenyWriteExecute", "RestrictRealtime", "RestrictSUIDSGID", "RestrictNamespaces", "SystemCallArchitectures", "SystemCallFilter", "SystemCallErrorNumber"} {
		if !slices.Equal(u.values("Service", key), main.values("Service", key)) {
			t.Errorf("backup unit differs on %s", key)
		}
	}
	// A backup listens on nothing, so it has no capability at all.
	for _, key := range []string{"CapabilityBoundingSet", "AmbientCapabilities"} {
		if caps := u.values("Service", key); !slices.Equal(caps, []string{""}) {
			t.Errorf("backup unit sets %s=%v", key, caps)
		}
	}
	if !slices.Equal(u.values("Service", "LoadCredential"), main.values("Service", "LoadCredential")) {
		t.Error("backup must load the same key credential as the server")
	}
	for _, key := range []string{"Environment", "EnvironmentFile", "SetCredential", "SetCredentialEncrypted"} {
		if len(u.values("Service", key)) != 0 {
			t.Errorf("backup unit sets %s; backup needs no other secrets", key)
		}
	}
	if u.one(t, "Service", "Type") != "oneshot" || u.one(t, "Service", "RestrictAddressFamilies") != "AF_UNIX" ||
		u.one(t, "Service", "ExecStart") != "/opt/vernimp/current/vernimpd backup -config /etc/vernimp/vernimpd.json -out /var/lib/vernimp/backups -keep 14" {
		t.Fatal("backup unit must run one local, offline backup with retention 14")
	}
	timer := parseUnit(t, "../../deploy/vernimpd-backup.timer")
	if timer.one(t, "Timer", "OnCalendar") != "daily" || timer.one(t, "Timer", "Persistent") != "true" ||
		timer.one(t, "Timer", "Unit") != "vernimpd-backup.service" || timer.one(t, "Install", "WantedBy") != "timers.target" {
		t.Fatal("backup timer must run daily, catching up a missed run")
	}
}

func TestExternalBackupHookUsesScheduledBackupSandbox(t *testing.T) {
	t.Parallel()
	unit := parseUnit(t, "../../deploy/vernimpd-backup.service")
	data, err := os.ReadFile("../../deploy/backup-hook.sh")
	if err != nil {
		t.Fatal(err)
	}
	script := string(data)
	for _, entry := range unit["Service"] {
		key, value := entry[0], entry[1]
		if key == "ExecStart" {
			continue
		}
		if !strings.Contains(script, "--property="+key+"="+value) {
			t.Errorf("external hook is missing %s=%s", key, value)
		}
	}
	if !strings.Contains(script, "exec systemd-run --quiet --wait --collect --pipe") ||
		!strings.Contains(script, "/opt/vernimp/current/vernimpd backup -external-hook") ||
		strings.Contains(script, "ConditionPathExists") {
		t.Fatal("external hook must propagate the backup status and run its explicit interlock")
	}
}

func TestHardeningDropInOnlyTightens(t *testing.T) {
	t.Parallel()
	d := parseUnit(t, hardeningPath)
	if len(d) != 1 || len(d["Service"]) == 0 {
		t.Fatalf("a drop-in with only a [Service] section expected: %v", d)
	}
	main := parseUnit(t, unitPath)
	for _, kv := range d["Service"] {
		if kv[1] != "yes" && kv[1] != "invisible" && kv[1] != "pid" {
			t.Errorf("%s=%s loosens or changes something", kv[0], kv[1])
		}
		if len(main.values("Service", kv[0])) > 0 {
			t.Errorf("%s is set in the unit and in the drop-in", kv[0])
		}
	}
}

// loadExample loads the example the way the server does, and returns it as
// written (LoadConfig makes relative paths absolute with this platform's rules;
// the unit's paths are Linux paths and are compared as written).
func loadExample(t *testing.T) Config {
	t.Helper()
	if _, err := LoadConfig(examplePath); err != nil {
		t.Fatalf("the example configuration does not load: %v", err)
	}
	raw, err := os.ReadFile(examplePath)
	if err != nil {
		t.Fatal(err)
	}
	var cfg Config
	if err := json.Unmarshal(raw, &cfg); err != nil {
		t.Fatal(err)
	}
	return cfg
}

func TestExampleConfigurationLoadsHasEveryKeyAndNoSecret(t *testing.T) {
	t.Parallel()
	cfg := loadExample(t)
	raw, err := os.ReadFile(examplePath)
	if err != nil {
		t.Fatal(err)
	}
	// Every key of the configuration is in the example.
	typ := reflect.TypeOf(Config{})
	for i := range typ.NumField() {
		name, _, _ := strings.Cut(typ.Field(i).Tag.Get("json"), ",")
		if !strings.Contains(string(raw), `"`+name+`":`) {
			t.Errorf("the example has no %q", name)
		}
	}
	// It is what init accepts: a private listen address, and it passes the
	// checks the server makes at start.
	if err := CheckListenAddress(cfg.Listen, false); err != nil {
		t.Error(err)
	}
	s := newSeededSite(t)
	s.cfg = cfg
	s.cfg.Database = filepath.Join(s.dir, "state", "vernimp.db")
	s.cfg.KEKFile = filepath.Join(s.dir, "etc", "kek")
	s.cfg.KEKSourceFile = ""
	s.cfg.ServiceUser = ""
	s.cfg.Listen = "127.0.0.1:0"
	s.cfg.StaticDir, s.cfg.BrandDir = "", ""
	s.mustInit()
	a := s.open()
	a.Close()
	// No secret in it: no value that looks like a key or a token, and the key
	// and the token are named by path only.
	for _, bad := range []string{"begin ", "password", "secret"} {
		if strings.Contains(strings.ToLower(string(raw)), bad) {
			t.Errorf("the example contains %q", bad)
		}
	}
	if cfg.BootstrapTokenFile != "" || cfg.TLSCert != "" || cfg.TLSKey != "" {
		t.Error("the example names a token or a certificate file: it should use the internal CA and init's token")
	}
	if regexp.MustCompile(`[A-Za-z0-9+/_-]{40,}`).Match(raw) {
		t.Error("the example holds something that looks like a key or token")
	}
}

func TestACMEValidationResolverConfigurationIsSeparate(t *testing.T) {
	t.Parallel()
	raw, err := os.ReadFile(examplePath)
	if err != nil {
		t.Fatal(err)
	}
	config := strings.Replace(string(raw), `"acme_validation_resolvers": null`, `"acme_validation_resolvers": ["10.0.0.10:5353"]`, 1)
	path := filepath.Join(t.TempDir(), "config.json")
	if err := os.WriteFile(path, []byte(config), 0600); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(cfg.DNSResolvers, ",") != "10.0.0.1:53" || strings.Join(cfg.ACMEValidationResolvers, ",") != "10.0.0.10:5353" {
		t.Fatalf("resolver lists were conflated: outbound=%v inbound=%v", cfg.DNSResolvers, cfg.ACMEValidationResolvers)
	}
	config = strings.Replace(config, `"acme_grant_warning_days": 14`, `"acme_grant_warning_days": 91`, 1)
	if err := os.WriteFile(path, []byte(config), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadConfig(path); err == nil || !strings.Contains(err.Error(), "acme_grant_warning_days") {
		t.Fatalf("out-of-range grant warning duration: %v", err)
	}
}
