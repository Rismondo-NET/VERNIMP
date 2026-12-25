package app

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/approval"
	"github.com/Rismondo-NET/VERNIMP/internal/authn"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/serversettings"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/freeaddress"
)

func bootSettings(t *testing.T, s *site, opt Options) *App {
	t.Helper()
	a, err := New(t.Context(), s.cfg, opt)
	splitCheck(t, err)
	return a
}

func saveSettings(t *testing.T, a *App, values map[string]any) error {
	t.Helper()
	row, err := store.GetServerSettings(t.Context(), a.Platform.DB.SQL())
	splitCheck(t, err)
	in := serversettings.Change{Revision: row.Revision, Values: serversettings.Values{}}
	for key, value := range values {
		in.Values[key], err = json.Marshal(value)
		splitCheck(t, err)
	}
	ctx := approval.WithConfirmation(t.Context(), authn.Confirmation{Method: "password", At: a.settings.Clock.Now()},
		func(context.Context, store.Querier) error { return nil })
	return a.settings.Save(ctx, in, func(ctx context.Context, change func(*sql.Tx, string) error) error {
		return a.Platform.DB.Tx(ctx, func(tx *sql.Tx) error { return change(tx, "admin-1") })
	})
}

func appliedSetting(t *testing.T, a *App, key string) (value, source, held string) {
	t.Helper()
	view, err := a.settings.View(t.Context())
	splitCheck(t, err)
	for _, s := range view.Settings {
		if s.Key == key {
			return string(s.Value), s.Source, s.Held
		}
	}
	t.Fatalf("no setting %s", key)
	return "", "", ""
}

func settingsAlert(t *testing.T, a *App) bool {
	t.Helper()
	open, err := store.HasOpenAlert(t.Context(), a.Platform.DB.SQL(), serversettings.ConditionNotApplied)
	splitCheck(t, err)
	return open
}

// serveUntil runs the server and returns whether it asked to be started again.
func serveUntil(t *testing.T, s *site, a *App, while func()) bool {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	splitCheck(t, err)
	ctx, stop := context.WithCancel(t.Context())
	defer stop()
	type result struct {
		reload bool
		err    error
	}
	done := make(chan result, 1)
	go func() {
		reload, err := a.RunUntilReload(ctx, l)
		done <- result{reload, err}
	}()
	limit := clock.Real().Now().Add(2 * time.Minute)
	for {
		select {
		case r := <-done:
			splitCheck(t, r.err)
			return r.reload
		default:
		}
		if clock.Real().Now().After(limit) {
			stop()
			<-done
			t.Fatal("the server did not restart")
		}
		while()
		_ = clock.Real().Sleep(t.Context(), 5*time.Millisecond)
	}
}

// A key of the configuration file that nobody classified would be a setting
// that only a file editor can change, without anyone being told.
func TestEveryConfigurationKeyIsAServerSettingOrSaysWhyNot(t *testing.T) {
	t.Parallel()
	var keys, defined []string
	config := reflect.TypeFor[Config]()
	for i := range config.NumField() {
		name, _, _ := strings.Cut(config.Field(i).Tag.Get("json"), ",")
		if name == "" || name == "-" {
			t.Errorf("the field %s has no key", config.Field(i).Name)
		}
		keys = append(keys, name)
	}
	for _, d := range serversettings.Definitions {
		defined = append(defined, d.Key)
		if d.Group == "" || (d.Group == serversettings.GroupFixed) != (d.Fixed != "" && d.Page != "settings/acme") {
			t.Errorf("%s: a setting is either editable in its group or says why not", d.Key)
		}
		if _, ok := configField(&Config{}, d.Key); !ok {
			t.Errorf("%s is not a key of the configuration", d.Key)
		}
	}
	slices.Sort(keys)
	slices.Sort(defined)
	if !slices.Equal(keys, defined) {
		t.Fatalf("configuration keys %q\nserver settings   %q", keys, defined)
	}
}

// An installation with values only in its file keeps exactly its behaviour, and
// a later edit of the file wins over a value saved before it.
func TestAnExistingInstallationKeepsItsFileValues(t *testing.T) {
	t.Parallel()
	s := newInitializedSite(t)
	s.cfg.DeviceAllowCIDRs, s.cfg.ScanAllowCIDRs = []string{"10.20.0.0/16"}, []string{"10.21.0.0/16"}
	s.cfg.StagingZones, s.cfg.TickSeconds = []string{"Lab.Example.test."}, 3
	want, _, err := derive(s.cfg, constructionOptions(s))
	splitCheck(t, err)
	a := bootSettings(t, s, constructionOptions(s))
	if !reflect.DeepEqual(a.Config, want) || !reflect.DeepEqual(a.fileConfig, s.cfg) {
		t.Fatalf("the configuration changed:\n%+v\n%+v", a.Config, want)
	}
	for _, d := range serversettings.Definitions {
		if _, source, held := appliedSetting(t, a, d.Key); source != "file" || held != "" {
			t.Errorf("%s comes from %s (%s)", d.Key, source, held)
		}
	}
	splitCheck(t, a.recordConsole())
	if _, err := os.Stat(consoleRecordPath(s.cfg)); !os.IsNotExist(err) {
		t.Fatal("a server without saved settings left a record")
	}
	splitCheck(t, saveSettings(t, a, map[string]any{"scan_allow_cidrs": []string{"10.22.0.0/16"}, "tick_seconds": 9}))
	splitCheck(t, a.Close())

	a = bootSettings(t, s, constructionOptions(s))
	if !slices.Equal(a.Config.ScanAllowCIDRs, []string{"10.22.0.0/16"}) || a.Config.TickSeconds != 9 || !slices.Equal(a.Config.DeviceAllowCIDRs, s.cfg.DeviceAllowCIDRs) {
		t.Fatalf("saved values do not apply: %+v", a.Config)
	}
	splitCheck(t, a.Close())

	s.cfg.ScanAllowCIDRs = []string{"10.23.0.0/16"}
	a = bootSettings(t, s, constructionOptions(s))
	defer a.Close()
	if _, _, held := appliedSetting(t, a, "scan_allow_cidrs"); !slices.Equal(a.Config.ScanAllowCIDRs, s.cfg.ScanAllowCIDRs) || held != serversettings.HeldStartChanged || !settingsAlert(t, a) {
		t.Fatalf("the edited file does not win: %v, %q", a.Config.ScanAllowCIDRs, held)
	}
	if a.Config.TickSeconds != 9 {
		t.Fatal("another saved setting was dropped with it")
	}
	// Saving again decides it.
	splitCheck(t, saveSettings(t, a, map[string]any{"scan_allow_cidrs": []string{"10.22.0.0/16"}}))
	b, err := store.GetServerSettings(t.Context(), a.Platform.DB.SQL())
	splitCheck(t, err)
	if string(b.Saved["scan_allow_cidrs"].Start) != `["10.23.0.0/16"]` {
		t.Fatalf("the new start value was not recorded: %s", b.Saved["scan_allow_cidrs"].Start)
	}
}

// A restored backup brings the settings of another host. Whatever does not
// work here is held; the server starts with the values of the file and says so.
func TestSettingsOfAnotherHostDoNotStopTheStart(t *testing.T) {
	t.Parallel()
	s := newInitializedSite(t)
	a := bootSettings(t, s, constructionOptions(s))
	taken, err := net.Listen("tcp", "127.0.0.1:0")
	splitCheck(t, err)
	defer taken.Close()
	saved := map[string]store.SavedSetting{}
	for key, value := range map[string]string{
		"listen":        `"10.254.253.252:8443"`, // no address of this machine
		"worker_listen": `"` + taken.Addr().String() + `"`,
		"public_url":    `"https://vernimp.example.test:8443"`,
		"tick_seconds":  `7`,
	} {
		saved[key] = store.SavedSetting{Value: json.RawMessage(value), Start: a.settings.Start[key], By: "admin-1"}
	}
	splitCheck(t, a.Platform.DB.Tx(t.Context(), func(tx *sql.Tx) error {
		_, err := store.PutServerSettings(t.Context(), tx, store.ServerSettings{Saved: saved})
		return err
	}))
	splitCheck(t, a.Close())

	a = bootSettings(t, s, constructionOptions(s))
	if a.Config.Listen != s.cfg.Listen || a.Config.WorkerListen != "" || a.Config.PublicURL != "" || a.Config.TickSeconds != 7 || !settingsAlert(t, a) {
		t.Fatalf("%+v", a.Config)
	}
	for key, want := range map[string]string{"listen": "not an address of this server", "worker_listen": "already uses port", "public_url": "only to its allowed names"} {
		if _, _, held := appliedSetting(t, a, key); !strings.Contains(held, want) {
			t.Errorf("%s is held for %q", key, held)
		}
	}
	// The command on the server says the same as the running server.
	splitCheck(t, a.recordConsole())
	var out bytes.Buffer
	splitCheck(t, ShowSettings(t.Context(), s.cfg, s.clk, &out))
	for _, want := range []string{
		"listen = \"127.0.0.1:0\"\n  from: configuration file\n  saved in the console but not used: \"10.254.253.252:8443\"\n",
		"tick_seconds = 7\n  from: console\n",
	} {
		if !strings.Contains(out.String(), want) {
			t.Fatalf("missing %q in\n%s", want, out.String())
		}
	}
	raw, err := os.ReadFile(consoleRecordPath(s.cfg))
	splitCheck(t, err)
	var record ConsoleRecord
	splitCheck(t, json.Unmarshal(raw, &record))
	if record.Listen != s.cfg.Listen || !slices.Equal(record.Settings, []string{"tick_seconds"}) || len(record.NotUsed) != 3 {
		t.Fatalf("%+v", record)
	}
	// Taking the impossible address back is itself only tried.
	splitCheck(t, saveSettings(t, a, map[string]any{"listen": nil}))
	splitCheck(t, a.Close())
	a = bootSettings(t, s, constructionOptions(s))
	defer a.Close()
	if _, source, held := appliedSetting(t, a, "listen"); source != "trial" || held != "" || a.Config.Listen != s.cfg.Listen {
		t.Fatalf("listen comes from %s (%s)", source, held)
	}
}

func TestAMissingListenerAddressAppliesWhenItComesBack(t *testing.T) {
	t.Parallel()
	s := newInitializedSite(t)
	a := bootSettings(t, s, constructionOptions(s))
	address := freeaddress.New(t)
	splitCheck(t, saveSettings(t, a, map[string]any{"worker_listen": address}))
	splitCheck(t, a.Close())
	taken, err := net.Listen("tcp", address)
	splitCheck(t, err)
	defer taken.Close()
	a = bootSettings(t, s, constructionOptions(s))
	if a.Config.WorkerListen != "" || !settingsAlert(t, a) {
		t.Fatalf("uses %q", a.Config.WorkerListen)
	}
	released := false
	if !serveUntil(t, s, a, func() {
		if !released {
			released = true
			splitCheck(t, taken.Close())
		}
		s.clk.Advance(listenerRetry)
	}) {
		t.Fatal("stopped without a restart")
	}
	splitCheck(t, a.Close())
	a = bootSettings(t, s, constructionOptions(s))
	defer a.Close()
	if a.Config.WorkerListen != address || settingsAlert(t, a) {
		t.Fatalf("uses %q", a.Config.WorkerListen)
	}
}

// Nobody can lock themselves out: an address that nobody confirms goes back,
// and one that the server cannot start with goes back at once.
func TestAnUnconfirmedAddressGoesBack(t *testing.T) {
	t.Parallel()
	s := newInitializedSite(t)
	a := bootSettings(t, s, constructionOptions(s))
	names := []string{"127.0.0.1", "other.example.test"}
	splitCheck(t, saveSettings(t, a, map[string]any{"allowed_hosts": names}))
	if err := saveSettings(t, a, map[string]any{"tick_seconds": 4}); err == nil {
		t.Fatal("changed something else during the trial")
	}
	splitCheck(t, a.Close())
	a = bootSettings(t, s, constructionOptions(s))
	if !slices.Equal(a.Config.AllowedHosts, names) || !slices.Equal(a.API.AllowedHosts, names) {
		t.Fatalf("the trial does not apply: %v", a.Config.AllowedHosts)
	}
	if !serveUntil(t, s, a, func() { s.clk.Advance(10 * time.Second) }) {
		t.Fatal("stopped without a restart")
	}
	splitCheck(t, a.Close())
	a = bootSettings(t, s, constructionOptions(s))
	view, err := a.settings.View(t.Context())
	splitCheck(t, err)
	if !slices.Equal(a.Config.AllowedHosts, s.cfg.AllowedHosts) || view.Trial != nil || view.Reverted == nil || view.Reverted.Reason != serversettings.EndedNotReached {
		t.Fatalf("%v %+v", a.Config.AllowedHosts, view.Reverted)
	}

	// This port is free at the check and taken at the start.
	address := freeaddress.New(t)
	splitCheck(t, saveSettings(t, a, map[string]any{"listen": address}))
	splitCheck(t, a.Close())
	taken, err := net.Listen("tcp", address)
	splitCheck(t, err)
	defer taken.Close()
	a = bootSettings(t, s, constructionOptions(s))
	defer a.Close()
	view, err = a.settings.View(t.Context())
	splitCheck(t, err)
	if a.Config.Listen != s.cfg.Listen || view.Trial != nil || view.Reverted == nil || view.Reverted.Reason != serversettings.EndedNoStart {
		t.Fatalf("%v %+v", a.Config.Listen, view.Reverted)
	}
}

func TestRefusedSettingsSayWhatIsWrong(t *testing.T) {
	t.Parallel()
	s := newInitializedSite(t)
	s.cfg.UpdateRepository = "owner/releases"
	a := bootSettings(t, s, constructionOptions(s))
	defer a.Close()
	for _, tc := range []struct {
		key   string
		value any
		want  string
	}{
		{"listen", "", "needs an address"},
		{"listen", "vernimp.example.test:8443", "Enter an IP address"},
		{"listen", "203.0.113.7:8443", "not a private address"},
		{"listen", "0.0.0.0:8443", "not a private address"},
		{"worker_listen", "203.0.113.7:9443", "inside your own network"},
		{"allowed_hosts", []string{}, "at least one"},
		{"allowed_hosts", []string{"not a name"}, "is not a DNS name"},
		{"public_url", "http://console.lab.test", "HTTPS address"},
		{"public_url", "https://other.example.test", "only to its allowed names"},
		{"device_allow_cidrs", []string{"10.0.0.0/33"}, "is not a network"},
		{"staging_directories", []string{"https://acme-v02.api.letsencrypt.org/directory"}, "public CA"},
		{"dns_resolvers", []string{"10.0.0.53"}, "with a port"},
		{"acme_validation_resolvers", []string{"203.0.113.53:53"}, "not a private IP address"},
		{"dns_zone_servers", map[string][]string{"lab.example.test": {}}, "at least one name server"},
		{"staging_zones", []string{"*.example.test"}, "is not a DNS zone"},
		{"issuing_ca_trust_anchors", map[string][]string{"lab": {"00"}}, "fingerprints"},
		{"issuing_ca_trust_anchors", map[string][]string{"other": {"00"}}, "wrong form"},
		{"update_repository", "someone/else", "with the installer"},
		{"tick_seconds", 61, "1 to 60"},
		{"tick_seconds", "5", "wrong form"},
		{"database", "/tmp/other.db", "cannot be changed"},
		{"unknown", "x", "cannot be changed"},
	} {
		err := saveSettings(t, a, map[string]any{tc.key: tc.value})
		var field *serversettings.FieldError
		if !asField(err, &field) || field.Key != tc.key || !strings.Contains(field.Message, tc.want) {
			t.Errorf("%s=%v: %v", tc.key, tc.value, err)
		}
	}
	if row, err := store.GetServerSettings(t.Context(), a.Platform.DB.SQL()); err != nil || row.Revision != 0 {
		t.Fatalf("something was saved: %+v %v", row, err)
	}
	splitCheck(t, saveSettings(t, a, map[string]any{"update_repository": ""}))
	splitCheck(t, saveSettings(t, a, map[string]any{"update_repository": "owner/releases", "tick_seconds": 60}))
}

func asField(err error, field **serversettings.FieldError) bool {
	f, ok := err.(*serversettings.FieldError)
	*field = f
	return ok
}

// With tenants the platform holds the settings, and every tenant uses them.
func TestSettingsWithTenants(t *testing.T) {
	t.Parallel()
	s, opt := splitSite(t, 2)
	a := bootSettings(t, s, opt)
	if len(a.splitCells) != 2 || a.splitCells[1].API.Settings != nil || a.API.Settings == nil {
		t.Fatal("a tenant offers the settings of the server")
	}
	splitCheck(t, saveSettings(t, a, map[string]any{"scan_allow_cidrs": []string{"10.22.0.0/16"}, "lab_networks": []string{"10.24.0.0/16"}}))
	if err := saveSettings(t, a, map[string]any{"update_repository": ""}); err == nil {
		t.Error("offered an update source that has no effect with tenants")
	}
	splitCheck(t, a.Close())
	a = bootSettings(t, s, opt)
	if !slices.Equal(a.Config.ScanAllowCIDRs, []string{"10.22.0.0/16"}) || !slices.Equal(a.splitCells[1].Config.ScanAllowCIDRs, a.Config.ScanAllowCIDRs) {
		t.Fatalf("%v", a.Config.ScanAllowCIDRs)
	}
	splitCheck(t, a.recordConsole())
	var out bytes.Buffer
	splitCheck(t, ShowSettings(t.Context(), s.cfg, s.clk, &out))
	if !strings.Contains(out.String(), "scan_allow_cidrs = [\"10.22.0.0/16\"]\n  from: console\n") {
		t.Fatalf("show reads another database:\n%s", out.String())
	}
	// Beside a stopped service it leaves nothing: these files are evidence.
	splitCheck(t, a.Close())
	before, err := os.ReadDir(filepath.Dir(s.cfg.Database))
	splitCheck(t, err)
	splitCheck(t, ShowSettings(t.Context(), s.cfg, s.clk, &out))
	after, err := os.ReadDir(filepath.Dir(s.cfg.Database))
	splitCheck(t, err)
	if len(before) != len(after) {
		t.Fatalf("show changed the directory: %v, %v", before, after)
	}
	a = bootSettings(t, s, opt)
	// A trial that ends the process with an error is over at the next start.
	names := []string{"127.0.0.1", "other.example.test"}
	splitCheck(t, saveSettings(t, a, map[string]any{"allowed_hosts": names}))
	splitCheck(t, a.Close())
	a = bootSettings(t, s, opt)
	if !slices.Equal(a.Config.AllowedHosts, names) {
		t.Fatalf("%v", a.Config.AllowedHosts)
	}
	splitCheck(t, a.Close()) // before it served
	a = bootSettings(t, s, opt)
	defer a.Close()
	if !slices.Equal(a.Config.AllowedHosts, s.cfg.AllowedHosts) || !slices.Equal(a.splitCells[1].Config.AllowedHosts, s.cfg.AllowedHosts) {
		t.Fatalf("%v", a.Config.AllowedHosts)
	}
}

// An order on the server works for a stopped service and only with the key of
// the installation.
func TestAResetOrderIsProvenAndExpires(t *testing.T) {
	t.Parallel()
	s := newInitializedSite(t)
	a := bootSettings(t, s, constructionOptions(s))
	splitCheck(t, saveSettings(t, a, map[string]any{"tick_seconds": 9}))
	splitCheck(t, a.Close())
	path := filepath.Join(filepath.Dir(s.cfg.Database), settingsOrderPrefix+"x.json")
	restart := func(want int) {
		t.Helper()
		a := bootSettings(t, s, constructionOptions(s))
		defer a.Close()
		if a.Config.TickSeconds != want {
			t.Fatalf("tick %d, want %d", a.Config.TickSeconds, want)
		}
		if left := resetOrders(t, s); len(left) != 0 {
			t.Fatalf("orders stayed: %v", left)
		}
	}
	splitCheck(t, os.WriteFile(path, []byte(`{"setting":"tick_seconds","actor":"x","issued_ms":1,"expires_ms":99999999999999,"mac":"00"}`), 0o600))
	restart(9)
	splitCheck(t, ResetSetting(t.Context(), s.cfg, s.clk, "cli:admin", "tick_seconds", &bytes.Buffer{}))
	s.clk.Advance(settingsOrderLifetime + time.Second)
	restart(9)
	splitCheck(t, ResetSetting(t.Context(), s.cfg, s.clk, "cli:admin", "tick_seconds", &bytes.Buffer{}))
	restart(0)
}

// A restart waits for the step that runs and lets no other one start.
func TestTheRestartWaitsForARunningStep(t *testing.T) {
	t.Parallel()
	var gate workGate
	if !gate.enter() {
		t.Fatal("closed")
	}
	drained := make(chan struct{})
	go func() { gate.drain(); close(drained) }()
	for gate.enter() {
		gate.leave()
	}
	select {
	case <-drained:
		t.Fatal("did not wait")
	default:
	}
	gate.leave()
	<-drained
}
