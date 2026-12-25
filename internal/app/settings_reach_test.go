package app

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/serversettings"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/freeaddress"
)

// missingAddress is no address of any machine that runs the tests.
const missingAddress = "10.254.253.252:9443"

// confirmSettings stores values as if they had been saved and confirmed long
// ago, while the file had the values it has now.
func confirmSettings(t *testing.T, a *App, values map[string]any) {
	t.Helper()
	saved := map[string]store.SavedSetting{}
	for key, value := range values {
		raw, err := json.Marshal(value)
		splitCheck(t, err)
		saved[key] = store.SavedSetting{Value: raw, Start: a.settings.Start[key], By: "admin-1"}
	}
	splitCheck(t, a.Platform.DB.Tx(t.Context(), func(tx *sql.Tx) error {
		row, err := store.GetServerSettings(t.Context(), tx)
		if err != nil {
			return err
		}
		row.Saved = saved
		_, err = store.PutServerSettings(t.Context(), tx, row)
		return err
	}))
}

func alertText(t *testing.T, a *App) string {
	t.Helper()
	open, err := store.ListAlertsByState(t.Context(), a.Platform.DB.SQL(), "open")
	splitCheck(t, err)
	for _, alert := range open {
		if alert.Condition == serversettings.ConditionNotApplied {
			return alert.Message
		}
	}
	return ""
}

func occupy(t *testing.T, address string) net.Listener {
	t.Helper()
	l, err := net.Listen("tcp", address)
	splitCheck(t, err)
	t.Cleanup(func() { _ = l.Close() })
	return l
}

// A value that cannot be used takes only itself out. The address and the names
// that were confirmed stay, whatever else is wrong.
func TestTheConfirmedConsoleAddressStays(t *testing.T) {
	t.Parallel()
	oldNames, newNames := []string{"127.0.0.1", "old.example.test"}, []string{"127.0.0.1", "new.example.test"}
	const oldURL, newURL = "https://old.example.test:8443", "https://new.example.test:9443"
	names := map[string]any{"allowed_hosts": newNames, "public_url": newURL}
	with := func(more map[string]any) map[string]any {
		all := map[string]any{}
		for _, some := range []map[string]any{names, more} {
			for key, value := range some {
				all[key] = value
			}
		}
		return all
	}
	port := freeaddress.New(t)
	taken := occupy(t, "127.0.0.1:0").Addr().String()
	for _, tc := range []struct {
		name  string
		saved map[string]any
		// file is what changes in the configuration file after the save.
		file func(*Config)
		held []string
		// The expected values. Empty: those that were saved.
		listen, worker, est, url string
		hosts                    []string
	}{
		{name: "the address for agents is missing", saved: with(map[string]any{"worker_listen": missingAddress}), held: []string{"worker_listen"}},
		{name: "another program uses the port for agents", saved: with(map[string]any{"worker_listen": taken}), held: []string{"worker_listen"}},
		{name: "the address of the console is missing", saved: with(map[string]any{"listen": missingAddress}), held: []string{"listen"}, listen: "127.0.0.1:0"},
		{name: "both addresses are missing", saved: with(map[string]any{"listen": missingAddress, "worker_listen": "10.254.253.252:9444"}), held: []string{"listen", "worker_listen"}, listen: "127.0.0.1:0"},
		{name: "neither the saved nor the start address for agents exists", saved: with(map[string]any{"worker_listen": missingAddress}),
			file: func(c *Config) { c.WorkerListen = "10.254.253.252:9555" }, held: []string{"worker_listen"}},
		{name: "the start address for agents is missing", saved: with(map[string]any{"listen": port}),
			file: func(c *Config) { c.WorkerListen = missingAddress }, held: []string{"worker_listen"}, listen: port},
		{name: "the start address for agents is that of the console", saved: with(map[string]any{"listen": port}),
			file: func(c *Config) { c.WorkerListen = port }, held: []string{"worker_listen"}, listen: port},
		{name: "the start address of EST is that of the console", saved: with(map[string]any{"listen": port}),
			file: func(c *Config) { c.ESTListen = port }, held: []string{"est_listen"}, listen: port},
		{name: "the saved address of EST is that of the console", saved: with(map[string]any{"listen": port, "est_listen": port}), held: []string{"est_listen"}, listen: port},
		{name: "another setting contradicts the file", saved: with(map[string]any{"device_allow_cidrs": []string{"10.20.0.0/16"}}),
			file: func(c *Config) { c.LabNetworks = []string{"10.20.0.0/16"} }, held: []string{"device_allow_cidrs"}},
		{name: "two other settings and an address fail at once", saved: with(map[string]any{"device_allow_cidrs": []string{"10.20.0.0/16"}, "tick_seconds": 99, "worker_listen": missingAddress}),
			file: func(c *Config) { c.LabNetworks = []string{"10.20.0.0/16"} }, held: []string{"device_allow_cidrs", "tick_seconds", "worker_listen"}},
		{name: "many other settings fail at once", saved: with(map[string]any{"tick_seconds": 99, "dns_resolvers": []string{"x"}, "staging_zones": []string{"*"}, "scan_allow_cidrs": []string{"x"}, "worker_listen": missingAddress}),
			held: []string{"dns_resolvers", "scan_allow_cidrs", "staging_zones", "tick_seconds", "worker_listen"}},
		{name: "the file names another server address", saved: with(nil), file: func(c *Config) { c.PublicURL = "https://third.example.test" }, held: []string{"public_url"}, url: "-"},
		{name: "only the names were changed in the console", saved: map[string]any{"allowed_hosts": []string{"127.0.0.1", "old.example.test", "new.example.test"}},
			file: func(c *Config) { c.PublicURL = "https://third.example.test" }, held: []string{"public_url"}, url: "-", hosts: []string{"127.0.0.1", "old.example.test", "new.example.test"}},
		{name: "the file names other hosts", saved: with(nil), file: func(c *Config) { c.AllowedHosts = []string{"127.0.0.1", "old.example.test", "x.example.test"} },
			held: []string{"allowed_hosts", "public_url"}, url: oldURL, hosts: []string{"127.0.0.1", "old.example.test", "x.example.test"}},
		{name: "only the names were taken back", saved: map[string]any{"public_url": newURL}, held: []string{"public_url"}, url: oldURL, hosts: oldNames},
		{name: "only the server address was taken back", saved: map[string]any{"allowed_hosts": newNames}, held: []string{"public_url"}, url: "-"},
		{name: "public addresses are no longer allowed", saved: with(map[string]any{"listen": "0.0.0.0:" + strings.Split(port, ":")[1]}),
			file: func(c *Config) { c.AllowPublicListen = false }, held: []string{"listen"}, listen: "127.0.0.1:0"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := newInitializedSite(t)
			s.cfg.AllowedHosts, s.cfg.PublicURL, s.cfg.AllowPublicListen = oldNames, oldURL, true
			a := bootSettings(t, s, constructionOptions(s))
			confirmSettings(t, a, tc.saved)
			splitCheck(t, a.Close())
			if tc.file != nil {
				tc.file(&s.cfg)
			}
			a = bootSettings(t, s, constructionOptions(s))
			defer a.Close()
			listen, url, hosts := "127.0.0.1:0", newURL, newNames
			if tc.listen != "" {
				listen = tc.listen
			}
			if tc.url != "" {
				url = strings.TrimPrefix(tc.url, "-")
			}
			if tc.hosts != nil {
				hosts = tc.hosts
			}
			if a.Config.Listen != listen || a.Config.PublicURL != url || !slices.Equal(a.Config.AllowedHosts, hosts) || a.Config.WorkerListen != tc.worker || a.Config.ESTListen != tc.est {
				t.Errorf("listen %q, names %q, address %q, agents %q, EST %q", a.Config.Listen, a.Config.AllowedHosts, a.Config.PublicURL, a.Config.WorkerListen, a.Config.ESTListen)
			}
			view, err := a.settings.View(t.Context())
			splitCheck(t, err)
			var held []string
			for _, setting := range view.Settings {
				if setting.Held != "" {
					held = append(held, setting.Key)
				}
			}
			slices.Sort(held)
			if !slices.Equal(held, tc.held) || !settingsAlert(t, a) {
				t.Errorf("not used %q, want %q", held, tc.held)
			}
		})
	}
}

// A value the server refuses for good is not a missing address: waiting for it
// would restart the server for ever.
func TestAListenerThatIsNotAllowedDoesNotRestartTheServer(t *testing.T) {
	t.Parallel()
	s := newInitializedSite(t)
	s.cfg.AllowPublicListen = true
	a := bootSettings(t, s, constructionOptions(s))
	_, port, err := net.SplitHostPort(freeaddress.New(t))
	splitCheck(t, err)
	confirmSettings(t, a, map[string]any{"listen": "0.0.0.0:" + port})
	splitCheck(t, a.Close())
	s.cfg.AllowPublicListen = false
	a = bootSettings(t, s, constructionOptions(s))
	defer a.Close()
	quiet(t, s, a, time.Hour)
}

// quiet runs the server for a while of its own clock and fails if it asks to
// be started again.
func quiet(t *testing.T, s *site, a *App, d time.Duration) {
	t.Helper()
	done := make(chan struct{})
	ctx, stop := context.WithCancel(t.Context())
	defer stop()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	splitCheck(t, err)
	reload := false
	go func() { defer close(done); reload, err = a.RunUntilReload(ctx, l) }()
	for past := time.Duration(0); past < d && !a.restarting.Load(); past += listenerRetry {
		s.clk.Advance(listenerRetry)
		_ = clock.Real().Sleep(t.Context(), 2*time.Millisecond)
	}
	asked := a.restarting.Load()
	stop()
	<-done
	splitCheck(t, err)
	if reload || asked {
		t.Fatal("the server restarted")
	}
}

// An address that opens in the check and not at the start must not keep the
// server restarting. The waits grow, the restarts end, and the alert says it.
func TestRestartsForAListenerAreBounded(t *testing.T) {
	t.Parallel()
	s := newInitializedSite(t)
	a := bootSettings(t, s, constructionOptions(s))
	address := freeaddress.New(t)
	confirmSettings(t, a, map[string]any{"worker_listen": address})
	splitCheck(t, a.Close())
	var waits []time.Duration
	for range listenerRestarts {
		taken := occupy(t, address)
		a = bootSettings(t, s, constructionOptions(s))
		if text := alertText(t, a); !strings.Contains(text, "Listeners > Agents: ") || !strings.Contains(text, "tries it again by itself") {
			t.Fatalf("the alert: %s", text)
		}
		splitCheck(t, taken.Close())
		began := s.clk.Now()
		if !serveUntil(t, s, a, func() { s.clk.Advance(5 * time.Second) }) {
			t.Fatal("stopped without a restart")
		}
		waits = append(waits, s.clk.Now().Sub(began))
		splitCheck(t, a.Close())
	}
	for i, least := 0, listenerRetry; i < len(waits); i, least = i+1, 2*least {
		if waits[i] < min(least, listenerRetryMax) {
			t.Errorf("restart %d came after %s", i+1, waits[i])
		}
	}
	taken := occupy(t, address)
	a = bootSettings(t, s, constructionOptions(s))
	if text := alertText(t, a); !strings.Contains(text, "several times today without success") {
		t.Errorf("the alert: %s", text)
	}
	splitCheck(t, taken.Close())
	quiet(t, s, a, time.Hour)
	splitCheck(t, a.Close())
	// A start that somebody causes still uses the address, and the count ends.
	a = bootSettings(t, s, constructionOptions(s))
	defer a.Close()
	splitCheck(t, a.recordConsole())
	record, err := readConsoleRecord(s.cfg)
	splitCheck(t, err)
	if a.Config.WorkerListen != address || record.Listener != nil || settingsAlert(t, a) {
		t.Fatalf("agents %q, count %+v", a.Config.WorkerListen, record.Listener)
	}
}

// The restart for a listener needs a plan that uses it, and never cuts off
// somebody who is about to confirm an address.
func TestNoRestartForAListenerThatWouldNotBeUsed(t *testing.T) {
	t.Parallel()
	s := newInitializedSite(t)
	a := bootSettings(t, s, constructionOptions(s))
	defer func() { splitCheck(t, a.Close()) }()
	address := freeaddress.New(t)
	taken := occupy(t, address)
	confirmSettings(t, a, map[string]any{"worker_listen": address})
	splitCheck(t, a.Close())
	a = bootSettings(t, s, constructionOptions(s))
	if key, err := a.reopenable(t.Context()); err != nil || key != "" {
		t.Fatalf("%q %v", key, err)
	}
	splitCheck(t, taken.Close())
	if key, err := a.reopenable(t.Context()); err != nil || key != "worker_listen" {
		t.Fatalf("%q %v", key, err)
	}
	// Somebody took the value back meanwhile.
	confirmSettings(t, a, map[string]any{"worker_listen": ""})
	if key, err := a.reopenable(t.Context()); err != nil || key != "" {
		t.Fatalf("%q %v", key, err)
	}
	confirmSettings(t, a, map[string]any{"worker_listen": address})
	splitCheck(t, saveSettings(t, a, map[string]any{"allowed_hosts": []string{"127.0.0.1", "new.example.test"}}))
	a.restarting.Store(false)
	if key, err := a.reopenable(t.Context()); err != nil || key != "" {
		t.Fatalf("restarts during a trial for %q: %v", key, err)
	}
}

func resetOrders(t *testing.T, s *site) []string {
	t.Helper()
	left, err := filepath.Glob(filepath.Join(filepath.Dir(s.cfg.Database), settingsOrderPrefix+"*"))
	splitCheck(t, err)
	return left
}

// Two commands in a row are two orders, also for a stopped service.
func TestEveryResetOrderIsCarriedOut(t *testing.T) {
	t.Parallel()
	s := newInitializedSite(t)
	a := bootSettings(t, s, constructionOptions(s))
	splitCheck(t, saveSettings(t, a, map[string]any{"tick_seconds": 9, "scan_allow_cidrs": []string{"10.22.0.0/16"}, "dns_resolvers": []string{"10.0.0.53:53"}}))
	splitCheck(t, a.Close())
	for key, want := range map[string]string{
		"tick_seconds":     "The service is not running. It takes back the saved value of tick_seconds at its next start",
		"scan_allow_cidrs": "at its next start",
		"staging_zones":    "Nothing is saved in the console for staging_zones.",
	} {
		var out bytes.Buffer
		splitCheck(t, ResetSetting(t.Context(), s.cfg, s.clk, "cli:admin", key, &out))
		if !strings.Contains(out.String(), want) {
			t.Errorf("%s: %s", key, out.String())
		}
	}
	if left := resetOrders(t, s); len(left) != 2 {
		t.Fatalf("orders: %v", left)
	}
	a = bootSettings(t, s, constructionOptions(s))
	defer a.Close()
	if a.Config.TickSeconds != 0 || a.Config.ScanAllowCIDRs != nil || len(a.Config.DNSResolvers) != 1 {
		t.Fatalf("tick %d, scan %v, resolvers %v", a.Config.TickSeconds, a.Config.ScanAllowCIDRs, a.Config.DNSResolvers)
	}
	if left := resetOrders(t, s); len(left) != 0 {
		t.Fatalf("orders stayed: %v", left)
	}
}

// A service that cannot take the order now is no success.
func TestAResetOrderThatWaitsSaysSo(t *testing.T) {
	t.Parallel()
	s := newInitializedSite(t)
	a := bootSettings(t, s, constructionOptions(s))
	defer a.Close()
	splitCheck(t, saveSettings(t, a, map[string]any{"tick_seconds": 9}))
	var out bytes.Buffer
	done := make(chan error, 1)
	go func() { done <- ResetSetting(t.Context(), s.cfg, s.clk, "cli:admin", "tick_seconds", &out) }()
	for {
		select {
		case err := <-done:
			splitCheck(t, err)
			if !strings.Contains(out.String(), "has not answered yet") || len(resetOrders(t, s)) != 1 {
				t.Fatal(out.String())
			}
			return
		default:
			s.clk.Advance(time.Second)
			_ = clock.Real().Sleep(t.Context(), time.Millisecond)
		}
	}
}

// While a restart is due, the command names both values.
func TestShowSettingsWhileARestartIsDue(t *testing.T) {
	t.Parallel()
	s := newInitializedSite(t)
	a := bootSettings(t, s, constructionOptions(s))
	splitCheck(t, saveSettings(t, a, map[string]any{"tick_seconds": 9}))
	splitCheck(t, a.Close())
	a = bootSettings(t, s, constructionOptions(s))
	defer a.Close()
	splitCheck(t, a.recordConsole())
	show := func() string {
		t.Helper()
		var out bytes.Buffer
		splitCheck(t, ShowSettings(t.Context(), s.cfg, s.clk, &out))
		return out.String()
	}
	if got := show(); !strings.Contains(got, "tick_seconds = 9\n  from: console\n") || strings.Contains(got, "restart") {
		t.Fatalf("before the change:\n%s", got)
	}
	splitCheck(t, saveSettings(t, a, map[string]any{"tick_seconds": 11, "staging_zones": []string{"lab.example.test"}}))
	got := show()
	for _, want := range []string{
		"the service does not use yet",
		"tick_seconds = 9\n  from: console\n  after the restart: 11\n  from: console\n",
		"staging_zones = (empty)\n  from: configuration file\n  after the restart: [\"lab.example.test\"]\n  from: console\n",
		"listen = \"127.0.0.1:0\"\n  from: configuration file\n",
	} {
		if !strings.Contains(got, want) {
			t.Fatalf("missing %q in\n%s", want, got)
		}
	}
}

// The record of the service stays beside the database when an older one is
// restored. It says nothing about the values of that one.
func TestShowSettingsAfterAnOlderDatabaseWasRestored(t *testing.T) {
	t.Parallel()
	s := newInitializedSite(t)
	a := bootSettings(t, s, constructionOptions(s))
	confirmSettings(t, a, map[string]any{"worker_listen": missingAddress, "tick_seconds": 9})
	splitCheck(t, a.Close())
	a = bootSettings(t, s, constructionOptions(s))
	splitCheck(t, a.recordConsole())
	show := func() string {
		t.Helper()
		var out bytes.Buffer
		splitCheck(t, ShowSettings(t.Context(), s.cfg, s.clk, &out))
		return out.String()
	}
	if got := show(); !strings.Contains(got, "is not an address of this server") {
		t.Fatalf("the reason of the running service is missing:\n%s", got)
	}
	confirmSettings(t, a, map[string]any{"worker_listen": "127.0.0.1:9443"})
	splitCheck(t, a.Close())
	got := show()
	if strings.Contains(got, "is not an address of this server") || !strings.Contains(got, "The service is not running.") ||
		!strings.Contains(got, "worker_listen = \"127.0.0.1:9443\"\n  from: console\n") {
		t.Fatalf("the record of another database was used:\n%s", got)
	}
}

// The service writes the record that root prints. Nothing in it can control the
// terminal, look like another line, or show a credential of the file.
func TestShowSettingsPrintsOnlyQuotedText(t *testing.T) {
	t.Parallel()
	s := newInitializedSite(t)
	s.cfg.StagingDirectories = []string{"https://robot:hunter2@ca.example.test/dir?token=hunter3"}
	opt := Options{Clock: s.clk, LoopbackForTests: true}
	a := bootSettings(t, s, opt)
	confirmSettings(t, a, map[string]any{"tick_seconds": 5, "scan_allow_cidrs": []string{"10.21.0.0/16"}})
	splitCheck(t, a.Close())
	a = bootSettings(t, s, opt)
	defer a.Close()
	record := ConsoleRecord{Saved: a.settingsSaved, NotUsed: map[string]string{"tick_seconds": "\x1b[2J\x07 first\nlisten = forged"},
		Used: map[string]json.RawMessage{"scan_allow_cidrs": json.RawMessage("[\n\"\u009b2J\"\n]")}}
	record.NotUsed["scan_allow_cidrs"] = "second"
	raw, err := json.Marshal(record)
	splitCheck(t, err)
	splitCheck(t, os.WriteFile(consoleRecordPath(s.cfg), raw, 0o600))
	var out bytes.Buffer
	splitCheck(t, ShowSettings(t.Context(), s.cfg, s.clk, &out))
	if strings.ContainsAny(out.String(), "\x1b\x07\u009b") || strings.Contains(out.String(), "\nlisten = forged") || !strings.Contains(out.String(), "listen = forged") {
		t.Errorf("%q", out.String())
	}
	if strings.Contains(out.String(), "hunter") || strings.Contains(out.String(), "robot") || !strings.Contains(out.String(), "hidden") {
		t.Errorf("a credential of the file is printed:\n%s", out.String())
	}
}

// What the review of a change says before it is saved: how large a network is,
// and what no longer needs an approval for production.
func TestTheReviewSaysWhatAChangeAllows(t *testing.T) {
	t.Parallel()
	s := newInitializedSite(t)
	a := bootSettings(t, s, Options{Clock: s.clk, LoopbackForTests: true})
	defer a.Close()
	root := strings.Repeat("ab", 32)
	for key, c := range map[string]struct {
		value string
		want  []string
	}{
		"device_allow_cidrs":       {`["0.0.0.0/0"]`, []string{"0.0.0.0/0 contains public addresses", "0.0.0.0/0 is a large network. Every computer in it counts as a production device."}},
		"scan_allow_cidrs":         {`["::/0","10.0.0.1/8"]`, []string{"::/0 contains public addresses", "::/0 is a large network", "10.0.0.1/8 is a large network. A scan may connect to every computer in it."}},
		"lab_networks":             {`["10.20.0.0/24"]`, []string{"Deliveries to devices in 10.20.0.0/24 need no approval for production."}},
		"staging_zones":            {`["example.test"]`, []string{"Changes in the DNS zone example.test and every name below it need no approval for production."}},
		"staging_directories":      {`["https://ca.example.test/dir"]`, []string{`Certificates from "https://ca.example.test/dir" need no approval for production.`}},
		"issuing_ca_trust_anchors": {`{"staging":["` + root + `"]}`, []string{"Certificates from the internal CA with the root abababababababab… need no approval for production."}},
	} {
		review, err := a.settings.Review(t.Context(), serversettings.Change{Values: serversettings.Values{key: json.RawMessage(c.value)}})
		splitCheck(t, err)
		for _, want := range c.want {
			if !slices.ContainsFunc(review.Effects, func(line string) bool { return strings.Contains(line, want) }) {
				t.Errorf("%s: the review does not say %q: %q", key, want, review.Effects)
			}
		}
	}
	for _, spelling := range []string{"/%64irectory", "/./directory", "//directory", "/x/../directory", "/directory/"} {
		_, err := a.settings.Review(t.Context(), serversettings.Change{Values: serversettings.Values{"staging_directories": json.RawMessage(`["https://acme-v02.api.letsencrypt.org` + spelling + `"]`)}})
		if err == nil || !strings.Contains(err.Error(), "public CA") {
			t.Errorf("%s is accepted as a test directory: %v", spelling, err)
		}
	}
}

// The start value can hold a credential. The list and the review of going
// back to it name the address without the credential.
func TestTheConsoleHidesACredentialOfTheFile(t *testing.T) {
	t.Parallel()
	s := newInitializedSite(t)
	s.cfg.StagingDirectories = []string{"https://robot:hunter2@ca.example.test/acme dir?token=hunter3 hunter4", "https://ca.example.test/acme test?token=hunter5"}
	opt := Options{Clock: s.clk, LoopbackForTests: true}
	a := bootSettings(t, s, opt)
	confirmSettings(t, a, map[string]any{"staging_directories": []string{"https://ca.example.test/other"}})
	splitCheck(t, a.Close())
	a = bootSettings(t, s, opt)
	defer a.Close()
	view, err := a.settings.View(t.Context())
	splitCheck(t, err)
	review, err := a.settings.Review(t.Context(), serversettings.Change{Revision: view.Revision, Values: serversettings.Values{"staging_directories": nil}})
	splitCheck(t, err)
	want := `Certificates from "https://ca.example.test/acme%20test (user name, query or fragment hidden)" need no approval for production.`
	if !slices.Contains(review.Effects, want) {
		t.Errorf("the review says %q", review.Effects)
	}
	for name, shown := range map[string]any{"list": view, "review": review} {
		if raw, err := json.Marshal(shown); err != nil || strings.Contains(string(raw), "hunter") {
			t.Errorf("the %s says %s, %v", name, raw, err)
		}
	}
}
