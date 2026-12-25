package app

import (
	"database/sql"
	"fmt"
	"maps"
	"net"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/backup"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/freeaddress"
	"github.com/Rismondo-NET/VERNIMP/internal/updates"
)

// granted is what administrators allowed on the old host, and tick_seconds,
// which allows nothing.
var granted = map[string]any{
	"device_allow_cidrs": []string{"10.20.0.0/16"}, "scan_allow_cidrs": []string{"10.21.0.0/16"},
	"private_acme_directories": map[string]string{"https://ca.example.test/dir": "10.20.1.4"},
	"staging_zones":            []string{"staging.example.test"}, "allow_public_listen": true, "tick_seconds": 5,
}

// restoreElsewhere makes a backup of the stopped server and brings it to an
// empty directory, as an ordinary restore or as the rollback of an update.
func restoreElsewhere(t *testing.T, s *site, rollback bool) {
	t.Helper()
	dir := t.TempDir()
	record, err := backup.Create(t.Context(), backup.CreateOptions{Database: s.cfg.Database, KEKFile: s.cfg.KEKFile, Clock: s.clk, Out: dir, ServerVersion: "test"})
	splitCheck(t, err)
	opt := backup.RestoreOptions{KEKFile: s.cfg.KEKFile, From: filepath.Join(dir, record.Name), Clock: s.clk}
	db, err := store.OpenSnapshot(t.Context(), s.cfg.Database)
	splitCheck(t, err)
	instance, _, err := store.GetInstance(t.Context(), db.SQL())
	splitCheck(t, err)
	splitCheck(t, db.Close())
	s.cfg.Database = filepath.Join(t.TempDir(), "restored.db")
	opt.Database = s.cfg.Database
	if rollback {
		_, err = backup.RestoreUpdate(t.Context(), opt, instance, "test")
	} else {
		_, err = backup.Restore(t.Context(), opt)
	}
	splitCheck(t, err)
}

// A backup carries what the administrators allowed on another host or at
// another time. After a restore that waits for an administrator, and one alert
// says so. What allows nothing applies.
func TestRestoredSettingsThatGrantAccessWait(t *testing.T) {
	t.Parallel()
	s := newInitializedSite(t)
	opt := Options{Clock: s.clk, LoopbackForTests: true}
	// Where the public address applies, the server would try it. Windows asks its
	// user about every new test program that listens on all addresses.
	quiet := opt
	quiet.Offline = true
	a := bootSettings(t, s, opt)
	_, port, err := net.SplitHostPort(freeaddress.New(t))
	splitCheck(t, err)
	public := "0.0.0.0:" + port
	values := maps.Clone(granted)
	values["listen"] = public
	confirmSettings(t, a, values)
	splitCheck(t, a.Close())
	a = bootSettings(t, s, quiet)
	if a.Config.Listen != public || !slices.Equal(a.Config.DeviceAllowCIDRs, []string{"10.20.0.0/16"}) || a.Config.TickSeconds != 5 {
		t.Fatalf("the settings do not apply on the old host: %+v", a.settingsPlan)
	}
	splitCheck(t, a.Close())
	old := s.cfg.Database

	restoreElsewhere(t, s, false)
	a = bootSettings(t, s, opt)
	if a.Config.Listen != s.cfg.Listen || a.Config.AllowPublicListen || len(a.Config.DeviceAllowCIDRs)+len(a.Config.ScanAllowCIDRs)+len(a.Config.PrivateACMEDirectories)+len(a.Config.StagingZones) != 0 {
		t.Errorf("the restore gave this host access nobody allowed here: %+v", a.settingsPlan.Values)
	}
	if a.Config.TickSeconds != 5 {
		t.Error("a value that allows nothing was taken away")
	}
	if text := alertText(t, a); !strings.Contains(text, "After the restore, 6 settings wait for you") || strings.Contains(text, "tick_seconds") {
		t.Errorf("the alert says %q", text)
	}
	splitCheck(t, a.Close())

	// The updater goes back on the same host, where all of this is allowed.
	s.cfg.Database = old
	restoreElsewhere(t, s, true)
	a = bootSettings(t, s, quiet)
	defer a.Close()
	if a.Config.Listen != public || !slices.Equal(a.Config.DeviceAllowCIDRs, []string{"10.20.0.0/16"}) || len(a.settingsPlan.Held) != 0 {
		t.Errorf("the rollback of an update took settings away: %+v", a.settingsPlan)
	}
}

// The console had narrowed what the file allows. A restore must not bring back
// the wide values of the file.
func TestARestoreKeepsWhatIsNarrowerThanTheFile(t *testing.T) {
	t.Parallel()
	s := newInitializedSite(t)
	_, port, err := net.SplitHostPort(freeaddress.New(t))
	splitCheck(t, err)
	s.cfg.DeviceAllowCIDRs, s.cfg.ScanAllowCIDRs = []string{"10.0.0.0/8"}, []string{"10.0.0.0/8"}
	s.cfg.StagingZones, s.cfg.AllowPublicListen, s.cfg.ESTListen = []string{"example.test"}, true, "0.0.0.0:"+port
	opt := Options{Clock: s.clk, LoopbackForTests: true}
	a := bootSettings(t, s, opt)
	confirmSettings(t, a, map[string]any{"device_allow_cidrs": []string{"10.20.0.0/24"}, "scan_allow_cidrs": []string{"10.20.0.0/24"},
		"staging_zones": []string{"lab.example.test"}, "est_listen": "127.0.0.1:" + port})
	splitCheck(t, a.Close())
	restoreElsewhere(t, s, false)
	a = bootSettings(t, s, opt)
	defer a.Close()
	if got := fmt.Sprintf("%v %v %v %s", a.Config.DeviceAllowCIDRs, a.Config.ScanAllowCIDRs, a.Config.StagingZones, a.Config.ESTListen); got != "[10.20.0.0/24] [10.20.0.0/24] [lab.example.test] 127.0.0.1:"+port {
		t.Errorf("after the restore the server uses %s", got)
	}
	if text := alertText(t, a); text != "" || len(a.settingsPlan.Held) != 0 {
		t.Errorf("narrower values wait for a decision: %q, %v", text, a.settingsPlan.Held)
	}
}

// An installation chose the public source of updates and a device network, and
// then became one with tenants, where that source has no effect. After a
// restore the network can still be decided about, over a real conversion and
// the starts that follow.
func TestRestoredSettingsCanBeDecidedAfterAConversion(t *testing.T) {
	c := convertCrashSiteWith(t, func(a *App) {
		confirmSettings(t, a, map[string]any{"update_repository": updates.PublicRepository, "device_allow_cidrs": []string{"10.20.0.0/16"}})
	})
	a, err := c.launch.open(t.Context(), c.cfg, c.opt)
	splitCheck(t, err)
	defer func() { splitCheck(t, a.Close()) }()
	// The service stops with its record, and the next process starts from it.
	restart := func() {
		t.Helper()
		a, err = a.reloadForStop(t.Context(), c.opt)
		splitCheck(t, err)
		stop, err := c.storage().stop(t.Context(), a)
		splitCheck(t, err)
		c.launch.First, c.launch.Previous = "", stop.digest()
		a, err = c.launch.open(t.Context(), c.cfg, c.opt)
		splitCheck(t, err)
	}
	waiting := func() (keys []string) {
		t.Helper()
		view, err := a.settings.View(t.Context())
		splitCheck(t, err)
		for _, s := range view.Settings {
			if s.Restored {
				keys = append(keys, s.Key)
			}
		}
		return keys
	}
	if !slices.Equal(a.Config.DeviceAllowCIDRs, []string{"10.20.0.0/16"}) || a.Config.UpdateRepository != "" || len(waiting()) != 0 {
		t.Fatalf("after the conversion: %v, %q, %v", a.Config.DeviceAllowCIDRs, a.Config.UpdateRepository, waiting())
	}
	// What a restore of the platform does with the settings.
	splitCheck(t, a.Platform.DB.Tx(t.Context(), func(tx *sql.Tx) error {
		n, err := store.HoldRestoredServerSettings(t.Context(), tx, c.opt.Clock.Now(), "A backup was restored.")
		if err == nil && n != 2 {
			t.Errorf("%d settings came with the conversion", n)
		}
		return err
	}))
	restart()
	if got := waiting(); len(a.Config.DeviceAllowCIDRs) != 0 || !slices.Equal(got, []string{"device_allow_cidrs"}) {
		t.Fatalf("%v applies, %v can be decided", a.Config.DeviceAllowCIDRs, got)
	}
	if text := alertText(t, a); !strings.Contains(text, "1 setting waits for you: Device networks > Production.") {
		t.Errorf("the alert says %q", text)
	}
	splitCheck(t, saveSettings(t, a, map[string]any{"device_allow_cidrs": []string{"10.20.0.0/16"}}))
	restart()
	if !slices.Equal(a.Config.DeviceAllowCIDRs, []string{"10.20.0.0/16"}) || a.Config.UpdateRepository != "" || len(waiting()) != 0 || settingsAlert(t, a) {
		t.Errorf("after the decision: %v, %q, %v", a.Config.DeviceAllowCIDRs, a.Config.UpdateRepository, waiting())
	}
}
