package app

import (
	"bytes"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/backup"
	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/notify"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/notifydouble"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

func openConditions(t *testing.T, a *App) string {
	t.Helper()
	alerts, err := store.ListAlertsByState(t.Context(), a.DB.SQL(), "open")
	splitCheck(t, err)
	var out []string
	for _, al := range alerts {
		out = append(out, al.ObjectType+"/"+al.ObjectID+"/"+al.Condition)
	}
	return strings.Join(out, " ")
}

func webhookChannel(t *testing.T, a *App, h *notifydouble.Webhook) string {
	t.Helper()
	roots, err := json.Marshal(h.Roots)
	splitCheck(t, err)
	ch, err := a.API.Installation.Service.Notifications.SaveChannel(t.Context(), "admin", "", notify.ChannelInput{Name: "Operations", Kind: "webhook",
		Settings: map[string]json.RawMessage{"roots_pem": roots}, Secrets: map[string]vault.Secret{"url": vault.SecretString(h.URL + "/ingest")}})
	splitCheck(t, err)
	return ch.ID
}

// One tenant never learns of the server's alerts, whether through its list or
// through its channels, and the installation never reports a tenant's alerts.
func TestInstallationAlertsStayApart(t *testing.T) {
	t.Parallel()
	s, opt := splitSite(t, 2)
	opt.LoopbackForTests = true
	a, err := New(t.Context(), s.cfg, opt)
	splitCheck(t, err)
	defer a.Close()
	var refuse atomic.Bool
	refuse.Store(true)
	h := notifydouble.StartWebhook(t, s.clk.Now(), func(w http.ResponseWriter, _ *http.Request, _ int) {
		if refuse.Load() {
			w.WriteHeader(http.StatusServiceUnavailable)
		}
	})
	ctx := t.Context()

	// Nothing to send to: the pass leaves the database as it is.
	var before, after int
	const writes = `SELECT (SELECT count(*) FROM audit_log)+(SELECT count(*) FROM notification_outbox)`
	splitCheck(t, a.Platform.DB.SQL().QueryRowContext(ctx, writes).Scan(&before))
	a.installationPass(ctx)
	splitCheck(t, a.Platform.DB.SQL().QueryRowContext(ctx, writes).Scan(&after))
	if before != after {
		t.Fatalf("an idle pass wrote %d rows", after-before)
	}

	webhookChannel(t, a, h)
	a.diskFree = func(string) (int64, error) { return 1, nil }
	watch := new(diskWatch)
	splitCheck(t, watch.check(ctx, a))
	tenant := a.splitCells[1]
	splitCheck(t, tenant.Audit.RaiseAlert(ctx, tenant.DB.SQL(), "system", "destinations", "tenant_only", "secret.tenant.example.test"))
	splitCheck(t, a.Audit.RaiseAlert(ctx, a.DB.SQL(), "sign_in", "sign-in", "sign_in_certificate_expiry", "expires"))
	if got := openConditions(t, a); got != "sign_in/sign-in/sign_in_certificate_expiry system/storage/"+cause.DiskSpace && got != "system/storage/"+cause.DiskSpace+" sign_in/sign-in/sign_in_certificate_expiry" {
		t.Fatal(got)
	}
	if openConditions(t, a.splitCells[0]) != "" || openConditions(t, tenant) != "system/destinations/tenant_only" {
		t.Fatal("a tenant received an alert of the installation")
	}

	// The receiver refuses at first. The message stays and arrives later.
	a.installationPass(ctx)
	if len(h.Requests()) == 0 {
		t.Fatal("nothing sent")
	}
	refuse.Store(false)
	for range 8 {
		s.clk.Advance(20 * time.Minute)
		a.installationPass(ctx)
	}
	var sent int
	splitCheck(t, a.Platform.DB.SQL().QueryRowContext(ctx, `SELECT count(*) FROM notification_outbox WHERE state='sent'`).Scan(&sent))
	if sent != 2 {
		t.Fatalf("%d messages arrived", sent)
	}
	for _, r := range h.Requests() {
		if bytes.Contains(r.Body, []byte("tenant_only")) || bytes.Contains(r.Body, []byte("tenant.example.test")) {
			t.Fatalf("%s", r.Body)
		}
	}
	for _, child := range a.splitCells {
		var n int
		splitCheck(t, child.DB.SQL().QueryRowContext(ctx, `SELECT (SELECT count(*) FROM notification_channels)+(SELECT count(*) FROM notification_outbox)`).Scan(&n))
		if n != 0 {
			t.Fatal("a tenant holds a channel or a message of the installation")
		}
	}
}

// No event ends a refused device claim, so the alert ends after a quiet week.
func TestInstallationClaimAlertEnds(t *testing.T) {
	t.Parallel()
	s, opt := splitSite(t, 2)
	a, err := New(t.Context(), s.cfg, opt)
	splitCheck(t, err)
	defer a.Close()
	ctx := t.Context()
	first, second := deviceClaim(a.Platform, "cell-000"), deviceClaim(a.Platform, "cell-001")
	splitCheck(t, first(ctx, "fortios", "FGT-EXAMPLE-1"))
	const open = "tenant/cell-001/" + store.ConditionDeviceClaimed
	refuse := func() {
		t.Helper()
		if second(ctx, "fortios", "FGT-EXAMPLE-1") == nil {
			t.Fatal("a second tenant claimed the device")
		}
	}
	refuse()
	s.clk.Advance(6 * 24 * time.Hour)
	refuse() // a new attempt starts the week again
	s.clk.Advance(6 * 24 * time.Hour)
	a.installationPass(ctx)
	if got := openConditions(t, a); got != open {
		t.Fatal(got)
	}
	s.clk.Advance(24 * time.Hour)
	a.installationPass(ctx)
	a.installationPass(ctx)
	if got := openConditions(t, a); got != "" {
		t.Fatal(got)
	}
	var closed int
	splitCheck(t, a.Platform.DB.SQL().QueryRowContext(ctx, `SELECT count(*) FROM audit_log WHERE action='alert.closed'`).Scan(&closed))
	if closed != 1 {
		t.Fatalf("closed %d times", closed)
	}
	refuse()
	if got := openConditions(t, a); got != open {
		t.Fatal("a later attempt stays silent", got)
	}
}

// What the combined service left open in the first tenant ends there, without
// a message to that tenant. The alerts of the tenant itself stay.
func TestInstallationTakesOverAlerts(t *testing.T) {
	t.Parallel()
	s, opt := splitSite(t, 2)
	a, err := New(t.Context(), s.cfg, opt)
	splitCheck(t, err)
	ctx := t.Context()
	first := a.splitCells[0]
	_, err = first.DB.SQL().ExecContext(ctx, `INSERT INTO notification_channels(id,name,kind,settings) VALUES('relay','Relay','syslog','{"host":"relay.example.test","port":6514}')`)
	splitCheck(t, err)
	_, err = first.Service.Notifications.SaveRule(ctx, "admin", "", notify.RuleInput{Name: "All", ChannelIDs: []string{"relay"}, Events: []string{notify.Resolved}, Delivery: notify.Immediately})
	splitCheck(t, err)
	for _, v := range [][3]string{{"sign_in", "sign-in", "sign_in_certificate_expiry"}, {"system", "storage", cause.DiskSpace}, {"system", "console", "console_certificate"},
		{"system", "backup", "backup_stale"}, {"system", "backup", "backup_retention:0123456789abcdef"}, {"release", "0.1.36", "update_failed"}, {"system", "destinations", "kept"}} {
		splitCheck(t, first.Audit.RaiseAlert(notify.WithLocalAlerts(ctx), first.DB.SQL(), v[0], v[1], v[2], "left over"))
	}
	splitCheck(t, a.Close())
	for range 2 {
		if a, err = New(ctx, s.cfg, opt); err != nil {
			t.Fatal(err)
		}
		if got := openConditions(t, a.splitCells[0]); got != "system/destinations/kept" {
			t.Fatal(got)
		}
		var closed, messages int
		splitCheck(t, a.splitCells[0].DB.SQL().QueryRowContext(ctx, `SELECT (SELECT count(*) FROM audit_log WHERE action='alert.closed'),(SELECT count(*) FROM notification_outbox)`).Scan(&closed, &messages))
		if closed != 6 || messages != 0 {
			t.Fatalf("closed %d, messages %d", closed, messages)
		}
		splitCheck(t, a.Close())
	}
}

// The export leaves its time beside the stop records and the next start reads
// it. Only a complete and checked copy counts.
func TestInstallationCopyRecord(t *testing.T) {
	t.Parallel()
	c := newCrashSite(t)
	ctx := t.Context()
	record := filepath.Join(c.launch.Records, copyReceiptName)
	const day = 24 * time.Hour
	stale := "system/backup/" + backup.ConditionStale
	// start opens the service, runs one pass, and stops it.
	start := func(want string) backup.Installation {
		t.Helper()
		a, err := c.open(t)
		splitCheck(t, err)
		splitCheck(t, backup.SetInstallationLimit(ctx, a.Platform.DB, a.Platform.Audit, "admin", 7))
		a.installationPass(ctx)
		if got := openConditions(t, a); got != want {
			t.Fatalf("open %q, want %q", got, want)
		}
		have, err := backup.ReadInstallation(ctx, a.Platform.DB.SQL())
		splitCheck(t, err)
		a, err = a.reloadForStop(ctx, c.opt)
		splitCheck(t, err)
		stop, err := c.storage().stop(ctx, a)
		splitCheck(t, err)
		c.launch.First, c.launch.Previous = "", stop.digest()
		return have
	}
	if have := start(""); !have.LastCopy.IsZero() || have.Converted.IsZero() {
		t.Fatalf("%+v", have)
	}
	c.site.clk.Advance(8 * day)
	start(stale)

	// An export that fails leaves no record.
	occupied := t.TempDir()
	splitCheck(t, os.Chmod(occupied, 0700))
	splitCheck(t, os.WriteFile(filepath.Join(occupied, "other"), []byte("x"), 0600))
	if c.launch.ExportStopped(ctx, c.cfg, c.opt.Clock, occupied, always) == nil {
		t.Fatal("exported into a directory in use")
	}
	if _, err := os.Lstat(record); !os.IsNotExist(err) {
		t.Fatal("a failed export left a record", err)
	}
	start(stale)

	dir := t.TempDir()
	splitCheck(t, os.Chmod(dir, 0700))
	splitCheck(t, c.launch.ExportStopped(ctx, c.cfg, c.opt.Clock, dir, always))
	copied := c.site.clk.Now()
	good, err := os.ReadFile(record)
	splitCheck(t, err)

	// A changed record neither counts nor stops the service.
	bad := bytes.Clone(good)
	bad[len(bad)/2] ^= 1
	for _, data := range [][]byte{bad, good[:len(good)-1], {}, bytes.Repeat([]byte("x"), 8<<10)} {
		splitCheck(t, os.WriteFile(record, data, 0600))
		if have := start(stale); !have.LastCopy.IsZero() {
			t.Fatalf("%+v", have)
		}
	}
	splitCheck(t, os.WriteFile(record, good, 0600))
	if have := start(""); have.LastCopy.UnixMilli() != copied.UnixMilli() {
		t.Fatalf("%+v, want %v", have, copied)
	}
	c.site.clk.Advance(6 * day)
	start("")
	c.site.clk.Advance(2 * day)
	start(stale)

	// The record of another installation is refused.
	storage := c.storage().binding()
	key, err := vault.Load(c.cfg.KEKFile, 1)
	splitCheck(t, err)
	defer key.Zero()
	file, err := openProgress(c.launch.Records, key)
	splitCheck(t, err)
	if _, found, err := file.readCopyReceipt(storage); !found || err != nil {
		t.Fatal(found, err)
	}
	storage[0] ^= 1
	if _, _, err := file.readCopyReceipt(storage); err == nil {
		t.Fatal("accepted a foreign record")
	}
}
