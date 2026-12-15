package app

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/backup"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/heartbeat"
	"github.com/Rismondo-NET/VERNIMP/internal/keystore"
	"github.com/Rismondo-NET/VERNIMP/internal/notify"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

type destinationResolver func(context.Context, string) ([]netip.Addr, error)

func (r destinationResolver) LookupNetIP(ctx context.Context, _, host string) ([]netip.Addr, error) {
	return r(ctx, host)
}

func openDestinationTest(t *testing.T) *App {
	t.Helper()
	s := newInitializedSite(t)
	a := s.open()
	t.Cleanup(func() { requireDestination(t, a.Close()) })
	return a
}

func requireDestination(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func insertDestination(t *testing.T, a *App, id, host string, pending bool) {
	t.Helper()
	_, err := a.DB.SQL().ExecContext(t.Context(), `INSERT INTO notification_channels (id,name,kind,settings,private_addresses_pending)
		VALUES (?,?,'syslog',json_object('host',?,'port',6514),?)`, id, id, host, pending)
	requireDestination(t, err)
}

func configureDestinationHeartbeat(t *testing.T, a *App, addresses []string, pending bool) {
	t.Helper()
	url := vault.SecretString("https://heartbeat.example.test/ping")
	defer url.Zero()
	requireDestination(t, a.Service.Heartbeat.Configure(t.Context(), "test", heartbeat.Settings{
		Enabled: true, IntervalMinutes: 5, PrivateAddresses: addresses,
	}, url))
	_, err := a.DB.SQL().ExecContext(t.Context(), `UPDATE heartbeat_settings SET private_addresses_pending=? WHERE id=1`, pending)
	requireDestination(t, err)
}

func TestDestinationLookupRetriesAndHoldsPendingSends(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	a := openDestinationTest(t)
	insertDestination(t, a, "Relay", "relay.example.test", true)
	configureDestinationHeartbeat(t, a, nil, true)
	_, err := a.DB.SQL().ExecContext(ctx, `INSERT INTO notification_outbox
		(id,channel_id,channel_name,event,event_id,payload,actor,state,created_ms,next_ms,updated_ms)
		VALUES ('test','Relay','Relay','failure','test','{}','test','pending',0,0,0)`)
	requireDestination(t, err)
	a.Service.Guard.Resolver = destinationResolver(func(context.Context, string) ([]netip.Addr, error) {
		return nil, errors.New("test resolver is unavailable")
	})
	requireDestination(t, a.backfillDestinationAddresses(ctx))
	rows, err := store.ListAlerts(ctx, a.DB.SQL())
	requireDestination(t, err)
	alert := slices.IndexFunc(rows, func(r store.Alert) bool {
		return r.Condition == "destination_addresses_pending" && r.State == "open" &&
			strings.Contains(r.Message, "Relay") && strings.Contains(r.Message, "Heartbeat") &&
			strings.Contains(r.Message, "Add the allowed private addresses")
	})
	if alert < 0 {
		t.Fatal("wanted one alert listing both unresolved destinations")
	}
	alertID := rows[alert].ID
	result, err := a.Service.Notifications.TestChannel(ctx, "test", "Relay")
	requireDestination(t, err)
	if result.Cause == nil || result.Cause.Code != "notification_addresses_pending" {
		t.Fatal("manual test was not held while the destination is pending")
	}
	requireDestination(t, a.Service.Notifications.Tick(ctx))
	var attempts int
	requireDestination(t, a.DB.SQL().QueryRowContext(ctx, `SELECT attempts FROM notification_outbox WHERE id='test'`).Scan(&attempts))
	if attempts != 0 {
		t.Fatal("queued notification consumed an attempt while its destination was pending")
	}
	requireDestination(t, a.Service.Heartbeat.Tick(ctx, func(context.Context) (bool, bool) { return true, true }))
	hb, err := a.Service.Heartbeat.Status(ctx)
	requireDestination(t, err)
	if hb.LastAttempt != nil {
		t.Fatal("heartbeat attempted a send while its destination was pending")
	}
	a.Service.Guard.Resolver = destinationResolver(func(_ context.Context, host string) ([]netip.Addr, error) {
		if host == "heartbeat.example.test" {
			return nil, errors.New("still unavailable")
		}
		return []netip.Addr{netip.MustParseAddr("10.2.3.4")}, nil
	})
	requireDestination(t, a.backfillDestinationAddresses(ctx))
	rows, err = store.ListAlerts(ctx, a.DB.SQL())
	requireDestination(t, err)
	if !slices.ContainsFunc(rows, func(r store.Alert) bool {
		return r.ID == alertID && r.State == "open" && strings.Contains(r.Message, "Heartbeat") && !strings.Contains(r.Message, "Relay")
	}) {
		t.Fatal("pending alert was not updated in place")
	}
	a.Service.Guard.Resolver = destinationResolver(func(context.Context, string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("10.2.3.5")}, nil
	})
	requireDestination(t, a.backfillDestinationAddresses(ctx))
	hb, err = a.Service.Heartbeat.Status(ctx)
	requireDestination(t, err)
	if !slices.Equal(hb.PrivateAddresses, []string{"10.2.3.5"}) {
		t.Fatalf("heartbeat was not recovered: %v", hb.PrivateAddresses)
	}
	rows, err = store.ListAlerts(ctx, a.DB.SQL())
	requireDestination(t, err)
	if !slices.ContainsFunc(rows, func(r store.Alert) bool { return r.ID == alertID && r.State == "closed" }) {
		t.Fatal("resolved destinations did not close the alert")
	}
}

func TestDestinationBackfillSelectsOnlyPendingChannels(t *testing.T) {
	t.Parallel()
	a := openDestinationTest(t)
	insertDestination(t, a, "Saved", "saved.example.test", false)
	called := make(chan string, 1)
	a.Service.Guard.Resolver = destinationResolver(func(_ context.Context, host string) ([]netip.Addr, error) {
		called <- host
		return []netip.Addr{netip.MustParseAddr("10.2.3.4")}, nil
	})
	requireDestination(t, a.backfillDestinationAddresses(t.Context()))
	if len(called) != 0 {
		t.Fatal("a completed channel was resolved again")
	}
}

func TestDestinationRetryUsesClockAndRecovers(t *testing.T) {
	t.Parallel()
	a := openDestinationTest(t)
	ctx, cancel := context.WithCancel(t.Context())
	clk := a.Service.Clock.(*clock.Fake)
	insertDestination(t, a, "Relay", "relay.example.test", true)
	a.Service.Guard.Resolver = destinationResolver(func(context.Context, string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("10.2.3.8")}, nil
	})
	done := make(chan struct{})
	go func() { defer close(done); a.retryDestinationBackfill(ctx) }()
	defer func() { cancel(); <-done }()
	eventually(t, "backfill waits on the injected clock", func() bool { return clk.Waiters() == 1 })
	clk.Advance(14 * time.Second)
	c, err := a.Service.Notifications.Channel(ctx, "Relay")
	requireDestination(t, err)
	if !c.PrivateAddressesPending {
		t.Fatal("retry ran before its minimum wait")
	}
	clk.Advance(5 * time.Second)
	select {
	case <-done:
	case <-clock.Real().After(5 * time.Second):
		t.Fatal("retry did not finish in the first jitter window")
	}
	c, err = a.Service.Notifications.Channel(ctx, "Relay")
	requireDestination(t, err)
	if c.PrivateAddressesPending || string(c.Settings["private_addresses"]) != `["10.2.3.8"]` {
		t.Fatal("the background retry did not record the recovered address")
	}
}

func TestDestinationBackfillRespectsRestoreQuarantine(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	a := openDestinationTest(t)
	insertDestination(t, a, "Relay", "relay.example.test", true)
	configureDestinationHeartbeat(t, a, nil, true)
	requireDestination(t, a.Audit.RaiseAlert(ctx, a.DB.SQL(), "system", "restore", backup.ConditionRestored, "Restore in quarantine"))
	calls := make(chan string, 2)
	a.Service.Guard.Resolver = destinationResolver(func(_ context.Context, host string) ([]netip.Addr, error) {
		calls <- host
		return []netip.Addr{netip.MustParseAddr("10.2.3.4")}, nil
	})
	requireDestination(t, a.backfillDestinationAddresses(ctx))
	if len(calls) != 0 {
		t.Fatal("backfill resolved a destination during restore quarantine")
	}
	requireDestination(t, backup.Acknowledge(ctx, a.DB, a.Audit, "test", false))
	requireDestination(t, a.backfillDestinationAddresses(ctx))
	if len(calls) != 2 {
		t.Fatalf("want two lookups after quarantine, got %d", len(calls))
	}
}

func TestDestinationRetryWaitNeverExceedsTwoMinutes(t *testing.T) {
	t.Parallel()
	a := openDestinationTest(t)
	ctx, cancel := context.WithCancel(t.Context())
	clk := a.Service.Clock.(*clock.Fake)
	insertDestination(t, a, "Relay", "relay.example.test", true)
	calls := make(chan struct{}, 10)
	a.Service.Guard.Resolver = destinationResolver(func(context.Context, string) ([]netip.Addr, error) {
		calls <- struct{}{}
		return nil, errors.New("test resolver is unavailable")
	})
	done := make(chan struct{})
	go func() { defer close(done); a.retryDestinationBackfill(ctx) }()
	defer func() { cancel(); <-done }()
	for _, advance := range []time.Duration{20 * time.Second, 40 * time.Second, 80 * time.Second, 2 * time.Minute, 2 * time.Minute} {
		eventually(t, "backfill waits for its next pass", func() bool { return clk.Waiters() == 1 })
		clk.Advance(advance)
		select {
		case <-calls:
		case <-clock.Real().After(2 * time.Second):
			t.Fatal("backfill retry waited longer than its cap")
		}
	}
}

func TestSlowDestinationsDoNotExhaustOtherLookupBudgets(t *testing.T) {
	t.Parallel()
	a := openDestinationTest(t)
	for i := range 7 {
		insertDestination(t, a, fmt.Sprintf("slow-%02d", i), "slow.example.test", true)
	}
	insertDestination(t, a, "z-fast", "fast.example.test", true)
	a.Service.Guard.Resolver = destinationResolver(func(ctx context.Context, host string) ([]netip.Addr, error) {
		if host == "slow.example.test" {
			<-ctx.Done()
			return nil, ctx.Err()
		}
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		return []netip.Addr{netip.MustParseAddr("10.2.3.6")}, nil
	})
	requireDestination(t, a.backfillDestinationAddresses(t.Context()))
	fast, err := a.Service.Notifications.Channel(t.Context(), "z-fast")
	requireDestination(t, err)
	if fast.PrivateAddressesPending || string(fast.Settings["private_addresses"]) != `["10.2.3.6"]` {
		t.Fatal("the fast destination did not get its own lookup budget")
	}
	slow, err := a.Service.Notifications.Channel(t.Context(), "slow-00")
	requireDestination(t, err)
	if !slow.PrivateAddressesPending {
		t.Fatal("a timed-out destination lost its pending state")
	}
}

func TestUnusableNotificationDestinationsNeedAnEdit(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	a := openDestinationTest(t)
	insertDestination(t, a, "Invalid", "-invalid host", true)
	_, err := a.DB.SQL().ExecContext(ctx, `INSERT INTO notification_channels (id,name,kind,settings,private_addresses_pending)
		VALUES ('Unreadable','Unreadable','webhook','{}',1)`)
	requireDestination(t, err)
	secret := vault.SecretString("https://old.example.test/test")
	defer secret.Zero()
	// A mismatched vault purpose makes the stored URL unreadable.
	id, err := a.Keys.Put(ctx, a.DB.SQL(), "Unreadable", "test-wrong-purpose", secret)
	requireDestination(t, err)
	_, err = a.DB.SQL().ExecContext(ctx, `INSERT INTO notification_secrets VALUES ('Unreadable','url',?)`, id)
	requireDestination(t, err)
	calls := make(chan string, 2)
	a.Service.Guard.Resolver = destinationResolver(func(_ context.Context, host string) ([]netip.Addr, error) {
		calls <- host
		return []netip.Addr{netip.MustParseAddr("10.2.3.4")}, nil
	})
	requireDestination(t, a.backfillDestinationAddresses(ctx))
	rows, err := store.ListAlerts(ctx, a.DB.SQL())
	requireDestination(t, err)
	if !slices.ContainsFunc(rows, func(r store.Alert) bool {
		return r.Condition == "notification_channel_unusable" && r.State == "open" &&
			strings.Contains(r.Message, "Invalid") && strings.Contains(r.Message, "Unreadable") &&
			strings.Contains(r.Message, "Edit") && !strings.Contains(r.Message, "DNS")
	}) {
		t.Fatal("wanted one edit-required alert for both unusable channels")
	}
	// A repair behind the application's back must not restart polling.
	_, err = a.DB.SQL().ExecContext(ctx, `UPDATE notification_channels SET settings=json_set(settings,'$.host','relay.example.test') WHERE id='Invalid'`)
	requireDestination(t, err)
	requireDestination(t, a.backfillDestinationAddresses(ctx))
	if len(calls) != 0 {
		t.Fatal("an unusable channel was polled again")
	}
	for _, id := range []string{"Invalid", "Unreadable"} {
		result, err := a.Service.Notifications.TestChannel(ctx, "test", id)
		requireDestination(t, err)
		if result.Cause == nil || result.Cause.Code != "notification_channel_unusable" {
			t.Fatal("the test must return the edit-required cause for an unusable channel")
		}
	}
	replacement := vault.SecretString("https://new.example.test/test")
	defer replacement.Zero()
	c, err := a.Service.Notifications.SaveChannel(ctx, "test", "Unreadable", notify.ChannelInput{
		Name: "Unreadable", Kind: "webhook", Secrets: map[string]vault.Secret{"url": replacement},
	})
	requireDestination(t, err)
	if c.PrivateAddressesPending {
		t.Fatal("a valid replacement did not release the hold")
	}
	requireDestination(t, a.backfillDestinationAddresses(ctx))
	rows, err = store.ListAlerts(ctx, a.DB.SQL())
	requireDestination(t, err)
	if !slices.ContainsFunc(rows, func(r store.Alert) bool {
		return r.Condition == "notification_channel_unusable" && r.State == "open" &&
			strings.Contains(r.Message, "Invalid") && !strings.Contains(r.Message, "Unreadable")
	}) {
		t.Fatal("editing the channel did not remove it from the alert")
	}
}

func TestDestinationBackfillPreservesConcurrentSettings(t *testing.T) {
	t.Parallel()
	for _, kind := range []string{"channel", "heartbeat"} {
		t.Run(kind, func(t *testing.T) {
			t.Parallel()
			ctx := t.Context()
			a := openDestinationTest(t)
			if kind == "channel" {
				insertDestination(t, a, "Relay", "relay.example.test", true)
			} else {
				configureDestinationHeartbeat(t, a, nil, true)
			}
			started, release := make(chan struct{}), make(chan struct{})
			defer func() { close(release) }()
			a.Service.Guard.Resolver = destinationResolver(func(ctx context.Context, _ string) ([]netip.Addr, error) {
				close(started)
				select {
				case <-release:
					return []netip.Addr{netip.MustParseAddr("10.2.3.4")}, nil
				case <-ctx.Done():
					return nil, ctx.Err()
				}
			})
			done := make(chan error, 1)
			go func() { done <- a.backfillDestinationAddresses(ctx) }()
			select {
			case <-started:
			case <-clock.Real().After(5 * time.Second):
				t.Fatal("backfill did not start a lookup")
			}
			if kind == "channel" {
				_, err := a.Service.Notifications.SaveChannel(ctx, "test", "Relay", notify.ChannelInput{
					Name: "Relay", Kind: "syslog", Settings: map[string]json.RawMessage{
						"host": json.RawMessage(`"relay.example.test"`), "port": json.RawMessage(`6514`),
						"private_addresses": json.RawMessage(`["10.2.3.9"]`),
					},
				})
				requireDestination(t, err)
			} else {
				// Keep the same URL secret ID so the pending predicate alone
				// must protect the administrator's edit.
				requireDestination(t, a.Service.Heartbeat.Configure(ctx, "test", heartbeat.Settings{
					Enabled: true, IntervalMinutes: 5, PrivateAddresses: []string{"10.2.3.9"},
				}, vault.Secret{}))
			}
			// Return a successful result from the already-started lookup.
			select {
			case release <- struct{}{}:
			case <-clock.Real().After(5 * time.Second):
				t.Fatal("lookup expired before the edit committed")
			}
			requireDestination(t, <-done)
			if kind == "channel" {
				got, err := a.Service.Notifications.Channel(ctx, "Relay")
				requireDestination(t, err)
				if string(got.Settings["private_addresses"]) != `["10.2.3.9"]` {
					t.Fatal("backfill overwrote the channel edit")
				}
			} else {
				got, err := a.Service.Heartbeat.Status(ctx)
				requireDestination(t, err)
				if !slices.Equal(got.PrivateAddresses, []string{"10.2.3.9"}) {
					t.Fatal("backfill overwrote the heartbeat edit")
				}
			}
		})
	}
}

func TestUpgradeSnapshotsPrivateNotificationAndHeartbeatAddressesOnce(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	s := newSite(t)
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(os.MkdirAll(filepath.Dir(s.cfg.Database), 0o700))
	must(os.MkdirAll(filepath.Dir(s.cfg.KEKFile), 0o700))
	kek := make([]byte, vault.KeySize)
	_, err := rand.Read(kek)
	must(err)
	must(os.WriteFile(s.cfg.KEKFile, kek, 0o600))
	v, err := vault.New(1, kek)
	clear(kek)
	must(err)
	keys := &keystore.Keystore{Vault: v, Clock: s.clk}
	canary := store.NewID("url")
	func() {
		db, err := store.OpenMigrationReference(ctx, 46, nil)
		must(err)
		defer db.Close()
		_, err = db.SQL().ExecContext(ctx, `INSERT INTO notification_channels (id,name,kind,settings) VALUES
			('mail','Mail','smtp','{"host":"192.168.241.8","port":465}'),
			('webhook','Webhook','webhook','{}'),
			('blocked','Blocked','syslog','{"host":"169.254.169.254","port":6514}')`)
		must(err)
		seal := func(id, purpose, endpoint string) string {
			t.Helper()
			secret := vault.SecretString(endpoint)
			defer secret.Zero()
			key, err := keys.Put(ctx, db.SQL(), id, purpose, secret)
			must(err)
			return key
		}
		webhook := seal("webhook", "notification_url", "https://[fd00::10]/"+canary)
		_, err = db.SQL().ExecContext(ctx, `INSERT INTO notification_secrets VALUES ('webhook','url',?)`, webhook)
		must(err)
		heartbeat := seal("heartbeat", "heartbeat-url", "https://192.168.241.9/"+canary)
		_, err = db.SQL().ExecContext(ctx, `UPDATE heartbeat_settings SET url_secret_id=?,enabled=1 WHERE id=1`, heartbeat)
		must(err)
		_, err = db.SQL().ExecContext(ctx, `VACUUM INTO ?`, s.cfg.Database)
		must(err)
	}()

	for range 2 {
		func() {
			a := s.open()
			defer func() { must(a.Close()) }()
			for id, want := range map[string]string{"mail": `["192.168.241.8"]`, "webhook": `["fd00::10"]`, "blocked": `[]`} {
				c, err := a.Service.Notifications.Channel(ctx, id)
				must(err)
				if got := string(c.Settings["private_addresses"]); got != want {
					t.Errorf("channel %s addresses = %s, want %s", id, got, want)
				}
			}
			hb, err := a.Service.Heartbeat.Status(ctx)
			must(err)
			if !hb.Enabled || !hb.URLConfigured || !slices.Equal(hb.PrivateAddresses, []string{"192.168.241.9"}) {
				t.Error("heartbeat address and settings did not survive the upgrade")
			}
			rows, _, err := a.Audit.Recent(ctx, 100)
			must(err)
			events := map[string]int{}
			for _, row := range rows {
				events[row.Action]++
			}
			if events["notification.channel.private_addresses_migrated"] != 3 || events["heartbeat.private_addresses_migrated"] != 1 {
				t.Errorf("migration events: %v", events)
			}
			report, err := json.Marshal(rows)
			must(err)
			if strings.Contains(string(report), canary) || strings.Contains(s.logs.String(), canary) {
				t.Error("migration disclosed an endpoint secret")
			}
		}()
	}
}
