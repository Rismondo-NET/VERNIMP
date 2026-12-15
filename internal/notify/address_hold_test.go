package notify

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net/netip"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/netguard"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/dbfixture"
)

type holdResolver struct{ ready bool }

func (r *holdResolver) LookupNetIP(context.Context, string, string) ([]netip.Addr, error) {
	if !r.ready {
		return nil, errors.New("test resolver unavailable")
	}
	return []netip.Addr{netip.MustParseAddr("10.2.3.4")}, nil
}

type holdRecorder struct {
	Kind
	calls []string
}

func (*holdRecorder) replaysUnknown() {}

func (r *holdRecorder) send(_ context.Context, _ transport, _ profile, m Message) Result {
	r.calls = append(r.calls, m.EventID)
	if len(r.calls) == 1 {
		return Result{}.failed(Retrying, "test", "test_retry", "Test receiver asks for a retry.")
	}
	return Result{}.accepted()
}

func TestAddressHoldExpiresAndReleasesOutboxInOrder(t *testing.T) {
	t.Parallel()
	for _, release := range []string{"DNS", "settings"} {
		t.Run(release, func(t *testing.T) {
			ctx := t.Context()
			must := func(err error) {
				t.Helper()
				if err != nil {
					t.Fatal(err)
				}
			}
			dbPath := filepath.Join(t.TempDir(), "notify.db")
			dbfixture.Seed(t, dbPath)
			db, err := store.Open(ctx, dbPath)
			must(err)
			defer db.Close()
			clk := clock.NewFake(time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC))
			aud := audit.New(db, clk)
			resolver := &holdResolver{}
			s, err := New(db, clk, aud, nil, &netguard.Guard{Resolver: resolver}, "")
			must(err)
			recorder := &holdRecorder{Kind: syslogKind{}}
			s.kinds = []Kind{recorder}
			settings := map[string]json.RawMessage{
				"host": json.RawMessage(`"relay.example.test"`),
				"port": json.RawMessage(`6514`),
			}
			_, err = db.SQL().ExecContext(ctx, `INSERT INTO notification_channels (id,name,kind,settings,private_addresses_pending)
				VALUES ('relay','Relay','syslog',?,1)`, `{"host":"relay.example.test","port":6514}`)
			must(err)
			must(s.BackfillPrivateAddresses(ctx))
			queue := func(id string) {
				t.Helper()
				must(db.Tx(ctx, func(tx *sql.Tx) error {
					_, err := s.queue(ctx, tx, "relay", "test", Message{Event: Failure, EventID: id})
					return err
				}))
			}
			queue("expired-1")
			queue("expired-2")
			clk.Advance(time.Hour)
			queue("exactly-24-hours")
			clk.Advance(time.Hour)
			queue("newer")
			clk.Advance(23 * time.Hour)
			must(s.Tick(ctx))
			if len(recorder.calls) != 0 {
				t.Fatal("send attempted during the hold")
			}
			// Model an interrupted send recovered from a snapshot. Releasing
			// the channel must expire its replay too.
			_, err = db.SQL().ExecContext(ctx, `UPDATE notification_outbox SET state='sending',next_ms=NULL,attempts=1
				WHERE event_id='expired-2'`)
			must(err)
			if release == "settings" {
				settings["private_addresses"] = json.RawMessage(`["10.2.3.4"]`)
				_, err = s.SaveChannel(ctx, "test", "relay", ChannelInput{Name: "Relay", Kind: "syslog", Settings: settings})
				must(err)
			} else {
				resolver.ready = true
				must(s.BackfillPrivateAddresses(ctx))
			}
			must(s.BackfillPrivateAddresses(ctx))
			items, err := s.Outbox(ctx, 10)
			must(err)
			expired := 0
			for _, row := range items {
				if row.State == Cancelled && row.Result != nil && row.Result.Cause != nil &&
					row.Result.Cause.Summary == "held too long" {
					expired++
				}
			}
			if expired != 2 {
				t.Fatalf("cancelled %d expired messages, want 2", expired)
			}
			var events, count int
			must(db.SQL().QueryRowContext(ctx, `SELECT count(*), coalesce(sum(json_extract(detail,'$.count')),0)
				FROM audit_log WHERE action='notification.address_hold.expired' AND object_id='relay'`).Scan(&events, &count))
			if events != 1 || count != 2 {
				t.Fatalf("want one audit row covering both messages, got %d and %d", events, count)
			}
			must(db.SQL().QueryRowContext(ctx, `SELECT count(*) FROM audit_log
				WHERE action='notification.send.outcome' AND object_id='relay' AND json_extract(detail,'$.state')='unknown'`).Scan(&events))
			if events != 1 {
				t.Fatal("cancelling an expired replay lost the original unknown outcome")
			}
			must(s.Tick(ctx))
			must(s.Tick(ctx))
			if !slices.Equal(recorder.calls, []string{"exactly-24-hours"}) {
				t.Fatalf("the second message overtook the first during retry: %v", recorder.calls)
			}
			clk.Advance(time.Minute)
			must(s.Tick(ctx))
			must(s.Tick(ctx))
			if !slices.Equal(recorder.calls, []string{"exactly-24-hours", "exactly-24-hours", "newer"}) {
				t.Fatalf("released sends went out of order: %v", recorder.calls)
			}
		})
	}
}
