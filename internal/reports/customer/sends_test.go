package customer

import (
	"bytes"
	"database/sql"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

func (f *fixture) save(d Definition) (out Definition, err error) {
	err = f.db.Tx(f.t.Context(), func(tx *sql.Tx) error { out, err = Save(f.t.Context(), tx, d, f.clk.Now()); return err })
	return out, err
}

func (f *fixture) due(now time.Time) []Send {
	f.t.Helper()
	f.tx(func(tx *sql.Tx) error { return TakeDue(f.t.Context(), tx, now) })
	list, err := NextDue(f.t.Context(), f.db.SQL(), now)
	if err != nil {
		f.t.Fatal(err)
	}
	return list
}

func (f *fixture) sends(report string) map[string]string {
	f.t.Helper()
	all, err := Sends(f.t.Context(), f.db.SQL(), report)
	if err != nil {
		f.t.Fatal(err)
	}
	out := map[string]string{}
	for _, s := range all[report] {
		out[s.Period] = s.State
	}
	return out
}

func TestTakeDue(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.clk.Set(day(10, 15, 0))
	d, err := f.save(Definition{Customer: "Harbor Example Ltd", Spec: Spec{Scope: ScopeAll, Language: "en", TimeZone: "UTC"}})
	if err != nil || d.NextAt != nil || len(f.due(day(12, 30, 0))) != 0 {
		t.Fatalf("a report without a schedule is due: %+v, %v", d, err)
	}
	to := []string{"a@example.test"}
	for name, bad := range map[string]Schedule{
		"frequency": {Frequency: "daily", Day: 1, ChannelID: "c", Recipients: to}, "day": {Frequency: monthly, Day: 29, ChannelID: "c", Recipients: to},
		"channel": {Frequency: monthly, Day: 1, Recipients: to}, "nobody": {Frequency: monthly, Day: 1, ChannelID: "c", Recipients: []string{" "}},
		"header": {Frequency: monthly, Day: 1, ChannelID: "c", Recipients: []string{"a@example.test\r\nBcc: b@example.test"}},
	} {
		wrong := d
		wrong.Delivery = &bad
		if _, err := f.save(wrong); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: err = %v", name, err)
		}
	}
	d.Delivery = &Schedule{Frequency: never, Day: 1, Recipients: to}
	if d, err = f.save(d); err != nil || d.NextAt != nil {
		t.Fatalf("only by hand: %+v, %v", d, err)
	}
	d.Delivery = &Schedule{Frequency: monthly, Day: 1, ChannelID: "nch_1", Recipients: []string{"a@example.test", " a@example.test "}}
	if d, err = f.save(d); err != nil || len(d.Delivery.Recipients) != 1 || !d.NextAt.Equal(day(11, 1, 8)) {
		t.Fatalf("saved %+v, %v", d, err)
	}
	// Saved again after the send date but before the scheduler ran.
	f.clk.Set(day(11, 1, 9))
	d.Paper = "letter"
	if d, err = f.save(d); err != nil || !d.NextAt.Equal(day(11, 1, 8)) {
		t.Fatalf("an edit skipped the due report: %v, %v", d.NextAt, err)
	}
	// Two dates were missed. Only the newest completed period is sent, once.
	now := day(12, 3, 0)
	if due := f.due(now); len(due) != 1 || due[0].Period != "2026-11" || due[0].ReportID != d.ID {
		t.Fatalf("due %+v", due)
	}
	if again := f.due(now); len(again) != 1 {
		t.Fatalf("planned twice: %+v", again)
	}
	if name, err := ChannelUser(t.Context(), f.db.SQL(), "nch_1"); err != nil || name != d.Customer {
		t.Errorf("channel user %q, %v", name, err)
	}
	// One that somebody already sent by hand is not planned again.
	f.tx(func(tx *sql.Tx) error {
		return AddSend(t.Context(), tx, Send{ID: "crs_hand", ReportID: d.ID, Period: "2026-12", Actor: "admin"}, now)
	})
	f.due(time.Date(2027, 1, 1, 9, 0, 0, 0, time.UTC))
	var planned int
	if err := f.db.SQL().QueryRowContext(t.Context(), `SELECT COUNT(*) FROM customer_report_sends WHERE period='2026-12'`).Scan(&planned); err != nil || planned != 1 {
		t.Errorf("%d sendings of a period that was sent by hand, %v", planned, err)
	}
}

func TestCopyIsWhatWasStored(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	d, err := f.save(Definition{Customer: "Harbor Example Ltd", Spec: Spec{Scope: ScopeAll, Language: "en", TimeZone: "UTC"}})
	if err != nil {
		t.Fatal(err)
	}
	send := Send{ID: "crs_1", ReportID: d.ID, Period: "2026-08", Actor: "admin", Recipients: []string{"a@example.test"}, Finding: Finding{Retried: 2},
		Copy: Copy{Mail: Mail{"Subject", "Text\n", "<p>"}, ReplyTo: "desk@example.test", Files: []File{{PDF, "a.pdf", []byte{0, 1, 0xff}}, {CSV, "a.csv", []byte("x")}, {Page, "a.html", []byte("<html>")}}}}
	f.tx(func(tx *sql.Tx) error { return AddSend(t.Context(), tx, send, f.clk.Now()) })
	f.tx(func(tx *sql.Tx) error {
		ok, err := WriteCopy(t.Context(), tx, Send{ID: "crs_1", Copy: Copy{Mail: Mail{Subject: "other"}}}, f.clk.Now())
		if ok {
			t.Error("a stored copy was replaced")
		}
		return err
	})
	got, err := ReadCopy(t.Context(), f.db.SQL(), "crs_1")
	if err != nil || got.Mail != send.Mail || got.ReplyTo != send.ReplyTo || got.Finding != send.Finding || !slices.Equal(got.Recipients, send.Recipients) || len(got.Files) != 3 || !bytes.Equal(got.Files[0].Data, send.Files[0].Data) || !got.Copied {
		t.Errorf("read %+v, %v", got, err)
	}
	for _, state := range []string{Unknown, Sent} {
		f.tx(func(tx *sql.Tx) error { return Settle(t.Context(), tx, "crs_1", state, "", "", f.clk.Now()) })
		if got := f.sends(d.ID); got["2026-08"] != state {
			t.Errorf("state %v, want %s", got, state)
		}
	}
}

func TestCopiesStayAsLongAsChosen(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	d, err := f.save(Definition{Customer: "Harbor Example Ltd", Spec: Spec{Scope: ScopeAll, Language: "en", TimeZone: "UTC"}})
	if err != nil {
		t.Fatal(err)
	}
	add := func(id, period, state string, test bool) {
		f.tx(func(tx *sql.Tx) error {
			if err := AddSend(t.Context(), tx, Send{ID: id, ReportID: d.ID, Period: period, Test: test, Copy: Copy{Files: []File{{PDF, "a.pdf", []byte("x")}}}}, f.clk.Now()); err != nil {
				return err
			}
			return Settle(t.Context(), tx, id, state, "", "", f.clk.Now())
		})
	}
	left := func() (n int) {
		f.tx(func(tx *sql.Tx) error { return Prune(t.Context(), tx, f.clk.Now()) })
		if err := f.db.SQL().QueryRowContext(t.Context(), `SELECT COUNT(*) FROM customer_report_files`).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	keep := func(days *int) error {
		return f.db.Tx(t.Context(), func(tx *sql.Tx) error { return SetKeepDays(t.Context(), tx, days) })
	}
	if days, err := KeepDays(t.Context(), f.db.SQL()); err != nil || days == nil || *days != 1095 {
		t.Fatalf("default %v, %v", days, err)
	}
	add("sent", "2026-07", Sent, false)
	add("unknown", "2026-08", Unknown, false)
	add("test", "2026-08", Sent, true)
	if n := left(); n != 3 {
		t.Fatalf("%d files on the first day", n)
	}
	f.clk.Advance(1095 * 24 * time.Hour)
	if n := left(); n != 2 {
		t.Errorf("%d files on the last day, want the two reports", n)
	}
	if err := keep(nil); err != nil {
		t.Fatal(err)
	}
	f.clk.Advance(100_000 * time.Hour)
	if n := left(); n != 2 {
		t.Errorf("%d files without a limit", n)
	}
	if err := keep(new(30)); err != nil {
		t.Fatal(err)
	}
	if n := left(); n != 0 {
		t.Errorf("%d files after the period became shorter", n)
	}
	// Nothing plans these periods again.
	f.tx(func(tx *sql.Tx) error {
		return errors.Join(Plan(t.Context(), tx, d.ID, "2026-07", f.clk.Now()), Plan(t.Context(), tx, d.ID, "2026-08", f.clk.Now()))
	})
	if got := f.sends(d.ID); len(got) != 2 || got["2026-07"] != Sent || got["2026-08"] != Unknown {
		t.Errorf("receipts %v", got)
	}
	for _, bad := range []int{0, -1, 36501} {
		if err := keep(&bad); !errors.Is(err, ErrInvalid) {
			t.Errorf("%d days: %v", bad, err)
		}
	}
}

// A report that cannot be written is tried again, but not forever.
func TestWritingIsTriedAgain(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	d, err := f.save(Definition{Customer: "Harbor Example Ltd", Spec: Spec{Scope: ScopeAll, Language: "en", TimeZone: "UTC", Delivery: &Schedule{Frequency: monthly, Day: 1, ChannelID: "c", Recipients: []string{"a@example.test"}}}})
	if err != nil {
		t.Fatal(err)
	}
	now := day(10, 1, 9)
	tries := 0
	for {
		list := f.due(now)
		if len(list) != 1 {
			t.Fatalf("try %d: %+v", tries, list)
		}
		var again bool
		f.tx(func(tx *sql.Tx) (err error) { again, err = Postpone(t.Context(), tx, list[0], now); return err })
		if !again {
			break
		}
		if early, err := NextDue(t.Context(), f.db.SQL(), now); err != nil || len(early) != 0 {
			t.Fatalf("tried at once: %v, %v", early, err)
		}
		tries++
		now = now.Add(6 * time.Hour)
	}
	if tries != 5 || f.sends(d.ID)["2026-09"] != Due {
		t.Errorf("%d waits, %v", tries, f.sends(d.ID))
	}
	if _, err := GetSend(t.Context(), f.db.SQL(), "crs_x"); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("unknown sending: %v", err)
	}
}
