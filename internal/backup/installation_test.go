package backup

import (
	"context"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

func TestInstallationCopyAge(t *testing.T) {
	t.Parallel()
	f := newFixture(t, "")
	ctx := context.Background()
	const day = 24 * time.Hour
	state := func() Installation {
		t.Helper()
		v, err := ReadInstallation(ctx, f.db.SQL())
		must(t, err)
		return v
	}
	events := func(action string) (n int) {
		t.Helper()
		must(t, f.db.SQL().QueryRowContext(ctx, `SELECT count(*) FROM audit_log WHERE action=? AND object_id=?`, action, backupID).Scan(&n))
		return n
	}
	check := func(open bool) {
		t.Helper()
		// A second pass in the same state writes nothing.
		var before, after int
		count := `SELECT max(seq) FROM audit_log`
		must(t, CheckInstallation(ctx, f.db, f.aud, f.clk))
		must(t, f.db.SQL().QueryRowContext(ctx, count).Scan(&before))
		must(t, CheckInstallation(ctx, f.db, f.aud, f.clk))
		must(t, f.db.SQL().QueryRowContext(ctx, count).Scan(&after))
		alerts, err := store.ListAlertsByState(ctx, f.db.SQL(), "open")
		must(t, err)
		if before != after || (len(alerts) == 1) != open || len(alerts) > 1 {
			t.Fatalf("open=%d want %v, wrote %d", len(alerts), open, after-before)
		}
	}
	limit := func(days int) { t.Helper(); must(t, SetInstallationLimit(ctx, f.db, f.aud, "admin", days)) }

	// Without tenants this alert does not exist, whatever the age.
	limit(1)
	f.clk.Advance(30 * day)
	check(false)

	must(t, f.aud.Append(ctx, audit.Event{Actor: "system", Action: "platform.activated", ObjectType: "system", ObjectID: "platform"}))
	limit(7)
	f.clk.Advance(7 * day)
	check(false)
	f.clk.Advance(time.Minute)
	check(true)
	limit(0) // off
	check(false)
	limit(7)
	check(true)

	copied := f.clk.Now()
	must(t, RecordCopy(ctx, f.db, f.aud, f.clk, copied))
	check(false)
	// The same start again, and an older copy, change nothing.
	must(t, RecordCopy(ctx, f.db, f.aud, f.clk, copied))
	must(t, RecordCopy(ctx, f.db, f.aud, f.clk, copied.Add(-day)))
	if got := state(); events(copyRecorded) != 1 || !got.LastCopy.Equal(store.T(store.Ms(copied))) {
		t.Fatalf("%+v", got)
	}
	// A wrong clock during the export cannot hide the alert for years.
	// Reading the same record at the next start is not another copy.
	f.clk.Advance(day)
	first := f.clk.Now()
	must(t, RecordCopy(ctx, f.db, f.aud, f.clk, copied.Add(1000*day)))
	f.clk.Advance(8 * day)
	must(t, RecordCopy(ctx, f.db, f.aud, f.clk, copied.Add(1000*day)))
	if got := state(); events(copyRecorded) != 2 || !got.LastCopy.Equal(store.T(store.Ms(first))) {
		t.Fatalf("%+v", got)
	}
	check(true)
}

// The limit that applied before the conversion stays, and only once: a later
// change in the first tenant has no effect.
func TestInstallationLimitAdopted(t *testing.T) {
	t.Parallel()
	f, tenant := newFixture(t, ""), newFixture(t, "")
	ctx := context.Background()
	adopt := func() int {
		t.Helper()
		must(t, AdoptInstallationLimit(ctx, f.db, f.aud, tenant.db.SQL()))
		v, err := ReadInstallation(ctx, f.db.SQL())
		must(t, err)
		return v.MaxAgeDays
	}
	set := func(days int) { t.Helper(); must(t, store.SetBackupMaxAge(ctx, tenant.db.SQL(), days)) }
	unset := adopt()
	set(unset + 5)
	if got := adopt(); got != unset {
		t.Fatalf("adopted %d before the conversion", got)
	}
	must(t, f.aud.Append(ctx, audit.Event{Actor: "system", Action: "platform.activated", ObjectType: "system", ObjectID: "platform"}))
	if got := adopt(); got != unset+5 {
		t.Fatalf("adopted %d", got)
	}
	set(unset + 9)
	if got := adopt(); got != unset+5 {
		t.Fatalf("adopted again: %d", got)
	}
	// Zero is a decision too.
	must(t, SetInstallationLimit(ctx, f.db, f.aud, "admin", 0))
	if got := adopt(); got != 0 {
		t.Fatalf("overwrote the administrator's choice: %d", got)
	}
}
