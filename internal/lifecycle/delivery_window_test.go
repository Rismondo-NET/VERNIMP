package lifecycle

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters"
	"github.com/Rismondo-NET/VERNIMP/internal/approval"
	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/deploy"
	"github.com/Rismondo-NET/VERNIMP/internal/engine"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

func init() { registerActionRoles(map[string]authz.Action{"SetDeliveryWindow": authz.Manage}) }

func TestDeliveryWindowUTC(t *testing.T) {
	w := DeliveryWindow{"Friday", "23:30", "01:00", ""}
	start := time.Date(2026, 12, 18, 23, 30, 0, 0, time.UTC)
	end := start.Add(90 * time.Minute)
	for _, tc := range []struct {
		at    time.Time
		state string
		opens time.Time
	}{
		{start.Add(-time.Nanosecond), "outside_window", start},
		{start, "open", start},
		{end.Add(-time.Nanosecond).In(time.FixedZone("local", 3600)), "open", start},
		{end, "outside_window", start.AddDate(0, 0, 7)},
		{start.AddDate(0, 0, -7).Add(2 * time.Hour), "outside_window", start},
	} {
		got := w.status(tc.at)
		if got.State != tc.state || !got.OpensAt.Equal(tc.opens) || !got.ClosesAt.Equal(tc.opens.Add(90*time.Minute)) {
			t.Fatalf("%v: %+v", tc.at, got)
		}
	}
	w.Days = "weekdays"
	if w.status(end.Add(-time.Minute)).State != "open" || !w.status(end).OpensAt.Equal(start.AddDate(0, 0, 3)) {
		t.Fatal("Friday opening must carry into Saturday")
	}
	w.Days = "weekends"
	if !w.status(start).OpensAt.Equal(start.AddDate(0, 0, 1)) {
		t.Fatal("Saturday should open next")
	}
}

// A local maintenance time stays where it is when the clocks change.
func TestDeliveryWindowFollowsItsTimeZone(t *testing.T) {
	utc := func(s string) time.Time {
		t.Helper()
		at, err := time.Parse("2006-01-02 15:04", s)
		if err != nil {
			t.Fatal(err)
		}
		return at
	}
	for _, tc := range []struct {
		name              string
		w                 DeliveryWindow
		at, opens, closes string
	}{
		{"winter", DeliveryWindow{"daily", "22:00", "04:00", "Europe/Vienna"}, "2027-01-10 12:00", "2027-01-10 21:00", "2027-01-11 03:00"},
		{"summer", DeliveryWindow{"daily", "22:00", "04:00", "Europe/Vienna"}, "2027-07-10 12:00", "2027-07-10 20:00", "2027-07-11 02:00"},
		{"over the start of summer time", DeliveryWindow{"daily", "22:00", "04:00", "Europe/Vienna"}, "2027-03-27 12:00", "2027-03-27 21:00", "2027-03-28 02:00"},
		{"skipped by the change", DeliveryWindow{"Sunday", "02:00", "03:00", "Europe/Vienna"}, "2027-03-27 12:00", "2027-03-28 01:00", "2027-03-28 02:00"},
		{"over the end of summer time", DeliveryWindow{"daily", "22:00", "04:00", "Europe/Vienna"}, "2027-10-30 12:00", "2027-10-30 20:00", "2027-10-31 03:00"},
		{"opens once in the repeated hour", DeliveryWindow{"Sunday", "02:15", "02:45", "Europe/Vienna"}, "2027-10-30 12:00", "2027-10-31 00:15", "2027-10-31 00:45"},
		{"day of the zone, not of UTC", DeliveryWindow{"Monday", "00:30", "02:00", "Europe/Vienna"}, "2027-01-09 12:00", "2027-01-10 23:30", "2027-01-11 01:00"},
		{"zone behind UTC", DeliveryWindow{"Friday", "20:00", "23:00", "America/New_York"}, "2027-01-08 12:00", "2027-01-09 01:00", "2027-01-09 04:00"},
	} {
		got := tc.w.status(utc(tc.at))
		if got.State != "outside_window" || !got.OpensAt.Equal(utc(tc.opens)) || !got.ClosesAt.Equal(utc(tc.closes)) {
			t.Errorf("%s: %+v opens %v closes %v", tc.name, got, got.OpensAt, got.ClosesAt)
			continue
		}
		if v := tc.w.status(utc(tc.opens)); v.State != "open" || !v.ClosesAt.Equal(utc(tc.closes)) {
			t.Errorf("%s: not open at its start: %+v", tc.name, v)
		}
		if v := tc.w.status(utc(tc.closes)); v.State != "outside_window" {
			t.Errorf("%s: still open at its end: %+v", tc.name, v)
		}
	}
	for _, zone := range []string{"Local", "Europe/Nowhere", "../etc", "CEST+2"} {
		if v := (DeliveryWindow{"daily", "22:00", "04:00", zone}).status(utc("2027-01-10 12:00")); v.State != "invalid" {
			t.Errorf("accepted zone %q", zone)
		}
	}
	f := newInitFixture(t)
	admin := f.s.As(Actor{ID: "admin", Role: authz.Admin})
	f.must(admin.SetDeliveryWindow(t.Context(), "cons", "off", DeliveryWindow{"daily", "10:00", "11:00", "UTC"}))
	f.must(admin.SetDeliveryWindow(t.Context(), "cons", "daily 10:00-11:00", DeliveryWindow{"daily", "10:00", "11:00", "Europe/Vienna"}))
	c, err := store.GetConsumer(t.Context(), f.db.SQL(), "cons")
	f.must(err)
	if v := ConsumerDeliveryWindow(c, f.clk.Now()); v.Revision != "daily 10:00-11:00 Europe/Vienna" || v.TimeZone != "Europe/Vienna" {
		t.Fatalf("stored window: %+v", v)
	}
}

func TestDeliveryWindowPolicy(t *testing.T) {
	f := newInitFixture(t)
	ctx := t.Context()
	admin := f.s.As(Actor{ID: "admin", Role: authz.Admin})
	w := DeliveryWindow{"daily", "10:00", "11:00", ""}
	for _, who := range []Actor{{ID: "admin", Role: authz.Scoped, Teams: []store.TeamGrant{{TeamID: "team", Access: authz.TeamManage}}}, {ID: "demoted", Role: authz.Admin}} {
		if err := f.s.As(who).SetDeliveryWindow(ctx, "cons", "off", w); !errors.Is(err, authz.ErrRole) {
			t.Fatalf("role: %v", err)
		}
	}
	for _, bad := range []DeliveryWindow{{}, {"daily", "8:00", "09:00", ""}, {"weekly", "01:00", "02:00", ""}, {"daily", "09:00", "09:00", ""}, {"off", "01:00", "02:00", ""}, {"daily", "00:00", "24:00", ""}} {
		if err := admin.SetDeliveryWindow(ctx, "cons", "off", bad); !errors.Is(err, ErrInvalid) {
			t.Fatalf("%v: %v", bad, err)
		}
	}
	f.exec(`UPDATE consumers SET config='{"other":17}' WHERE id='cons'`)
	f.must(admin.SetDeliveryWindow(ctx, "cons", "off", w))
	off := DeliveryWindow{Days: "off"}
	if err := admin.SetDeliveryWindow(ctx, "cons", "off", off); !errors.Is(err, ErrConflict) {
		t.Fatalf("stale edit: %v", err)
	}
	read := func() store.Consumer { c, err := store.GetConsumer(ctx, f.db.SQL(), "cons"); f.must(err); return c }
	shown := ConsumerDeliveryWindow(read(), f.clk.Now())
	if shown.State != "outside_window" || !shown.OpensAt.Equal(f.clk.Now().Add(time.Hour)) {
		t.Fatalf("shown: %+v", shown)
	}
	f.must(admin.SetDeliveryWindow(ctx, "cons", shown.Revision, w))
	f.must(admin.SetDeliveryWindow(ctx, "cons", shown.Revision, off))
	if c := read(); string(c.Config) != `{"other":17}` || ConsumerDeliveryWindow(c, f.clk.Now()) != nil {
		t.Fatalf("unexpected settings %s", c.Config)
	}
	var count int
	f.must(f.db.SQL().QueryRowContext(ctx, `SELECT count(*) FROM audit_log WHERE action='consumer.delivery_window_changed' AND object_id='cons'`).Scan(&count))
	if count != 2 {
		t.Fatalf("audited %d changes", count)
	}
}

// A window needs 15 minutes, across midnight too. The preview says the same.
func TestDeliveryWindowMinimum(t *testing.T) {
	f := newInitFixture(t)
	admin := f.s.As(Actor{ID: "admin", Role: authz.Admin})
	current := "off"
	for _, tc := range []struct {
		start, end string
		ok         bool
	}{{"10:00", "10:01", false}, {"10:00", "10:14", false}, {"10:00", "10:15", true}, {"23:50", "00:04", false}, {"23:50", "00:05", true}, {"10:00", "09:59", true}} {
		w := DeliveryWindow{"daily", tc.start, tc.end, "Europe/Vienna"}
		_, _, preview := w.AdmissionInterval(f.clk.Now())
		err := admin.SetDeliveryWindow(t.Context(), "cons", current, w)
		if tc.ok != (err == nil) || tc.ok != (preview == nil) {
			t.Fatalf("%s to %s: %v, preview %v", tc.start, tc.end, err, preview)
		}
		if err == nil {
			current = w.status(f.clk.Now()).Revision
		} else if !errors.Is(err, ErrInvalid) || !strings.Contains(err.Error(), "at least 15 minutes") {
			t.Fatalf("%s to %s: %v", tc.start, tc.end, err)
		}
	}
}

func TestDeliveryWindowGuardrails(t *testing.T) {
	f := newInitFixture(t)
	ctx := t.Context()
	admin := f.s.As(Actor{ID: "admin", Role: authz.Admin})
	w := DeliveryWindow{"daily", "10:00", "11:00", ""}
	if err := admin.SetDeliveryWindow(approval.WithMCPToken(ctx, "synthetic", string(authz.Admin)), "cons", "off", w); !errors.Is(err, authz.ErrRole) {
		t.Fatalf("MCP: %v", err)
	}
	f.s.Adapters = adapters.NewRegistry(initTestAdapter{}, consoleTestAdapter{})
	f.must(store.CreateConnectionProfile(ctx, f.db.SQL(), store.ConnectionProfile{ID: "self", Name: "self", Adapter: "console-test", Host: "console.test", Port: 443, Environment: store.EnvLab, Created: f.clk.Now()}))
	f.must(store.CreateConsumer(ctx, f.db.SQL(), store.Consumer{ID: "self", Name: "self", Adapter: "console-test", ConnectionProfileID: "self", Environment: store.EnvLab, Created: f.clk.Now()}))
	if err := admin.SetDeliveryWindow(ctx, "self", "off", w); !errors.Is(err, ErrConflict) {
		t.Fatalf("console-managed: %v", err)
	}
	f.must(f.s.Audit.RaiseAlert(ctx, f.db.SQL(), "system", "restore", "restored", "test"))
	if err := admin.SetDeliveryWindow(ctx, "cons", "off", w); !errors.Is(err, ErrConflict) {
		t.Fatalf("restore quarantine: %v", err)
	}
}

func TestDeliveryWindowSchedulerRestart(t *testing.T) {
	f := newInitFixture(t)
	ctx := t.Context()
	c, err := store.GetCertificate(ctx, f.db.SQL(), "cert")
	f.must(err)
	v, err := store.GetVersion(ctx, f.db.SQL(), "ver_new")
	f.must(err)
	admin := Actor{ID: "admin", Role: authz.Admin}
	w := DeliveryWindow{"daily", "10:00", "11:00", ""}
	f.must(f.s.As(admin).SetDeliveryWindow(ctx, "cons", "off", w))
	schedule := func(s *Service, want int) {
		t.Helper()
		pass, err := s.beginApprovalPass(ctx)
		f.must(err)
		f.must(s.deliverAll(ctx, pass, c, v))
		for _, table := range []string{"deployments", "jobs"} {
			var n int
			f.must(s.DB.SQL().QueryRowContext(ctx, "SELECT count(*) FROM "+table).Scan(&n))
			if n != want {
				t.Fatalf("%s at %v: got %d want %d", table, f.clk.Now(), n, want)
			}
		}
	}
	f.s.Engine.Register(deploy.Kind, idleInitialization{})
	schedule(f.s, 0)
	path := f.db.Path()
	f.must(f.db.Close())
	db, err := store.Open(ctx, path)
	f.must(err)
	defer db.Close()
	aud := audit.New(db, f.clk)
	s := &Service{DB: db, Clock: f.clk, Audit: aud, Adapters: f.s.Adapters, Engine: engine.New(db, f.clk, aud, nil), Approvals: &approval.Service{DB: db, Clock: f.clk, Audit: aud}}
	s.Engine.Register(deploy.Kind, idleInitialization{})
	schedule(s, 0)
	f.clk.Advance(time.Hour)
	schedule(s, 1)
	schedule(s, 1)
	f.clk.Advance(time.Hour)
	schedule(s, 1)
	j, err := s.Engine.JobByKey(ctx, "deploy:ver_new:cons")
	f.must(err)
	if j.State != engine.JobQueued {
		t.Fatalf("existing job changed: %s", j.State)
	}
	_, err = db.SQL().ExecContext(ctx, `UPDATE jobs SET state='running' WHERE id=?`, j.ID)
	f.must(err)
	f.must(s.As(admin).SetDeliveryWindow(ctx, "cons", "daily 10:00-11:00", DeliveryWindow{"Friday", "16:00", "17:00", ""}))
	schedule(s, 1)
	running, err := s.Engine.JobByKey(ctx, "deploy:ver_new:cons")
	f.must(err)
	if running.ID != j.ID || running.State != engine.JobRunning {
		t.Fatal("editing the schedule interrupted a running job")
	}
}

func TestDeliveryWindowConsumerIsolationAndApproval(t *testing.T) {
	f := newInitFixture(t)
	ctx := t.Context()
	s := f.s
	s.Engine.Register(deploy.Kind, idleInitialization{})
	c, err := store.GetCertificate(ctx, f.db.SQL(), "cert")
	f.must(err)
	v, err := store.GetVersion(ctx, f.db.SQL(), "ver_new")
	f.must(err)
	f.must(store.CreateConsumer(ctx, f.db.SQL(), store.Consumer{ID: "other", Name: "Other", Adapter: "inittest", ConnectionProfileID: "conn", Environment: store.EnvLab, Created: f.clk.Now()}))
	f.must(store.CreateBinding(ctx, f.db.SQL(), store.Binding{ID: "other-bind", ConsumerID: "other", ConnectionProfileID: "conn", CertificateID: "cert", Kind: "other", Created: f.clk.Now()}))
	f.must(s.As(Actor{ID: "admin", Role: authz.Admin}).SetDeliveryWindow(ctx, "cons", "off", DeliveryWindow{"daily", "10:00", "11:00", ""}))
	pass, err := s.beginApprovalPass(ctx)
	f.must(err)
	f.must(s.deliverAll(ctx, pass, c, v))
	deps, err := store.ListDeployments(ctx, f.db.SQL(), "")
	f.must(err)
	if len(deps) != 1 || deps[0].ConsumerID != "other" || deps[0].VersionID != v.ID {
		t.Fatalf("expected only the unrestricted consumer: %+v", deps)
	}
	f.clk.Advance(time.Hour)
	// Opening a window is not the confirmation required for delivery after reissue.
	_, _, _, err = s.deliverVersion(ctx, "system", "scheduled", v, "cons", "", approval.ActionDeliver, nil, true, nil)
	var required *approval.RequiredError
	if !errors.As(err, &required) {
		t.Fatalf("missing reissue approval: %v", err)
	}
	deps, err = store.ListDeployments(ctx, f.db.SQL(), "cons")
	f.must(err)
	if len(deps) != 0 {
		t.Fatal("unapproved deployment persisted")
	}
}

func TestDeliveryWindowCorruptAndManual(t *testing.T) {
	f := newInitFixture(t)
	ctx := t.Context()
	f.s.Engine.Register(deploy.Kind, idleInitialization{})
	v, err := store.GetVersion(ctx, f.db.SQL(), "ver_new")
	f.must(err)
	f.exec(`UPDATE consumers SET config='{"deliveryWindow":null}' WHERE id='cons'`)
	for _, reissue := range []bool{false, true} {
		_, _, _, err = f.s.deliverVersion(ctx, "system", "scheduled", v, "cons", "", approval.ActionDeliver, nil, reissue, nil)
		if !errors.Is(err, errOutsideWindow) {
			t.Fatalf("invalid schedule: %v", err)
		}
	}
	_, _, created, err := f.s.deliver(ctx, "admin", "manual", v, "cons", "", approval.ActionDeliver, nil)
	f.must(err)
	if !created {
		t.Fatal("manual delivery was blocked")
	}
}
