package monitor

import (
	"context"
	"database/sql"
	"errors"
	"net/netip"
	"strings"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/engine"
	"github.com/Rismondo-NET/VERNIMP/internal/netguard"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

type answers struct{ addr string }

func (a *answers) LookupNetIP(context.Context, string, string) ([]netip.Addr, error) {
	return []netip.Addr{netip.MustParseAddr(a.addr)}, nil
}

// silent answers no question about a name, and counts them.
type silent struct{ asked int }

func (d *silent) LookupNetIP(context.Context, string, string) ([]netip.Addr, error) {
	d.asked++
	return nil, errors.New("no answer")
}

func openConditions(t *testing.T, s *Service, id string) []string {
	t.Helper()
	alerts, err := store.ListAlerts(t.Context(), s.DB.SQL())
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, a := range alerts {
		if a.ObjectID == id && a.State == "open" {
			out = append(out, a.Condition)
		}
	}
	return out
}

func wantOpen(t *testing.T, s *Service, id string, want ...string) {
	t.Helper()
	got := openConditions(t, s, id)
	if len(got) != len(want) || len(want) == 1 && got[0] != want[0] {
		t.Fatalf("open alerts = %v, want %v", got, want)
	}
}

// An address that VERNIMP refuses is not a system that does not answer.
func TestRefusedAddressIsNotAnUnreachableSystem(t *testing.T) {
	t.Parallel()
	s, _ := testService(t)
	dns := &answers{addr: "10.30.0.9"}
	s.Discovery.Guard.Resolver = dns
	e, err := s.Save(t.Context(), "test", "", EndpointInput{Name: "Intranet", Address: "app.example.test:1"}, "")
	if err != nil {
		t.Fatal(err)
	}
	e = probeNow(t, s, e.ID)
	if e.Latest.Cause != cause.MonitorAddressRefused {
		t.Fatalf("cause = %s", e.Latest.Cause)
	}
	wantOpen(t, s, e.ID, cause.MonitorAddressRefused)

	// The name now leads to an allowed address where nothing listens.
	dns.addr = "127.0.0.1"
	e = probeNow(t, s, e.ID)
	if e.Latest.Cause != cause.DiscoveryScanUnreachable {
		t.Fatalf("cause = %s", e.Latest.Cause)
	}
	wantOpen(t, s, e.ID, cause.DeviceUnreachable)

	dns.addr = "10.30.0.9"
	probeNow(t, s, e.ID)
	wantOpen(t, s, e.ID, cause.MonitorAddressRefused)
}

func TestSaveRefusesAnAddressThatNoCheckCanReach(t *testing.T) {
	t.Parallel()
	s, _ := testService(t)
	for _, tc := range []struct{ address, reason string }{
		{"10.30.0.9:443", "networks"},
		{"169.254.169.254:443", "blocked"},
		{"[fe80::1]:443", "blocked"},
	} {
		_, err := s.Save(t.Context(), "test", "", EndpointInput{Address: tc.address}, "")
		why := cause.Of(err)
		if !errors.Is(err, ErrInvalid) || why.Code != cause.MonitorAddressRefused || why.Evidence["reason"] != tc.reason {
			t.Errorf("%s: %v, evidence %v", tc.address, err, why.Evidence)
		}
	}
	if list, err := s.List(t.Context()); err != nil || len(list) != 0 {
		t.Fatalf("a refused endpoint was saved: %v %v", list, err)
	}
	// A public address needs no entry in the networks.
	e, err := s.Save(t.Context(), "test", "", EndpointInput{Address: "203.0.113.10:443", Paused: true}, "")
	if err != nil {
		t.Fatal(err)
	}
	// Moving it is checked like adding it.
	if _, err := s.Save(t.Context(), "test", e.ID, EndpointInput{Address: "10.30.0.9:443", Paused: true}, ""); cause.Of(err).Code != cause.MonitorAddressRefused {
		t.Fatalf("the endpoint moved to a refused address: %v", err)
	}
}

// The scan allowlist is the off switch for every check. Saved empty or waiting
// for a review it stops public addresses too. One that nobody saved does not.
func TestAStoppedListStopsPublicEndpointsToo(t *testing.T) {
	t.Parallel()
	s, _ := testService(t)
	ctx := t.Context()
	dns := &silent{}
	s.Discovery.Guard.Resolver = dns
	limits, err := netguard.ParseAddressList([]string{"10.30.0.0/24"})
	if err != nil {
		t.Fatal(err)
	}
	s.Discovery.Allowlist = limits
	in := EndpointInput{Name: "Shop", Address: "shop.example.test:443"}
	e, err := s.Save(ctx, "test", "", in, "")
	if err != nil {
		t.Fatal(err)
	}
	probeNow(t, s, e.ID)
	if dns.asked == 0 {
		t.Fatal("a public name was not checked although nobody saved a list")
	}
	wantOpen(t, s, e.ID, cause.DeviceUnreachable)

	save := func(networks []string) {
		t.Helper()
		if err := s.DB.Tx(ctx, func(tx *sql.Tx) error {
			policy, err := s.Discovery.NetworkPolicy(ctx, tx)
			if err == nil {
				_, err = s.Discovery.SetNetworkPolicy(ctx, tx, "test", policy.Revision, networks, networks == nil)
			}
			return err
		}); err != nil {
			t.Fatal(err)
		}
	}
	for _, c := range []struct {
		reason, says string
		stop         func()
	}{
		{"off", "saved empty", func() { save([]string{}) }},
		{"review", "wait for a review", func() {
			save([]string{"10.30.0.8"})
			if _, err := s.DB.SQL().ExecContext(ctx, `UPDATE discovery_network_policy SET defaults_hash=?`, strings.Repeat("0", 64)); err != nil {
				t.Fatal(err)
			}
		}},
	} {
		c.stop()
		dns.asked = 0
		before, err := s.Detail(ctx, e.ID)
		if err != nil {
			t.Fatal(err)
		}
		if e = probeNow(t, s, e.ID); e.Latest.Cause != cause.DiscoveryScanRefused || dns.asked != 0 {
			t.Errorf("%s: cause %s after %d questions", c.reason, e.Latest.Cause, dns.asked)
		} else if list, err := s.List(ctx); err != nil || e.Latest.Status != "not_checked" || list[0].LastStatus != "not_checked" || list[0].LastCause != cause.DiscoveryScanRefused || e.failures != before.failures {
			// Nothing was asked, so nothing failed.
			t.Errorf("%s: %s and %+v, %d failures after %d, %v", c.reason, e.Latest.Status, list, e.failures, before.failures, err)
		} else if found, err := s.Findings(ctx, e.ID); err != nil || len(found) != 1 || found[0].Code != cause.DiscoveryScanRefused || !strings.Contains(found[0].Message, c.says) {
			t.Errorf("%s: the endpoint says %+v, %v", c.reason, found, err)
		}
		// A new endpoint is refused with the same reason, by address and by name.
		for _, address := range []string{"203.0.113.10:443", "new.example.test:443"} {
			_, err := s.Save(ctx, "test", "", EndpointInput{Address: address, Paused: true}, "")
			if why := cause.Of(err); err == nil || why.Code != cause.MonitorAddressRefused || why.Evidence["reason"] != c.reason || !strings.Contains(err.Error(), c.says) {
				t.Errorf("%s %s: %v", c.reason, address, err)
			}
		}
		// One that exists can still be changed, for example paused.
		for _, paused := range []bool{true, false} {
			in.Paused = paused
			if _, err := s.Save(ctx, "test", e.ID, in, ""); err != nil {
				t.Fatal(err)
			}
		}
		save(nil)
		probeNow(t, s, e.ID)
		wantOpen(t, s, e.ID, cause.DeviceUnreachable)
	}
}

func TestPauseAndRemovalCloseTheAlerts(t *testing.T) {
	t.Parallel()
	s, _ := testService(t)
	ctx := t.Context()
	in := EndpointInput{Name: "Intranet", Address: "127.0.0.1:1"}
	e, err := s.Save(ctx, "test", "", in, "")
	if err != nil {
		t.Fatal(err)
	}
	probeNow(t, s, e.ID)
	wantOpen(t, s, e.ID, cause.DeviceUnreachable)

	in.Paused = true
	if _, err := s.Save(ctx, "test", e.ID, in, ""); err != nil {
		t.Fatal(err)
	}
	wantOpen(t, s, e.ID)

	in.Paused = false
	if _, err := s.Save(ctx, "test", e.ID, in, ""); err != nil {
		t.Fatal(err)
	}
	probeNow(t, s, e.ID)
	wantOpen(t, s, e.ID, cause.DeviceUnreachable)

	// A check that is calling the endpoint finishes first.
	job, err := s.Queue(ctx, "test", e.ID)
	if err != nil {
		t.Fatal(err)
	}
	state := func(to string) {
		t.Helper()
		if _, err := s.DB.SQL().ExecContext(ctx, `UPDATE jobs SET state=? WHERE id=?`, to, job.ID); err != nil {
			t.Fatal(err)
		}
	}
	state(engine.JobRunning)
	if err := s.Remove(ctx, "test", e.ID); !errors.Is(err, ErrProbing) {
		t.Fatalf("removed during a check: %v", err)
	}
	wantOpen(t, s, e.ID, cause.DeviceUnreachable)

	state(engine.JobQueued)
	if err := s.Remove(ctx, "test", e.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Detail(ctx, e.ID); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("the endpoint is still there: %v", err)
	}
	if got, err := s.Engine.Job(ctx, job.ID); err != nil || got.State != engine.JobCancelled {
		t.Fatalf("the waiting check is %s: %v", got.State, err)
	}
	alerts, err := store.ListAlerts(ctx, s.DB.SQL())
	if err != nil || len(alerts) != 1 {
		t.Fatalf("alerts = %v, %v", alerts, err)
	}
	if a := alerts[0]; a.State != "closed" || a.RenewalEvidence["objectName"] != "Intranet" {
		t.Fatalf("the closed alert lost the name: %+v", a)
	}
	var left int
	if err := s.DB.SQL().QueryRowContext(ctx, `SELECT COUNT(*) FROM monitor_observations`).Scan(&left); err != nil || left != 0 {
		t.Fatalf("%d observations are left: %v", left, err)
	}
	if err := s.Remove(ctx, "test", e.ID); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("a second removal: %v", err)
	}
}
