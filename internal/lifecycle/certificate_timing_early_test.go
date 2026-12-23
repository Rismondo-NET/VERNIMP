package lifecycle

import (
	"errors"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/acme"
	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/engine"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// Even with an agreeing order an hour after NotBefore, crossed automatic
// bounds collapse to the CA-dated third, not the raw three-day ceiling.
func TestAutomaticRenewalCrossedBounds(t *testing.T) {
	t.Parallel()
	for _, source := range []string{"fraction", "ari", "template"} {
		t.Run(source, func(t *testing.T) {
			f := newInitFixture(t)
			ctx, q, now := t.Context(), f.db.SQL(), f.clk.Now()
			f.s.Issuer = &acme.Issuer{DB: f.db, Clock: f.clk, Audit: f.s.Audit}
			if source == "template" {
				f.exec(`UPDATE ca_profiles SET source=? WHERE id='ca'`, store.CASourceADCS)
				f.must(store.PutADCSProfile(ctx, q, "ca", store.ADCSProfile{HostID: "host", RenewalDays: 1}, false))
			}
			c, err := store.GetCertificate(ctx, q, "cert")
			f.must(err)
			for _, lifetime := range []time.Duration{testDay, 2 * testDay, 3 * testDay, 4 * testDay} {
				id := lifetime.String()
				v := store.Version{ID: id, CertificateID: c.ID, OrderID: id, Fingerprint: id, Created: now,
					NotBefore: now.Add(-time.Hour), NotAfter: now.Add(lifetime - time.Hour)}
				f.must(store.CreateVersion(ctx, q, v))
				if source == "ari" {
					f.exec(`INSERT INTO renewal_info(version_id,next_read_ms,window_start_ms,window_end_ms,pick_ms) VALUES(?,?,?,?,?)`,
						id, store.Ms(now), store.Ms(now), store.Ms(v.NotAfter), store.Ms(now))
				}
				v, err = store.LatestVersion(ctx, q, c.ID)
				f.must(err)
				p, err := f.s.RenewalPlan(ctx, c, v)
				f.must(err)
				want := v.NotBefore.Add(lifetime / 3)
				if p.Source != source || p.skew || p.early || !p.floor.Equal(want) || !p.Starts.Equal(want) || !p.OrderAt().Equal(want) || p.ARI.Problem != "renewal_bounds_cross" {
					t.Fatalf("%v: want %v, got %+v", lifetime, want, p)
				}
			}
		})
	}
}

// Admit real renewal jobs without running workers. Simulate the completed
// orders so that the next scheduler pass sees the same clock history as ACME.
func TestEarlyExplicitRenewalDoesNotChainOrCountAsARI(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct{ lifetime, lead int }{{47, 42}, {365, 328}, {398, 358}} {
		lifetime := time.Duration(tc.lifetime) * testDay
		t.Run(lifetime.String(), func(t *testing.T) {
			checkEarlyOrders(t, lifetime, tc.lead)
		})
	}
}

func checkEarlyOrders(t *testing.T, lifetime time.Duration, lead int) {
	interval := lifetime - time.Duration(lead)*testDay
	f := newInitFixture(t)
	ctx, q, s := t.Context(), f.db.SQL(), f.s
	s.Deployer = nil
	s.Issuer = &acme.Issuer{DB: f.db, Clock: f.clk, Audit: s.Audit}
	s.Engine.Register(acme.Kind, s.IssuanceHandler())
	f.exec(`UPDATE consumers SET paused=1`)
	start := f.clk.Now()
	versions := []string{"initial", "renewed", "renewed-again"}
	for i, id := range versions {
		now := f.clk.Now()
		f.must(store.CreateVersion(ctx, q, store.Version{ID: id, CertificateID: "cert", OrderID: id, Fingerprint: id,
			Created: now, NotBefore: now, NotAfter: now.Add(lifetime)}))
		if i == 0 {
			f.must(s.As(Actor{ID: "admin", Role: authz.Admin}).SetRenewalTiming(ctx, "cert", 0, lead))
		}
		c, err := store.GetCertificate(ctx, q, "cert")
		f.must(err)
		v, err := store.LatestVersion(ctx, q, "cert")
		f.must(err)
		plan, err := s.RenewalPlanForReport(ctx, c, v, now)
		f.must(err)
		due := now.Add(interval)
		if plan.Source != "override" || !plan.OrderAt().Equal(due) || plan.early || plan.blocked {
			t.Fatalf("%s: unexpected plan %+v", id, plan)
		}
		// Supply fresh local observations so the scheduler never probes a CA.
		for _, at := range []time.Time{now, due.Add(-time.Second), due} {
			f.clk.Set(at)
			f.must(store.AddCATimeObservation(ctx, q, "ca", store.CATimeObservation{Sent: at, Received: at, Date: at}, 16))
			f.must(s.Schedule(ctx))
			jobs, err := s.issueJobs(ctx, "cert")
			f.must(err)
			if at.Before(due) {
				if len(jobs) != i {
					t.Fatalf("%s: %d jobs before %v, want %d", id, len(jobs), due, i)
				}
				continue
			}
			if len(jobs) != i+1 || jobs[0].Params[acme.ParamEarlyReplacement] != "" {
				t.Fatalf("%s: expected one more ordinary renewal, got %+v", id, jobs)
			}
			if i == 2 {
				// The explicit age does not relax two orders per half lifetime.
				if jobs[0].State != engine.JobNeedsAttention || jobs[0].CauseEvidence["reason"] != acme.ClockStopLimit {
					t.Fatalf("third renewal was not held: %+v", jobs[0])
				}
				break
			}
			if jobs[0].State != engine.JobQueued || !jobs[0].Created.Equal(due) {
				t.Fatalf("%s: expected renewal at %v: %+v", id, due, jobs[0])
			}
			next := versions[i+1]
			f.exec(`UPDATE jobs SET state=? WHERE id=?`, engine.JobSucceeded, jobs[0].ID)
			f.exec(`INSERT INTO acme_orders(id,certificate_id,job_id,ca_profile_id,state,key_secret_id,finalize_sent_ms,created_ms,updated_ms)
				VALUES(?,'cert',?,'ca','valid','key',?,?,?)`, next, jobs[0].ID, store.Ms(due), store.Ms(due), store.Ms(due))
		}
	}
	f.clk.Set(start.Add(interval + lifetime/2))
	c, err := store.GetCertificate(ctx, q, "cert")
	f.must(err)
	check, err := s.Issuer.CheckClock(ctx, c)
	f.must(err)
	if check.Stop != "" {
		t.Fatalf("order limit did not lift: %+v", check)
	}
	var alerts int
	f.must(q.QueryRowContext(ctx, `SELECT COUNT(*) FROM alerts WHERE object_id='cert' AND condition=?`, conditionRenewalTooSoon).Scan(&alerts))
	if alerts != 0 {
		t.Fatal("explicit renewal raised an early replacement alert")
	}
}

func TestExplicitRenewalAndAutomaticARIUseDifferentFloors(t *testing.T) {
	t.Parallel()
	r := certificateRename(t)
	ctx, q, now := t.Context(), r.db.SQL(), r.clk.Now()
	r.s.Issuer = &acme.Issuer{DB: r.db, Clock: r.clk, Audit: r.s.Audit}
	admin := r.as(authz.Admin)
	v := store.Version{ID: "ari", CertificateID: "cert", OrderID: "ari", Fingerprint: "ari", Created: now,
		NotBefore: now, NotAfter: now.Add(47 * testDay)}
	r.must(store.CreateVersion(ctx, q, v))
	// The pick is the same day as the override, but the window reaches
	// beyond a third. Automatic ARI must clamp it, not replace early.
	pick := now.Add(5 * testDay)
	_, err := q.ExecContext(ctx, `INSERT INTO renewal_info(version_id,next_read_ms,window_start_ms,window_end_ms,pick_ms)
		VALUES('ari',?,?,?,?)`, store.Ms(now), store.Ms(now), store.Ms(now.Add(20*testDay)), store.Ms(pick))
	r.must(err)
	r.must(admin.SetRenewalTiming(ctx, "cert", 12, 42))
	r.must(admin.SetPaused(ctx, "certificate", "cert", false))
	c := r.certificate()
	plan, err := r.s.RenewalPlanForReport(ctx, c, v, now)
	r.must(err)
	need, err := r.s.RenewalApproval(ctx, c, plan)
	r.must(err)
	if plan.Source != "override" || !plan.OrderAt().Equal(pick) || need == nil || !need.NeededBy.Equal(pick) {
		t.Fatalf("override report %+v, approval %+v", plan, need)
	}
	preview, err := r.s.PreviewStanding(ctx, "cert")
	r.must(err)
	if !preview.CoversNextRenewal {
		t.Fatal("standing preview did not cover the explicit renewal")
	}
	r.must(admin.SetRenewalTiming(ctx, "cert", 42, 0))
	plan, err = r.s.RenewalPlan(ctx, r.certificate(), v)
	r.must(err)
	if plan.Source != "ari" || plan.early || !plan.OrderAt().Equal(now.Add(47*testDay/3)) {
		t.Fatalf("automatic ARI lost its floor: %+v", plan)
	}
}

func TestExplicitRenewalClockBounds(t *testing.T) {
	t.Parallel()
	r := certificateRename(t)
	ctx, q, now := t.Context(), r.db.SQL(), r.clk.Now()
	r.s.Issuer = &acme.Issuer{DB: r.db, Clock: r.clk, Audit: r.s.Audit}
	admin := r.as(authz.Admin)
	// An hour of ordinary backdating leaves less than a day after the order.
	v := store.Version{ID: "short", CertificateID: "cert", OrderID: "short", Fingerprint: "short", Created: now,
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(6*testDay - time.Hour)}
	r.must(store.CreateVersion(ctx, q, v))
	if err := admin.SetRenewalTiming(ctx, "cert", 12, 5); !errors.Is(err, ErrInvalid) {
		t.Fatalf("order-based floor ignored: %v", err)
	}
	c := r.certificate()
	c.RenewBeforeDays = 5
	plan, err := r.s.datedPlanWithEvidence(ctx, c, v, 0, now, false, false)
	r.must(err)
	if !plan.OverrideDoesNotFit || plan.Source != "fraction" || !plan.floor.Equal(now.Add(2*testDay)) {
		t.Fatalf("fallback lost the automatic floor: %+v", plan)
	}
	// With unexplained disagreement the CA date is still the start, but
	// orders wait for a third on the local clock, until a set-back is seen.
	ordered := v.NotBefore.Add(testDay)
	for _, setback := range []bool{false, true} {
		plan, err = r.s.datedPlanWithEvidence(ctx, c, v, 0, ordered, true, setback)
		r.must(err)
		want := ordered.Add(2 * testDay)
		if setback {
			want = ordered
		}
		if !plan.Starts.Equal(ordered) || !plan.OrderAt().Equal(want) || !plan.skew {
			t.Fatalf("setback %t: %+v", setback, plan)
		}
	}
	// Even a trusted Date can put the CA a full day past NotBefore when
	// the order arrives. It must not cause another order on arrival.
	v.NotBefore, v.NotAfter = now, now.Add(6*testDay)
	v.ID, v.OrderID, v.Fingerprint = "shifted", "shifted", "shifted"
	r.must(store.CreateVersion(ctx, q, v))
	r.must(store.AddCATimeObservation(ctx, q, "ca", store.CATimeObservation{Sent: now, Received: now, Date: now.Add(testDay)}, 16))
	v, err = store.LatestVersion(ctx, q, "cert")
	r.must(err)
	plan, err = r.s.RenewalPlan(ctx, c, v)
	r.must(err)
	report, err := r.s.RenewalPlanForReport(ctx, c, v, now)
	r.must(err)
	if !plan.Clock.Behind || !plan.OrderAt().Equal(now.Add(6*testDay/12)) || !report.OrderAt().Equal(plan.OrderAt()) {
		t.Fatalf("shifted order: %+v, report %v", plan, report.OrderAt())
	}
}

func TestStoredEarlyTimingNoLongerFits(t *testing.T) {
	t.Parallel()
	r := certificateRename(t)
	ctx, q, now := t.Context(), r.db.SQL(), r.clk.Now()
	admin := r.as(authz.Admin)
	version := func(id string, lifetime time.Duration) {
		t.Helper()
		r.must(store.CreateVersion(ctx, q, store.Version{ID: id, CertificateID: "cert", OrderID: id, Fingerprint: id,
			Created: now, NotBefore: now, NotAfter: now.Add(lifetime)}))
	}
	version("capped", 500*testDay)
	stored := r.certificate()
	stored.RenewBeforeDays = 366
	capped, err := store.LatestVersion(ctx, q, stored.ID)
	r.must(err)
	fallback, err := r.s.datedPlan(ctx, stored, capped)
	r.must(err)
	if !fallback.OverrideDoesNotFit || fallback.Source != "fraction" || fallback.TimingRange.Max != 365 {
		t.Fatalf("legacy setting above the absolute maximum: %+v", fallback)
	}
	version("longer", 47*testDay)
	r.must(admin.SetRenewalTiming(ctx, "cert", 12, 42))
	version("shorter", 4*testDay)
	if err := admin.SetRenewalTiming(ctx, "cert", 42, 42); !errors.Is(err, ErrInvalid) || r.certificate().RenewBeforeDays != 42 {
		t.Fatalf("invalid unchanged setting: %v", err)
	}
	v, err := store.LatestVersion(ctx, q, "cert")
	r.must(err)
	plan, err := r.s.datedPlan(ctx, r.certificate(), v)
	r.must(err)
	if !plan.OverrideDoesNotFit || plan.Source != "fraction" || !plan.Starts.Equal(now.Add(4*testDay/3)) || plan.ARI.Problem != "renewal_bounds_cross" {
		t.Fatalf("invalid setting changed automatic fallback: %+v", plan)
	}
	r.must(admin.SetRenewalTiming(ctx, "cert", 42, 3))
	plan, err = r.s.datedPlan(ctx, r.certificate(), v)
	r.must(err)
	if plan.Source != "override" || !plan.OrderAt().Equal(now.Add(testDay)) || plan.ARI.Problem != "" {
		t.Fatalf("the explicit bounds meet, not cross: %+v", plan)
	}
}
