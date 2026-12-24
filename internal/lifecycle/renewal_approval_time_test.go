package lifecycle

import (
	"log/slog"
	"path/filepath"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/approval"
	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/engine"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/dbfixture"
)

// A standing approval is judged at the time the scheduler will place the
// order (OrderAt), not at the CA-dated Starts. The grant here ends between
// the two, so the answer depends only on which of them is checked.
func TestRenewalApprovalIsJudgedAtOrderAt(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	path := filepath.Join(t.TempDir(), "approval-time.db")
	dbfixture.Seed(t, path)
	db, err := store.Open(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	clk := clock.NewFake(testNotBefore)
	aud := audit.New(db, clk)
	s := &Service{DB: db, Clock: clk, Audit: aud, Engine: engine.New(db, clk, aud, slog.New(slog.DiscardHandler)),
		Approvals: &approval.Service{DB: db, Clock: clk, Audit: aud}}
	q := db.SQL()
	if err := store.CreateCAProfile(ctx, q, store.CAProfile{ID: "ca", Name: "ca", Environment: store.EnvProduction, Created: clk.Now()}); err != nil {
		t.Fatal(err)
	}
	if err := store.CreateDNSProfile(ctx, q, store.DNSProfile{ID: "dns", Name: "dns", Environment: store.EnvProduction, Created: clk.Now()}); err != nil {
		t.Fatal(err)
	}
	c := store.Certificate{ID: "cert", Name: "cert", CAProfileID: "ca", DNSProfileIDs: []string{"dns"},
		Names: []string{"approval-time.example.test"}, Environment: store.EnvProduction, Created: clk.Now()}
	if err := store.CreateCertificate(ctx, q, c); err != nil {
		t.Fatal(err)
	}
	c, err = store.GetCertificate(ctx, q, "cert")
	if err != nil {
		t.Fatal(err)
	}

	starts := testNotBefore.Add(10 * testDay)
	end := starts.Add(2 * testDay) // between Starts and a later OrderAt, after an earlier one
	hash, _, err := approval.StandingReplacement(ctx, q, c, clk.Now())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Approvals.Create(ctx, "admin", approval.CreateInput{Kind: approval.Standing, CertificateID: c.ID,
		ScopeHash: hash, End: end, Actions: []string{approval.ActionRenew}}); err != nil {
		t.Fatal(err)
	}

	afterEnd := []struct {
		name string
		plan RenewalPlan
	}{
		{"positive shift", RenewalPlan{Starts: starts, Source: "fraction", shift: 4 * testDay}},
		{"hold", RenewalPlan{Starts: starts, Source: "fraction", holdUntil: starts.Add(4 * testDay)}},
	}
	for _, tc := range afterEnd {
		t.Run(tc.name, func(t *testing.T) {
			at := tc.plan.OrderAt()
			if !at.After(end) || !end.After(tc.plan.Starts) {
				t.Fatalf("setup: want Starts %v < end %v < OrderAt %v", tc.plan.Starts, end, at)
			}
			got, err := s.RenewalApproval(ctx, c, tc.plan)
			if err != nil {
				t.Fatal(err)
			}
			if got == nil || len(got.Missing) == 0 {
				t.Fatalf("grant ends %v before OrderAt %v, but no gap was reported: %+v", end, at, got)
			}
			if !got.NeededBy.Equal(at) {
				t.Fatalf("NeededBy = %v, want OrderAt %v (Starts %v)", got.NeededBy, at, tc.plan.Starts)
			}
		})
	}

	t.Run("negative shift", func(t *testing.T) {
		// The order is placed before the grant ends; Starts lies after it.
		plan := RenewalPlan{Starts: end.Add(2 * testDay), Source: "fraction", shift: -4 * testDay}
		at := plan.OrderAt()
		if !at.Before(end) || !end.Before(plan.Starts) || !clk.Now().Before(at) {
			t.Fatalf("setup: want now %v < OrderAt %v < end %v < Starts %v", clk.Now(), at, end, plan.Starts)
		}
		got, err := s.RenewalApproval(ctx, c, plan)
		if err != nil {
			t.Fatal(err)
		}
		if got != nil {
			t.Fatalf("OrderAt %v is covered by the grant ending %v, but a gap was reported: needed by %v, missing %+v", at, end, got.NeededBy, got.Missing)
		}
	})

	t.Run("CA estimate jitter keeps the same warning but never extends approval", func(t *testing.T) {
		clk.Set(end.Add(-time.Hour))
		check := func(shift time.Duration, wantOpen bool) int {
			t.Helper()
			p := RenewalPlan{Starts: starts, Source: "fraction", shift: shift}
			pass, err := s.beginApprovalPass(ctx)
			if err != nil {
				t.Fatal(err)
			}
			if err := s.renewalNotice(ctx, nil, pass, c, "v1", p, clk.Now(), 1); err != nil {
				t.Fatal(err)
			}
			open, err := store.HasOpenAlert(ctx, q, ConditionApprovalDue)
			if err != nil || open != wantOpen {
				t.Fatalf("at %v: open=%v, want %v, err=%v", p.OrderAt(), open, wantOpen, err)
			}
			if !open {
				return 0
			}
			var revision int
			if err := q.QueryRowContext(ctx, "SELECT clear_revision FROM alerts WHERE object_id=? AND condition=?", c.ID, ConditionApprovalDue).Scan(&revision); err != nil {
				t.Fatal(err)
			}
			return revision
		}
		check(2*testDay-time.Millisecond, false)
		initial := check(2*testDay, true)
		if got := check(2*testDay+time.Millisecond, true); got != initial {
			t.Fatalf("same warning changed revision from %d to %d", initial, got)
		}
		check(2*testDay-time.Millisecond, false)
	})

	t.Run("notice follows the hold", func(t *testing.T) {
		p := afterEnd[1].plan
		at := p.OrderAt()
		for _, step := range []struct {
			now  time.Time
			want string
		}{
			{p.Starts, ""},
			{at.Add(-testDay), ConditionApprovalDue},
			{at, ConditionApproval},
		} {
			clk.Set(step.now)
			pass, err := s.beginApprovalPass(ctx)
			if err != nil {
				t.Fatal(err)
			}
			if err := s.renewalNotice(ctx, nil, pass, c, "v1", p, clk.Now(), 1); err != nil {
				t.Fatal(err)
			}
			for _, condition := range []string{ConditionApprovalDue, ConditionApproval} {
				open, err := store.HasOpenAlert(ctx, q, condition)
				if err != nil || open != (step.want == condition) {
					t.Fatalf("at %v: %s open=%t, want only %q, err=%v", step.now, condition, open, step.want, err)
				}
			}
		}
	})
}
