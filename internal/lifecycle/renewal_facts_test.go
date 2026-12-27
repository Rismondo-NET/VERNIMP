package lifecycle

import (
	"context"
	"database/sql"
	"reflect"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/acme"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

func TestCustomerRenewalReadsTheReportSnapshot(t *testing.T) {
	f, certs, heads, _ := renewalKinds(t)
	ctx, now := t.Context(), f.clk.Now()
	src := f.s.CustomerReportSource(now)
	f.must(f.db.Read(ctx, func(tx *sql.Tx) error {
		before, err := f.s.renewalPlansForReport(ctx, tx, certs, heads, now)
		if err != nil {
			return err
		}
		f.exec("UPDATE policy SET renewal_share=60")
		f.exec("UPDATE adcs_profiles SET renewal_days=20")
		f.exec("UPDATE renewal_info SET pick_ms=pick_ms+3600000 WHERE version_id='v-window'")
		for _, c := range certs {
			if c.ID != "plain" && c.ID != "template" && c.ID != "window" {
				continue
			}
			v, want := heads[c.ID].Version, before[c.ID].OrderAt()
			got, _, err := src.Renewal(ctx, tx, c, v, now)
			f.must(err)
			fresh, err := f.s.RenewalPlanForReport(ctx, c, v, now)
			f.must(err)
			if !got.Equal(want) || fresh.OrderAt().Equal(want) {
				t.Errorf("%s renewed on %v, snapshot %v, new reading %v", c.ID, got, want, fresh.OrderAt())
			}
		}
		return nil
	}))
}

// datedPlan is the plan on the CA's dates, before the clock is considered, with
// the clock evidence the scheduler stores.
func (s *Service) datedPlan(ctx context.Context, c store.Certificate, v store.Version) (RenewalPlan, error) {
	ordered, err := orderedAt(ctx, s.DB.SQL(), v)
	if err != nil {
		return RenewalPlan{}, err
	}
	e, err := s.observeRenewalClock(ctx, v, ordered, s.Clock.Now())
	if err != nil {
		return RenewalPlan{}, err
	}
	policy, err := s.Policy(ctx)
	if err != nil {
		return RenewalPlan{}, err
	}
	return s.datedPlanWithEvidence(ctx, c, v, policy.RenewalShare, e.ordered, e.disagree, e.setback)
}

func (s *Service) datedPlanWithEvidence(ctx context.Context, c store.Certificate, v store.Version, share int, ordered time.Time, disagree, setback bool) (RenewalPlan, error) {
	if s.Issuer == nil {
		s.Issuer = &acme.Issuer{DB: s.DB, Clock: s.Clock}
	}
	facts, err := s.readRenewalFacts(ctx, renewalFacts{}, []store.Certificate{c}, map[string]store.VersionHead{c.ID: {Version: v}})
	return facts.dated(c, v, share, clockEvidence{ordered, disagree, setback}), err
}

// A certificate gets the same plan and the same approval need in a list as
// alone, whatever else is in the list.
func TestRenewalsInAListAreThoseOfEach(t *testing.T) {
	t.Parallel()
	f, certs, heads, want := renewalKinds(t)
	ctx, now := t.Context(), f.clk.Now()
	for _, share := range []int{0, 60} {
		f.exec(`UPDATE policy SET renewal_share=NULLIF(?,0)`, share)
		plans, err := f.s.RenewalPlansForReport(ctx, certs, heads, now)
		f.must(err)
		needs, err := f.s.RenewalApprovals(ctx, certs, plans)
		f.must(err)
		for _, c := range certs {
			plan, planned := plans[c.ID]
			head, issued := heads[c.ID]
			if planned != issued {
				t.Fatalf("%s: planned %t, issued %t", c.ID, planned, issued)
			}
			if !issued {
				continue
			}
			alone, err := f.s.RenewalPlanForReport(ctx, c, head.Version, now)
			f.must(err)
			if !reflect.DeepEqual(plan, alone) {
				t.Errorf("%s at %d%%: in the list %+v, alone %+v", c.ID, share, plan, alone)
			}
			need, err := f.s.RenewalApproval(ctx, c, alone)
			f.must(err)
			if !reflect.DeepEqual(needs[c.ID], need) {
				t.Errorf("%s at %d%%: in the list %+v, alone %+v", c.ID, share, needs[c.ID], need)
			}
			got := [3]string{plan.Source, plan.ARI.Problem}
			if need != nil {
				got[2] = need.ActionGap()
			}
			if share == 0 && got != want[c.ID] {
				t.Errorf("%s: %q, want %q", c.ID, got, want[c.ID])
			}
			// The scheduler stores what it sees of the clock, and plans the same.
			scheduled, err := f.s.RenewalPlan(ctx, c, head.Version)
			f.must(err)
			if !reflect.DeepEqual(scheduled, alone) {
				t.Errorf("%s at %d%%: the scheduler plans %+v, the page shows %+v", c.ID, share, scheduled, alone)
			}
		}
	}
}
