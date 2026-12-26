package scep

import (
	"errors"
	"fmt"
	"math"
	"net/http"
	"slices"
	"testing"
	"time"

	wire "github.com/smallstep/scep"

	"github.com/Rismondo-NET/VERNIMP/internal/approval"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// approveGrantFor approves an enrollment grant of so many days as the preview
// names it.
func (w *world) approveGrantFor(id string, days int) {
	w.t.Helper()
	sc, err := w.s.GrantScope(w.ctx, w.s.ca.DB.SQL(), id)
	w.ok(err)
	sc.EnrollmentDays = days
	_, err = w.s.ca.Approvals.Create(w.ctx, "admin", approval.CreateInput{Kind: approval.SingleUse, Action: approval.ActionSCEPGrant, Objects: sc.Named()})
	w.ok(err)
}

// A grant for a year issues for a year, warns two weeks before its end like any
// other, and then stops. Nothing extends it.
func TestAGrantForAYear(t *testing.T) {
	t.Parallel()
	const day = 24 * time.Hour
	alerts := func(w *world) int {
		w.t.Helper()
		w.ok(w.s.Sweep(w.ctx))
		return w.count("SELECT count(*) FROM alerts WHERE condition=? AND state='open'", grantCondition)
	}
	for name, start := range map[string]func(*testing.T) (w *world, p Profile, enroll func() (issued bool, refuse func())){
		"SCEP": func(t *testing.T) (*world, Profile, func() (bool, func())) {
			w := newWorldAt(t, 355, store.EnvProduction, nil)
			p, challenge := w.profile("Production", AuthStatic, nil)
			slot := 0
			return w, p, func() (bool, func()) {
				slot++
				current, err := w.s.Profile(w.ctx, p.ID)
				w.ok(err)
				d := w.device(current, slot, challenge, fmt.Sprintf("device%d.example.test", slot))
				a := d.enroll()
				return a.status == wire.SUCCESS, func() { d.wantRefusal(a, wire.BadRequest, causeGrant) }
			}
		},
		"EST": func(t *testing.T) (*world, Profile, func() (bool, func())) {
			w := estWorld(t, 355, store.EnvProduction)
			p := w.estProfile("Production", nil)
			return w, p, func() (bool, func()) {
				secret, _ := w.secret(p, 1, "device.example.test")
				d := w.estDevice(p, "device.example.test")
				a := d.enroll(secret)
				return a.cert != nil, func() { d.want(a, http.StatusForbidden, causeGrant) }
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w, p, enroll := start(t)
			w.approveGrantFor(p.ID, 365)
			p, err := w.s.Grant(w.ctx, "admin", p.ID, 365)
			if err != nil || p.GrantExpiresAt.Sub(w.clk.Now()) != 365*day {
				t.Fatalf("grant = %+v, %v", p, err)
			}
			end := *p.GrantExpiresAt
			if n := alerts(w); n != 0 {
				t.Fatalf("%d alerts a year before the end", n)
			}
			w.clk.Advance(350 * day)
			if n := alerts(w); n != 0 {
				t.Fatalf("%d alerts 15 days before the end", n)
			}
			w.clk.Advance(5 * day)
			if n := alerts(w); n != 1 {
				t.Fatalf("%d alerts 10 days before the end", n)
			}
			if issued, _ := enroll(); !issued {
				t.Fatal("nothing was issued 10 days before the end")
			}
			w.clk.Advance(10 * day)
			if n := alerts(w); n != 1 {
				t.Fatalf("%d alerts after the end", n)
			}
			issued, refuse := enroll()
			if issued {
				t.Fatal("the grant issued after its end")
			}
			refuse()
			if p, err = w.s.Profile(w.ctx, p.ID); err != nil || p.GrantState != approval.StateExpired || !p.GrantExpiresAt.Equal(end) {
				t.Fatalf("after the end: %+v, %v", p, err)
			}
		})
	}
}

// Whoever approves sees how long a grant lasts when that is more than the usual
// 90 days, and the approval covers no other time.
func TestAnApprovalCoversTheDaysItNames(t *testing.T) {
	t.Parallel()
	const none = -1
	for name, tt := range map[string]struct {
		approved, asked, granted int
	}{
		"the default":                  {0, 0, 90},
		"90 days written out":          {90, 90, 90},
		"fewer days than the default":  {0, 1, 1},
		"a year":                       {365, 365, 365},
		"the longest":                  {36500, 36500, 36500},
		"a year without naming it":     {0, 365, none},
		"a day more than the default":  {0, 91, none},
		"longer than was approved":     {365, 366, none},
		"another time than approved":   {365, 90, none},
		"the default after naming 365": {365, 0, none},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w := newWorld(t, store.EnvProduction, nil)
			p, _ := w.profile("Production", AuthStatic, nil)
			w.approveGrantFor(p.ID, tt.approved)
			granted, err := w.s.Grant(w.ctx, "admin", p.ID, tt.asked)
			if tt.granted == none {
				if !errors.Is(err, approval.ErrRequired) || w.count("SELECT count(*) FROM approvals WHERE kind='standing'") != 0 {
					t.Fatalf("grant = %+v, %v", granted, err)
				}
				return
			}
			if err != nil || granted.GrantExpiresAt.Sub(w.clk.Now()) != time.Duration(tt.granted)*24*time.Hour {
				t.Fatalf("grant = %+v, %v", granted, err)
			}
		})
	}
	w := newWorld(t, store.EnvProduction, nil)
	p, _ := w.profile("Production", AuthStatic, nil)
	w.approveGrant(p.ID)
	for _, days := range []int{math.MinInt, -1, 36501, math.MaxInt} {
		if _, err := w.s.Grant(w.ctx, "admin", p.ID, days); !errors.Is(err, approval.ErrInvalid) {
			t.Errorf("a grant of %d days: %v", days, err)
		}
	}
	if p, err := w.s.Grant(w.ctx, "admin", p.ID, 0); err != nil || p.Status != "active" {
		t.Fatalf("a refused length spent the approval: %+v, %v", p, err)
	}
	// Written by hand, an approval cannot name a length in another way than the preview.
	sc, err := w.s.GrantScope(w.ctx, w.s.ca.DB.SQL(), p.ID)
	w.ok(err)
	for _, id := range []string{"90", "0365", "+365", "365 ", "-1", "36501", "1e3", "99999999999999999999", ""} {
		objects := append(slices.Clone(sc.Named()), approval.Ref{Type: approval.EnrollmentDaysType, ID: id})
		if _, err := w.s.ca.Approvals.Create(w.ctx, "admin", approval.CreateInput{Kind: approval.SingleUse, Action: approval.ActionSCEPGrant, Objects: objects}); !errors.Is(err, approval.ErrInvalid) {
			t.Errorf("an approval for %q days: %v", id, err)
		}
	}
	two := append(slices.Clone(sc.Named()), approval.Ref{Type: approval.EnrollmentDaysType, ID: "365"}, approval.Ref{Type: approval.EnrollmentDaysType, ID: "366"})
	if _, err := w.s.ca.Approvals.Create(w.ctx, "admin", approval.CreateInput{Kind: approval.SingleUse, Action: approval.ActionSCEPGrant, Objects: two}); !errors.Is(err, approval.ErrInvalid) {
		t.Errorf("an approval for two lengths: %v", err)
	}
}
