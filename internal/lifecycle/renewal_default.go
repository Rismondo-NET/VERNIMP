package lifecycle

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"math"
	"slices"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/acmeserver"
	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// The default renewal time is a share of the lifetime, so that one value fits
// certificates valid for a year and for ten days. Its bounds are those of
// automatic timing: the last sixth is for retries, and an earlier renewal than
// a third into the lifetime is a choice for one certificate, not for all.
const (
	MinRenewalShare = 17
	MaxRenewalShare = 66

	// Orders that a change makes due at once leave this far apart, but all of
	// them within renewalSpreadWithin.
	renewalSpread       = 2 * time.Minute
	renewalSpreadWithin = 7 * 24 * time.Hour

	maxRenewalChanges = 200
)

// RenewalDefaultChange is what another default renewal time does.
type RenewalDefaultChange struct {
	SharePercent        int `json:"sharePercent"`
	CurrentSharePercent int `json:"currentSharePercent"`
	// Certificates have no days of their own. OwnDays and Client count those
	// the default does not reach.
	Certificates int `json:"certificates"`
	OwnDays      int `json:"ownDays"`
	Client       int `json:"managedElsewhere"`
	Earlier      int `json:"earlier"`
	Later        int `json:"later"`
	// Issuer counts the certificates whose CA or template asks for an earlier
	// date than the default. They keep that date.
	Issuer int `json:"issuerEarlier"`
	// DueNow certificates become due at once. The last is ordered by DueUntil.
	DueNow   int        `json:"dueNow"`
	DueUntil *time.Time `json:"dueUntil,omitempty"`
	// Due lists the first of them in the order they are renewed.
	Due []RenewalDefaultDue `json:"due"`
	// Examples are the days left at renewal for common lifetimes.
	Examples []RenewalExample `json:"examples"`

	holds map[string]time.Time
}

type RenewalDefaultDue struct {
	CertificateID string    `json:"certificateId"`
	Name          string    `json:"name"`
	Environment   string    `json:"environment"`
	Before        time.Time `json:"before"`
	RenewsAt      time.Time `json:"renewsAt"`
	NotAfter      time.Time `json:"notAfter"`
	versionID     string
}

type RenewalExample struct {
	LifetimeDays int     `json:"lifetimeDays"`
	DaysLeft     float64 `json:"daysLeft"`
}

// shareOf is percent of a lifetime. Multiplying first would overflow above
// four years.
func shareOf(lifetime time.Duration, percent int) time.Duration {
	p := time.Duration(percent)
	return lifetime/100*p + lifetime%100*p/100
}

func renewalExamples(share int, now time.Time) []RenewalExample {
	var out []RenewalExample
	for _, days := range []int{398, 200, 100, 47, 10} {
		end := now.AddDate(0, 0, days)
		p, bounded, _ := fractionPlan(now, end, now, false, false)
		if share > 0 {
			p.Starts = bounded(end.Add(-shareOf(end.Sub(now), share)))
		}
		out = append(out, RenewalExample{days, math.Round(end.Sub(p.Starts).Hours()/24*10) / 10})
	}
	return out
}

func checkRenewalShare(share int) error {
	if share != 0 && (share < MinRenewalShare || share > MaxRenewalShare) {
		return invalid("choose %d to %d percent of the lifetime, or automatic timing", MinRenewalShare, MaxRenewalShare)
	}
	return nil
}

// PreviewRenewalDefault says what SetRenewalDefault would change. Zero is
// automatic timing.
func (a Acting) PreviewRenewalDefault(ctx context.Context, share int) (RenewalDefaultChange, error) {
	if err := a.allow(authz.Manage); err != nil {
		return RenewalDefaultChange{}, err
	}
	return a.s.renewalDefaultChange(ctx, share)
}

func (s *Service) renewalDefaultChange(ctx context.Context, share int) (RenewalDefaultChange, error) {
	out := RenewalDefaultChange{SharePercent: share, Due: []RenewalDefaultDue{}, holds: map[string]time.Time{}}
	if err := checkRenewalShare(share); err != nil {
		return out, err
	}
	q := s.DB.SQL()
	policy, err := s.Policy(ctx)
	if err != nil {
		return out, err
	}
	out.CurrentSharePercent = policy.RenewalShare
	certs, err := store.ListCertificates(ctx, q)
	if err != nil {
		return out, err
	}
	now := s.Clock.Now()
	out.Examples = renewalExamples(share, now.UTC())
	certs = slices.DeleteFunc(certs, func(c store.Certificate) bool { return c.Archived })
	ids := make([]string, len(certs))
	for i, c := range certs {
		ids[i] = c.ID
	}
	sources, err := acmeserver.CertificateSources(ctx, q, ids)
	if err != nil {
		return out, err
	}
	// A client that holds the key renews by itself.
	all := len(certs)
	certs = slices.DeleteFunc(certs, func(c store.Certificate) bool { return sources[c.ID].Source != "" })
	out.Client = all - len(certs)
	ids = ids[:0]
	for _, c := range certs {
		ids = append(ids, c.ID)
	}
	heads, err := store.CertificateVersionHeads(ctx, q, ids)
	if err != nil {
		return out, err
	}
	facts, err := s.readRenewalFacts(ctx, renewalFacts{}, certs, heads)
	if err != nil {
		return out, err
	}
	for _, c := range certs {
		if facts.cas[c.CAProfileID].Source == store.CASourceManual {
			out.Client++
			continue
		}
		head, issued := heads[c.ID]
		if !issued {
			if c.RenewBeforeDays > 0 {
				out.OwnDays++
			} else {
				out.Certificates++ // applies from its first issuance
			}
			continue
		}
		v := head.Version
		evidence := facts.evidence(v, now)
		before := facts.plan(c, v, policy.RenewalShare, evidence, now)
		if before.Source == "override" {
			out.OwnDays++
			continue
		}
		out.Certificates++
		v.RenewalHold = time.Time{}
		after := facts.plan(c, v, share, evidence, now)
		if share > 0 && (after.Source == "ari" || after.Source == "template") {
			out.Issuer++
		}
		was, is := before.OrderAt(), after.OrderAt()
		switch {
		case was.IsZero() || is.IsZero() || is.Equal(was): // on hold, or unchanged
		case is.After(was):
			out.Later++
		default:
			out.Earlier++
			if after.Source == "default" && !c.Paused && !is.After(now) && was.After(now) {
				out.Due = append(out.Due, RenewalDefaultDue{CertificateID: c.ID, Name: c.Name, Environment: c.Environment,
					Before: was, NotAfter: v.NotAfter, versionID: v.ID})
			}
		}
	}
	out.DueNow = len(out.Due)
	if out.DueNow == 0 {
		return out, nil
	}
	// The certificate that ends first is ordered first.
	slices.SortStableFunc(out.Due, func(a, b RenewalDefaultDue) int { return a.NotAfter.Compare(b.NotAfter) })
	apart := min(renewalSpread, renewalSpreadWithin/time.Duration(out.DueNow))
	var last time.Time
	for i := range out.Due {
		d := &out.Due[i]
		d.RenewsAt = now.Add(time.Duration(i) * apart)
		if d.RenewsAt.After(d.Before) {
			d.RenewsAt = d.Before // never later than without the change
		}
		out.holds[d.versionID] = d.RenewsAt
		last = later(last, d.RenewsAt)
	}
	out.DueUntil = &last
	if len(out.Due) > maxRenewalChanges {
		out.Due = out.Due[:maxRenewalChanges]
	}
	return out, nil
}

// SetRenewalDefault changes when certificates without their own days renew.
// It orders nothing itself: the scheduler follows the new dates under the
// usual approval rules. current is the value the administrator saw.
func (a Acting) SetRenewalDefault(ctx context.Context, current, share int) (RenewalDefaultChange, error) {
	if err := a.allowWork(ctx, authz.Manage); err != nil {
		return RenewalDefaultChange{}, err
	}
	s := a.s
	// Read the dates before the write transaction: with many certificates this
	// takes longer than other writers should wait.
	change, err := s.renewalDefaultChange(ctx, share)
	if err != nil {
		return change, err
	}
	if change.CurrentSharePercent != current {
		return change, renewalDefaultChanged(change.CurrentSharePercent)
	}
	if share == current {
		return change, nil
	}
	err = s.DB.Tx(ctx, func(tx *sql.Tx) error {
		if err := requireGlobalAdministrator(ctx, tx, a.who.ID); err != nil {
			return err
		}
		if err := s.checkRestoreIn(ctx, tx); err != nil {
			return err
		}
		err := store.SetRenewalShare(ctx, tx, current, share, change.holds)
		if errors.Is(err, store.ErrConflict) {
			policy, err := store.GetPolicy(ctx, tx)
			if err != nil {
				return err
			}
			return renewalDefaultChanged(policy.RenewalShare)
		}
		if err != nil {
			return err
		}
		return s.Audit.AppendTx(ctx, tx, audit.Event{Actor: a.who.ID, Action: "policy.renewal_default_changed", ObjectType: "policy", ObjectID: "policy",
			Detail: map[string]any{"previousSharePercent": current, "sharePercent": share, "certificates": change.Certificates,
				"earlier": change.Earlier, "later": change.Later, "dueNow": change.DueNow}})
	})
	return change, err
}

func renewalDefaultChanged(share int) error {
	now := "automatic"
	if share > 0 {
		now = fmt.Sprintf("%d%% of the lifetime left", share)
	}
	return conflictf("another administrator changed the default renewal time to %s. Review it and try again", now)
}
