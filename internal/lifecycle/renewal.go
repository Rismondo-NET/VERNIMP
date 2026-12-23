package lifecycle

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/acme"
	"github.com/Rismondo-NET/VERNIMP/internal/adapters"
	"github.com/Rismondo-NET/VERNIMP/internal/approval"
	causes "github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/deploy"
	"github.com/Rismondo-NET/VERNIMP/internal/engine"
	"github.com/Rismondo-NET/VERNIMP/internal/renewalwindow"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/templates"
)

const ConditionApprovalDue = "approval_due"

const renewalHoldsParam = "renewal_admission_holds"

var errRenewalChanged = errors.New("renewal plan changed before admission")

// Schedule can spend time refreshing the CA clock and renewal window. Recheck
// the certificate and job ownership in the transaction that admits or resumes
// this renewal. A stale pass spends no approval and leaves the journal intact.
func (s *Service) checkScheduledRenewal(ctx context.Context, tx *sql.Tx, certificateID, jobID, key string) error {
	c, err := store.GetCertificate(ctx, tx, certificateID)
	if err != nil {
		return err
	}
	v, err := store.LatestVersion(ctx, tx, certificateID)
	if err != nil {
		return err
	}
	if c.Paused || !strings.HasPrefix(key, "issue:"+certificateID+":after:"+v.ID+":") {
		return errRenewalChanged
	}
	_, err = s.checkIssueOwner(ctx, tx, certificateID, jobID)
	if errors.Is(err, ErrConflict) {
		return errRenewalChanged
	}
	return err
}

func renewalHeld(j engine.Job) bool {
	return (j.State == engine.JobNeedsAttention || j.State == engine.JobCancelled) &&
		(j.CauseCode == causes.ApprovalMissing || j.CauseCode == causes.ClockOffset)
}

func releasedRenewalHolds(j engine.Job) int {
	n, err := strconv.Atoi(j.Params[renewalHoldsParam])
	if err != nil || n < 0 || n > j.Attempt {
		return 0
	}
	return n
}

// A DNS repair cannot unblock an order while its CA is still refusing calls.
// A finalized download, however, need not wait for unrelated DNS profiles.
func (s *Service) renewalCredentialRejected(ctx context.Context, c store.Certificate, job engine.Job) (bool, error) {
	ca, err := store.GetCAProfile(ctx, s.DB.SQL(), c.CAProfileID)
	if err != nil || ca.Status == store.StatusCredentialRejected {
		return true, err
	}
	refused, _ := job.CauseEvidence["dnsProfileId"].(string)
	if refused == "" && job.CauseCode != causes.DNSKeyRejected && job.CauseCode != causes.DNSProviderAuth {
		if job.CauseCode == causes.CAEABRequired {
			return ca.AccountURL == "" && ca.EABSecretID == "", nil
		}
		if job.CauseCode == causes.CAEABRejected || job.CauseEvidence["caProfileId"] == ca.ID {
			return false, nil
		}
		// Older CA refusals named only an endpoint, which may be shared
		// with DNS. Collecting a finalized order needs no DNS credential.
		if sent, err := s.Issuer.Finalised(ctx, job.ID); err != nil || sent {
			return false, err
		}
	}
	// Older DNS refusals may not identify which allowed profile was used.
	for _, id := range c.DNSProfileIDs {
		if refused != "" && refused != id {
			continue
		}
		p, err := store.GetDNSProfile(ctx, s.DB.SQL(), id)
		if err != nil || p.Status == store.StatusCredentialRejected {
			return true, err
		}
	}
	return false, nil
}

// RenewalPlan is calculated for a particular immutable version. API reads never
// contact the CA; only the scheduler refreshes the cached renewal information.
type RenewalPlan struct {
	Starts             time.Time
	Source             string
	ARI                acme.RenewalInfo
	OverrideDoesNotFit bool
	TimingRange        RenewalTimingRange
	// Share is the default renewal time that applied, in percent of the
	// lifetime left, also when the CA or its template asked for an earlier date.
	Share int
	// floor is the earliest ordinary renewal time. early says the CA asks for a
	// replacement before it and this one is allowed; blocked says it asks and
	// one was already made, so this version waits for its ordinary time.
	floor          time.Time
	early, blocked bool
	// ordered is when this server sent the order for the version, on its own
	// clock; skew says that clock and the CA's dates disagree beyond tolerance.
	ordered time.Time
	skew    bool
	// A clock running ahead can make every freshly issued version look due
	// soon after it is issued. Hold repeated orders without moving the CA-dated
	// plan, and release the hold permanently when a correction is observed.
	holdUntil time.Time
	// latest is the last time the hold may reach (see OrderAt); validity,
	// disagree and setback are the facts the pacing rule needs.
	latest            time.Time
	validity          time.Duration
	disagree, setback bool
	// Clock is what the CA's time says about this server's clock. shift moves
	// the CA-dated times onto a clock that is behind.
	Clock acme.ClockCheck
	shift time.Duration
	// previousExpiry is set only when ordinary orders are on hold because
	// the last unattended renewal gained no validity.
	previousExpiry time.Time
}

const (
	conditionRenewalTooSoon     = "renewal_too_soon"
	conditionRenewalNotExtended = "renewal_not_extended"
	conditionClockSkew          = store.ConditionClockSkew
)

// clockStepTolerance is how far the clock may read before the order time before
// that counts as a set-back (see acme.ClockStepTolerance). For the clocks this
// guards (off by a third of a lifetime, i.e. hours for the shortest
// certificates) it is far below anything that moves a renewal.
const clockStepTolerance = acme.ClockStepTolerance

// OrderAt is the time from which the scheduler may place the renewal order, on
// this server's clock, or zero when no order is planned. For a scheduled
// renewal the invariant is:
//
//	Starts <= OrderAt <= latest = max(NotAfter - lifetime/6, ordered + lifetime/12)
//
// Whatever the clock did while the server was down, the instance was in restore
// quarantine or the certificate was paused, the hold never postpones an order
// past a time that is computed from the CA's dates, except where the clock
// already read more than three quarters of a lifetime past NotBefore when the
// version was ordered: then a twelfth of the lifetime separates two orders on
// that clock, which leaves less than a sixth of the lifetime (and above eleven
// twelfths nothing) if the clock is corrected without the server seeing it.
// With the clock ahead by half to three quarters of a lifetime the true spacing
// of orders falls from a third to a twelfth of the lifetime. Whether an order
// may be placed at all on a wrong clock is a separate decision (acme.ClockCheck).
//
// On a clock that the CA's time shows to be wrong (shift != 0, ahead or behind)
// the CA-dated times are moved onto it and the hold does not apply: it is for a
// clock whose error nobody can state. A move to a later time stops at latest.
// Explicit days still keep a twelfth between orders unless a set-back has made
// the previous order time unreliable.
func (p RenewalPlan) OrderAt() time.Time {
	if p.Starts.IsZero() {
		return time.Time{}
	}
	if p.shift != 0 {
		t := p.Starts.Add(p.shift)
		// A day's backdating can consume the entire explicit minimum age on
		// the CA clock. Even a trusted shift must not chain fresh orders.
		if p.Source == "override" && !p.setback {
			t = later(t, p.ordered.Add(p.validity/12))
		}
		// A CA time that puts the order later is not believed past the latest
		// time on this clock alone: the header may have gone wrong since the
		// certificate that could contradict it was issued. A clock that really is
		// ahead orders early on its own reading, which loses nothing but days.
		if p.shift > 0 && !p.latest.IsZero() && t.After(p.latest) {
			return later(p.Starts, p.latest)
		}
		return t
	}
	t := later(p.Starts, p.holdUntil)
	if !p.latest.IsZero() && t.After(p.latest) {
		t = later(p.Starts, p.latest)
	}
	return t
}

// latestOrder is the last time a hold may postpone an order to: the final sixth
// of the lifetime is kept for retries of a failed attempt. It is never earlier
// than the ordinary ceiling (NotAfter minus the longer of a sixth or three days).
// While a hold applies and the order was placed on a clock that already read
// past that time, a twelfth of the lifetime after the order is the latest.
func latestOrder(notBefore, notAfter, ordered time.Time, held bool) time.Time {
	latest := notAfter.Add(-notAfter.Sub(notBefore) / 6)
	if spaced := ordered.Add(notAfter.Sub(notBefore) / 12); held && spaced.After(latest) {
		return spaced
	}
	return latest
}

// clockDisagrees says the order time and the CA's NotBefore differ by more than
// backdating and ordinary skew explain.
func clockDisagrees(ordered, notBefore, notAfter time.Time) bool {
	return ordered.Sub(notBefore).Abs() > max(notAfter.Sub(notBefore)/20, 2*time.Hour)
}

// orderedAt is when this server asked the CA to issue the version, on this
// server's clock. A version without that record counts from when it was stored.
func orderedAt(ctx context.Context, q store.Querier, v store.Version) (time.Time, error) {
	var sent sql.NullInt64
	err := q.QueryRowContext(ctx, `SELECT finalize_sent_ms FROM acme_orders WHERE id=?`, v.OrderID).Scan(&sent)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return time.Time{}, err
	}
	if !sent.Valid {
		if !v.Received.IsZero() {
			return v.Received, nil
		}
		return v.NotBefore, nil
	}
	return store.FromNullMs(sent), nil
}

// observeRenewalClock remembers clock evidence in the same transaction as the
// observation. Read back the stored evidence even when the caller holds an
// earlier copy of the version (e.g. while walking the clock in a test).
func (s *Service) observeRenewalClock(ctx context.Context, v store.Version, now time.Time) (time.Time, bool, bool, error) {
	db := s.DB.SQL()
	ordered, err := orderedAt(ctx, db, v)
	if err != nil {
		return time.Time{}, false, false, err
	}
	disagree := clockDisagrees(ordered, v.NotBefore, v.NotAfter)
	setBack := now.Before(ordered.Add(-clockStepTolerance))
	var disagreement, setback bool
	read := func(q store.Querier) error {
		return q.QueryRowContext(ctx, `SELECT clock_disagreement_ms IS NOT NULL,clock_setback_ms IS NOT NULL FROM versions WHERE id=?`, v.ID).Scan(&disagreement, &setback)
	}
	if err := read(db); err != nil {
		return ordered, false, false, err
	}
	if (disagree && !disagreement) || (setBack && !setback) {
		err = s.DB.Tx(ctx, func(tx *sql.Tx) error {
			if _, err := tx.ExecContext(ctx, `UPDATE versions SET
				clock_disagreement_ms=COALESCE(clock_disagreement_ms,CASE WHEN ? THEN ? END),
				clock_setback_ms=COALESCE(clock_setback_ms,CASE WHEN ? THEN ? END) WHERE id=?`,
				disagree, store.Ms(now), setBack, store.Ms(now), v.ID); err != nil {
				return err
			}
			return read(tx)
		})
	}
	return ordered, disagreement, setback, err
}

// renewalBounds keeps the order-based minimum age within the CA's bounds
// when the clocks agree. A crossed window has no room for explicit days;
// automatic timing still uses the CA-dated floor in that case.
func renewalBounds(notBefore, notAfter, ordered time.Time, disagree, setback bool, minimumAge time.Duration) (floor, ceiling time.Time) {
	floor = notBefore.Add(minimumAge)
	ceiling = notAfter.Add(-max(notAfter.Sub(notBefore)/6, 3*24*time.Hour))
	if !disagree && !setback && !ceiling.Before(floor) {
		floor = later(notBefore, ordered).Add(minimumAge)
		if floor.After(ceiling) {
			floor = ceiling
		}
	}
	return floor, ceiling
}

// Only a deliberate choice of days can use the earlier floor. Validation and
// scheduling use the same window, including the evidence about this order.
func overrideBounds(v store.Version, ordered time.Time, disagree, setback bool) (time.Time, time.Time) {
	age := max(v.NotAfter.Sub(v.NotBefore)/10, 24*time.Hour)
	return renewalBounds(v.NotBefore, v.NotAfter, ordered, disagree, setback, age)
}

// fractionPlan is the plan from the CA's dates and the clock evidence alone,
// without ARI or an override. Its bound also applies to automatic timing from
// a template or an ordinary ARI window.
func fractionPlan(notBefore, notAfter, ordered time.Time, disagree, setback bool) (RenewalPlan, func(time.Time) time.Time, bool) {
	validity := notAfter.Sub(notBefore)
	floor, ceiling := renewalBounds(notBefore, notAfter, ordered, disagree, setback, validity/3)
	short := ceiling.Before(floor)
	ceiling = later(ceiling, floor)
	bounded := func(t time.Time) time.Time {
		if t.After(ceiling) {
			return ceiling
		}
		return later(t, floor)
	}
	elapsed := renewalwindow.Elapsed(validity)
	p := RenewalPlan{Starts: bounded(notBefore.Add(elapsed)), Source: "fraction", floor: floor, ordered: ordered, skew: disagree || setback,
		latest: latestOrder(notBefore, notAfter, ordered, disagree && !setback), validity: validity, disagree: disagree, setback: setback}
	return p, bounded, short
}

// paced holds repeated unattended orders without moving the plan. A clock that
// is ahead of the CA's by any amount that matters makes a new version look
// older than it is. Keep the full third on the clock that placed the order
// even when explicit days would normally allow less. The hold does not apply
// after a set-back (the order's offset is gone) or to an early replacement
// the CA asked for.
func (p RenewalPlan) paced() RenewalPlan {
	if p.disagree && !p.setback && !p.early {
		p.holdUntil = p.ordered.Add(p.validity / 3)
	}
	return p
}

func (s *Service) RenewalPlan(ctx context.Context, c store.Certificate, v store.Version) (RenewalPlan, error) {
	if manual, ok, err := s.manualRenewalPlan(ctx, c, v); ok || err != nil {
		return manual, err
	}
	p, err := s.datedPlan(ctx, c, v)
	if err != nil {
		return p, err
	}
	return s.correctRenewalClock(ctx, c, v, p, s.Clock.Now())
}

func (s *Service) correctRenewalClock(ctx context.Context, c store.Certificate, v store.Version, p RenewalPlan, now time.Time) (RenewalPlan, error) {
	var err error
	if p.Clock, err = s.Issuer.CheckClock(ctx, c); err != nil {
		return p, err
	}
	p.shift = p.Clock.Shift()
	// The orders made for the same names matter only when this certificate is to
	// be ordered; until then it is not held up and nothing is reported.
	if p.Clock.ByNames && now.Before(p.OrderAt()) {
		p.Clock.Stop, p.Clock.ByNames = "", false
	}
	if p.Clock.Stop != "" {
		p.ARI.Problem = causes.ClockOffset
	}
	// A genuine early replacement can still be necessary (e.g. impending
	// revocation). Once its window is stale it cannot restart ordinary orders.
	if !p.early || !now.Before(p.floor.Add(p.shift)) {
		p.previousExpiry, err = s.nonExtendingRenewal(ctx, c, v, p.disagree)
		if err != nil {
			return p, err
		}
		if !p.previousExpiry.IsZero() {
			p.Starts, p.Source, p.ARI.Problem = time.Time{}, "held", conditionRenewalNotExtended
			p.OverrideDoesNotFit = false
		}
	}
	return p, nil
}

// Some ACME products cap each certificate at the subscription end. Repeating
// the same order then gives ever shorter lifetimes. Derive the hold from the
// adjacent versions, so it survives restarts but cannot follow a change of
// CA, account or a deliberate new issuance. A clock running ahead can order
// twice in the same CA second. Identical dates in that case stay under the
// existing clock protection until there is evidence of shortening.
//
// A new certificate with a clearly earlier end is not that evidence yet: the
// CA may have shortened its lifetimes, or the template may ask for less. The
// next renewal then extends it. If that one gains nothing either, hold.
func (s *Service) nonExtendingRenewal(ctx context.Context, c store.Certificate, v store.Version, disagree bool) (time.Time, error) {
	g, err := s.renewalGain(ctx, c, v.ID)
	if err != nil || g.previous == "" || g.after.After(g.before) {
		return time.Time{}, err
	}
	if g.after.Equal(g.before) && disagree && !g.begins.After(g.began) {
		return time.Time{}, nil
	}
	if !g.shorter() {
		return g.before, nil
	}
	if g.templateChanged {
		return time.Time{}, nil
	}
	earlier, err := s.renewalGain(ctx, c, g.previous)
	if err != nil || earlier.previous == "" || earlier.after.After(earlier.before) || earlier.templateChanged {
		return time.Time{}, err
	}
	return g.before, nil
}

// renewalGain compares an unattended ACME renewal with the version before it
// from the same account. previous is empty when there is no such pair.
type renewalGain struct {
	previous                     string
	began, before, begins, after time.Time
	templateChanged              bool
}

// shorter says the certificate is new and its lifetime is different. A CA with
// a fixed end date can move it by minutes, which is still the same date.
func (g renewalGain) shorter() bool {
	tolerance := min(time.Hour, g.after.Sub(g.begins)/20)
	return g.begins.After(g.began) && g.before.Sub(g.after) > tolerance
}

func (s *Service) renewalGain(ctx context.Context, c store.Certificate, version string) (g renewalGain, err error) {
	var began, before, begins, after int64
	err = s.DB.SQL().QueryRowContext(ctx, `SELECT prev.id,prev.not_before_ms,prev.not_after_ms,v.not_before_ms,v.not_after_ms,
			COALESCE(json_extract(j.params,'$.'||?),'')<>COALESCE(json_extract(pj.params,'$.'||?),'')
		FROM versions v
		JOIN acme_orders o ON o.id=v.order_id AND o.certificate_id=v.certificate_id AND o.state='valid'
		JOIN jobs j ON j.id=o.job_id AND json_extract(j.params,'$.action')=?
		JOIN ca_profiles ca ON ca.id=o.ca_profile_id AND ca.source=?
			AND ca.directory_url=o.directory_url AND ca.account_url=o.account_url AND o.account_url<>''
		JOIN versions prev ON prev.id=(SELECT id FROM versions
			WHERE certificate_id=v.certificate_id AND created_ms<v.created_ms ORDER BY created_ms DESC,rowid DESC LIMIT 1)
		JOIN acme_orders prior ON prior.id=prev.order_id AND prior.certificate_id=prev.certificate_id AND prior.state='valid'
			AND prior.ca_profile_id=o.ca_profile_id AND prior.directory_url=o.directory_url AND prior.account_url=o.account_url
		LEFT JOIN jobs pj ON pj.id=prior.job_id
		WHERE v.id=? AND v.certificate_id=? AND o.ca_profile_id=? AND v.early_replacement=0`,
		templates.JobVersionParam, templates.JobVersionParam, approval.ActionRenew, store.CASourceACME, version, c.ID, c.CAProfileID).
		Scan(&g.previous, &began, &before, &begins, &after, &g.templateChanged)
	if errors.Is(err, sql.ErrNoRows) {
		return g, nil
	}
	g.began, g.before, g.begins, g.after = store.T(began), store.T(before), store.T(begins), store.T(after)
	return g, err
}

// datedPlan is the plan on the CA's dates, before the clock is considered.
func (s *Service) datedPlan(ctx context.Context, c store.Certificate, v store.Version) (RenewalPlan, error) {
	ordered, disagree, setback, err := s.observeRenewalClock(ctx, v, s.Clock.Now())
	if err != nil {
		return RenewalPlan{}, err
	}
	policy, err := s.Policy(ctx)
	if err != nil {
		return RenewalPlan{}, err
	}
	return s.datedPlanWithEvidence(ctx, c, v, policy.RenewalShare, ordered, disagree, setback)
}

// RenewalPlanForReport uses the scheduler's clock correction without
// persisting observations while reading a certificate or downloading a report.
func (s *Service) RenewalPlanForReport(ctx context.Context, c store.Certificate, v store.Version, now time.Time) (RenewalPlan, error) {
	// The default does not reach manual signing, which then needs no more reads.
	if manual, ok, err := s.manualRenewalPlan(ctx, c, v); ok || err != nil {
		return manual, err
	}
	policy, err := s.Policy(ctx)
	if err != nil {
		return RenewalPlan{}, err
	}
	return s.renewalPlanWith(ctx, c, v, policy.RenewalShare, now)
}

// renewalPlanWith is the plan of a managed certificate under a given default
// renewal time. Like RenewalPlanForReport it stores nothing.
func (s *Service) renewalPlanWith(ctx context.Context, c store.Certificate, v store.Version, share int, now time.Time) (RenewalPlan, error) {
	ordered, err := orderedAt(ctx, s.DB.SQL(), v)
	if err != nil {
		return RenewalPlan{}, err
	}
	disagree := !v.ClockDisagreement.IsZero() || clockDisagrees(ordered, v.NotBefore, v.NotAfter)
	setback := !v.ClockSetback.IsZero() || now.Before(ordered.Add(-clockStepTolerance))
	p, err := s.datedPlanWithEvidence(ctx, c, v, share, ordered, disagree, setback)
	if err != nil {
		return p, err
	}
	return s.correctRenewalClock(ctx, c, v, p, now)
}

func (s *Service) manualRenewalPlan(ctx context.Context, c store.Certificate, v store.Version) (RenewalPlan, bool, error) {
	ca, err := store.GetCAProfile(ctx, s.DB.SQL(), c.CAProfileID)
	if err != nil || ca.Source != store.CASourceManual {
		return RenewalPlan{}, false, err
	}
	return RenewalPlan{Source: store.CASourceManual, TimingRange: UnissuedRenewalRange(), Starts: v.NotAfter.Add(-time.Duration(c.RenewBeforeDays) * 24 * time.Hour)}, true, nil
}

func (s *Service) datedPlanWithEvidence(ctx context.Context, c store.Certificate, v store.Version, share int, ordered time.Time, disagree, setback bool) (RenewalPlan, error) {
	const day = 24 * time.Hour
	validity := v.NotAfter.Sub(v.NotBefore)
	p, bounded, short := fractionPlan(v.NotBefore, v.NotAfter, ordered, disagree, setback)
	floor := p.floor
	allowed, earliest := overrideRange(v, ordered, disagree, setback)
	p.TimingRange = allowed
	// The default renewal time takes the place of the fixed share. What the CA
	// says about this certificate, in a renewal window or in its template, then
	// only applies when it asks for an earlier date: a CA that is about to
	// revoke still gets its replacement in time.
	earlier := func(time.Time) bool { return true }
	if share > 0 {
		p.Source, p.Share = "default", share
		p.Starts = bounded(v.NotAfter.Add(-shareOf(validity, share)))
		if v.RenewalHold.After(p.Starts) {
			p.Starts = bounded(v.RenewalHold)
		}
		earlier = p.Starts.After
	}
	if c.RenewBeforeDays > 0 {
		if allowed.allows(c.RenewBeforeDays) {
			p.Starts = v.NotAfter.Add(-time.Duration(c.RenewBeforeDays) * day)
			p.Source, p.floor, p.Share = "override", earliest, 0
			return p.paced(), nil
		}
		p.OverrideDoesNotFit = true
	} else if ca, err := store.GetCAProfile(ctx, s.DB.SQL(), c.CAProfileID); err != nil {
		return p, err
	} else if h, ok := s.issuers().bySource(ca.Source).(issuerRenewalPeriod); ok {
		period, err := h.RenewalPeriod(ctx, ca.ID)
		if err != nil {
			return p, err
		}
		if at := bounded(v.NotAfter.Add(-period)); period > 0 && earlier(at) {
			p.Source, p.Starts = "template", at
		}
	} else {
		ari, err := s.Issuer.CachedRenewalInfo(ctx, v.ID)
		if err != nil {
			return p, err
		}
		p.ARI = ari
		// The CA asks for an early replacement when its whole window lies before
		// the floor. A window that only starts early and reaches past the floor
		// says "any time in here": that is an ordinary renewal, held to the
		// floor like any other. A failed poll retains the last window: it is not
		// evidence that the request has gone away.
		asked := ari.End
		if asked.IsZero() {
			asked = later(ari.Pick, ari.Start)
		}
		if !asked.IsZero() && !asked.After(floor) {
			// One early replacement per lifetime, whichever version it was: a CA
			// that alternates early and ordinary windows gets no second one.
			var recent int
			if err := s.DB.SQL().QueryRowContext(ctx, `SELECT COUNT(*) FROM versions WHERE certificate_id=? AND early_replacement=1 AND created_ms>?`,
				v.CertificateID, v.Created.Add(-validity).UnixMilli()).Scan(&recent); err != nil {
				return p, err
			}
			if recent > 0 {
				// Not renewed early again, and never left to expire: it keeps the
				// ordinary time worked out above while the alert asks a person.
				p.blocked = true
				p.ARI.Problem = conditionRenewalTooSoon
				return p.paced(), nil
			}
			if ari.Problem == "" && !ari.Pick.IsZero() {
				p.early = true
				p.Source, p.Starts = "ari", ari.Pick // the one exception to the ordinary floor
			}
		} else if at := bounded(ari.Pick); ari.Problem == "" && !ari.Pick.IsZero() && earlier(at) {
			p.Source, p.Starts = "ari", at
		}
	}
	if short {
		p.ARI.Problem = "renewal_bounds_cross"
	}
	return p.paced(), nil
}

func (s *Service) checkRenewalExtension(ctx context.Context, open scheduledAlerts, c store.Certificate, v store.Version, plan RenewalPlan) error {
	if plan.previousExpiry.IsZero() {
		return s.closeScheduledAlert(ctx, open, c.ID, conditionRenewalNotExtended)
	}
	message := "Unattended ACME renewal does not extend the expiry date. Automatic orders are on hold. Check the CA subscription. An administrator can reissue after repairing this account. A new account requires a new CA profile and certificate."
	evidence := map[string]any{
		"previous_expires_at": plan.previousExpiry.UTC().Format(time.RFC3339),
		"expires_at":          v.NotAfter.UTC().Format(time.RFC3339),
		"action":              approval.ActionForceRenew,
	}
	return s.DB.Tx(ctx, func(tx *sql.Tx) error {
		if err := s.Audit.RaiseAlertEpisode(ctx, tx, "certificate", c.ID, conditionRenewalNotExtended, message, evidence); err != nil {
			return err
		}
		return store.SetAlertEvidence(ctx, tx, "certificate", c.ID, conditionRenewalNotExtended, evidence)
	})
}

func (s *Service) checkEarlyRenewal(ctx context.Context, open scheduledAlerts, c store.Certificate, v store.Version, plan RenewalPlan) error {
	if !plan.blocked || plan.Starts.IsZero() {
		return s.closeScheduledAlert(ctx, open, c.ID, conditionRenewalTooSoon)
	}
	issued := v.IssuedAt(s.Clock.Now())
	what := "this certificate"
	evidence := map[string]any{"renewal_starts_at": plan.Starts.UTC().Format(time.RFC3339), "action": approval.ActionForceRenew}
	if !issued.IsZero() {
		what = "the certificate dated " + issued.UTC().Format("2006-01-02")
		evidence["issued_at"] = issued.UTC().Format(time.RFC3339)
	}
	message := "The CA asks to replace " + what + " early; VERNIMP already replaced one early within this lifetime. It will be renewed at the ordinary time, " +
		plan.Starts.UTC().Format("2006-01-02") + ". Use force renewal if the replacement is wanted now."
	return s.Audit.RaiseAlertWithEvidence(ctx, s.DB.SQL(), "certificate", c.ID, conditionRenewalTooSoon, message, evidence)
}

// checkClockSkew tells a person when this server's clock and the CA's dates
// disagree for the newest version. Renewal times are compared with this clock,
// so a wrong clock renews at the wrong time without any other sign.
func (s *Service) checkClockSkew(ctx context.Context, open scheduledAlerts, c store.Certificate, v store.Version, plan RenewalPlan) error {
	if !plan.skew {
		return s.closeScheduledAlert(ctx, open, c.ID, conditionClockSkew)
	}
	const layout = "2006-01-02 15:04 UTC"
	message := "The CA dated the newest version from " + v.NotBefore.UTC().Format(layout) + "; this server's clock read " + plan.ordered.UTC().Format(layout) +
		" when it ordered it. Check the time synchronisation of this server."
	evidence := map[string]any{"not_before": v.NotBefore.UTC().Format(time.RFC3339), "ordered_at": plan.ordered.UTC().Format(time.RFC3339)}
	if !plan.Starts.IsZero() {
		message += " The CA-dated renewal is planned for " + plan.Starts.UTC().Format(layout) + "."
		evidence["renewal_starts_at"] = plan.Starts.UTC().Format(time.RFC3339)
	}
	if hold := plan.OrderAt(); plan.shift == 0 && hold.After(s.Clock.Now()) && hold.After(plan.Starts) {
		message += " Unattended ordering is held until the clock correction is observed or until " + hold.UTC().Format(layout) + " on this server's clock, whichever comes first."
		evidence["clock_hold_until"] = hold.UTC().Format(time.RFC3339)
	}
	message += " This alert closes with the next version ordered on a clock that agrees with the CA."
	return s.Audit.RaiseAlertWithEvidence(ctx, s.DB.SQL(), "certificate", c.ID, conditionClockSkew, message, evidence)
}

// RenewalBinding describes the explicitly named destination of a standing grant.
type RenewalBinding struct {
	ID                   string                `json:"id"`
	Kind                 string                `json:"kind"`
	ConsumerID           string                `json:"consumerId"`
	ConsumerName         string                `json:"consumerName"`
	ReceivesPrivateKey   bool                  `json:"receivesPrivateKey"`
	Endpoints            []store.Endpoint      `json:"endpoints,omitempty"`
	PublishedApplication *PublishedApplication `json:"publishedApplication,omitempty"`
}

// PublishedApplication gives the reviewer the same identity used in the
// connection inventory. Origin is historical context, never a live check.
type PublishedApplication struct {
	ObjectID            string `json:"objectId"`
	ConnectionProfileID string `json:"connectionProfileId"`
	InventoryKey        string `json:"inventoryKey"`
	Origin              string `json:"origin,omitempty"`
}

// Add origins in one read from the preview transaction. Match both the
// binding ID and the target's selector. A sibling's address, an import, or a
// wildcard on the certificate cannot identify this published application.
func publishedOrigins(ctx context.Context, db store.Querier, certificateID string, bindings []RenewalBinding) error {
	apps := make(map[string]*PublishedApplication)
	for _, b := range bindings {
		if b.PublishedApplication != nil {
			apps[b.ID] = b.PublishedApplication
		}
	}
	if len(apps) == 0 {
		return nil
	}
	rows, err := db.QueryContext(ctx, `SELECT b.id, p.binding_key, json_extract(p.endpoints, '$[0].host')
		FROM bindings b JOIN deployment_bindings p ON p.rowid=(`+store.LatestBindingPlanSQL+`)
		WHERE b.certificate_id=? AND json_array_length(p.endpoints)=1
		AND json_extract(p.endpoints, '$[0].port')=443
		AND json_extract(p.endpoints, '$[0].host')<>''`, deploy.ModeImport, certificateID)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var id, selector, host string
		if err := rows.Scan(&id, &selector, &host); err != nil {
			return err
		}
		if app := apps[id]; app != nil && app.InventoryKey == selector {
			app.Origin = "https://" + host
		}
	}
	return rows.Err()
}

type renewalCoverageCheck struct {
	scope    approval.Scope
	bindings []RenewalBinding
}

// renewalChecks uses the same production classification and binding set as the
// normal renewal and delivery paths. Future delivery is predicted for each
// unpaused consumer with a pairing (paused bindings still appear in preview).
func (s *Service) renewalChecks(ctx context.Context, db store.Querier, c store.Certificate, preview bool) ([]renewalCoverageCheck, []RenewalBinding, error) {
	var checks []renewalCoverageCheck
	add := func(sc approval.Scope, b []RenewalBinding) error {
		sc, err := sc.WithEnrollmentAgents(ctx, db, "")
		if err != nil {
			return err
		}
		prod, err := approval.ProductionObjects(ctx, db, sc)
		if len(prod) > 0 {
			checks = append(checks, renewalCoverageCheck{sc, b})
		}
		return err
	}
	if err := add(issueScope(approval.ActionRenew, c), nil); err != nil {
		return nil, nil, err
	}
	consumers, err := store.ListCertificateConsumers(ctx, db, c.ID)
	if err != nil {
		return nil, nil, err
	}
	bindings := []RenewalBinding{}
	for _, cn := range consumers {
		if cn.Paused && !preview {
			continue
		}
		all, err := store.ListBindings(ctx, db, cn.ID, c.ID)
		if err != nil {
			return nil, nil, err
		}
		if len(all) == 0 {
			continue
		}
		a, err := s.Adapters.Get(cn.Adapter)
		if err != nil {
			return nil, nil, err
		}
		receivesKey := a.Manifest().Capabilities.ReceivesPrivateKey
		items := make([]RenewalBinding, 0, len(all))
		sc := approval.Scope{Action: approval.ActionDeliver, Certificate: c.ID, TemplateVersionID: c.TemplateVersionID,
			CAProfile: c.CAProfileID, Consumer: cn.ID, Connection: cn.ConnectionProfileID}
		publisher, _ := a.(adapters.PublishedApplicationBinding)
		for _, b := range all {
			item := RenewalBinding{ID: b.ID, Kind: b.Kind, ConsumerID: cn.ID, ConsumerName: cn.Name,
				ReceivesPrivateKey: receivesKey, Endpoints: b.Endpoints}
			if s.Adapters.ReadBackOnly(cn.Adapter, b.Kind) {
				item.Endpoints = nil
			}
			if preview && publisher != nil {
				target := adapters.Binding{Kind: b.Kind, Params: b.Params}
				if id := publisher.PublishedApplicationID(target); id != "" {
					item.PublishedApplication = &PublishedApplication{ObjectID: id, ConnectionProfileID: cn.ConnectionProfileID, InventoryKey: target.Key()}
				}
			}
			items = append(items, item)
			sc.Bindings = append(sc.Bindings, b.ID)
		}
		bindings = append(bindings, items...)
		if !cn.Paused {
			if err := add(sc, items); err != nil {
				return nil, nil, err
			}
		}
	}
	return checks, bindings, nil
}

type RenewalApprovalGap struct {
	Action  string          `json:"action"`
	Binding *RenewalBinding `json:"binding,omitempty"`
}

type RenewalApproval struct {
	NeededBy        time.Time            `json:"neededBy"`
	CurrentApproval bool                 `json:"currentApproval,omitempty"`
	CurrentExpiry   *time.Time           `json:"currentApprovalExpiresAt"`
	Missing         []RenewalApprovalGap `json:"missing"`
}

// ActionGap distinguishes an uncovered order from an uncovered destination.
func (n RenewalApproval) ActionGap() string {
	action := ""
	for _, gap := range n.Missing {
		if action != "" && action != gap.Action {
			return "both"
		}
		action = gap.Action
	}
	return action
}

func missingAt(checks []renewalCoverageCheck, grants []approval.Approval, at time.Time) []RenewalApprovalGap {
	var missing []RenewalApprovalGap
	for _, check := range checks {
		covered := false
		for _, grant := range grants {
			if grant.CoversAt(check.scope, at) {
				covered = true
				break
			}
		}
		if covered {
			continue
		}
		if len(check.bindings) == 0 {
			missing = append(missing, RenewalApprovalGap{Action: check.scope.Action})
			continue
		}
		var best []RenewalBinding
		for _, grant := range grants {
			var absent []RenewalBinding
			for _, b := range check.bindings {
				partial := check.scope
				partial.Bindings = []string{b.ID}
				if !grant.CoversAt(partial, at) {
					absent = append(absent, b)
				}
			}
			if best == nil || len(absent) < len(best) {
				best = absent
			}
		}
		if best == nil {
			best = check.bindings
		}
		for _, b := range best {
			missing = append(missing, RenewalApprovalGap{check.scope.Action, &b})
		}
	}
	return missing
}

func (s *Service) RenewalApproval(ctx context.Context, c store.Certificate, p RenewalPlan) (*RenewalApproval, error) {
	if c.Paused || p.Starts.IsZero() || p.Source == store.CASourceManual {
		return nil, nil
	}
	checks, _, err := s.renewalChecks(ctx, s.DB.SQL(), c, false)
	if err != nil || len(checks) == 0 {
		return nil, err
	}
	grants, err := s.Approvals.StandingFor(ctx, s.DB.SQL(), c.ID)
	if err != nil {
		return nil, err
	}
	// Standing grants expire on the server clock. Use the same instant
	// as the scheduler, including clock correction and pacing holds.
	at := p.OrderAt()
	missing := missingAt(checks, grants, later(at, s.Clock.Now()))
	if len(missing) == 0 {
		return nil, nil
	}
	out := &RenewalApproval{NeededBy: at, Missing: missing, CurrentApproval: len(grants) > 0}
	if out.CurrentApproval && !grants[0].Expires.IsZero() {
		out.CurrentExpiry = &grants[0].Expires
	}
	return out, nil
}

func later(a, b time.Time) time.Time {
	if a.Before(b) {
		return b
	}
	return a
}

// StandingPreview describes the grant that would be created if all named
// bindings and actions are selected. It does not create or modify an approval.
type StandingPreview struct {
	CertificateID     string           `json:"certificateId"`
	CertificateName   string           `json:"certificateName"`
	CertificateNames  []string         `json:"certificateNames"`
	Environment       string           `json:"environment"`
	ScopeHash         string           `json:"scopeHash"`
	TemplateName      string           `json:"templateName,omitempty"`
	TemplateVersion   int              `json:"templateVersion,omitempty"`
	CAProfileID       string           `json:"caProfileId"`
	CAProfileName     string           `json:"caProfileName"`
	Bindings          []RenewalBinding `json:"bindings"`
	Actions           []string         `json:"actions"`
	CoversNextRenewal bool             `json:"coversNextRenewal"`
	// EnrollmentAgents are the Windows agents the approval would name. It is
	// empty when the CA uses only the agent chosen with it.
	EnrollmentAgents []EnrollmentAgent    `json:"enrollmentAgents,omitempty"`
	Previous         *approval.PriorGrant `json:"previous,omitempty"`
}

func (s *Service) PreviewStanding(ctx context.Context, id string) (StandingPreview, error) {
	var out StandingPreview
	db := s.DB.SQL()
	tx, err := db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return out, err
	}
	defer tx.Rollback() // Also releases the snapshot on any read failure.
	c, err := store.GetCertificate(ctx, tx, id)
	if errors.Is(err, store.ErrNotFound) {
		return out, invalid("unknown certificate")
	}
	if err != nil {
		return out, err
	}
	ca, err := store.GetCAProfile(ctx, tx, c.CAProfileID)
	if err != nil {
		return out, err
	}
	checks, bindings, err := s.renewalChecks(ctx, tx, c, true)
	if err != nil {
		return out, err
	}
	if err := publishedOrigins(ctx, tx, c.ID, bindings); err != nil {
		return out, err
	}
	digest, previous, err := approval.StandingReplacement(ctx, tx, c, s.Clock.Now())
	if err != nil {
		return out, err
	}
	out = StandingPreview{CertificateID: c.ID, CertificateName: c.Name, CertificateNames: c.Names, Environment: c.Environment, ScopeHash: digest, Previous: previous,
		CAProfileID: ca.ID, CAProfileName: ca.Name, Bindings: bindings, Actions: append([]string{}, approval.StandingActions...)}
	if c.TemplateVersionID != "" {
		out.TemplateName, out.TemplateVersion, err = store.CertificateTemplatePinLabel(ctx, tx, c)
		if err != nil {
			return out, err
		}
	}
	grant := approval.Approval{Kind: approval.Standing, State: approval.StateActive, CertificateID: c.ID, CAProfileID: ca.ID,
		Created: s.Clock.Now(), Actions: out.Actions}
	if err := grant.NameAgents(ctx, tx, ca.ID); err != nil {
		return out, err
	}
	if out.EnrollmentAgents, err = enrollmentAgentNames(ctx, tx, grant.EnrollmentAgents()); err != nil {
		return out, err
	}
	if err := tx.Commit(); err != nil {
		return out, err
	}
	v, err := store.LatestVersion(ctx, db, id)
	if errors.Is(err, store.ErrNotFound) || c.Paused {
		return out, nil
	}
	if err != nil {
		return out, err
	}
	p, err := s.RenewalPlan(ctx, c, v)
	if err != nil {
		return out, err
	}
	now := s.Clock.Now()
	for _, b := range bindings {
		grant.BindingIDs = append(grant.BindingIDs, b.ID)
	}
	at := p.OrderAt()
	out.CoversNextRenewal = !at.IsZero() && len(missingAt(checks, []approval.Approval{grant}, later(at, now))) == 0
	return out, nil
}

const approvalNotice = "renewal_notice"

func (s *Service) clearRenewalApprovalAlerts(ctx context.Context, certificate string) error {
	return errors.Join(s.syncApprovalAlert(ctx, "certificate", certificate, ConditionApprovalDue, approvalAlert{}),
		s.syncApprovalAlert(ctx, "certificate", certificate, ConditionApproval, approvalAlert{}))
}

func (s *Service) renewalNotice(ctx context.Context, pass *approvalPass, c store.Certificate, versionID string, plan RenewalPlan, now time.Time, days int) error {
	at := plan.OrderAt()
	condition, other := ConditionApprovalDue, ConditionApproval
	if !now.Before(at) {
		condition, other = other, condition
	}
	if at.IsZero() || now.Before(at.Add(-time.Duration(days)*24*time.Hour)) {
		return s.clearRenewalApprovalAlerts(ctx, c.ID)
	}
	work := approvalWork{certificate: c.ID, action: approvalNotice}
	revision := fmt.Sprintf("%s:%d:%s", versionID, at.UnixMilli(), condition)
	if pass.waiting(work, revision) {
		return nil
	}
	// Watch every pairing, including paused consumers, so a change can alter
	// the forecast before its safety re-check.
	scopes := []approval.Scope{issueScope(approval.ActionRenew, c)}
	bindings, err := store.ListCertificateBindings(ctx, s.DB.SQL(), c.ID)
	if err != nil {
		return err
	}
	for _, b := range bindings {
		scopes = append(scopes, approval.Scope{Action: approval.ActionDeliver, Certificate: c.ID, Consumer: b.ConsumerID,
			Connection: b.ConnectionProfileID, Bindings: []string{b.ID}})
	}
	need, err := s.RenewalApproval(ctx, c, plan)
	if err != nil {
		return err
	}
	if need != nil && condition == ConditionApproval {
		// A single-use approval can satisfy this renewal while the forecast
		// still recommends a standing grant for future unattended work.
		admitted, err := s.renewalAdmitted(ctx, c, versionID)
		if err != nil {
			return err
		}
		if admitted {
			need.Missing = slices.DeleteFunc(need.Missing, func(gap RenewalApprovalGap) bool { return gap.Action == approval.ActionRenew })
		}
	}
	if err := s.syncApprovalAlert(ctx, "certificate", c.ID, other, approvalAlert{}); err != nil {
		return err
	}
	var want approvalAlert
	if need != nil && len(need.Missing) > 0 {
		// Compare grants at the exact order instant above. For a changing
		// CA clock estimate, store the alert at the same precision as its
		// RFC3339 message so subsecond jitter cannot undo a personal clear.
		if plan.shift != 0 {
			need.NeededBy = need.NeededBy.Truncate(time.Second)
		}
		want = renewalApprovalAlert(c, need)
	}
	if err := s.syncApprovalAlert(ctx, "certificate", c.ID, condition, want); err != nil {
		return err
	}
	pass.remember(work, revision, scopes, approvalAlert{})
	return nil
}

func (s *Service) renewalAdmitted(ctx context.Context, c store.Certificate, versionID string) (bool, error) {
	jobs, err := s.issueJobs(ctx, c.ID)
	if err != nil {
		return false, err
	}
	prefix := "issue:" + c.ID + ":after:" + versionID + ":"
	for _, job := range jobs {
		if (job.State == engine.JobQueued || job.State == engine.JobRunning) && strings.HasPrefix(job.IdempotencyKey, prefix) {
			_, err := s.Approvals.Check(ctx, s.DB.SQL(), job, issueScope(approval.ActionRenew, c))
			var parked *engine.Parked
			if errors.As(err, &parked) {
				return false, nil
			}
			return err == nil, err
		}
	}
	return false, nil
}

func renewalApprovalAlert(c store.Certificate, need *RenewalApproval) approvalAlert {
	what := make([]string, 0, len(need.Missing))
	for _, gap := range need.Missing {
		if gap.Binding == nil {
			what = append(what, "renewal")
		} else {
			what = append(what, fmt.Sprintf("delivery to %s (%s, binding %s)", gap.Binding.ConsumerName, gap.Binding.Kind, gap.Binding.ID))
		}
	}
	due := need.NeededBy.UTC().Format(time.RFC3339)
	ends := "there is no active standing approval"
	action := approval.ActionRenew
	if need.ActionGap() == approval.ActionDeliver {
		action = approval.ActionDeliver
	}
	evidence := map[string]any{"certificate": c.ID, "renewal_starts_at": due, "due_at": due, "approval_kind": "standing", "action": action}
	if need.CurrentExpiry != nil {
		expires := need.CurrentExpiry.UTC().Format(time.RFC3339)
		ends = "the current approval ends " + expires
		evidence["expires_at"] = expires
	} else if need.CurrentApproval {
		ends = "the current approval has no end date and does not cover all of this work"
	}
	return approvalAlert{
		message:  fmt.Sprintf("Certificate %s needs a standing approval by %s for %s; %s.", c.Name, due, strings.Join(what, ", "), ends),
		stored:   store.JSONString(need),
		evidence: evidence,
	}
}
