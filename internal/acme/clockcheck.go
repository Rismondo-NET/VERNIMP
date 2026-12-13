package acme

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/approval"
	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/engine"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// Why unattended ordering is stopped for a certificate.
const (
	// ClockStopImplausible: the CA's Date and this clock are too far apart for
	// either to be believed.
	ClockStopImplausible = "implausible_time"
	// ClockStopLate: two versions in a row were ordered on a clock that read
	// more than three quarters of a lifetime past the version before. It applies
	// only while the CA's time is not known.
	ClockStopLate = "late_orders"
	// ClockStopRepeated: an unattended order followed the version before within
	// a sixth of a lifetime of the CA's time. Like ClockStopLate it applies only
	// while the CA's time is not known.
	ClockStopRepeated = "repeated_orders"
	// ClockStopLimit: orderLimit unattended orders within half a lifetime, or
	// namesBudget orders for the same names within namesWindow. It applies
	// whatever any clock says and lifts itself.
	ClockStopLimit = "order_limit"
)

// orderLimit is the most unattended orders one certificate is given within half
// its lifetime on this server's clock, whatever the CA's time says: the bound
// that holds when every other judgement about time is wrong. Ordinary renewals
// follow one another no sooner than a third of a lifetime less a twentieth of
// skew, so a server that works does not reach it. An early replacement the CA
// asked for counts like any other.
const orderLimit = 2

// Public CAs also limit the certificates for one exact set of names: Let's
// Encrypt allows five in seven days. Before an unattended order, the orders of
// every certificate here for that set at the same ACME server (the same
// directory URL) are counted, and the limit is one below,
// which leaves room for an issuance a person asks for. It does not apply to a
// lifetime under namesBudgetFrom: such a certificate is renewed more often than
// that by a server that works, and would expire. No CA with that limit issues
// one so short.
const (
	namesWindow     = 7 * 24 * time.Hour
	namesBudget     = 4
	namesBudgetFrom = 5 * 24 * time.Hour
)

// ClockCheck is what the clock allows for one certificate.
type ClockCheck struct {
	Estimate ClockEstimate
	// Measured says that there is an estimate; it may still not be one to act on.
	Measured bool
	// Ahead and Behind say that the clock is wrong by more than matters for
	// this certificate, by a reading that renewal is planned on.
	Ahead, Behind bool
	// Distrust is why the reading is not used (see ClockReading). Accuses says
	// that, believed, it would call this clock wrong.
	Distrust string
	Accuses  bool
	// Stop is why no unattended order may be placed, empty if one may. ByNames
	// says that a ClockStopLimit rests on the orders for the same names.
	Stop    string
	ByNames bool
	// Unconfirmed: the last thing the CA said was that the clock is wrong, and
	// that is not acted on but has not been disproved.
	Unconfirmed bool
	// LastOrdered is when this server sent the order for the newest version, on
	// its own clock, and LastNotBefore the date the CA gave that version.
	LastOrdered, LastNotBefore time.Time

	now time.Time
}

// CATime is this moment on the CA's clock when this server's is wrong by an
// amount that matters, and this server's reading otherwise.
func (c ClockCheck) CATime() time.Time {
	if c.Ahead || c.Behind {
		return c.now.Add(-c.Estimate.Offset())
	}
	return c.now
}

// Shift is what is added to a time the CA dated to get this server's reading of
// that moment, so that a wrong clock plans on the CA's time. It is zero for a
// clock that is right.
func (c ClockCheck) Shift() time.Duration {
	if c.Ahead || c.Behind {
		return c.Estimate.Offset()
	}
	return 0
}

// Evidence is what a stop is explained with: the reason and the clocks it rests
// on.
func (c ClockCheck) Evidence() map[string]any {
	out := map[string]any{"reason": c.Stop}
	if c.ByNames {
		out["limit"] = "names"
	}
	if !c.LastOrdered.IsZero() {
		out["serverOrderedAt"] = c.LastOrdered.UTC().Format(time.RFC3339)
	}
	if !c.LastNotBefore.IsZero() {
		out["certificateNotBefore"] = c.LastNotBefore.UTC().Format(time.RFC3339)
	}
	switch {
	case !c.Measured:
		out["dateHeader"] = "not_heard"
	case c.Distrust != "":
		out["dateHeader"] = "not_used"
	case c.Ahead:
		out["dateHeader"], out["difference"] = "ahead", About(c.Estimate.Offset())
	case c.Behind:
		out["dateHeader"], out["difference"] = "behind", About(c.Estimate.Offset())
	case c.Unconfirmed:
		out["dateHeader"] = "old"
	default:
		out["dateHeader"] = "agrees"
	}
	return out
}

// Parked is the stop as the state of a job.
func (c ClockCheck) Parked(caProfileID string) *engine.Parked {
	if c.Stop == "" {
		return nil
	}
	evidence := c.Evidence()
	evidence["caProfileId"] = caProfileID
	return &engine.Parked{Code: cause.ClockOffset, Evidence: evidence,
		Reason: cause.Sentence(cause.Cause{Code: cause.ClockOffset, Evidence: evidence}, false)}
}

// About is a duration in the words of an operator, without its sign.
func About(d time.Duration) string {
	d = d.Abs()
	n, unit := int(d.Round(time.Minute)/time.Minute), "minute"
	switch {
	case d >= 48*time.Hour:
		n, unit = int(d.Round(24*time.Hour)/(24*time.Hour)), "day"
	case d >= 2*time.Hour:
		n, unit = int(d.Round(time.Hour)/time.Hour), "hour"
	}
	if n != 1 {
		unit += "s"
	}
	return fmt.Sprintf("%d %s", n, unit)
}

// orderedVersion is a version beside the order that produced it.
type orderedVersion struct {
	notBefore, notAfter, ordered time.Time // ordered is on this server's clock
	unattended, early, setback   bool
}

func (v orderedVersion) lifetime() time.Duration { return v.notAfter.Sub(v.notBefore) }

// ahead says that the clock that ordered the version read later than the CA's
// date for it by more than matters.
func (v orderedVersion) ahead() bool {
	return !v.ordered.IsZero() && v.ordered.Sub(v.notBefore) > ClockTolerance(v.lifetime())
}

// late says that the order was placed on a clock that is ahead and read more
// than three quarters of a lifetime past the previous version's start.
func (v orderedVersion) late(previous orderedVersion) bool {
	return v.ahead() && v.ordered.Sub(previous.notBefore) > v.lifetime()*3/4
}

// recentVersions returns the newest versions of a certificate, newest first.
func (s *Issuer) recentVersions(ctx context.Context, certificateID string, limit int) ([]orderedVersion, error) {
	rows, err := s.DB.SQL().QueryContext(ctx, `SELECT v.not_before_ms,v.not_after_ms,v.early_replacement,v.clock_setback_ms,o.finalize_sent_ms,j.params
		FROM versions v LEFT JOIN acme_orders o ON o.id=v.order_id LEFT JOIN jobs j ON j.id=o.job_id
		WHERE v.certificate_id=? ORDER BY v.created_ms DESC, v.rowid DESC LIMIT ?`, certificateID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []orderedVersion
	for rows.Next() {
		var nb, na int64
		var early bool
		var setback, ordered sql.NullInt64
		var params sql.NullString
		if err := rows.Scan(&nb, &na, &early, &setback, &ordered, &params); err != nil {
			return nil, err
		}
		v := orderedVersion{notBefore: store.T(nb), notAfter: store.T(na), ordered: store.FromNullMs(ordered), early: early, setback: setback.Valid}
		var p map[string]string
		if params.Valid && json.Unmarshal([]byte(params.String), &p) == nil {
			v.unattended = p["action"] == approval.ActionRenew
		}
		out = append(out, v)
	}
	return out, rows.Err()
}

// ordersForNames counts the orders sent, between two times on this server's
// clock, to the ACME server of a CA profile for any certificate with exactly
// these names.
func (s *Issuer) ordersForNames(ctx context.Context, caProfileID string, names []string, after, before time.Time) (int, error) {
	rows, err := s.DB.SQL().QueryContext(ctx, `SELECT c.names FROM acme_orders o JOIN certificates c ON c.id=o.certificate_id
		JOIN ca_profiles p ON p.id=o.ca_profile_id
		WHERE o.finalize_sent_ms>? AND o.finalize_sent_ms<? AND p.directory_url=(SELECT directory_url FROM ca_profiles WHERE id=?)`,
		store.Ms(after), store.Ms(before), caProfileID)
	if err != nil {
		return 0, err
	}
	defer rows.Close()
	n := 0
	for rows.Next() {
		var text string
		if err := rows.Scan(&text); err != nil {
			return 0, err
		}
		var other []string
		if err := json.Unmarshal([]byte(text), &other); err != nil {
			return 0, err
		}
		if sameNames(names, other) {
			n++
		}
	}
	return n, rows.Err()
}

// CheckClock decides, from what the CA last said about time and from the dates
// of the versions, whether this clock is wrong and whether an unattended order
// may be placed for a certificate. It reads only what is stored. A certificate
// without a version has nothing to renew and is not checked.
func (s *Issuer) CheckClock(ctx context.Context, c store.Certificate) (ClockCheck, error) {
	out := ClockCheck{now: s.Clock.Now()}
	versions, err := s.recentVersions(ctx, c.ID, 4*orderLimit)
	if err != nil || len(versions) == 0 {
		return out, err
	}
	reading, measured, err := ReadClock(ctx, s.DB.SQL(), c.CAProfileID, out.now)
	if err != nil {
		return out, err
	}
	out.Estimate, out.Measured, out.Distrust = reading.ClockEstimate, measured, reading.Distrust
	latest := versions[0]
	lifetime := latest.lifetime()
	out.LastOrdered, out.LastNotBefore = latest.ordered, latest.notBefore
	// current: the CA has said recently what time it is, and nothing speaks
	// against it.
	current := false
	if measured {
		tolerance, age := ClockTolerance(lifetime), out.now.Sub(out.Estimate.At)
		ahead, behind := out.Estimate.Low > tolerance, out.Estimate.High < -tolerance
		out.Accuses = ahead || behind
		if out.Distrust == "" {
			current = age <= ClockEvidenceAge
			out.Ahead = ahead && current
			// An old reading of a clock that is behind can only bring a renewal
			// forward, so it is planned on for as long as a version lives: a
			// certificate whose CA is asked only when it renews must not fall back
			// to the slow clock before then. An old reading of a clock that is
			// ahead would postpone one, so it is not used.
			out.Behind = behind && age <= lifetime
		}
		out.Unconfirmed = out.Accuses && !out.Ahead && !out.Behind
	}

	// An order recorded ahead of this clock counts too: setting the clock back
	// does not start the bound over. One recorded further ahead than the window
	// is not counted, or a clock that had been far ahead would stop renewal for
	// as long as it had been.
	within := lifetime / 2
	ordered := 0
	for _, v := range versions {
		if v.unattended && !v.ordered.IsZero() && out.now.Sub(v.ordered).Abs() < within {
			ordered++
		}
	}
	sameName := 0
	if lifetime >= namesBudgetFrom {
		if sameName, err = s.ordersForNames(ctx, c.CAProfileID, c.Names, out.now.Add(-namesWindow), out.now.Add(min(within, namesWindow))); err != nil {
			return out, err
		}
	}
	switch {
	case out.Distrust == ClockImplausible:
		out.Stop = ClockStopImplausible
	case !current && len(versions) > 2 && !latest.setback && latest.late(versions[1]) && versions[1].late(versions[2]):
		out.Stop = ClockStopLate
	// No more than one unattended order for each sixth of a lifetime of the
	// CA's time, measured in the versions' own dates. A correct clock never
	// comes near it (an ordinary order waits a third). A set-back that has been
	// seen since means the offset the order carried is gone.
	case !current && len(versions) > 1 && latest.unattended && !latest.early && !latest.setback && latest.ahead() &&
		latest.notBefore.Sub(versions[1].notBefore) < lifetime/6:
		out.Stop = ClockStopRepeated
	case ordered >= orderLimit:
		out.Stop = ClockStopLimit
	case sameName >= namesBudget:
		out.Stop, out.ByNames = ClockStopLimit, true
	}
	return out, nil
}
