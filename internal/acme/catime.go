package acme

import (
	"context"
	"net/http"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// The Date header of every ACME response the server receives anyway is its
// second source of time. Before an unattended order the reading is refreshed
// when it is an hour old (ProbeClock).

const (
	// ClockStepTolerance is how far the clock may read before an earlier
	// reading of itself before that counts as a step back. Time synchronisation
	// steps by well under a second to a few seconds and a hypervisor resume by
	// seconds to a minute or two; a manual or hypervisor correction of a clock
	// that really was wrong is minutes at least. It is also the usual bound for
	// Kerberos and TLS clock error.
	ClockStepTolerance = clock.StepTolerance
	// ClockEvidenceAge is how long a reading of the CA's time is trusted. After
	// that a clock that read ahead is not planned on until the CA has been heard
	// again.
	ClockEvidenceAge = 24 * time.Hour
	// ClockProbeInterval is the least time between two requests made only to
	// read the CA's time, and how old a reading may be before an unattended
	// order asks for a new one. A clock that jumps by an amount that matters
	// jumps further than this.
	ClockProbeInterval = time.Hour

	clockHistory = 16
	// clockBurst groups the responses of one exchange. Within it the one that
	// accuses the clock least is believed, so that a single stale header does
	// not pause anything.
	clockBurst = time.Minute
	// dateResolution is how much an HTTP date drops.
	dateResolution = time.Second

	// ClockPlausibleOffset is how far the CA's Date and this clock may differ for
	// either to be believed. It is longer than the longest lifetime of a publicly
	// trusted certificate (398 days): a difference beyond it is not a clock that
	// drifted or was set to the wrong day, and no renewal time can be planned
	// from it. A larger difference pauses unattended renewal.
	ClockPlausibleOffset = 400 * 24 * time.Hour
	// clockLimit holds the differences to a range in which they can be added and
	// subtracted. A header can say any year.
	clockLimit = 100 * 365 * 24 * time.Hour

	// clockBackdate is how long before issuing a certificate a CA may date it:
	// an hour is usual and some date from the start of the day. clockSlack is the
	// error allowed on either side of that.
	clockBackdate = 24 * time.Hour
	clockSlack    = 10 * time.Minute
)

// Why a reading of the CA's time is not used.
const (
	// ClockImplausible: it differs from this clock by more than
	// ClockPlausibleOffset.
	ClockImplausible = "implausible"
	// ClockContradicted: the CA's own dating of its certificates disagrees with
	// its Date header.
	ClockContradicted = "certificate_dates"
)

// ClockTolerance is the difference between this clock and the CA's that matters
// for a certificate of the given lifetime: what backdating and ordinary skew do
// not explain.
func ClockTolerance(lifetime time.Duration) time.Duration {
	return max(lifetime/20, 2*time.Hour)
}

// ClockEstimate bounds how far this server's clock is from the CA's: this clock
// minus the CA's lies between Low and High. Positive is ahead.
type ClockEstimate struct {
	Low, High time.Duration
	// At is this server's reading when the observation arrived.
	At time.Time
}

// Offset is the middle of the bounds.
func (e ClockEstimate) Offset() time.Duration { return e.Low + (e.High-e.Low)/2 }

// Uncertainty is half the width of the bounds: half the round trip and half the
// resolution of the header.
func (e ClockEstimate) Uncertainty() time.Duration { return (e.High - e.Low) / 2 }

// proven is the least difference the bounds allow.
func (e ClockEstimate) proven() time.Duration { return max(e.Low, -e.High, 0) }

// Implausible says that the difference is beyond ClockPlausibleOffset.
func (e ClockEstimate) Implausible() bool { return e.proven() > ClockPlausibleOffset }

// between is a minus b, held to clockLimit either way.
func between(a, b time.Time) time.Duration { return min(max(a.Sub(b), -clockLimit), clockLimit) }

// EstimateClock reads the observations of one CA, newest first. There is no
// estimate when there is no observation, or when this clock has been set back
// since the newest one: it then describes a clock that no longer exists.
func EstimateClock(observations []store.CATimeObservation, now time.Time) (ClockEstimate, bool) {
	var best ClockEstimate
	var newest time.Time
	for _, o := range observations {
		if o.Received.Before(o.Sent) {
			continue // the clock was stepped during the request
		}
		// The CA wrote the header between Sent and Received, and its clock then
		// read at least Date and less than a second more.
		e := ClockEstimate{Low: between(o.Sent, o.Date) - dateResolution, High: between(o.Received, o.Date), At: o.Received}
		if newest.IsZero() {
			if now.Before(o.Received.Add(-ClockStepTolerance)) {
				return ClockEstimate{}, false
			}
			newest, best = o.Received, e
			continue
		}
		if o.Received.Sub(newest).Abs() > clockBurst {
			break
		}
		if e.proven() < best.proven() {
			best = e
		}
	}
	return best, !newest.IsZero()
}

// observeDate records the CA's time of one response. A header that a cache
// served again says nothing about the present and is not recorded.
func (s *Issuer) observeDate(ctx context.Context, caProfileID string, sent, received time.Time, h http.Header) {
	if age := h.Get("Age"); age != "" && age != "0" {
		return
	}
	header := h.Get("Date")
	if header == "" {
		return
	}
	date, err := http.ParseTime(header)
	if err != nil || date.IsZero() {
		if s.Log != nil {
			s.Log.Warn("the CA sent a Date header that cannot be read as a time; it is ignored", "ca_profile", caProfileID, "date", header[:min(len(header), 64)])
		}
		return
	}
	// The response has arrived: it is recorded even if the step that asked for
	// it is being cancelled. Failing to record it must not fail the call.
	err = store.AddCATimeObservation(context.WithoutCancel(ctx), s.DB.SQL(), caProfileID,
		store.CATimeObservation{Sent: sent, Received: received, Date: date}, clockHistory)
	if err != nil && s.Log != nil {
		s.Log.Warn("the CA's time could not be recorded", "ca_profile", caProfileID, "error", err.Error())
	}
}

// ClockReading is an estimate and whether it may be planned on.
type ClockReading struct {
	ClockEstimate
	// Distrust is why it may not: ClockImplausible or ClockContradicted. It is
	// empty for a reading that nothing speaks against.
	Distrust string
}

// ReadClock is the current reading of the CA's time for one CA profile.
//
// The header alone is not believed against the CA's own signature: what it read
// when a certificate was issued has to agree with the date the CA put in that
// certificate, and it may not claim a time before a certificate that the CA has
// already issued. A CA whose certificates say nothing yet is believed.
func ReadClock(ctx context.Context, q store.Querier, caProfileID string, now time.Time) (ClockReading, bool, error) {
	var out ClockReading
	observations, err := store.CATimeObservations(ctx, q, caProfileID)
	if err != nil {
		return out, false, err
	}
	e, ok := EstimateClock(observations, now)
	if !ok {
		return out, false, nil
	}
	out.ClockEstimate = e
	if e.Implausible() {
		out.Distrust = ClockImplausible
		return out, true, nil
	}
	date, notBefore, checked, err := store.CADating(ctx, q, caProfileID)
	if err != nil {
		return out, false, err
	}
	if age := between(date, notBefore); checked && (age < -clockSlack || age > clockBackdate+clockSlack) {
		out.Distrust = ClockContradicted
	}
	newest, err := store.NewestNotBefore(ctx, q, caProfileID)
	if err != nil {
		return out, false, err
	}
	// The CA's time when the reading arrived.
	if !newest.IsZero() && e.At.Add(-e.Offset()).Add(clockSlack).Before(newest) {
		out.Distrust = ClockContradicted
	}
	return out, true, nil
}

// Ended says that a version is not to be written anywhere any more: this
// server's clock has reached the end of its validity, or the CA's time has, where
// that is believed and was heard within one lifetime of the version. A clock that
// is wrong then leaves what is there rather than writing an expired certificate.
func Ended(ctx context.Context, q store.Querier, caProfileID string, notBefore, notAfter, now time.Time) (bool, error) {
	if !now.Before(notAfter) {
		return true, nil
	}
	r, ok, err := ReadClock(ctx, q, caProfileID, now)
	if err != nil || !ok || r.Distrust != "" || now.Sub(r.At) > notAfter.Sub(notBefore) {
		return false, err
	}
	return !now.Add(-r.Offset()).Before(notAfter), nil
}

// recordIssueDate keeps what the CA's Date header read for the version of an
// order beside it. Only a header received since the finalise of that order says
// when it was issued; an order collected long afterwards records none.
func (s *Issuer) recordIssueDate(ctx context.Context, q store.Querier, caProfileID, versionID string, finalizeSent time.Time) error {
	observations, err := store.CATimeObservations(ctx, q, caProfileID)
	if err != nil || len(observations) == 0 || finalizeSent.IsZero() {
		return err
	}
	newest, now := observations[0], s.Clock.Now()
	if newest.Received.Before(finalizeSent) || now.Before(finalizeSent) || now.Sub(finalizeSent) >= ClockProbeInterval {
		return nil
	}
	return store.SetVersionCADate(ctx, q, versionID, newest.Date)
}
