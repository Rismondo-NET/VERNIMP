package lifecycle

import (
	"context"
	"database/sql"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/engine"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// Schedule serializes this sample with the renewal pass. Relative delays
// survive a wall-clock step. Signed publication dates, grants and leases
// are absolute and must never be extended or brought forward here.
func (s *Service) correctRetryTimes(ctx context.Context) error {
	a := &s.approvalSchedule
	base := clock.Base(s.Clock)
	a.clockShift = 0
	if !a.clockBase.IsZero() {
		shift := base.Sub(a.clockBase)
		if shift.Abs() <= clock.StepTolerance {
			a.clockBase = base
			return nil
		}
		a.clockShift = shift
	}
	// Publication retries have no stored origin. The longest possible retry
	// is four minutes plus a quarter of that in jitter (crlRetryAt). At a
	// restart only an impossible deadline proves a correction. NULL is parked.
	if s.IssuingCA != nil {
		now := s.Clock.Now()
		const longest = 5 * time.Minute
		// Tx leaves no commit behind when nothing changes, so the first pass
		// after a start keeps a tenant's restore point.
		if err := s.DB.Tx(ctx, func(tx *sql.Tx) error {
			_, err := tx.ExecContext(ctx, `UPDATE issuing_ca_crl_failures SET next_retry_ms=min(next_retry_ms+?,?)
				WHERE next_retry_ms>? OR (next_retry_ms>? AND next_retry_ms<=?)`,
				a.clockShift.Milliseconds(), store.Ms(now.Add(longest)), store.Ms(now.Add(longest)),
				store.Ms(now.Add(-a.clockShift)), store.Ms(now))
			return err
		}); err != nil {
			return err
		}
	}
	a.clockBase = base
	a.nextCleanup, a.nextManagedProbe, a.nextNetworkCheck = time.Time{}, time.Time{}, time.Time{}
	a.probed = nil
	return nil
}

// Move only the current failure, and only if nobody has retried or replaced
// it. Without a previous elapsed reading allow its full spacing once.
func (s *Service) correctRenewalWait(ctx context.Context, j *engine.Job, now time.Time) (bool, error) {
	origin := j.Updated
	shift := s.approvalSchedule.clockShift
	if shift != 0 && !origin.After(now.Add(-shift)) && (shift > 0 || origin.After(now)) {
		origin = origin.Add(shift)
	} else if origin.After(now.Add(clock.StepTolerance)) {
		origin = now
	} else {
		return true, nil
	}

	var n int64
	err := s.DB.Tx(ctx, func(tx *sql.Tx) error {
		r, err := tx.ExecContext(ctx, `UPDATE jobs SET updated_ms=? WHERE id=? AND state=? AND updated_ms=?`,
			store.Ms(origin), j.ID, j.State, store.Ms(j.Updated))
		if err != nil {
			return err
		}
		n, err = r.RowsAffected()
		return err
	})
	if err != nil || n == 0 {
		return false, err
	}
	j.Updated = origin
	return true, nil
}
