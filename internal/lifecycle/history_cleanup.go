package lifecycle

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/retention"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

const (
	historyBatch = 200
	// historyBatches bounds one pass, so that other writers get their turn. The
	// rest follows an hour later.
	historyBatches = 25
)

// CleanupHistory is one pass over old finished background checks and replaced
// endpoint results.
func (s *Service) CleanupHistory(ctx context.Context) error {
	if err := s.checkRestore(ctx); err != nil {
		if errors.Is(err, ErrConflict) {
			return nil
		}
		return err
	}
	var days *int
	run, err := s.cleanupDue(ctx, history, func(ctx context.Context, q store.Querier) (bool, error) {
		var err error
		days, err = historyDays(ctx, q)
		return days != nil, err
	})
	if err != nil || !run {
		return err
	}
	result := CleanupRun{At: s.Clock.Now()}
	more, stopped := true, false
	for n := 0; n < historyBatches && more; n++ {
		var deleted int
		if err := s.DB.Tx(ctx, func(tx *sql.Tx) error {
			if err := s.checkRestoreIn(ctx, tx); err != nil {
				return err
			}
			current, err := historyDays(ctx, tx)
			if err != nil {
				return err
			}
			if current == nil || *current != *days {
				deleted, more, stopped = 0, false, true // changed since the pass began
				return nil
			}
			deleted, more, err = retention.DeleteHistory(ctx, tx, result.At, *days, historyBatch)
			return err
		}); err != nil {
			return err
		}
		result.Records += deleted
	}
	again := result.At.Add(cleanupEvery)
	if more {
		again = result.At.Add(time.Hour)
	}
	if stopped {
		again = time.Time{}
	}
	return history.finish(ctx, s.DB.SQL(), result, again)
}

// HistoryReport says how long finished background checks stay.
type HistoryReport struct {
	CleanupSchedule
	// Days is omitted while they stay without limit.
	Days *int `json:"days"`
	// Stored counts the finished checks there are now.
	Stored int `json:"stored"`
}

// HistoryRetention returns the schedule for finished background checks.
func (a Acting) HistoryRetention(ctx context.Context) (HistoryReport, error) {
	var out HistoryReport
	if err := a.allow(authz.Manage); err != nil {
		return out, err
	}
	q := a.s.DB.SQL()
	err := requireGlobalAdministrator(ctx, q, a.who.ID)
	if err != nil {
		return out, err
	}
	if out.CleanupSchedule, err = history.read(ctx, q); err != nil {
		return out, err
	}
	if out.Days, err = historyDays(ctx, q); err != nil {
		return out, err
	}
	if out.Days == nil {
		out.Next = nil
	}
	out.Stored, err = retention.StoredHistory(ctx, q)
	return out, err
}
