package app

import (
	"context"
	"database/sql"
	"os"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/splitrecovery"
	"github.com/Rismondo-NET/VERNIMP/internal/tenancy"
)

// The work between the admission and the role change, estimated from the time
// of one review, which reads the whole database once, and from its size: 50
// reviews for the checks and 150 ms per MiB for the copies. Measured from a few
// MB to 1 GB, idle, fully loaded and slowed down twentyfold, conversions took
// at most five sixths of it, or a few seconds.
const (
	splitReviews = 50
	splitPerMiB  = 150 * time.Millisecond
)

// splitWindowFits reports whether the conversion can end before its approval
// expires. After the admission an expired approval leaves the service stopped
// for inspection. A refusal before it changes nothing.
func splitWindowFits(review time.Duration, size int64, left time.Duration) bool {
	work := left - time.Duration(size>>20)*splitPerMiB
	return work > 0 && review <= work/splitReviews
}

// paceFits times the reading that a review does, on the running installation.
func (s splitPreviewSource) paceFits(ctx context.Context, tx *sql.Tx, actor string, window time.Duration) (bool, error) {
	began := s.keys.Clock.Now()
	info, err := os.Stat(s.path)
	if err != nil {
		return false, tenancy.ErrUnavailable
	}
	inspectSplitDatabase(ctx, tx, s.path, s.keys)
	if _, err := splitrecovery.PlanProjectionSHA256(ctx, tx, s.installation, actor); err != nil {
		return false, tenancy.ErrUnavailable
	}
	return splitWindowFits(s.keys.Clock.Now().Sub(began), info.Size(), window), nil
}
