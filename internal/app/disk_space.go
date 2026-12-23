package app

import (
	"context"
	"fmt"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/cause"
)

const (
	diskEvery   = time.Minute
	diskObject  = "storage"
	diskReserve = 1 << 30   // beside the databases, for work, logs and updates
	diskRecords = 128 << 20 // start records are small and may have a small volume
)

// A diskNeed is the free space below which directory is reported.
type diskNeed struct {
	directory string
	bytes     int64
}

// diskNeeds are the directories the running service writes. A backup and a
// start after a crash each need room for the databases once more, so the
// threshold grows with them.
func (a *App) diskNeeds() []diskNeed {
	database := a.Config.Database
	if a.cells() != nil {
		database = a.splitBase
	}
	needs := []diskNeed{{filepath.Dir(database), max(diskReserve, 2*a.liveBytes())}}
	if a.initialPair != nil && a.initialPair.live != nil {
		if dir := a.initialPair.live.directory(); dir != "" {
			needs = append(needs, diskNeed{dir, diskRecords})
		}
	}
	return needs
}

// diskWatch reports a volume that is almost full while writes still succeed.
// It writes only when the affected directories change, since a full disk is a
// bad time for more writes.
type diskWatch struct {
	low   []string // directories of the present alert
	known bool
}

func (a *App) watchDisk(ctx context.Context) {
	var w diskWatch
	for ctx.Err() == nil {
		if err := w.check(ctx, a); err != nil && ctx.Err() == nil {
			a.Log.Error("the free disk space could not be checked or recorded", "error", err.Error())
		}
		if a.Service.Clock.Sleep(ctx, diskEvery) != nil {
			return
		}
	}
}

func (w *diskWatch) check(ctx context.Context, a *App) error {
	free := a.diskFree
	if free == nil {
		free = freeSpace
	}
	var low, lines []string
	for i, need := range a.diskNeeds() {
		have, err := free(need.directory)
		if err != nil {
			return err
		}
		limit := need.bytes
		if slices.Contains(w.low, need.directory) {
			limit += limit / 4 // no alert that opens and closes around the threshold
		}
		if have < limit {
			low = append(low, need.directory)
			lines = append(lines, fmt.Sprintf("%s has %s free. The alert threshold is %s.", need.directory, mebibytes(have), mebibytes(need.bytes)))
			if i == 0 { // the volume of the databases
				if names := a.largestTenants(ctx); names != "" {
					lines = append(lines, names)
				}
			}
		}
	}
	if w.known && slices.Equal(low, w.low) {
		return nil
	}
	if len(low) == 0 {
		if err := a.Audit.CloseAlert(ctx, a.DB.SQL(), "system", diskObject, cause.DiskSpace); err != nil {
			return err
		}
	} else {
		a.Log.Warn("the server is running out of disk space", "directories", strings.Join(low, ", "))
		if err := a.Audit.RaiseAlert(ctx, a.DB.SQL(), "system", diskObject, cause.DiskSpace, strings.Join(lines, " ")); err != nil {
			return err
		}
	}
	w.low, w.known = low, true
	return nil
}

func mebibytes(n int64) string { return fmt.Sprintf("%d MiB", n>>20) }
