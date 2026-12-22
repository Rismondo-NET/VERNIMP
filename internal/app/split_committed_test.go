package app

import (
	"bytes"
	"crypto/sha256"
	"database/sql"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/backup"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/instancelock"
	"github.com/Rismondo-NET/VERNIMP/internal/splitrecovery"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/tenancy"
)

func TestSplitConfirmInterruption(t *testing.T) {
	t.Parallel()
	seed := prepareRegisterSite(t, store.NewID("test"))
	for _, mode := range []string{"beforeConfirmation", "afterConfirmation"} {
		t.Run(mode, func(t *testing.T) {
			t.Parallel()
			seed.test(t, "exitAfter", mode)
		})
	}
}

// Only the reserved synthetic path proceeds through publication. No runtime starts.
func testCommittedCell(t *testing.T, a splitBackupAttempt, pin splitrecovery.FlipRef, reservation string, parent splitPreparedObservation, anchor *splitAnchorPin, crash splitCrashPoint) {
	t.Helper()
	ctx := t.Context()
	path := filepath.Join(filepath.Dir(a.path), splitStageDir, "platform.db")
	if !splitCanonicalVacant(filepath.Dir(a.path)) {
		t.Fatal("ambiguous platform publication")
	}
	for _, file := range []string{path, a.path} {
		if _, err := os.Lstat(file + ".erasures"); !errors.Is(err, os.ErrNotExist) {
			t.Fatal("unresolved ledger")
		}
	}
	lock, err := instancelock.AcquireOffline(path+".lock", nil)
	splitCheck(t, err)
	defer func() { splitCheck(t, lock.Release()) }()
	w, err := splitrecovery.ReadFlipWitness(ctx, a.dir, a.keys.Vault, pin)
	splitCheck(t, err)
	p := pin.Prepared
	i := p.Intent
	box, digest, err := splitrecovery.ReadRedundantKey(ctx, a.dir, filepath.Join(a.dir, "cell.key"), a.keys.Vault, p)
	defer clear(box.WrappedDEK)
	defer clear(box.Ciphertext)
	if err != nil || digest != pin.RedundantKeySHA256 {
		t.Fatal("redundant key readback failed")
	}
	if crash.Point == "beforeConfirmation" || crash.Point == "afterConfirmation" {
		exit := testObservedExit(parent)
		before, err := os.ReadFile(a.path + ".audit-anchor")
		splitCheck(t, err)
		if anchor.digest != sha256.Sum256(before) {
			t.Fatal("anchor differs from its pin")
		}
		after := crash.Point == "afterConfirmation"
		want := tenancy.ErrUnavailable
		fired := false
		restart := filepath.Join(parent.guard.restart.path, "migration.restart-ref")
		originalKeys := a.keys
		entries, err := os.ReadDir(reservation)
		splitCheck(t, err)
		if after {
			want = errFlipUnknown
			// A clock regression first observed by anchor.advance must
			// leave the durable decision and old anchor for inspection.
			fake := clock.NewFake(a.keys.Clock.Now())
			keys := *a.keys
			keys.Clock = proofClock{fake, func() {
				if !fired && splitrecovery.CheckFlipConfirmation(ctx, reservation, keys.Vault, w) == nil {
					fired = true
					fake.Advance(-48 * time.Hour)
				}
			}}
			a.keys = &keys
		} else {
			splitCheck(t, os.Rename(restart, restart+".held"))
		}
		if held := exit.witness.Load(); held == nil || *held != w || parent.guard.retained.Load() != nil {
			t.Fatal("initial reservation not transferred exclusively to writer exit")
		}
		if err := exit.confirmFlip(ctx, a, anchor); err != want || fired != after || exit.witness.Load() != nil {
			t.Fatal("interrupted confirmation did not consume the live reservation")
		}
		if after {
			a.keys = originalKeys
		} else {
			splitCheck(t, os.Rename(restart+".held", restart))
		}
		if exit.confirmFlip(ctx, a, anchor) != tenancy.ErrUnavailable {
			t.Fatal("confirmation replay after repair")
		}
		wantEntries := len(entries)
		if after {
			wantEntries++
		}
		if files, err := os.ReadDir(reservation); err != nil || len(files) != wantEntries {
			t.Fatal("unexpected supervisor records after interruption")
		}
		raw, err := os.ReadFile(a.path + ".audit-anchor")
		if err != nil || !bytes.Equal(raw, before) || (splitrecovery.CheckFlipConfirmation(ctx, reservation, a.keys.Vault, w) == nil) != after ||
			splitrecovery.CheckCompactReservation(ctx, reservation, a.keys.Vault, w) == nil {
			t.Fatal("interruption changed the wrong boundary")
		}
		return
	}
	platform, err := store.OpenReadOnly(ctx, path)
	splitCheck(t, err)
	defer func() {
		if platform != nil {
			splitCheck(t, platform.Close())
		}
	}()
	cell, err := store.OpenReadOnly(ctx, a.path)
	splitCheck(t, err)
	defer func() {
		if cell != nil {
			splitCheck(t, cell.Close())
		}
	}()
	observed, err := a.inspectFlip(ctx, cell, platform, w)
	splitCheck(t, err)
	if reservation == "" {
		return
	}
	observed.WitnessVerified = true
	observed.Progress = readSplitReservation(t, a, reservation, w)
	splitCheck(t, cell.Tx(ctx, func(tx *sql.Tx) error {
		wrong := parent.evidence
		wrong.ArchiveSHA256[0] ^= 1
		if backup.CheckCombinedAfterFlip(ctx, tx, a.receiptOptions(i), wrong) == nil || splitrecovery.DecideFlip(w, observed) != splitrecovery.Blocked {
			return errors.New("accepted changed archive")
		}
		return nil
	}))
	err = errors.Join(cell.Close(), platform.Close())
	cell, platform = nil, nil
	splitCheck(t, err)
	exit := testObservedExit(parent)
	splitCheck(t, exit.confirmFlip(ctx, a, anchor))
	if exit.confirmFlip(ctx, a, anchor) == nil || testObservedExit(parent).confirmFlip(ctx, a, anchor) == nil {
		t.Fatal("duplicate confirmation")
	}
	if anchor.seq != w.FlipHead.Seq || anchor.hash != w.FlipHead.Hash {
		t.Fatal("unconfirmed flip boundary")
	}
	observed.HistoryVerified = true
	observed.Progress = splitrecovery.FlipConfirmed
	if splitrecovery.DecideFlip(w, observed) != splitrecovery.FinishActivation {
		t.Fatal("confirmed flip not recognized")
	}
	// Parent remains alive throughout this test; no recovery from coordinator loss.
	splitCheck(t, splitrecovery.CheckFlipConfirmation(ctx, reservation, a.keys.Vault, w))
	compact := testCompactOriginal(t, a, reservation, w, anchor)
	testPlatformCopy(t, a, path, w, reservation, compact, crash)
	observed.Progress = 0
	if splitrecovery.DecideFlip(w, observed) != splitrecovery.Blocked {
		t.Fatal("missing progress accepted")
	}
}

// Only the lower-level interruption fixtures supply their own observation
// of the child exit. The coordinator tests must use the real exchange.
func testObservedExit(o splitPreparedObservation) *splitWriterExit {
	exit := &splitWriterExit{observation: o}
	exit.witness.Store(o.guard.retained.Swap(nil))
	return exit
}
