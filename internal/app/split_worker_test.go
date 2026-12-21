package app

import (
	"context"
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

func TestSplitFlipWorker(t *testing.T) {
	t.Parallel()
	seed := prepareRegisterSite(t, store.NewID("test"))
	for _, mode := range []string{"lostReply", "lostAfterAck", "lostHandoff", "expired", "cancelled", "lostWitness", "lostArchive", "lostAnchor", "stageLedger"} {
		t.Run(mode, func(t *testing.T) {
			t.Parallel()
			seed.test(t, "exitBefore", "worker/"+mode)
		})
	}
}

func checkFlipWorker(t *testing.T, a splitBackupAttempt, in splitExitInput, o splitPreparedObservation, anchor *splitAnchorPin, mode string) {
	t.Helper()
	ctx := t.Context()
	want := o.flipWork()
	unexpected := func(splitrecovery.FlipRef) error {
		t.Fatal("invalid worker reached supervisor")
		return tenancy.ErrUnavailable
	}
	key := filepath.Join(a.dir, "cell.key")
	if mode == "lostReply" {
		refused := func(err error) {
			t.Helper()
			if _, stat := os.Lstat(key); err != tenancy.ErrUnavailable || !errors.Is(stat, os.ErrNotExist) {
				t.Fatal("invalid request reached publication")
			}
		}
		cancelled, cancel := context.WithCancel(ctx)
		cancel()
		refused(a.flipOriginal(cancelled, in.Ref, want, unexpected))
		refused(a.flipOriginal(ctx, in.Ref, want, nil))
		bad := in.Ref
		bad.Digest = store.NewID("wrong")
		refused(a.flipOriginal(ctx, bad, want, unexpected))
		for _, path := range []string{a.path, o.guard.stage.path} {
			lock, err := instancelock.AcquireOffline(path+".lock", nil)
			splitCheck(t, err)
			refused(a.flipOriginal(ctx, in.Ref, want, unexpected))
			splitCheck(t, lock.Release())
		}
		expired := a
		keys := *a.keys
		keys.Clock = clock.NewFake(a.keys.Clock.Now().Add(time.Hour))
		expired.keys = &keys
		refused(expired.flipOriginal(ctx, in.Ref, want, unexpected))
		for _, change := range []func(*splitFlipWork){
			func(w *splitFlipWork) { w.Original[0] ^= 1 },
			func(w *splitFlipWork) { w.Directory[0] ^= 1 },
			func(w *splitFlipWork) { w.Prepared.PlatformHead.Seq++ },
			func(w *splitFlipWork) { w.Order[0] ^= 1 },
			func(w *splitFlipWork) { w.Anchor[0] ^= 1 },
			func(w *splitFlipWork) { w.Combined[0] ^= 1 },
			func(w *splitFlipWork) { w.Receipt[0] ^= 1 },
			func(w *splitFlipWork) { w.Archive[0] ^= 1 },
		} {
			w := want
			change(&w)
			refused(a.flipOriginal(ctx, in.Ref, w, unexpected))
		}
	}
	// The supervisor saved the real witness, then the reply or an
	// essential recovery input was lost before the writer could commit.
	var pin splitrecovery.FlipRef
	scope, cancel := context.WithCancel(ctx)
	defer cancel()
	var lost string
	propose := func(p splitrecovery.FlipRef) error { return o.retainFlip(ctx, p) }
	worker := func() error {
		return a.flipOriginal(scope, in.Ref, want, func(p splitrecovery.FlipRef) error {
			if pin != (splitrecovery.FlipRef{}) || propose(p) != nil {
				t.Fatal("missing or repeated handoff")
			}
			pin = p
			switch mode {
			case "lostReply":
				return errors.New("lost acknowledgement")
			case "expired":
				a.keys.Clock.(*clock.Fake).Advance(time.Hour)
			case "cancelled":
				cancel()
			case "lostHandoff":
				lost = filepath.Join(a.dir, "migration.handoff")
			case "lostWitness":
				lost = filepath.Join(a.dir, "migration.flip")
			case "lostAnchor":
				lost = a.path + ".audit-anchor"
			case "lostArchive":
				lost = o.evidence.ArchivePath
			case "lostAfterAck":
				lost = key
			case "stageLedger":
				splitCheck(t, os.WriteFile(o.guard.stage.path+".erasures", nil, 0600))
			default:
				t.Fatal("unknown failure point")
			}
			if lost != "" {
				splitCheck(t, os.Rename(lost, lost+".held"))
			}
			return nil
		})
	}
	var err error
	supervised := mode == "lostAnchor" || mode == "lostWitness" || mode == "lostReply"
	if supervised {
		var held *instancelock.Lock
		run := func(_ context.Context, work splitFlipWork, accept splitProposal) (*splitReceipt, error) {
			if work != want || pin != (splitrecovery.FlipRef{}) {
				t.Fatal("invalid writer dispatch")
			}
			var receipt *splitReceipt
			propose = func(ref splitrecovery.FlipRef) error {
				var err error
				receipt, err = accept(ref)
				return err
			}
			if worker() != errFlipUnknown || o.guard.retained.Load() == nil {
				t.Fatal("lost the reserved proposal")
			}
			if lost != "" {
				splitCheck(t, os.Rename(lost+".held", lost))
				lost = ""
			}
			if mode != "lostReply" {
				db := a.path
				if mode == "lostWitness" {
					db = o.guard.stage.path
				}
				var e error
				held, e = instancelock.AcquireOffline(db+".lock", nil)
				splitCheck(t, e)
			}
			// A faulty transport claims success after a rolled-back writer.
			// Neither the claim nor the retained proposal permits activation.
			return receipt, nil
		}
		reject := func(splitStartExpectation) error {
			t.Fatal("rolled back writer reached acknowledgement")
			return errFlipUnknown
		}
		duplicate := o
		err = o.superviseMigration(ctx, anchor, run, reject)
		if held != nil {
			splitCheck(t, held.Release())
		}
		if o.guard.retained.Load() != nil || duplicate.superviseMigration(ctx, anchor, run, reject) != errFlipUnknown ||
			!splitCanonicalVacant(filepath.Dir(a.path)) {
			t.Fatal("failed handoff rearmed completion")
		}
	} else {
		err = worker()
	}
	if err != errFlipUnknown || pin.Prepared != want.Prepared {
		t.Fatal("ambiguous response lost")
	}
	if a.flipOriginal(ctx, in.Ref, want, unexpected) != tenancy.ErrUnavailable {
		t.Fatal("replayed after lost acknowledgement")
	}
	if mode == "lostAfterAck" {
		if _, err := os.Lstat(key); !errors.Is(err, os.ErrNotExist) {
			t.Fatal("reconstructed missing key after a prior attempt")
		}
	}
	// Restore only the displaced fixture to inspect the SQL rollback.
	if mode == "stageLedger" {
		splitCheck(t, os.Rename(o.guard.stage.path+".erasures", o.guard.stage.path+".held"))
	}
	if lost != "" {
		splitCheck(t, os.Rename(lost+".held", lost))
	}
	restart, err := splitrecovery.ReadRestartRef(ctx, o.guard.restart.path, a.keys.Vault, in.Ref.InstallationID)
	if err != nil || restart != pin {
		t.Fatal("restart reference lost after rollback")
	}
	if !supervised && o.guard.retained.Load() == nil {
		t.Fatal("missing supervisor proposal")
	}
	lock, err := instancelock.AcquireOffline(a.path+".lock", nil)
	splitCheck(t, err)
	defer func() { splitCheck(t, lock.Release()) }()
	w, err := splitrecovery.ReadFlipWitness(ctx, a.dir, a.keys.Vault, pin)
	splitCheck(t, err)
	splitCheck(t, splitrecovery.CheckFlipReservation(ctx, o.guard.reserved.path, a.keys.Vault, w))
	stage, err := instancelock.AcquireOffline(o.guard.stage.path+".lock", nil)
	splitCheck(t, err)
	if testObservedExit(o).confirmFlip(ctx, a, anchor) == nil || o.guard.retained.Load() != nil ||
		splitrecovery.CheckFlipConfirmation(ctx, o.guard.reserved.path, a.keys.Vault, w) == nil ||
		anchor.seq != want.Prepared.CombinedHead.Seq || anchor.hash != want.Prepared.CombinedHead.Hash {
		t.Fatal("rolled back writer advanced the supervisor")
	}
	splitCheck(t, stage.Release())
	splitCheck(t, a.withPrepared(ctx, in.Intent, func(tx *sql.Tx, _ string, p splitrecovery.Prepared, _ backup.CombinedEvidence) error {
		if p != want.Prepared {
			return errors.New("worker lost the original boundary")
		}
		return store.CheckSplitInactive(ctx, tx, store.DatabaseRole{Role: "combined"}, in.Ref.InstallationID, in.Ref.AttemptID, in.Ref.ApprovalID)
	}))
}
