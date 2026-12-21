package app

import (
	"context"
	"crypto/sha256"
	"os"
	"path/filepath"
	"sync/atomic"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/instancelock"
	"github.com/Rismondo-NET/VERNIMP/internal/keystore"
	"github.com/Rismondo-NET/VERNIMP/internal/splitrecovery"
	"github.com/Rismondo-NET/VERNIMP/internal/tenancy"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

// run owns the private transport. It must start exactly one isolated writer,
// forward its proposal while the transaction waits, and return only after
// observing that process exit. Never infer a successful exit from a proposal.
type splitWriterRun func(context.Context, splitFlipWork, splitProposal) (*splitReceipt, error)

// The transport must return the actual process-local receipt after waiting.
// It cannot report success based on a still-running retention callback.
type splitProposal func(splitrecovery.FlipRef) (*splitReceipt, error)
type splitReceipt struct{ work *splitFlipWork }

// superviseMigration starts after the original lock has been released by
// the preparer. Neither an unacknowledged proposal nor a late callback can
// grant completion. Copies of the observation share a single dispatch.
// Retain must verify and persist the proposed heads before acknowledging.
// No failure is retryable, and even success leaves the service stopped.
func (o splitPreparedObservation) superviseMigration(ctx context.Context, anchor *splitAnchorPin, run splitWriterRun, retain func(splitStartExpectation) error) (err error) {
	g := o.guard
	if g == nil || g.dispatched.Swap(true) {
		return errFlipUnknown
	}
	work := o.flipWork()
	if ctx == nil || ctx.Err() != nil || anchor == nil || anchor.file == nil || run == nil || retain == nil ||
		work == (splitFlipWork{}) || !os.SameFile(anchor.file, g.anchor) || sha256.Sum256(anchor.raw) != work.Anchor ||
		anchor.seq != o.prepared.CombinedHead.Seq || anchor.hash != o.prepared.CombinedHead.Hash ||
		g.attempt.keys == nil || g.attempt.keys.Clock == nil || g.attempt.keys.Vault == nil ||
		o.progress.order.Spent.Plan.CheckWindow(g.attempt.keys.Clock.Now()) != nil {
		return errFlipUnknown
	}
	defer g.retained.Store(nil)
	if !run.exchange(ctx, work, o.retainFlip) {
		return errFlipUnknown
	}
	w := g.retained.Swap(nil)
	if w == nil {
		return errFlipUnknown
	}
	// Only the successful exchange transfers the witness out of the
	// shared observation. Its copies cannot confirm or publish the flip.
	exit := &splitWriterExit{observation: o}
	exit.witness.Store(w)
	if ctx.Err() != nil || !g.current() {
		return errFlipUnknown
	}
	a := g.attempt
	locks, err := instancelock.AcquireOfflineSet(a.path+".lock", []string{g.stage.path + ".lock"}, nil)
	if err != nil {
		return errFlipUnknown
	}
	defer func() {
		if locks.Release() != nil || ctx.Err() != nil || err != nil {
			err = errFlipUnknown
		}
	}()
	key, err := vault.Load(g.key.path, 1)
	if err != nil {
		return errFlipUnknown
	}
	defer key.Zero()
	a.keys = &keystore.Keystore{Vault: key, Clock: g.attempt.keys.Clock}
	if !g.current() || exit.confirmFlip(ctx, a, anchor) != nil || !g.current() {
		return errFlipUnknown
	}
	dir := g.reserved.path
	cell, err := a.compactOriginal(ctx, dir, *w, g.original.file, anchor)
	if err != nil || !g.current() {
		return errFlipUnknown
	}
	stage, err := a.readPreparing(ctx, *w, false)
	if err != nil || !os.SameFile(stage.main, g.stage.file) || !g.current() {
		return errFlipUnknown
	}
	pub, err := a.publishSplitPlatform(ctx, dir, *w, cell, stage)
	if err != nil {
		return errFlipUnknown
	}
	defer func() {
		if pub.release() != nil {
			err = errFlipUnknown
		}
	}()
	current := func() bool {
		if !g.current() || !pub.lock.MatchesOffline(pub.path()+".lock") || ctx.Err() != nil {
			return false
		}
		// Directory identity alone cannot detect an in-place change to
		// the installation key or loss of the redundant cell key.
		fresh, err := vault.Load(g.key.path, 1)
		if err != nil {
			return false
		}
		defer fresh.Zero()
		ref, err := splitrecovery.ReadRestartRef(ctx, g.restart.path, fresh, a.ref.InstallationID)
		if err != nil || ref != w.Ref {
			return false
		}
		got, err := splitrecovery.ReadFlipWitness(ctx, a.dir, fresh, ref)
		if err != nil || got != *w {
			return false
		}
		path := filepath.Join(a.dir, "cell.key")
		box, digest, err := splitrecovery.ReadRedundantKey(ctx, a.dir, path, fresh, ref.Prepared)
		clear(box.WrappedDEK)
		clear(box.Ciphertext)
		return err == nil && digest == ref.RedundantKeySHA256 && sha256.Sum256([]byte(path)) == ref.RedundantKeyPathSHA256
	}
	if _, err := pub.confirm(ctx); err != nil || !current() {
		return errFlipUnknown
	}
	acknowledged := false
	err = pub.finish(ctx, func(first splitStartExpectation) error {
		if acknowledged || first.Plan != w.Ref.Digest || !current() ||
			retain(first) != nil || !current() {
			return errFlipUnknown
		}
		acknowledged = true
		return nil
	})
	if err != nil || !acknowledged || !current() {
		return errFlipUnknown
	}
	return nil
}

// Close the callback on return, even when the writer never proposed.
// Wait for any in-flight retention before releasing the supervisor's keys.
// A response that only finishes while draining cannot authorize completion.
func (run splitWriterRun) exchange(ctx context.Context, work splitFlipWork, accept func(context.Context, splitrecovery.FlipRef) error) bool {
	// One I/O deadline spans launch, retention, reply and process exit.
	// The separate approval window is checked against the injected clock.
	scope, cancel := clock.WithTimeout(ctx, 2*time.Minute)
	var closed atomic.Bool
	done := make(chan struct{})
	defer func() {
		cancel()
		if closed.Swap(true) {
			<-done
		}
	}()
	want := &splitReceipt{work: &work}
	got, err := run(scope, work, func(ref splitrecovery.FlipRef) (*splitReceipt, error) {
		if closed.Swap(true) {
			return nil, tenancy.ErrUnavailable
		}
		defer close(done)
		if scope.Err() != nil {
			return nil, tenancy.ErrUnavailable
		}
		err := accept(scope, ref)
		if scope.Err() != nil {
			return nil, errFlipUnknown
		}
		if err != nil {
			return nil, err
		}
		return want, nil
	})
	return err == nil && got == want && scope.Err() == nil
}
