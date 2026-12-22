package app

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"database/sql"
	"errors"
	"os"
	"path/filepath"

	"github.com/Rismondo-NET/VERNIMP/internal/approval"
	"github.com/Rismondo-NET/VERNIMP/internal/backup"
	"github.com/Rismondo-NET/VERNIMP/internal/instancelock"
	"github.com/Rismondo-NET/VERNIMP/internal/splitrecovery"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/tenancy"
)

var errFlipUnknown = errors.New("offline role change requires independent inspection")

// The supervisor sends these expectations once over a private channel after
// anchorPrepared. They contain no key material and cannot authorize a commit.
type splitFlipWork struct {
	Prepared                                                       splitrecovery.Prepared
	Original, Directory, Order, Anchor, Combined, Receipt, Archive [32]byte
}

func (o splitPreparedObservation) flipWork() splitFlipWork {
	g := o.guard
	if g == nil || g.used.Load() || !g.current() || g.anchor == nil {
		return splitFlipWork{}
	}
	return splitFlipWork{
		Prepared: o.prepared, Original: sha256.Sum256([]byte(g.attempt.path)),
		Directory: sha256.Sum256([]byte(g.attempt.dir)), Order: o.progress.orderSHA256,
		Anchor: g.digest, Combined: o.combined, Receipt: o.evidence.ReceiptSHA256, Archive: o.evidence.ArchiveSHA256,
	}
}

// No evidence from a previous or interrupted transfer may be adopted, even
// when the redundant key is missing. The attempt directory is single-use.
func freshFlipDirectory(dir string) bool {
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) != 4 {
		return false
	}
	for _, entry := range entries {
		switch entry.Name() {
		case "backup":
			if !entry.IsDir() {
				return false
			}
		case "migration.handoff", "migration.intent", "migration.prepared":
			if !entry.Type().IsRegular() {
				return false
			}
		default:
			return false
		}
	}
	return true
}

// The original lock spans the call. The stage lock spans the stage reader
// and original writer. Only the independent supervisor may acknowledge. After
// publication starts even a failure can leave external evidence. Never retry
// or proceed to activation on the strength of the writer's return value.
func (a splitBackupAttempt) flipOriginal(ctx context.Context, ref approval.SplitOrderRef, work splitFlipWork, retain func(splitrecovery.FlipRef) error) (err error) {
	i := work.Prepared.Intent
	if ctx == nil || ctx.Err() != nil || retain == nil || a.keys == nil || a.keys.Clock == nil || a.keys.Vault == nil ||
		i.IntentRef != a.ref || ref.IntentRef != a.ref || ref.ChainHead != i.ChainHead ||
		!filepath.IsAbs(a.path) || filepath.Clean(a.path) != a.path || !splitrecovery.ValidEvidenceDirectoryPath(a.dir) ||
		sha256.Sum256([]byte(a.path)) != work.Original || sha256.Sum256([]byte(a.dir)) != work.Directory {
		return tenancy.ErrUnavailable
	}
	lockPath := a.path + ".lock"
	info, err := os.Lstat(lockPath)
	if err != nil || !info.Mode().IsRegular() {
		return tenancy.ErrUnavailable
	}
	lock, err := instancelock.AcquireOffline(lockPath, nil)
	if err != nil {
		return tenancy.ErrUnavailable
	}
	started := false
	defer func() {
		if lock.Release() != nil || ctx.Err() != nil {
			err = tenancy.ErrUnavailable
		}
		if err != nil && started {
			err = errFlipUnknown
		}
	}()
	key := a.keys.Vault
	if saved, err := approval.ReadSplitHandoff(ctx, key, i.InstallationID, i.AttemptID, a.dir); err != nil || saved != ref {
		return tenancy.ErrUnavailable
	}
	return a.withPrepared(ctx, i, func(source *sql.Tx, stage string, p splitrecovery.Prepared, evidence backup.CombinedEvidence) (err error) {
		if p != work.Prepared || evidence.ReceiptSHA256 != work.Receipt || evidence.ArchiveSHA256 != work.Archive ||
			!ownsPlatformTx(ctx, source, a.path) {
			return tenancy.ErrUnavailable
		}
		s := splitPreviewSource{path: a.path, installation: i.InstallationID, version: i.ServerVersion, keys: a.keys}
		before, err := s.progress(ctx, source, ref, "staging_started", p.CombinedHead)
		if err != nil || before.order.Intent != i || before.phase.Revision != 3 || before.orderSHA256 != work.Order ||
			store.CheckSplitInactive(ctx, source, store.DatabaseRole{Role: "combined"}, i.InstallationID, i.AttemptID, i.ApprovalID) != nil {
			return tenancy.ErrUnavailable
		}
		anchor, err := pinSplitAnchor(ctx, source, a.path)
		if err != nil || anchor.seq != p.CombinedHead.Seq || anchor.hash != p.CombinedHead.Hash ||
			anchor.stamp > a.keys.Clock.Now().Unix() || anchor.digest != work.Anchor {
			return tenancy.ErrUnavailable
		}
		in := splitFlipInput{prepared: p, before: before, evidence: evidence, ref: ref}
		in.combined, err = splitrecovery.CombinedProjectionMAC(ctx, source, key, p)
		if err != nil || !hmac.Equal(in.combined[:], work.Combined[:]) {
			return tenancy.ErrUnavailable
		}
		in.references, err = store.SplitRetainedReferencesSHA256(ctx, source)
		if err != nil {
			return tenancy.ErrUnavailable
		}
		in.cellRefs, err = store.SplitCellReferencesMAC(ctx, source, key, i.AttemptID)
		if err != nil {
			return tenancy.ErrUnavailable
		}
		in.users, err = splitCellUsersMAC(ctx, source, key, p, false)
		if err != nil {
			return tenancy.ErrUnavailable
		}
		platform, err := store.OpenReadOnly(ctx, stage)
		if err != nil {
			return tenancy.ErrUnavailable
		}
		defer func() { err = errors.Join(err, platform.Close()) }()
		return platform.Tx(ctx, func(target *sql.Tx) error {
			return a.writeFlip(ctx, source, target, stage, in, anchor, &started, retain)
		})
	})
}

// Keep both verified predecessor snapshots open across the original commit.
func (a splitBackupAttempt) writeFlip(ctx context.Context, source, target *sql.Tx, stage string, in splitFlipInput, anchor splitAnchorPin, started *bool, retain func(splitrecovery.FlipRef) error) (err error) {
	p := in.prepared
	i := p.Intent
	key := a.keys.Vault
	snap := inspectSplitDatabase(ctx, target, stage, a.keys)
	if !ownsPlatformTx(ctx, target, stage) || !snap.Verified || snap.InstanceID != i.InstallationID ||
		snap.Role != (store.DatabaseRole{Role: "platform", Preparing: true}) || snap.SchemaVersion != in.before.order.Spent.Plan.SchemaVersion ||
		store.CheckSplitInactive(ctx, target, snap.Role, i.InstallationID, i.AttemptID, i.ApprovalID) != nil {
		return tenancy.ErrUnavailable
	}
	h, err := splitSnapshotHead(ctx, target)
	if err != nil || h != p.PlatformHead {
		return tenancy.ErrUnavailable
	}
	in.platformMAC, err = splitrecovery.PlatformInventoryMAC(ctx, target, key, p)
	if err != nil {
		return tenancy.ErrUnavailable
	}
	sealed, err := store.GetSealedTenantKey(ctx, target, i.TenantID, 1)
	if err != nil {
		return tenancy.ErrUnavailable
	}
	defer clear(sealed.WrappedDEK)
	defer clear(sealed.Ciphertext)
	writer, err := store.OpenExisting(ctx, a.path)
	if err != nil {
		return tenancy.ErrUnavailable
	}
	defer func() { err = errors.Join(err, writer.Close()) }()
	ledger, ok := pinSplitLedger(a.path)
	if !ok {
		return tenancy.ErrUnavailable
	}
	intact := func() bool {
		if platform, ok := splitLedgerFile(stage); !ok || platform != nil || !ledger.same(a.path) {
			return false
		}
		sum, err := splitClosedHash(a.path+".audit-anchor", anchor.file)
		now := a.keys.Clock.Now()
		return err == nil && sum == anchor.digest && now.Unix() >= anchor.stamp &&
			now.UnixMilli() >= in.before.phase.ChangedMS && in.before.order.Spent.Plan.CheckWindow(now) == nil &&
			splitCanonicalVacant(filepath.Dir(a.path)) && ctx.Err() == nil
	}
	if !intact() || !freshFlipDirectory(a.dir) {
		return tenancy.ErrUnavailable
	}
	*started = true
	keyPath := filepath.Join(a.dir, "cell.key")
	in.keyDigest, err = splitrecovery.WriteRedundantKey(ctx, a.dir, keyPath, key, p, sealed)
	if err != nil || !intact() {
		return tenancy.ErrUnavailable
	}
	return writer.Tx(ctx, func(tx *sql.Tx) error {
		return a.flipTx(ctx, writer, tx, source, target, in, func(w splitrecovery.FlipWitness) error {
			if !intact() || retain(w.Ref) != nil {
				return tenancy.ErrUnavailable
			}
			// A receipt describes the supervisor's last observation. Recheck
			// our own recovery inputs before allowing the commit.
			box, digest, err := splitrecovery.ReadRedundantKey(ctx, a.dir, keyPath, key, p)
			clear(box.WrappedDEK)
			clear(box.Ciphertext)
			if err != nil || digest != in.keyDigest {
				return tenancy.ErrUnavailable
			}
			if got, err := splitrecovery.ReadFlipWitness(ctx, a.dir, key, w.Ref); err != nil || got != w {
				return tenancy.ErrUnavailable
			}
			if got, err := approval.ReadSplitHandoff(ctx, key, i.InstallationID, i.AttemptID, a.dir); err != nil || got != in.ref {
				return tenancy.ErrUnavailable
			}
			if got, err := backup.ReadCombinedEvidence(ctx, source, a.receiptOptions(i)); err != nil || got != in.evidence || !intact() {
				return tenancy.ErrUnavailable
			}
			return nil
		})
	})
}
