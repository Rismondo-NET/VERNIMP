package app

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"errors"
	"fmt"
	"os"

	"github.com/Rismondo-NET/VERNIMP/internal/approval"
	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/backup"
	"github.com/Rismondo-NET/VERNIMP/internal/splitrecovery"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

var errAnchorUnknown = errors.New("offline anchor outcome unknown")

type splitPreparedObservation struct {
	progress splitProgress
	prepared splitrecovery.Prepared
	evidence backup.CombinedEvidence
	combined [32]byte
	guard    *splitFlipGuard
}

// Only after a fresh successful preparation, under the original offline
// lock. The caller retains the preview anchor independently. Never infer
// permission to repeat a write from the register or the anchor file.
func (s splitPreviewSource) anchorPrepared(ctx context.Context, ready *splitFreshPreparation, anchor *splitAnchorPin, state, keyFile string) (splitPreparedObservation, error) {
	var zero, observation splitPreparedObservation
	if ready == nil || ready.used == nil || ready.used.Swap(true) {
		return zero, errAnchorRefused
	}
	dir, ref, intent := ready.dir, ready.ref, ready.prepared.Intent
	if ctx == nil || ctx.Err() != nil || s.keys == nil || s.keys.Clock == nil || s.keys.Vault == nil ||
		anchor == nil || anchor.file == nil || anchor.seq >= ref.ChainHead.Seq || ref.IntentRef != intent.IntentRef ||
		ref.InstallationID != s.installation || ref.ChainHead != intent.ChainHead || intent.ServerVersion != s.version {
		return zero, errAnchorRefused
	}
	file, err := os.Lstat(s.path)
	if err != nil || ready.file == nil || !os.SameFile(file, ready.file) {
		return zero, errAnchorRefused
	}
	a := splitBackupAttempt{path: s.path, dir: dir, keys: s.keys, ref: ref.IntentRef}
	guard, err := pinFlipGuard(a, file, state, keyFile)
	if err != nil {
		return zero, errAnchorRefused
	}
	// Authenticate the exact order with the pinned file. The independent
	// in-memory key must still verify the source and prepared pair below.
	key, err := vault.Load(guard.key.path, 1)
	if err != nil {
		return zero, errAnchorRefused
	}
	got, err := approval.ReadSplitHandoff(ctx, key, s.installation, ref.AttemptID, dir)
	key.Zero()
	if err != nil || got != ref {
		return zero, errAnchorRefused
	}
	previous := anchor.seq
	err = a.withPrepared(ctx, intent, func(tx *sql.Tx, _ string, p splitrecovery.Prepared, evidence backup.CombinedEvidence) error {
		row, err := s.progress(ctx, tx, ref, "staging_started", p.CombinedHead)
		if err != nil || p != ready.prepared || row.order.Intent != intent || row.phase.Revision != 3 {
			return errAnchorRefused
		}
		plan := row.order.Spent.Plan
		if anchor.seq != plan.H0.Seq || anchor.hash != plan.H0.Hash ||
			store.CheckSplitInactive(ctx, tx, store.DatabaseRole{Role: "combined"}, ref.InstallationID, ref.AttemptID, ref.ApprovalID) != nil {
			return errAnchorRefused
		}
		combined, err := splitrecovery.CombinedProjectionMAC(ctx, tx, s.keys.Vault, p)
		if err != nil || !guard.current() || plan.CheckWindow(s.keys.Clock.Now()) != nil {
			return errAnchorRefused
		}
		if err := anchor.advance(ctx, tx, a, p.CombinedHead); err != nil {
			return err
		}
		guard.anchor = anchor.file
		guard.digest = sha256.Sum256(anchor.raw)
		observation = splitPreparedObservation{row, p, evidence, combined, guard}
		return nil
	})
	if err != nil || ctx.Err() != nil {
		// advance clears the pin before writing. A failed close or unlock
		// can also occur after successful readback. Neither permits retry.
		if anchor.seq != previous {
			*anchor = splitAnchorPin{}
			return zero, errAnchorUnknown
		}
		return zero, errAnchorRefused
	}
	return observation, nil
}

// Consume this pin before any write. An uncertain result must not be retried.
func (p *splitAnchorPin) advance(ctx context.Context, tx *sql.Tx, a splitBackupAttempt, to audit.Head) error {
	if p == nil || ctx == nil || ctx.Err() != nil || tx == nil || a.keys == nil || a.keys.Clock == nil {
		return errAnchorRefused
	}
	head, err := splitSnapshotHead(ctx, tx)
	stamp := a.keys.Clock.Now().Unix()
	if err != nil || head != to || p.file == nil || to.Seq <= p.seq || stamp < p.stamp {
		return errAnchorRefused
	}
	got, err := pinSplitAnchor(ctx, tx, a.path)
	if err != nil || p.seq != got.seq || p.hash != got.hash || p.stamp != got.stamp || !os.SameFile(p.file, got.file) || !bytes.Equal(p.raw, got.raw) {
		return errAnchorRefused
	}
	f, err := os.OpenFile(a.path+".audit-anchor", os.O_WRONLY|os.O_APPEND, 0)
	if err != nil {
		return errAnchorRefused
	}
	info, err := f.Stat()
	if err != nil || !os.SameFile(p.file, info) || info.Size() != int64(len(p.raw)) || ctx.Err() != nil {
		f.Close()
		return errAnchorRefused
	}
	line := fmt.Sprintf("%d %s %d\n", to.Seq, to.Hash, stamp)
	if len(got.raw)+len(line) > splitAnchorLimit || audit.CheckSnapshot(ctx, tx, to.Seq, to.Hash) != nil {
		f.Close()
		return errAnchorRefused
	}
	*p = splitAnchorPin{}
	n, err := f.WriteString(line)
	syncErr := f.Sync()
	if f.Close() != nil || err != nil || n != len(line) || syncErr != nil {
		return errAnchorUnknown
	}
	next, err := pinSplitAnchor(ctx, tx, a.path)
	if err != nil || !os.SameFile(info, next.file) || !bytes.Equal(next.raw, append(got.raw, line...)) {
		return errAnchorUnknown
	}
	*p = next
	return nil
}
