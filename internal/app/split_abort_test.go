package app

import (
	"crypto/hmac"
	"database/sql"
	"errors"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/approval"
	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/backup"
	"github.com/Rismondo-NET/VERNIMP/internal/splitrecovery"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// Only the synthetic parent can exclude later effects. Keep both offline locks
// through the transaction and fresh readback; never resume normal operation.
func testAbortSplit(t *testing.T, a splitBackupAttempt, w splitrecovery.FlipWitness, observed splitrecovery.FlipEvidence, dir string, anchor *splitAnchorPin) {
	t.Helper()
	ctx := t.Context()
	p := w.Ref.Prepared
	i := p.Intent
	s := splitPreviewSource{path: a.path, installation: i.InstallationID, keys: a.keys}
	ref := approval.SplitOrderRef{IntentRef: i.IntentRef, Digest: w.Ref.Digest, ChainHead: i.ChainHead}
	b := p.CombinedHead
	now := store.Ms(a.keys.Clock.Now())
	phase := approval.SplitPhase{Phase: "aborted", Revision: 4, AdmittedMS: w.AdmittedMS, ChangedMS: now}
	event := audit.Event{Actor: "system:migration", Action: "migration.aborted", ObjectType: "split_attempt", ObjectID: i.AttemptID, Detail: map[string]any{"version": 1, "plan_sha256": ref.Digest, "backup_seq": b.Seq, "backup_hash": b.Hash}}
	terminal := store.SplitTerminal{AttemptID: i.AttemptID, InstallationID: i.InstallationID, ApprovalID: i.ApprovalID,
		Role: store.DatabaseRole{Role: "combined"}, InstanceID: i.InstallationID, To: phase.Phase,
		AdmittedMS: w.AdmittedMS, PreviousMS: w.ChangedMS, NextMS: now}
	check := func(tx *sql.Tx, x audit.Head) error {
		row, err := s.authenticatedRegister(ctx, tx, ref, "aborted", x)
		if err != nil || row.orderSHA256 != w.Ref.OrderSHA256 || row.phase != phase || row.order.Intent != i || x.Seq != b.Seq+1 || x == w.FlipHead || audit.CheckSnapshot(ctx, tx, b.Seq, b.Hash) != nil {
			return errors.New("abort history mismatch")
		}
		tag, err := approval.SealSplitPhase(a.keys.Vault, row.order, phase)
		if err != nil {
			return err
		}
		defer tag.Zero()
		if err := store.CheckSplitTerminal(ctx, tx, terminal, tag.Reveal()); err != nil {
			return err
		}
		var exact bool
		if tx.QueryRowContext(ctx, `SELECT count(*)=1 AND NOT EXISTS(SELECT 1 FROM main.split_attempts WHERE phase NOT IN ('aborted','completed')) FROM main.audit_log WHERE seq=? AND prev_hash=? AND actor=? AND action=? AND object_type=? AND object_id=? AND outcome='ok' AND detail=? AND ts_ms=?`, x.Seq, b.Hash, event.Actor, event.Action, event.ObjectType, event.ObjectID, store.JSONString(event.Detail), now).Scan(&exact) != nil || !exact {
			return errors.New("missing terminal audit or open attempt")
		}
		return nil
	}
	splitCheck(t, a.withPrepared(ctx, i, func(_ *sql.Tx, _ string, prepared splitrecovery.Prepared, e backup.CombinedEvidence) error {
		if prepared != p || e.ArchiveSHA256 != w.Ref.ArchiveSHA256 || e.ReceiptSHA256 != w.Ref.ReceiptSHA256 || splitrecovery.DecideFlip(w, observed) != splitrecovery.AbortPreparation || splitrecovery.CheckFlipReservation(ctx, dir, a.keys.Vault, w) != nil {
			return errors.New("abort not established")
		}
		writer, err := store.OpenExisting(ctx, a.path)
		if err != nil {
			return err
		}
		var x audit.Head
		rollback := errors.New("synthetic stop before abort publication")
		for _, trial := range []bool{true, false} {
			err = writer.Tx(ctx, func(tx *sql.Tx) error {
				if !ownsPlatformTx(ctx, tx, a.path) || s.verifySplitWriter(ctx, tx) != nil {
					return errors.New("wrong abort writer")
				}
				mac, err := splitrecovery.CombinedProjectionMAC(ctx, tx, a.keys.Vault, p)
				if err != nil || !hmac.Equal(mac[:], w.CombinedProjectionMAC[:]) {
					return errors.New("abort source changed")
				}
				row, err := s.authenticatedRegister(ctx, tx, ref, "staging_started", b)
				if err != nil || row.orderSHA256 != w.Ref.OrderSHA256 || row.phase.ChangedMS != w.ChangedMS || row.phase.AdmittedMS != w.AdmittedMS || now < w.FlipMS {
					return errors.New("wrong abort predecessor")
				}
				old, err := approval.SealSplitPhase(a.keys.Vault, row.order, row.phase)
				if err != nil {
					return err
				}
				defer old.Zero()
				next, err := approval.SealSplitPhase(a.keys.Vault, row.order, phase)
				if err != nil {
					return err
				}
				defer next.Zero()
				if err := store.FinishSplitPhase(ctx, tx, terminal, old.Reveal(), next.Reveal()); err != nil {
					return err
				}
				if err := audit.New(writer, a.keys.Clock).AppendTx(ctx, tx, event); err != nil {
					return err
				}
				x, err = splitSnapshotHead(ctx, tx)
				if err != nil {
					return err
				}
				if err := check(tx, x); err != nil {
					return err
				}
				if trial {
					return rollback
				}
				return splitrecovery.WriteAbortExpectation(ctx, dir, a.keys.Vault, w, x, now)
			})
			if !trial {
				break
			}
			if err != rollback {
				return errors.Join(errors.New("missing abort rollback"), err, writer.Close())
			}
		}
		if err := errors.Join(err, writer.Close()); err != nil {
			return err
		}
		reader, err := store.OpenReadOnly(ctx, a.path)
		if err != nil {
			return err
		}
		err = reader.Tx(ctx, func(tx *sql.Tx) error {
			snap := inspectSplitDatabase(ctx, tx, a.path, a.keys)
			if !snap.Verified || snap.InstanceID != i.InstallationID || snap.Role != (store.DatabaseRole{Role: "combined"}) {
				return errors.New("abort changed original identity")
			}
			head, err := splitSnapshotHead(ctx, tx)
			if err != nil || head != x || splitrecovery.CheckAbortExpectation(ctx, dir, a.keys.Vault, w, head, now) != nil || splitrecovery.CheckAbortExpectation(ctx, dir, a.keys.Vault, w, w.FlipHead, now) == nil {
				return errors.New("abort expectation mismatch")
			}
			if err := check(tx, head); err != nil {
				return err
			}
			if anchor.seq != b.Seq || anchor.hash != b.Hash || anchor.advance(ctx, tx, a, w.FlipHead) != errAnchorRefused {
				return errAnchorRefused
			}
			old := *anchor
			if err := anchor.advance(ctx, tx, a, head); err != nil {
				return err
			}
			if old.advance(ctx, tx, a, head) != errAnchorRefused {
				return errors.New("anchor replay accepted")
			}
			return nil
		})
		return errors.Join(err, reader.Close())
	}))
}
