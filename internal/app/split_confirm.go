package app

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"database/sql"
	"errors"
	"os"
	"path/filepath"
	"sync/atomic"

	"github.com/Rismondo-NET/VERNIMP/internal/approval"
	"github.com/Rismondo-NET/VERNIMP/internal/backup"
	"github.com/Rismondo-NET/VERNIMP/internal/keystore"
	"github.com/Rismondo-NET/VERNIMP/internal/splitrecovery"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/tenancy"
)

// Read both committed databases through independently opened query-only
// pools. This observation alone cannot establish supervisor progress.
func (a splitBackupAttempt) inspectFlip(ctx context.Context, cell, platform *store.DB, w splitrecovery.FlipWitness) (splitrecovery.FlipEvidence, error) {
	var observed splitrecovery.FlipEvidence
	pin := w.Ref
	path := filepath.Join(filepath.Dir(a.path), splitStageDir, "platform.db")
	p, i := pin.Prepared, pin.Prepared.Intent
	if a.ref != i.IntentRef || cell.Path() != a.path || platform.Path() != path {
		return observed, tenancy.ErrUnavailable
	}
	err := platform.Tx(ctx, func(target *sql.Tx) error {
		if !ownsPlatformTx(ctx, target, path) {
			return tenancy.ErrUnavailable
		}
		q := inspectSplitDatabase(ctx, target, path, a.keys)
		if !q.Verified || q.Role != (store.DatabaseRole{Role: "platform", Preparing: true}) || q.InstanceID != i.InstallationID || q.SchemaVersion != pin.Plan.SchemaVersion {
			return errors.New("staged platform verification failed")
		}
		mac, err := splitrecovery.PlatformInventoryMAC(ctx, target, a.keys.Vault, p)
		if err != nil || !hmac.Equal(mac[:], w.PlatformInventoryMAC[:]) {
			return errors.New("changed staged platform")
		}
		rows, err := store.ListTenants(ctx, target)
		if err != nil {
			return err
		}
		qh, err := splitSnapshotHead(ctx, target)
		if err != nil || qh != p.PlatformHead {
			return errors.New("platform head mismatch")
		}
		ring, err := a.keys.LoadPreparedTenantVault(ctx, target, i.TenantID, p.CellEnvelopeSHA256)
		if err != nil {
			return err
		}
		defer ring.Zero()
		return cell.Tx(ctx, func(tx *sql.Tx) error {
			if !ownsPlatformTx(ctx, tx, a.path) {
				return tenancy.ErrUnavailable
			}
			c := inspectSplitDatabase(ctx, tx, a.path, &keystore.Keystore{Vault: ring, Clock: a.keys.Clock})
			if !c.Verified || c.SchemaVersion != pin.Plan.SchemaVersion || c.InstanceID != i.CellInstanceID || c.Role != (store.DatabaseRole{Role: "tenant", TenantID: i.TenantID, PlatformInstanceID: i.InstallationID}) {
				return errors.New("committed cell verification failed")
			}
			if store.CheckSplitInactive(ctx, target, q.Role, i.InstallationID, i.AttemptID, i.ApprovalID) != nil ||
				store.CheckSplitInactive(ctx, tx, c.Role, i.InstallationID, i.AttemptID, i.ApprovalID) != nil {
				return errors.New("unexpected recovered platform or tenant profile")
			}
			f, ms, err := readSplitFlipHead(ctx, tx, p, pin.Plan, pin.Digest, w.ChangedMS)
			if err != nil || f != w.FlipHead || ms != w.FlipMS {
				return errors.New("flip audit not committed")
			}
			ref, err := approval.ReadSplitHandoff(ctx, a.keys.Vault, i.InstallationID, i.AttemptID, a.dir)
			if err != nil || ref.IntentRef != i.IntentRef || ref.Digest != pin.Digest || ref.ChainHead != i.ChainHead {
				return errors.New("committed handoff mismatch")
			}
			s := splitPreviewSource{path: a.path, installation: i.InstallationID, keys: a.keys}
			row, err := s.authenticatedRegister(ctx, tx, ref, "staging_started", f)
			if err != nil || row.orderSHA256 != pin.OrderSHA256 || row.order.Intent != i || row.order.Spent.Plan != pin.Plan ||
				row.phase != (approval.SplitPhase{Phase: w.Phase, Revision: w.Revision, AdmittedMS: w.AdmittedMS, ChangedMS: w.ChangedMS}) {
				return errors.New("committed admission history mismatch")
			}
			retained, err := verifiedRetainedSplitRows(ctx, tx, ring, w.RetainedCount, w.RetainedSHA256)
			if err != nil || splitrecovery.CheckMigratedCellInventory(ctx, tx) != nil {
				return errors.New("cell inventory not committed")
			}
			actual, err := retained.digest()
			if err != nil {
				return err
			}
			inventory, err := splitrecovery.CellInventoryMAC(ctx, tx, a.keys.Vault, p)
			if err != nil || !hmac.Equal(inventory[:], w.CellInventoryMAC[:]) {
				return errors.New("full committed cell inventory mismatch")
			}
			refs, err := store.SplitRetainedReferencesSHA256(ctx, tx)
			if err != nil || refs != w.RetainedReferencesSHA256 {
				return errors.New("cell ownership mismatch")
			}
			users, err := splitCellUsersMAC(ctx, tx, a.keys.Vault, p, true)
			if err != nil || !hmac.Equal(users[:], w.CellUsersMAC[:]) {
				return errors.New("cell user mismatch")
			}
			links, err := store.SplitCellReferencesMAC(ctx, tx, a.keys.Vault, i.AttemptID)
			if err != nil || !hmac.Equal(links[:], w.CellReferencesMAC[:]) {
				return errors.New("cell references mismatch")
			}
			var unique bool
			if tx.QueryRowContext(ctx, `SELECT count(*)=1 FROM main.split_attempts WHERE phase NOT IN ('aborted','completed')`).Scan(&unique) != nil || !unique {
				return errors.New("ambiguous attempt")
			}
			observed = splitrecovery.FlipEvidence{
				Ref: pin,
				Evidence: splitrecovery.Evidence{
					InstallationID: i.InstallationID,
					DefaultID:      i.TenantID,
					CellInstanceID: i.CellInstanceID,
					Original:       c,
					Platform:       q,
					Tenants:        rows,
				},
				Phase:                row.phase.Phase,
				Revision:             row.phase.Revision,
				AdmittedMS:           row.phase.AdmittedMS,
				ChangedMS:            row.phase.ChangedMS,
				OriginalHead:         f,
				PlatformHead:         qh,
				PlatformPathSHA256:   sha256.Sum256([]byte(path)),
				PlatformInventoryMAC: mac,
				Cell: splitrecovery.FlipCellEvidence{
					Verified:                 true,
					FlipMS:                   ms,
					RetainedSHA256:           actual,
					RetainedCount:            int64(len(retained)),
					RetainedReferencesSHA256: refs,
					CellUsersMAC:             users,
					CellReferencesMAC:        links,
					CellInventoryMAC:         inventory,
				},
			}
			return nil
		})
	})
	if err != nil || verifySplitPlatformPairs(ctx, platform, a.keys) != nil {
		return splitrecovery.FlipEvidence{}, tenancy.ErrUnavailable
	}
	observed.PreparationVerified = true
	return observed, nil
}

type splitWriterExit struct {
	observation splitPreparedObservation
	witness     atomic.Pointer[splitrecovery.FlipWitness]
}

// The same supervisor must hold the original and stage locks again after
// writer exit. Consume its live reservation even on refusal. A recovered
// witness on disk is insufficient to mint a second confirmation.
func (exit *splitWriterExit) confirmFlip(ctx context.Context, a splitBackupAttempt, anchor *splitAnchorPin) (err error) {
	o := exit.observation
	g := o.guard
	if g == nil {
		return tenancy.ErrUnavailable
	}
	retained := exit.witness.Swap(nil)
	if retained == nil || ctx == nil || ctx.Err() != nil || a.keys == nil || a.keys.Vault == nil || a.keys.Clock == nil ||
		anchor == nil || anchor.file == nil || g.anchor == nil || !os.SameFile(g.anchor, anchor.file) || anchor.digest != g.digest ||
		a.path != g.original.path || a.dir != g.attemptDir.path || a.ref != g.attempt.ref || !g.current() {
		return tenancy.ErrUnavailable
	}
	w := *retained
	publishing := false
	defer func() {
		if ctx.Err() != nil || err != nil {
			err = tenancy.ErrUnavailable
			if publishing {
				err = errFlipUnknown
			}
		}
	}()
	p, key := w.Ref.Prepared, a.keys.Vault
	i := p.Intent
	reservation := g.reserved.path
	if p != o.prepared || anchor.seq != p.CombinedHead.Seq || anchor.hash != p.CombinedHead.Hash ||
		o.progress.orderSHA256 != w.Ref.OrderSHA256 || !hmac.Equal(o.combined[:], w.CombinedProjectionMAC[:]) {
		return tenancy.ErrUnavailable
	}
	ledger, ok := pinSplitLedger(a.path)
	if !ok {
		return tenancy.ErrUnavailable
	}
	valid := func() bool {
		if !g.current() || !splitCanonicalVacant(filepath.Dir(a.path)) || ctx.Err() != nil {
			return false
		}
		if platform, ok := splitLedgerFile(g.stage.path); !ok || platform != nil || !ledger.same(a.path) {
			return false
		}
		sum, err := splitClosedHash(a.path+".audit-anchor", anchor.file)
		if err != nil || sum != g.digest {
			return false
		}
		ref, err := splitrecovery.ReadRestartRef(ctx, g.restart.path, key, i.InstallationID)
		if err != nil || ref != w.Ref || splitrecovery.CheckFlipReservation(ctx, reservation, key, w) != nil {
			return false
		}
		saved, err := splitrecovery.ReadFlipWitness(ctx, a.dir, key, ref)
		if err != nil || saved != w {
			return false
		}
		order, err := approval.ReadSplitHandoff(ctx, key, i.InstallationID, i.AttemptID, a.dir)
		if err != nil || order.IntentRef != i.IntentRef || order.Digest != ref.Digest || order.ChainHead != i.ChainHead {
			return false
		}
		path := filepath.Join(a.dir, "cell.key")
		box, digest, err := splitrecovery.ReadRedundantKey(ctx, a.dir, path, key, p)
		clear(box.WrappedDEK)
		clear(box.Ciphertext)
		if err != nil || digest != ref.RedundantKeySHA256 {
			return false
		}
		got, err := a.flipRef(o.progress, p, o.evidence, path, digest)
		return err == nil && got == ref
	}
	if !valid() {
		return tenancy.ErrUnavailable
	}
	platform, err := store.OpenReadOnly(ctx, g.stage.path)
	if err != nil {
		return tenancy.ErrUnavailable
	}
	defer func() { err = errors.Join(err, platform.Close()) }()
	cell, err := store.OpenReadOnly(ctx, a.path)
	if err != nil {
		return tenancy.ErrUnavailable
	}
	defer func() { err = errors.Join(err, cell.Close()) }()
	observed, err := a.inspectFlip(ctx, cell, platform, w)
	if err != nil {
		return tenancy.ErrUnavailable
	}
	observed.Progress = splitrecovery.FlipReserved
	observed.WitnessVerified = true
	return cell.Tx(ctx, func(tx *sql.Tx) error {
		mac, err := splitrecovery.CellInventoryMAC(ctx, tx, key, p)
		if err != nil || !hmac.Equal(mac[:], w.CellInventoryMAC[:]) || !ownsPlatformTx(ctx, tx, a.path) ||
			backup.CheckCombinedAfterFlip(ctx, tx, a.receiptOptions(i), o.evidence) != nil || !valid() {
			return tenancy.ErrUnavailable
		}
		observed.HistoryVerified = true
		if splitrecovery.DecideFlip(w, observed) != splitrecovery.FinishActivation {
			return tenancy.ErrUnavailable
		}
		publishing = true
		if err := splitrecovery.WriteFlipConfirmation(ctx, reservation, a.keys.Vault, w); err != nil {
			return err
		}
		if err := splitrecovery.CheckFlipConfirmation(ctx, reservation, a.keys.Vault, w); err != nil {
			return err
		}
		observed.Progress = splitrecovery.FlipConfirmed
		if splitrecovery.DecideFlip(w, observed) != splitrecovery.FinishActivation {
			return errors.New("confirmed flip not recognized")
		}
		return anchor.advance(ctx, tx, a, w.FlipHead)
	})
}
