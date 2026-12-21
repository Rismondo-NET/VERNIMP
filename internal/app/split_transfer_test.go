package app

import (
	"bytes"
	"crypto/hmac"
	"database/sql"
	"errors"
	"path/filepath"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/approval"
	"github.com/Rismondo-NET/VERNIMP/internal/backup"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/keystore"
	"github.com/Rismondo-NET/VERNIMP/internal/splitrecovery"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// Disposable synthetic fixture only. Keep the precommit reference outside both databases.
func testSplitTransfer(t *testing.T, s splitPreviewSource, a splitBackupAttempt, ref approval.SplitOrderRef, intent splitrecovery.Intent, commitCell bool, boundary func(splitrecovery.FlipRef, bool) bool) splitrecovery.FlipRef {
	var pin splitrecovery.FlipRef
	t.Helper()
	ctx := t.Context()
	writer, err := store.OpenExisting(ctx, a.path)
	splitCheck(t, err)
	defer func() { splitCheck(t, writer.Close()) }()
	stop := errors.New("interrupt after transfer")
	visited := false
	splitCheck(t, a.withPrepared(ctx, intent, func(source *sql.Tx, path string, p splitrecovery.Prepared, evidence backup.CombinedEvidence) error {
		before, err := s.progress(ctx, source, ref, "staging_started", p.CombinedHead)
		if err != nil || before.order.Intent != intent {
			return errors.New("unverified staged register")
		}
		if store.CheckSplitInactive(ctx, source, store.DatabaseRole{Role: "combined"}, intent.InstallationID, intent.AttemptID, intent.ApprovalID) != nil {
			return errors.New("inactive source profile mismatch")
		}
		combined, err := splitrecovery.CombinedProjectionMAC(ctx, source, a.keys.Vault, p)
		if err != nil || combined == ([32]byte{}) {
			return errors.New("combined inventory unavailable")
		}
		references, err := store.SplitRetainedReferencesSHA256(ctx, source)
		if err != nil || references == ([32]byte{}) {
			return errors.New("source ownership graph unavailable")
		}
		cellRefs, err := store.SplitCellReferencesMAC(ctx, source, a.keys.Vault, intent.AttemptID)
		if err != nil || cellRefs == ([32]byte{}) {
			return errors.New("source cell references unavailable")
		}
		users, err := splitCellUsersMAC(ctx, source, a.keys.Vault, p, false)
		if err != nil {
			return err
		}
		if _, err := splitCellUsersMAC(ctx, source, a.keys.Vault, p, true); err == nil {
			return errors.New("source credentials accepted as projected")
		}
		platform, err := store.OpenReadOnly(ctx, path)
		if err != nil {
			return err
		}
		defer func() { splitCheck(t, platform.Close()) }()
		var platformMAC [32]byte
		err = platform.Tx(ctx, func(target *sql.Tx) error {
			snap := inspectSplitDatabase(ctx, target, path, a.keys)
			if !snap.Verified || snap.InstanceID != intent.InstallationID || snap.Role != (store.DatabaseRole{Role: "platform", Preparing: true}) {
				return errors.New("unexpected staged identity")
			}
			if store.CheckSplitInactive(ctx, target, snap.Role, intent.InstallationID, intent.AttemptID, intent.ApprovalID) != nil {
				return errors.New("inactive platform profile mismatch")
			}
			if h, err := splitSnapshotHead(ctx, target); err != nil || h != p.PlatformHead {
				return errors.New("platform drift")
			}
			ring, err := a.keys.LoadPreparedTenantVault(ctx, target, intent.TenantID, p.CellEnvelopeSHA256)
			if err != nil {
				return err
			}
			defer ring.Zero()
			platformMAC, err = splitrecovery.PlatformInventoryMAC(ctx, target, a.keys.Vault, p)
			if err != nil || platformMAC == ([32]byte{}) {
				return errors.New("staged inventory unavailable")
			}
			sealed, err := store.GetSealedTenantKey(ctx, target, intent.TenantID, 1)
			if err != nil {
				return err
			}
			defer clear(sealed.WrappedDEK)
			defer clear(sealed.Ciphertext)
			keyPath := filepath.Join(a.dir, "cell.key")
			keyDigest, err := splitrecovery.WriteRedundantKey(ctx, a.dir, keyPath, a.keys.Vault, p, sealed)
			if err != nil || keyDigest == ([32]byte{}) {
				return errors.New("redundant key publication failed")
			}
			if _, err := splitrecovery.WriteRedundantKey(ctx, a.dir, keyPath, a.keys.Vault, p, sealed); err == nil {
				return errors.New("duplicate redundant key publication accepted")
			}
			var flip splitrecovery.FlipRef
			var witness splitrecovery.FlipWitness
			cell := &keystore.Keystore{Vault: ring, Clock: a.keys.Clock}
			// Re-seal the same probe under the original ring. It still opens
			// and the audit head is unchanged, but the approved bytes differ.
			err = writer.Tx(ctx, func(tx *sql.Tx) error {
				probe, err := store.FirstSecret(ctx, tx, keystore.PurposeKEKCheck)
				if err != nil {
					return err
				}
				changed, err := a.keys.Vault.Rewrap(probe.ObjectID, probe.Purpose, probe.Sealed)
				if err != nil {
					return err
				}
				if _, err := tx.ExecContext(ctx, `UPDATE main.secrets SET wrapped_dek=?,ciphertext=? WHERE id=?`, changed.WrappedDEK, changed.Ciphertext, probe.ID); err != nil {
					return err
				}
				if got, err := splitrecovery.CombinedProjectionMAC(ctx, tx, a.keys.Vault, p); err != nil || hmac.Equal(got[:], combined[:]) {
					return errors.New("combined inventory did not distinguish resealed probe")
				}
				if s.verifySplitWriter(ctx, tx) != nil || transferSplitSecrets(ctx, source, tx, intent.InstallationID, a.keys.Vault, ring) == nil {
					return errors.New("unexpected envelope drift result")
				}
				return stop
			})
			if !errors.Is(err, stop) {
				return errors.New("changed but valid probe was not rejected")
			}
			err = writer.Tx(ctx, func(tx *sql.Tx) error {
				plan := before.order.Spent.Plan
				if _, _, err := readSplitFlipHead(ctx, tx, p, plan, ref.Digest, before.phase.ChangedMS); err == nil {
					return errors.New("missing flip event accepted")
				}
				input := splitFlipInput{
					prepared: p, before: before, evidence: evidence, ref: ref, keyDigest: keyDigest,
					combined: combined, references: references, cellRefs: cellRefs, users: users, platformMAC: platformMAC,
				}
				attempt := a
				if boundary == nil {
					var beforeChanges, afterChanges int64
					if err := tx.QueryRowContext(ctx, "SELECT total_changes()").Scan(&beforeChanges); err != nil {
						return err
					}
					ack := func(splitrecovery.FlipWitness) error {
						t.Fatal("invalid flip reached the supervisor")
						return stop
					}
					if err := a.flipTx(ctx, writer, tx, source, target, input, nil); err == nil {
						return errors.New("missing supervisor accepted")
					}
					for _, mutate := range []func(*splitFlipInput){
						func(b *splitFlipInput) { b.keyDigest[0] ^= 1 },
						func(b *splitFlipInput) { b.combined[0] ^= 1 },
						func(b *splitFlipInput) { b.platformMAC[0] ^= 1 },
						func(b *splitFlipInput) { b.prepared.CellEnvelopeSHA256[0] ^= 1 },
					} {
						wrong := input
						mutate(&wrong)
						if err := a.flipTx(ctx, writer, tx, source, target, wrong, ack); err == nil {
							return errors.New("changed flip input accepted")
						}
					}
					if err := tx.QueryRowContext(ctx, "SELECT total_changes()").Scan(&afterChanges); err != nil || afterChanges != beforeChanges {
						return errors.New("invalid flip inputs caused writes")
					}
					keys := *a.keys
					keys.Clock = splitTickClock{a.keys.Clock.(*clock.Fake)}
					attempt.keys = &keys
				}
				return attempt.flipTx(ctx, writer, tx, source, target, input, func(got splitrecovery.FlipWitness) error {
					witness, flip = got, got.Ref
					count, digest, ms := got.RetainedCount, got.RetainedSHA256, got.FlipMS
					retained, err := verifiedRetainedSplitRows(ctx, tx, ring, count, digest)
					if err != nil {
						return err
					}
					if checkRetainedSplitDigest(ctx, tx, ring, count, digest) != nil ||
						checkRetainedSplitDigest(ctx, tx, ring, count+1, digest) == nil ||
						checkRetainedSplitDigest(ctx, tx, a.keys.Vault, count, digest) == nil {
						return errors.New("retained digest readback mismatch")
					}
					missing := evidence
					missing.ReceiptSHA256 = [32]byte{}
					if _, err := a.flipRef(before, p, missing, keyPath, keyDigest); err == nil {
						return errors.New("missing receipt accepted")
					}
					if _, _, err := readSplitFlipHead(ctx, tx, p, plan, ref.Digest, ms+1); err == nil {
						return errors.New("flip before staging accepted")
					}
					if commitCell {
						pin = flip
						if boundary != nil && !boundary(pin, false) {
							return stop
						}
						if plan.CheckWindow(a.keys.Clock.Now()) != nil {
							return errors.New("expired before cell commit")
						}
						return ctx.Err()
					}
					// Deliberate drift only in the rollback scenario.
					// Even another loadable cell envelope must not replace the
					// exact one observed immediately after the transfer.
					probe, err := store.FirstSecret(ctx, tx, keystore.PurposeKEKCheck)
					if err != nil {
						return err
					}
					changed, err := ring.Rewrap(probe.ObjectID, probe.Purpose, probe.Sealed)
					if err != nil {
						return err
					}
					if _, err := tx.ExecContext(ctx, `UPDATE main.secrets SET wrapped_dek=?,ciphertext=? WHERE id=?`, changed.WrappedDEK, changed.Ciphertext, probe.ID); err != nil {
						return err
					}
					if ok, err := cell.ProveKEK(ctx, tx); err != nil || !ok || retained.check(ctx, tx, ring) == nil ||
						checkRetainedSplitDigest(ctx, tx, ring, count, digest) == nil {
						return errors.New("unexpected retained envelope drift result")
					}
					if _, err := tx.ExecContext(ctx, `UPDATE main.users SET role='viewer' WHERE id=?`, intent.AdminID); err != nil {
						return errors.New("role drift fixture failed")
					}
					if got, err := splitCellUsersMAC(ctx, tx, a.keys.Vault, p, true); err != nil || got == users {
						return errors.New("role drift not distinguished")
					}
					return stop
				})
			})
			if commitCell {
				if boundary != nil && errors.Is(err, stop) {
					role, readErr := store.GetDatabaseRole(ctx, writer.SQL())
					if readErr != nil || role != (store.DatabaseRole{Role: "combined"}) {
						return errors.New("refused change did not roll back")
					}
					return nil
				}
				if err == nil && boundary != nil {
					boundary(pin, true)
				}
				return err
			}
			if !errors.Is(err, stop) {
				return errors.Join(errors.New("transfer did not reach rollback boundary"), err)
			}
			if ok, err := a.keys.ProveKEK(ctx, writer.SQL()); err != nil || !ok {
				return errors.New("installation probe lost after rollback")
			}
			if ok, err := cell.ProveKEK(ctx, writer.SQL()); ok || !errors.Is(err, keystore.ErrWrongKEK) {
				return errors.New("cell probe survived rollback")
			}
			if err := writer.Tx(ctx, func(tx *sql.Tx) error {
				saved, err := splitrecovery.ReadFlipWitness(ctx, a.dir, a.keys.Vault, flip)
				if err != nil || saved != witness {
					return errors.New("precommit witness lost across rollback")
				}
				if head, err := splitSnapshotHead(ctx, tx); err != nil || head != saved.Ref.Prepared.CombinedHead || head == saved.FlipHead {
					return errors.New("rolled-back audit head contradicts witness predecessor")
				}
				role, err := store.GetDatabaseRole(ctx, tx)
				if err != nil || role != (store.DatabaseRole{Role: "combined"}) {
					return errors.New("combined role not restored")
				}
				if id, _, err := store.GetInstance(ctx, tx); err != nil || id != intent.InstallationID {
					return errors.New("installation identity not restored")
				}
				if got, err := splitrecovery.CombinedProjectionMAC(ctx, tx, a.keys.Vault, p); err != nil || !hmac.Equal(got[:], combined[:]) {
					return errors.New("combined inventory mismatch")
				}
				if row, err := s.progress(ctx, tx, ref, "staging_started", p.CombinedHead); err != nil || row != before {
					return errors.New("original admission not restored")
				}
				return stop
			}); !errors.Is(err, stop) {
				return errors.New("rollback readback failed")
			}
			// External evidence survives a rolled-back writer and is not a commit signal.
			got, digest, err := splitrecovery.ReadRedundantKey(ctx, a.dir, keyPath, a.keys.Vault, p)
			defer clear(got.WrappedDEK)
			defer clear(got.Ciphertext)
			if err != nil || digest != keyDigest || got.KeyVersion != sealed.KeyVersion ||
				!bytes.Equal(got.WrappedDEK, sealed.WrappedDEK) || !bytes.Equal(got.Ciphertext, sealed.Ciphertext) {
				return errors.New("redundant key changed across rollback")
			}
			if again, err := a.flipRef(before, p, evidence, keyPath, digest); err != nil || again != flip {
				return errors.New("flip reference changed across rollback")
			}
			return nil
		})
		if err != nil {
			return err
		}
		return platform.Tx(ctx, func(fresh *sql.Tx) error {
			got, err := splitrecovery.PlatformInventoryMAC(ctx, fresh, a.keys.Vault, p)
			if err != nil || got != platformMAC {
				return errors.New("platform inventory changed across rollback")
			}
			visited = true
			return nil
		})
	}))
	if !visited {
		t.Fatal("transfer not exercised")
	}
	if !commitCell {
		splitCheck(t, a.checkPrepared(ctx, intent))
	}
	return pin
}
