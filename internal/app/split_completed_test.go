package app

import (
	"bytes"
	"database/sql"
	"errors"
	"os"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/approval"
	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/keystore"
	"github.com/Rismondo-NET/VERNIMP/internal/splitrecovery"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// The parent retains the independently verified pre-completion files and
// both offline locks. Never reconstruct a missing expectation from SQLite.
func (pub splitPublishedTest) complete(t *testing.T, a splitBackupAttempt, w splitrecovery.FlipWitness, readCompact func() [2][32]byte, anchor *splitAnchorPin) {
	t.Helper()
	ctx := t.Context()
	p := w.Ref.Prepared
	i := p.Intent
	key := a.keys.Vault
	f, q := pub.cell, pub.platform
	original, err := os.Lstat(a.path)
	splitCheck(t, err)
	if readCompact() != f {
		t.Fatal("cell changed before completion")
	}
	ref := approval.SplitOrderRef{IntentRef: i.IntentRef, Digest: w.Ref.Digest, ChainHead: i.ChainHead}
	source := splitPreviewSource{path: a.path, installation: i.InstallationID, keys: a.keys}
	// Each call independently opens A. Only the first may write C. The second
	// advances its external anchor; the third has no write authority.
	const (
		commit = iota
		advance
		verify
	)
	step := func(mode int) error {
		info, err := os.Lstat(pub.path)
		if err != nil || !os.SameFile(info, pub.main) {
			return errSplitClosed
		}
		info, err = os.Lstat(a.path)
		if err != nil || !os.SameFile(info, original) {
			return errSplitClosed
		}
		db, err := store.OpenReadOnly(ctx, pub.path)
		if err != nil {
			return err
		}
		ring, err := a.keys.LoadTenantVault(ctx, db, i.TenantID)
		if err != nil {
			return errors.Join(err, db.Close())
		}
		defer ring.Zero()
		keys := &keystore.Keystore{Vault: ring, Clock: a.keys.Clock}
		err = db.Tx(ctx, func(target *sql.Tx) error {
			if err := store.CheckSplitActiveAtFlip(ctx, target, i.InstallationID, i.AttemptID, i.ApprovalID, i.TenantID, i.AdminID, w.FlipHead.Seq, w.FlipHead.Hash); err != nil {
				return err
			}
			if snap := inspectSplitDatabase(ctx, target, pub.path, a.keys); !snap.Verified || snap.InstanceID != i.InstallationID || snap.SchemaVersion != w.Ref.Plan.SchemaVersion {
				return errors.New("active platform mismatch")
			}
			active, err := splitSnapshotHead(ctx, target)
			if err != nil {
				return err
			}
			pin, err := pinSplitAnchor(ctx, target, pub.path)
			if err != nil || !os.SameFile(pin.file, pub.anchor.file) || !bytes.Equal(pin.raw, pub.anchor.raw) || pin.seq != active.Seq || pin.hash != active.Hash {
				return errAnchorRefused
			}
			var ms int64
			if target.QueryRowContext(ctx, `SELECT ts_ms FROM main.audit_log WHERE seq=? AND json_extract(detail,'$.plan_sha256')=?`, active.Seq, w.Ref.Digest).Scan(&ms) != nil {
				return errors.New("wrong activation order")
			}
			mac, err := splitrecovery.ActivePlatformInventoryMAC(ctx, target, key, p, w.FlipHead)
			if err != nil {
				return err
			}
			if err := splitrecovery.CheckActivationExpectation(ctx, pub.dir, key, w, f[0], f[1], q[0], q[1], active, mac, ms); err != nil {
				return err
			}
			if mode == commit {
				publish := func(c audit.Head, inventory [32]byte, at int64) error {
					if err := splitrecovery.WriteCompletionExpectation(ctx, pub.dir, key, w, f[0], f[1], q[0], q[1], active, mac, ms, c, at, inventory); err != nil {
						return err
					}
					if err := splitrecovery.CheckCompletionExpectation(ctx, pub.dir, key, w, f[0], f[1], q[0], q[1], active, mac, ms, c, at, inventory); err != nil {
						return err
					}
					if pub.crash.Point == "coordinatorBeforeAnchor" {
						return pub.retainStart(a, i.InstallationID, splitStartExpectation{Plan: w.Ref.Digest, Platform: active, Cell: c})
					}
					return nil
				}
				if pub.crash.Point == "beforeC" || pub.crash.Point == "afterC" {
					pub.interrupt(t, a, w, active, publish)
					return nil
				}
				return runSplitCompletion(ctx, a, w, active, nil, publish)
			}
			cell, err := store.OpenReadOnly(ctx, a.path)
			if err != nil {
				return err
			}
			err = cell.Tx(ctx, func(tx *sql.Tx) error {
				snap := inspectSplitDatabase(ctx, tx, a.path, keys)
				role := store.DatabaseRole{Role: "tenant", TenantID: i.TenantID, PlatformInstanceID: i.InstallationID}
				if !snap.Verified || snap.Role != role || snap.InstanceID != i.CellInstanceID || snap.SchemaVersion != w.Ref.Plan.SchemaVersion {
					return errors.New("completed cell mismatch")
				}
				c, err := splitSnapshotHead(ctx, tx)
				if pub.crash.Point == "beforeC" {
					if err != nil || c != w.FlipHead {
						return errors.New("precommit loss did not preserve F")
					}
					got, err := splitrecovery.CellInventoryMAC(ctx, tx, key, p)
					if err != nil || got != w.CellInventoryMAC {
						return errors.New("F inventory changed")
					}
					if _, err := splitrecovery.CompletedCellInventoryMAC(ctx, tx, key, w, active); err == nil {
						return errors.New("F accepted as completed")
					}
					pin, err := pinSplitAnchor(ctx, tx, a.path)
					if err != nil || !os.SameFile(pin.file, anchor.file) || !bytes.Equal(pin.raw, anchor.raw) {
						return errAnchorRefused
					}
					proof := activationProof{installation: i.InstallationID, tenant: i.TenantID, cell: i.CellInstanceID, prepared: true}
					if inspectActivationPair(ctx, a.path, tx, target, keys, a.keys, proof) != splitrecovery.Blocked {
						return errors.New("precommit loss released cell")
					}
					return nil
				}
				if err != nil || c.Seq != w.FlipHead.Seq+1 || audit.CheckSnapshot(ctx, tx, w.FlipHead.Seq, w.FlipHead.Hash) != nil {
					return errors.New("completion chain mismatch")
				}
				row, err := source.authenticatedRegister(ctx, tx, ref, "completed", c)
				if err != nil || row.orderSHA256 != w.Ref.OrderSHA256 || row.order.Intent != i || row.phase.Revision != 4 || row.phase.AdmittedMS != w.AdmittedMS {
					return errors.New("completion order mismatch")
				}
				at := row.phase.ChangedMS
				inventory, err := splitrecovery.CompletedCellInventoryMAC(ctx, tx, key, w, active)
				if err != nil {
					return err
				}
				if err := splitrecovery.CheckCompletionExpectation(ctx, pub.dir, key, w, f[0], f[1], q[0], q[1], active, mac, ms, c, at, inventory); err != nil {
					return err
				}
				wrong := inventory
				wrong[0] ^= 1
				if splitrecovery.CheckCompletionExpectation(ctx, pub.dir, key, w, f[0], f[1], q[0], q[1], active, mac, ms, c, at, wrong) == nil {
					return errors.New("changed C inventory accepted")
				}
				if splitrecovery.CheckCompletionExpectation(ctx, pub.dir, key, w, f[0], f[1], q[0], q[1], active, mac, ms, w.FlipHead, at, inventory) == nil {
					return errors.New("accepted F as C")
				}
				detail := store.JSONString(map[string]any{"version": 1, "plan_sha256": ref.Digest, "platform_seq": active.Seq, "platform_hash": active.Hash, "flip_seq": w.FlipHead.Seq, "flip_hash": w.FlipHead.Hash})
				var exact bool
				if tx.QueryRowContext(ctx, `SELECT count(*)=1 FROM main.audit_log WHERE seq=? AND prev_hash=? AND actor='system:migration' AND action='migration.completed' AND object_type='split_attempt' AND object_id=? AND outcome='ok' AND detail=? AND ts_ms=?`, c.Seq, w.FlipHead.Hash, i.AttemptID, detail, at).Scan(&exact) != nil || !exact {
					return errors.New("wrong completion event")
				}
				terminal := store.SplitTerminal{AttemptID: i.AttemptID, InstallationID: i.InstallationID, ApprovalID: i.ApprovalID, Role: role, InstanceID: i.CellInstanceID, To: "completed", AdmittedMS: w.AdmittedMS, PreviousMS: w.ChangedMS, NextMS: at}
				tag, err := approval.SealSplitPhase(key, row.order, row.phase)
				if err != nil {
					return err
				}
				defer tag.Zero()
				if err := store.CheckSplitCompleted(ctx, tx, terminal, tag.Reveal()); err != nil {
					return err
				}
				if err := checkRetainedSplitDigest(ctx, tx, ring, w.RetainedCount, w.RetainedSHA256); err != nil {
					return err
				}
				if mode == advance {
					if a.inspectCompletedSplit(ctx, tx, target, keys, pub.dir, w.Ref) != splitrecovery.Blocked {
						return errors.New("missing C anchor accepted")
					}
					return anchor.advance(ctx, tx, a, c)
				}
				got, err := pinSplitAnchor(ctx, tx, a.path)
				if err != nil || !os.SameFile(anchor.file, got.file) || !bytes.Equal(anchor.raw, got.raw) || got.seq != c.Seq || got.hash != c.Hash {
					return errAnchorRefused
				}
				bad := w.Ref
				bad.OrderSHA256[0] ^= 1
				if a.inspectCompletedSplit(ctx, tx, target, keys, pub.dir, bad) != splitrecovery.Blocked || a.inspectCompletedSplit(ctx, tx, target, keys, a.dir, w.Ref) != splitrecovery.Blocked {
					return errors.New("missing or changed completion evidence accepted")
				}
				if a.inspectCompletedSplit(ctx, tx, target, keys, pub.dir, w.Ref) != splitrecovery.Split {
					return errors.New("completed pair not recognized")
				}
				return nil
			})
			return errors.Join(err, cell.Close())
		})
		return errors.Join(err, db.Close())
	}
	writerResult := step(commit)
	if pub.crash.Point == "coordinatorBeforeAnchor" {
		splitCheck(t, writerResult)
		os.Exit(87) // simulate process loss without cleanup
	}
	if pub.crash.Point == "beforeC" || pub.crash.Point == "afterC" {
		pub.freshReader(t, a, w.Ref, splitrecovery.Blocked)
	}
	if pub.crash.Point == "beforeC" {
		splitCheck(t, errors.Join(writerResult, step(verify)))
		return
	}
	observed := step(advance)
	splitCheck(t, errors.Join(writerResult, observed))
	splitCheck(t, step(verify))
	if pub.crash.Point == "afterC" {
		pub.freshReader(t, a, w.Ref, splitrecovery.Split)
	}
}
