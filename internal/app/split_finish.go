package app

import (
	"context"
	"database/sql"
	"errors"
	"os"
	"path/filepath"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/keystore"
	"github.com/Rismondo-NET/VERNIMP/internal/splitrecovery"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

type splitActivation struct {
	head audit.Head
	mac  [32]byte
	ms   int64
}

// Only the new publication owner may continue once. Retain must bind the
// proposed heads independently before the cell commits. Preserve the files
// on every error. No return value grants replay, repair or service startup.
func (p *splitPublication) finish(ctx context.Context, retain func(splitStartExpectation) error) error {
	if p == nil || p.ready == nil || p.ready.used.Swap(true) || ctx == nil || ctx.Err() != nil || retain == nil {
		return errSplitClosed
	}
	a, w := p.attempt, p.witness
	c, q := p.cell.pair, p.stage.pair
	if !p.intact(ctx) || !p.cell.matches(a.path) || !p.ready.platform.matches(p.path()) ||
		splitrecovery.CheckPublishReceipt(ctx, p.dir, a.keys.Vault, w, c[0], c[1], q[0], q[1]) != nil {
		return errSplitClosed
	}
	active, err := p.activate(ctx)
	if err != nil {
		return err
	}
	if err := p.readActive(ctx, active, true, nil); err != nil {
		return err
	}
	var expected splitStartExpectation
	err = p.readActive(ctx, active, false, func(_ *keystore.Keystore) error {
		if !p.cell.matches(a.path) {
			return errSplitClosed
		}
		return p.complete(ctx, active, func(first splitStartExpectation) error {
			expected = first
			return retain(first)
		})
	})
	if err != nil {
		return err
	}
	err = p.readActive(ctx, active, false, func(keys *keystore.Keystore) error {
		return p.anchorCell(ctx, keys, active, expected.Cell)
	})
	if err != nil {
		return err
	}
	if !p.intact(ctx) || a.readPair(ctx, p.dir, w.Ref, &splitStartPair{expected: expected}) != splitrecovery.Split || !p.intact(ctx) {
		return errSplitClosed
	}
	return nil
}

func (p *splitPublication) path() string {
	return filepath.Join(filepath.Dir(p.attempt.path), "platform.db")
}

func (p *splitPublication) intact(ctx context.Context) bool {
	a := p.attempt
	for path, want := range map[string]os.FileInfo{p.path(): p.main, p.path() + ".lock": p.lockFile, a.path: p.cell.main} {
		got, err := os.Lstat(path)
		if err != nil || !got.Mode().IsRegular() || !os.SameFile(want, got) {
			return false
		}
	}
	return ctx.Err() == nil && p.stage.matches(filepath.Join(filepath.Dir(a.path), splitStageDir, "platform.db"))
}

func (p *splitPublication) activate(ctx context.Context) (splitActivation, error) {
	var active splitActivation
	db, err := store.OpenExisting(ctx, p.path())
	if err != nil {
		return active, err
	}
	a, w := p.attempt, p.witness
	c, q, key := p.cell.pair, p.stage.pair, a.keys.Vault
	err = db.Tx(ctx, func(tx *sql.Tx) error {
		return a.activateSplitTx(ctx, db, tx, w, func(head audit.Head, mac [32]byte, ms int64) error {
			if !p.intact(ctx) || !p.cell.matches(a.path) {
				return errSplitClosed
			}
			if err := splitrecovery.WriteActivationExpectation(ctx, p.dir, key, w, c[0], c[1], q[0], q[1], head, mac, ms); err != nil {
				return err
			}
			active = splitActivation{head, mac, ms}
			return splitrecovery.CheckActivationExpectation(ctx, p.dir, key, w, c[0], c[1], q[0], q[1], head, mac, ms)
		})
	})
	return active, errors.Join(err, db.Close())
}

// Advance the anchor on the first independent read. Each subsequent visit
// sees the exact successor in a fresh snapshot through the cell operation.
func (p *splitPublication) readActive(ctx context.Context, active splitActivation, advance bool, visit func(*keystore.Keystore) error) (err error) {
	a, w := p.attempt, p.witness
	i := w.Ref.Prepared.Intent
	c, q, key := p.cell.pair, p.stage.pair, a.keys.Vault
	if advance != (visit == nil) || !p.intact(ctx) {
		return errSplitClosed
	}
	db, err := store.OpenReadOnly(ctx, p.path())
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, db.Close()) }()
	if err := verifySplitPlatformPairs(ctx, db, a.keys); err != nil {
		return err
	}
	ring, err := a.keys.LoadTenantVault(ctx, db, i.TenantID)
	if err != nil {
		return err
	}
	defer ring.Zero()
	return db.Tx(ctx, func(tx *sql.Tx) error {
		snap := inspectSplitDatabase(ctx, tx, p.path(), a.keys)
		if !snap.Verified || snap.InstanceID != i.InstallationID || snap.SchemaVersion != w.Ref.Plan.SchemaVersion ||
			snap.Role != (store.DatabaseRole{Role: "platform"}) || store.CheckSplitActiveAtFlip(ctx, tx, i.InstallationID, i.AttemptID, i.ApprovalID, i.TenantID, i.AdminID, w.FlipHead.Seq, w.FlipHead.Hash) != nil {
			return errSplitClosed
		}
		h, err := splitSnapshotHead(ctx, tx)
		if err != nil || h != active.head {
			return errSplitClosed
		}
		mac, err := splitrecovery.ActivePlatformInventoryMAC(ctx, tx, key, w.Ref.Prepared, w.FlipHead)
		if err != nil || mac != active.mac || splitrecovery.CheckActivationExpectation(ctx, p.dir, key, w, c[0], c[1], q[0], q[1], h, mac, active.ms) != nil {
			return errSplitClosed
		}
		if advance {
			platform := a
			platform.path = p.path()
			return p.ready.platform.anchor.advance(ctx, tx, platform, h)
		}
		if !completedAnchor(ctx, tx, p.path(), w.Ref.Prepared.PlatformHead, h, q[1]) || !p.intact(ctx) {
			return errAnchorRefused
		}
		return visit(&keystore.Keystore{Vault: ring, Clock: a.keys.Clock})
	})
}

func (p *splitPublication) complete(ctx context.Context, active splitActivation, retain func(splitStartExpectation) error) error {
	a, w := p.attempt, p.witness
	c, q, key := p.cell.pair, p.stage.pair, a.keys.Vault
	db, err := store.OpenExisting(ctx, a.path)
	if err != nil {
		return err
	}
	err = db.Tx(ctx, func(tx *sql.Tx) error {
		return a.completeSplitTx(ctx, db, tx, w, active.head, func(head audit.Head, mac [32]byte, ms int64) error {
			if !p.intact(ctx) {
				return errSplitClosed
			}
			if err := splitrecovery.WriteCompletionExpectation(ctx, p.dir, key, w, c[0], c[1], q[0], q[1], active.head, active.mac, active.ms, head, ms, mac); err != nil {
				return err
			}
			if err := retain(splitStartExpectation{Plan: w.Ref.Digest, Platform: active.head, Cell: head}); err != nil {
				return err
			}
			if !p.intact(ctx) {
				return errSplitClosed
			}
			return splitrecovery.CheckCompletionExpectation(ctx, p.dir, key, w, c[0], c[1], q[0], q[1], active.head, active.mac, active.ms, head, ms, mac)
		})
	})
	return errors.Join(err, db.Close())
}

func (p *splitPublication) anchorCell(ctx context.Context, keys *keystore.Keystore, active splitActivation, expected audit.Head) (err error) {
	a, w := p.attempt, p.witness
	history, err := splitrecovery.ReadCompletionHistory(ctx, p.dir, a.keys.Vault, w)
	if err != nil {
		return err
	}
	db, err := store.OpenReadOnly(ctx, a.path)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, db.Close()) }()
	return db.Tx(ctx, func(tx *sql.Tx) error {
		h, err := splitSnapshotHead(ctx, tx)
		if err != nil || h != expected || !p.intact(ctx) || !ownsPlatformTx(ctx, tx, a.path) ||
			!a.completedContent(ctx, tx, keys, p.dir, w, history, active.head, active.mac, active.ms, h) {
			return errSplitClosed
		}
		return p.cell.anchor.advance(ctx, tx, a, h)
	})
}
