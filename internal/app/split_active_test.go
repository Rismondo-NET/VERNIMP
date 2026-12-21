package app

import (
	"crypto/hmac"
	"database/sql"
	"errors"
	"os"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/keystore"
	"github.com/Rismondo-NET/VERNIMP/internal/splitrecovery"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// The pre-commit Q pair is held independently by the synthetic parent. It
// cannot be reconstructed from the active file; never replace it with A.
type splitPublishedTest struct {
	crash          splitCrashPoint
	path, dir      string
	main           os.FileInfo
	anchor         splitAnchorPin
	cell, platform [2][32]byte
}

func (pub *splitPublishedTest) activate(t *testing.T, a splitBackupAttempt, w splitrecovery.FlipWitness, readCompact func() [2][32]byte) {
	t.Helper()
	ctx := t.Context()
	p := w.Ref.Prepared
	key := a.keys.Vault
	c, q := pub.cell, pub.platform
	current, err := splitClosedPair(pub.path, pub.main, &pub.anchor)
	splitCheck(t, err)
	if current != q || readCompact() != c {
		t.Fatal("activation input drift")
	}
	splitCheck(t, splitrecovery.CheckPublishReceipt(ctx, pub.dir, key, w, c[0], c[1], q[0], q[1]))
	// Only the test harness checks the actual return value, after readback.
	publish := func(head audit.Head, mac [32]byte, ms int64) error {
		if err := splitrecovery.WriteActivationExpectation(ctx, pub.dir, key, w, c[0], c[1], q[0], q[1], head, mac, ms); err != nil {
			return err
		}
		return splitrecovery.CheckActivationExpectation(ctx, pub.dir, key, w, c[0], c[1], q[0], q[1], head, mac, ms)
	}
	var writerResult error
	if pub.crash.Point == "beforeA" || pub.crash.Point == "afterA" {
		pub.interrupt(t, a, w, audit.Head{}, publish)
	} else {
		writerResult = runPlatformWriter(t, a, pub.path, w, nil, publish)
	}
	if readCompact() != c {
		t.Fatal("activation changed cell")
	}
	platform := a
	platform.path = pub.path
	i := p.Intent
	inspect := func(advance bool) error {
		info, err := os.Lstat(pub.path)
		if err != nil || !os.SameFile(pub.main, info) {
			return errSplitClosed
		}
		db, err := store.OpenReadOnly(ctx, pub.path)
		if err != nil {
			return err
		}
		err = verifySplitPlatformPairs(ctx, db, a.keys)
		if err != nil {
			return errors.Join(err, db.Close())
		}
		err = db.Tx(ctx, func(tx *sql.Tx) error {
			snap := inspectSplitDatabase(ctx, tx, pub.path, a.keys)
			if pub.crash.Point == "beforeA" {
				got, err := splitrecovery.PlatformInventoryMAC(ctx, tx, key, p)
				if err != nil || !snap.Verified || got != w.PlatformInventoryMAC || store.CheckSplitPublishSource(ctx, tx, i.InstallationID, i.AttemptID, i.ApprovalID, i.TenantID, i.AdminID) != nil || store.CheckSplitActiveAtFlip(ctx, tx, i.InstallationID, i.AttemptID, i.ApprovalID, i.TenantID, i.AdminID, w.FlipHead.Seq, w.FlipHead.Hash) == nil {
					return errors.New("precommit loss did not preserve Q")
				}
				pin, err := pinSplitAnchor(ctx, tx, pub.path)
				if err != nil || !os.SameFile(pin.file, pub.anchor.file) || !hmac.Equal(pin.raw, pub.anchor.raw) {
					return errAnchorRefused
				}
				return nil
			}
			if err := store.CheckSplitActiveAtFlip(ctx, tx, i.InstallationID, i.AttemptID, i.ApprovalID, i.TenantID, i.AdminID, w.FlipHead.Seq, w.FlipHead.Hash); err != nil {
				return err
			}
			if !snap.Verified || snap.Role != (store.DatabaseRole{Role: "platform"}) || snap.InstanceID != p.Intent.InstallationID || snap.SchemaVersion != w.Ref.Plan.SchemaVersion {
				return errors.New("active role not observed")
			}
			head, err := splitSnapshotHead(ctx, tx)
			if err != nil || head.Seq != p.PlatformHead.Seq+1 || audit.CheckSnapshot(ctx, tx, p.PlatformHead.Seq, p.PlatformHead.Hash) != nil {
				return errors.New("active history mismatch")
			}
			var ms int64
			if tx.QueryRowContext(ctx, `SELECT ts_ms FROM main.audit_log WHERE seq=? AND typeof(ts_ms)='integer' AND json_extract(detail,'$.plan_sha256')=?`, head.Seq, w.Ref.Digest).Scan(&ms) != nil || ms < w.FlipMS {
				return errors.New("active order mismatch")
			}
			mac, err := splitrecovery.ActivePlatformInventoryMAC(ctx, tx, key, p, w.FlipHead)
			if err != nil {
				return err
			}
			if err := splitrecovery.CheckActivationExpectation(ctx, pub.dir, key, w, c[0], c[1], q[0], q[1], head, mac, ms); err != nil {
				return err
			}
			wrong := mac
			wrong[0] ^= 1
			if splitrecovery.CheckActivationExpectation(ctx, pub.dir, key, w, c[0], c[1], q[0], q[1], head, wrong, ms) == nil {
				return errors.New("altered activation inventory accepted")
			}
			if advance {
				return pub.anchor.advance(ctx, tx, platform, head)
			}
			pin, err := pinSplitAnchor(ctx, tx, pub.path)
			if err != nil || !os.SameFile(pin.file, pub.anchor.file) || !hmac.Equal(pin.raw, pub.anchor.raw) || pin.seq != head.Seq || pin.hash != head.Hash {
				return errAnchorRefused
			}
			return nil
		})
		return errors.Join(err, db.Close())
	}
	if pub.crash.Point == "beforeA" {
		splitCheck(t, inspect(false))
		return
	}
	first := inspect(true)
	splitCheck(t, errors.Join(first, writerResult))
	splitCheck(t, inspect(false))
	// Active alone must not release the cell while the original register is open.
	platformDB, err := store.OpenReadOnly(ctx, pub.path)
	splitCheck(t, err)
	defer func() { splitCheck(t, platformDB.Close()) }()
	ring, err := a.keys.LoadTenantVault(ctx, platformDB, i.TenantID)
	splitCheck(t, err)
	defer ring.Zero()
	cellDB, err := store.OpenReadOnly(ctx, a.path)
	splitCheck(t, err)
	defer func() { splitCheck(t, cellDB.Close()) }()
	splitCheck(t, platformDB.Tx(ctx, func(target *sql.Tx) error {
		return cellDB.Tx(ctx, func(tx *sql.Tx) error {
			keys := &keystore.Keystore{Vault: ring, Clock: a.keys.Clock}
			if !inspectSplitDatabase(ctx, tx, a.path, keys).Verified {
				return errors.New("active platform cannot unlock cell")
			}
			if err := checkRetainedSplitDigest(ctx, tx, ring, w.RetainedCount, w.RetainedSHA256); err != nil {
				return err
			}
			mac, err := splitrecovery.CellInventoryMAC(ctx, tx, key, p)
			if err != nil || !hmac.Equal(mac[:], w.CellInventoryMAC[:]) {
				return errors.New("active platform paired with changed cell")
			}
			proof := activationProof{installation: i.InstallationID, tenant: i.TenantID, cell: i.CellInstanceID, prepared: true}
			if inspectActivationPair(ctx, a.path, tx, target, keys, a.keys, proof) != splitrecovery.Blocked {
				return errors.New("active platform released incomplete cell")
			}
			return nil
		})
	}))
}
