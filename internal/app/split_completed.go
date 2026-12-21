package app

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/Rismondo-NET/VERNIMP/internal/approval"
	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/backup"
	"github.com/Rismondo-NET/VERNIMP/internal/keystore"
	"github.com/Rismondo-NET/VERNIMP/internal/splitrecovery"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/tenancy"
)

// readPair requires caller-held offline locks and an independently authenticated
// reference. No decision escapes until both fresh snapshot handles close cleanly.
func (a splitBackupAttempt) readPair(ctx context.Context, dir string, ref splitrecovery.FlipRef, first *splitStartPair) (decision splitrecovery.Decision) {
	const blocked = splitrecovery.Blocked
	path := filepath.Join(filepath.Dir(a.path), "platform.db")
	if ctx == nil || ctx.Err() != nil || a.keys == nil || a.keys.Vault == nil || a.keys.Clock == nil || !filepath.IsAbs(a.path) || filepath.Clean(a.path) != a.path || a.ref != ref.Prepared.Intent.IntentRef || sha256.Sum256([]byte(a.path)) != ref.OriginalPathSHA256 || sha256.Sum256([]byte(path)) != ref.PlatformPathSHA256 {
		return blocked
	}
	original, err := os.Lstat(a.path)
	if err != nil || !original.Mode().IsRegular() {
		return blocked
	}
	canonical, err := os.Lstat(path)
	if err != nil || !canonical.Mode().IsRegular() || os.SameFile(original, canonical) {
		return blocked
	}
	closeDB := func(db *store.DB) {
		if db.Close() != nil || ctx.Err() != nil {
			decision = blocked
		}
	}
	db, err := store.OpenReadOnly(ctx, path)
	if err != nil {
		return blocked
	}
	defer closeDB(db)
	cell, err := store.OpenReadOnly(ctx, a.path)
	if err != nil {
		return blocked
	}
	defer closeDB(cell)
	if verifySplitPlatformPairs(ctx, db, a.keys) != nil {
		return blocked
	}
	local, err := a.keys.LoadTenantVault(ctx, db, ref.Prepared.Intent.TenantID)
	if err != nil {
		return blocked
	}
	defer local.Zero()
	err = db.Tx(ctx, func(target *sql.Tx) error {
		return cell.Tx(ctx, func(tx *sql.Tx) error {
			if first != nil {
				active, err := splitSnapshotHead(ctx, target)
				if err != nil || active != first.expected.Platform {
					return tenancy.ErrUnavailable
				}
				completed, err := splitSnapshotHead(ctx, tx)
				if err != nil || completed != first.expected.Cell {
					return tenancy.ErrUnavailable
				}
			}
			decision = a.inspectCompletedSplit(ctx, tx, target, &keystore.Keystore{Vault: local, Clock: a.keys.Clock}, dir, ref)
			return nil
		})
	})
	if err != nil || decision != splitrecovery.Split {
		return blocked
	}
	files := map[string]os.FileInfo{a.path: original, path: canonical}
	for name, before := range files {
		after, err := os.Lstat(name)
		if err != nil || !os.SameFile(before, after) {
			return blocked
		}
	}
	if first != nil {
		first.files = files
		first.tenant = ref.Prepared.Intent.TenantID
	}
	return decision
}

// inspectCompletedSplit is advisory, only for the first offline bootstrap pair.
// The caller owns the locks, fresh snapshots, independent flip reference and
// coordinator location. It must separately establish freshness and provenance
// of the backup, stage and redundant key. Never use this as startup authority.
func (a splitBackupAttempt) inspectCompletedSplit(ctx context.Context, cell, platform *sql.Tx, keys *keystore.Keystore, dir string, ref splitrecovery.FlipRef) splitrecovery.Decision {
	const blocked = splitrecovery.Blocked
	path := filepath.Join(filepath.Dir(a.path), "platform.db")
	if ctx == nil || ctx.Err() != nil || cell == nil || platform == nil || cell == platform || a.keys == nil || a.keys.Vault == nil || keys == nil || keys.Vault == nil || sha256.Sum256([]byte(a.path)) != ref.OriginalPathSHA256 || sha256.Sum256([]byte(path)) != ref.PlatformPathSHA256 {
		return blocked
	}
	key := a.keys.Vault
	w, err := splitrecovery.ReadFlipWitness(ctx, a.dir, key, ref)
	if err != nil || a.ref != ref.Prepared.Intent.IntentRef {
		return blocked
	}
	history, err := splitrecovery.ReadCompletionHistory(ctx, dir, key, w)
	if err != nil {
		return blocked
	}
	p := ref.Prepared
	i := p.Intent
	if store.CheckSplitActiveAtFlip(ctx, platform, i.InstallationID, i.AttemptID, i.ApprovalID, i.TenantID, i.AdminID, w.FlipHead.Seq, w.FlipHead.Hash) != nil {
		return blocked
	}
	active, err := splitSnapshotHead(ctx, platform)
	if err != nil || !completedAnchor(ctx, platform, path, p.PlatformHead, active, history.PlatformAnchor) {
		return blocked
	}
	var ms int64
	if platform.QueryRowContext(ctx, `SELECT ts_ms FROM main.audit_log WHERE seq=? AND typeof(ts_ms)='integer' AND json_extract(detail,'$.plan_sha256')=?`, active.Seq, ref.Digest).Scan(&ms) != nil || ms < w.FlipMS {
		return blocked
	}
	mac, err := splitrecovery.ActivePlatformInventoryMAC(ctx, platform, key, p, w.FlipHead)
	if err != nil {
		return blocked
	}
	c, err := splitSnapshotHead(ctx, cell)
	if err != nil || !completedAnchor(ctx, cell, a.path, w.FlipHead, c, history.CellAnchor) {
		return blocked
	}
	if !a.completedContent(ctx, cell, keys, dir, w, history, active, mac, ms, c) {
		return blocked
	}
	proof := activationProof{installation: i.InstallationID, tenant: i.TenantID, cell: i.CellInstanceID, prepared: true, completed: true}
	if inspectActivationPair(ctx, a.path, cell, platform, keys, a.keys, proof) != splitrecovery.Split {
		return blocked
	}
	// C has a longer history than F. Rehearse the independently pinned
	// archive in isolation, not against the current terminal cell.
	if backup.CheckRestartArchive(ctx, a.receiptOptions(i), ref.ArchivePathSHA256, ref.ReceiptSHA256, ref.ArchiveSHA256) != nil || ctx.Err() != nil {
		return blocked
	}
	return splitrecovery.Split
}

// Verify the completed register, retained keys and exact authenticated
// expectation independently of advancing the final external anchor.
func (a splitBackupAttempt) completedContent(ctx context.Context, cell *sql.Tx, keys *keystore.Keystore, dir string, w splitrecovery.FlipWitness, history splitrecovery.CompletionHistory, active audit.Head, mac [32]byte, ms int64, c audit.Head) bool {
	ref, key := w.Ref, a.keys.Vault
	i := ref.Prepared.Intent
	source := splitPreviewSource{path: a.path, installation: i.InstallationID, keys: a.keys}
	order := approval.SplitOrderRef{IntentRef: i.IntentRef, Digest: ref.Digest, ChainHead: i.ChainHead}
	handoff, err := approval.ReadSplitHandoff(ctx, key, i.InstallationID, i.AttemptID, a.dir)
	if err != nil || handoff != order {
		return false
	}
	row, err := source.authenticatedRegister(ctx, cell, order, "completed", c)
	if err != nil || row.orderSHA256 != ref.OrderSHA256 || row.order.Intent != i || row.phase.AdmittedMS != w.AdmittedMS || row.phase.Revision != 4 || row.phase.ChangedMS < ms {
		return false
	}
	tag, err := approval.SealSplitPhase(key, row.order, row.phase)
	if err != nil {
		return false
	}
	defer tag.Zero()
	terminal := store.SplitTerminal{AttemptID: i.AttemptID, InstallationID: i.InstallationID, ApprovalID: i.ApprovalID, Role: store.DatabaseRole{Role: "tenant", TenantID: i.TenantID, PlatformInstanceID: i.InstallationID}, InstanceID: i.CellInstanceID, To: "completed", AdmittedMS: w.AdmittedMS, PreviousMS: w.ChangedMS, NextMS: row.phase.ChangedMS}
	if class, err := store.ClassifySplitRestart(ctx, cell, terminal.Role, terminal.InstanceID); err != nil || class != store.SplitRestartTerminal {
		return false
	}
	if store.CheckSplitCompleted(ctx, cell, terminal, tag.Reveal()) != nil || checkRetainedSplitDigest(ctx, cell, keys.Vault, w.RetainedCount, w.RetainedSHA256) != nil {
		return false
	}
	inventory, err := splitrecovery.CompletedCellInventoryMAC(ctx, cell, key, w, active)
	if err != nil || splitrecovery.CheckCompletionExpectation(ctx, dir, key, w, history.CellMain, history.CellAnchor, history.PlatformMain, history.PlatformAnchor, active, mac, ms, c, row.phase.ChangedMS, inventory) != nil {
		return false
	}
	return ctx.Err() == nil
}

// Require the authenticated byte-for-byte predecessor plus exactly one
// canonical successor. The ordinary live anchor reader tolerates torn tails.
func completedAnchor(ctx context.Context, tx *sql.Tx, path string, prev, head audit.Head, prefix [32]byte) bool {
	if !ownsPlatformTx(ctx, tx, path) || head.Seq != prev.Seq+1 || audit.CheckSnapshot(ctx, tx, prev.Seq, prev.Hash) != nil || audit.CheckSnapshot(ctx, tx, head.Seq, head.Hash) != nil {
		return false
	}
	pin, err := pinSplitAnchor(ctx, tx, path)
	if err != nil || pin.seq != head.Seq || pin.hash != head.Hash {
		return false
	}
	cut := bytes.LastIndexByte(pin.raw[:len(pin.raw)-1], '\n') + 1
	if cut == 0 || sha256.Sum256(pin.raw[:cut]) != prefix {
		return false
	}
	before, err := parseSplitAnchor(ctx, tx, pin.file, pin.raw[:cut])
	return err == nil && before.seq == prev.Seq && before.hash == prev.Hash
}

// Three original-file appends remain after admission (backup, flip and
// completion). Budget two nonnegative int64s, the digest and separators
// per line, even across a decimal rollover or a long offline interval.
const (
	splitAnchorLimit   = 64 * 1024
	splitAnchorReserve = 3 * (19 + 64 + 19 + 3)
)

type splitAnchorPin struct {
	file       os.FileInfo
	raw        []byte
	seq, stamp int64
	hash       string
}

var errAnchorRefused = errors.New("offline anchor refused")

func pinSplitAnchor(ctx context.Context, tx *sql.Tx, path string) (splitAnchorPin, error) {
	var zero splitAnchorPin
	if !ownsPlatformTx(ctx, tx, path) {
		return zero, errAnchorRefused
	}
	path += ".audit-anchor"
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Size() <= 0 || info.Size() > splitAnchorLimit {
		return zero, errAnchorRefused
	}
	f, err := os.Open(path)
	if err != nil {
		return zero, errAnchorRefused
	}
	actual, statErr := f.Stat()
	raw, err := io.ReadAll(io.LimitReader(f, info.Size()+1))
	if f.Close() != nil || statErr != nil || !os.SameFile(info, actual) || err != nil || int64(len(raw)) != info.Size() || raw[len(raw)-1] != '\n' {
		return zero, errAnchorRefused
	}
	return parseSplitAnchor(ctx, tx, info, raw)
}

func parseSplitAnchor(ctx context.Context, tx *sql.Tx, info os.FileInfo, raw []byte) (splitAnchorPin, error) {
	var zero splitAnchorPin
	if len(raw) == 0 || raw[len(raw)-1] != '\n' {
		return zero, errAnchorRefused
	}
	pin := splitAnchorPin{file: info, raw: raw}
	for _, line := range bytes.Split(raw[:len(raw)-1], []byte{'\n'}) {
		var seq, stamp int64
		var hash string
		var actual string
		if _, err := fmt.Sscanf(string(line), "%d %s %d", &seq, &hash, &stamp); err != nil || seq <= pin.seq || stamp < pin.stamp || string(line) != fmt.Sprintf("%d %s %d", seq, hash, stamp) ||
			tx.QueryRowContext(ctx, "SELECT hash FROM main.audit_log WHERE seq=?", seq).Scan(&actual) != nil || actual != hash {
			return zero, errAnchorRefused
		}
		pin.seq, pin.hash, pin.stamp = seq, hash, stamp
	}
	// All pinned hashes above belong to this same transaction. Verify the
	// complete chain once rather than re-reading it for every anchor line.
	if audit.CheckSnapshot(ctx, tx, pin.seq, pin.hash) != nil {
		return zero, errAnchorRefused
	}
	return pin, nil
}
