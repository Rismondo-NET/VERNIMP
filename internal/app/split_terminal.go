package app

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"database/sql"
	"errors"
	"path/filepath"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/approval"
	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/splitrecovery"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/tenancy"
)

// The offline coordinator owns the locks, verified predecessor, transaction
// and fresh readback. It must persist and check the exact expectation before
// returning nil. Neither a callback nor a successful commit authorizes startup.
type splitPublishExpectation func(audit.Head, [32]byte, int64) error

func (a splitBackupAttempt) terminalWriter(ctx context.Context, writer *store.DB, tx *sql.Tx, path string, w splitrecovery.FlipWitness, publish splitPublishExpectation) bool {
	if ctx == nil || ctx.Err() != nil || writer == nil || tx == nil || publish == nil ||
		a.keys == nil || a.keys.Vault == nil || a.keys.Clock == nil || a.ref != w.Ref.Prepared.Intent.IntentRef ||
		!filepath.IsAbs(a.path) || filepath.Clean(a.path) != a.path || writer.Path() != path ||
		sha256.Sum256([]byte(a.path)) != w.Ref.OriginalPathSHA256 ||
		sha256.Sum256([]byte(filepath.Join(filepath.Dir(a.path), "platform.db"))) != w.Ref.PlatformPathSHA256 ||
		!ownsPlatformTx(ctx, tx, path) {
		return false
	}
	got, err := splitrecovery.ReadFlipWitness(ctx, a.dir, a.keys.Vault, w.Ref)
	return err == nil && got == w
}

func (a splitBackupAttempt) activateSplitTx(ctx context.Context, writer *store.DB, tx *sql.Tx, w splitrecovery.FlipWitness, finish splitPublishExpectation) error {
	path := filepath.Join(filepath.Dir(a.path), "platform.db")
	if !a.terminalWriter(ctx, writer, tx, path, w, finish) {
		return tenancy.ErrUnavailable
	}
	p := w.Ref.Prepared
	i := p.Intent
	s := splitPreviewSource{path: path, installation: i.InstallationID, keys: a.keys}
	if s.verifySplitWriter(ctx, tx) != nil {
		return errors.New("wrong platform writer")
	}
	q, err := splitSnapshotHead(ctx, tx)
	if err != nil || q != p.PlatformHead {
		return errors.New("platform boundary changed")
	}
	before, err := splitrecovery.PlatformWriterInventoryMAC(ctx, tx, a.keys.Vault, p)
	if err != nil || !hmac.Equal(before[:], w.PlatformInventoryMAC[:]) {
		return errors.New("platform writer inventory changed")
	}
	if err := store.FinishSplitPlatform(ctx, tx, i.InstallationID, i.AttemptID, i.ApprovalID, i.TenantID, i.AdminID); err != nil {
		return err
	}
	event := audit.Event{Actor: "system:migration", Action: "platform.activated", ObjectType: "split_attempt", ObjectID: i.AttemptID, Detail: map[string]any{"version": 1, "plan_sha256": w.Ref.Digest, "flip_seq": w.FlipHead.Seq, "flip_hash": w.FlipHead.Hash}}
	if err := audit.New(writer, a.keys.Clock).AppendTx(audit.WithoutActingTeam(ctx), tx, event); err != nil {
		return err
	}
	head, err := splitSnapshotHead(ctx, tx)
	if err != nil || head.Seq != q.Seq+1 || audit.CheckSnapshot(ctx, tx, q.Seq, q.Hash) != nil {
		return errors.New("missing activation audit")
	}
	var exact bool
	if tx.QueryRowContext(ctx, `SELECT count(*)=1 FROM main.audit_log WHERE seq=? AND prev_hash=? AND actor=? AND action=? AND object_type=? AND object_id=? AND outcome='ok' AND detail=?`, head.Seq, q.Hash, event.Actor, event.Action, event.ObjectType, event.ObjectID, store.JSONString(event.Detail)).Scan(&exact) != nil || !exact {
		return errors.New("activation event mismatch")
	}
	active, err := splitrecovery.ActivePlatformInventoryMAC(ctx, tx, a.keys.Vault, p, w.FlipHead)
	if err != nil || active == ([32]byte{}) || hmac.Equal(active[:], before[:]) {
		return errors.New("active platform inventory missing")
	}
	var ms int64
	if tx.QueryRowContext(ctx, `SELECT ts_ms FROM main.audit_log WHERE seq=? AND typeof(ts_ms)='integer'`, head.Seq).Scan(&ms) != nil || ms < w.FlipMS {
		return errors.New("invalid activation time")
	}
	return finish(head, active, ms)
}

// One reading of the injected clock binds the authenticated phase and its
// audit row even when sealing or writing the phase takes several milliseconds.
type splitEventInstant struct {
	clock.Clock
	at time.Time
}

func (i splitEventInstant) Now() time.Time { return i.at }

func (a splitBackupAttempt) completeSplitTx(ctx context.Context, writer *store.DB, tx *sql.Tx, w splitrecovery.FlipWitness, active audit.Head, publish splitPublishExpectation) error {
	if !a.terminalWriter(ctx, writer, tx, a.path, w, publish) {
		return tenancy.ErrUnavailable
	}
	p := w.Ref.Prepared
	i := p.Intent
	ref := approval.SplitOrderRef{IntentRef: i.IntentRef, Digest: w.Ref.Digest, ChainHead: i.ChainHead}
	s := splitPreviewSource{path: a.path, installation: i.InstallationID, keys: a.keys}
	instant := splitEventInstant{a.keys.Clock, a.keys.Clock.Now()}
	now := store.Ms(instant.at)
	terminal := store.SplitTerminal{AttemptID: i.AttemptID, InstallationID: i.InstallationID, ApprovalID: i.ApprovalID, Role: store.DatabaseRole{Role: "tenant", TenantID: i.TenantID, PlatformInstanceID: i.InstallationID}, InstanceID: i.CellInstanceID, To: "completed", AdmittedMS: w.AdmittedMS, PreviousMS: w.ChangedMS, NextMS: now}
	if active.Seq != p.PlatformHead.Seq+1 || now < w.FlipMS {
		return errors.New("invalid completion boundary")
	}
	mac, err := splitrecovery.CellInventoryMAC(ctx, tx, a.keys.Vault, p)
	if err != nil || !hmac.Equal(mac[:], w.CellInventoryMAC[:]) {
		return errors.New("changed F before completion")
	}
	row, err := s.authenticatedRegister(ctx, tx, ref, "staging_started", w.FlipHead)
	if err != nil || row.orderSHA256 != w.Ref.OrderSHA256 || row.order.Intent != i || row.phase != (approval.SplitPhase{Phase: w.Phase, Revision: w.Revision, AdmittedMS: w.AdmittedMS, ChangedMS: w.ChangedMS}) {
		return errors.New("completion predecessor mismatch")
	}
	old, err := approval.SealSplitPhase(a.keys.Vault, row.order, row.phase)
	if err != nil {
		return err
	}
	defer old.Zero()
	phase := approval.SplitPhase{Phase: terminal.To, Revision: 4, AdmittedMS: w.AdmittedMS, ChangedMS: now}
	next, err := approval.SealSplitPhase(a.keys.Vault, row.order, phase)
	if err != nil {
		return err
	}
	defer next.Zero()
	if err := store.FinishSplitPhase(ctx, tx, terminal, old.Reveal(), next.Reveal()); err != nil {
		return err
	}
	event := audit.Event{Actor: "system:migration", Action: "migration.completed", ObjectType: "split_attempt", ObjectID: i.AttemptID, Detail: map[string]any{"version": 1, "plan_sha256": ref.Digest, "platform_seq": active.Seq, "platform_hash": active.Hash, "flip_seq": w.FlipHead.Seq, "flip_hash": w.FlipHead.Hash}}
	if err := audit.New(writer, instant).AppendTx(audit.WithoutActingTeam(ctx), tx, event); err != nil {
		return err
	}
	c, err := splitSnapshotHead(ctx, tx)
	if err != nil || c.Seq != w.FlipHead.Seq+1 || audit.CheckSnapshot(ctx, tx, w.FlipHead.Seq, w.FlipHead.Hash) != nil {
		return errors.New("completion chain mismatch")
	}
	after, err := s.authenticatedRegister(ctx, tx, ref, terminal.To, c)
	if err != nil || after.phase != phase || after.orderSHA256 != row.orderSHA256 || store.CheckSplitTerminal(ctx, tx, terminal, next.Reveal()) != nil {
		return errors.New("completion register mismatch")
	}
	var exact bool
	if tx.QueryRowContext(ctx, `SELECT count(*)=1 FROM main.audit_log WHERE seq=? AND prev_hash=? AND actor=? AND action=? AND object_type=? AND object_id=? AND outcome='ok' AND detail=? AND ts_ms=?`, c.Seq, w.FlipHead.Hash, event.Actor, event.Action, event.ObjectType, event.ObjectID, store.JSONString(event.Detail), now).Scan(&exact) != nil || !exact {
		return errors.New("completion event mismatch")
	}
	inventory, err := splitrecovery.CompletedCellInventoryMAC(ctx, tx, a.keys.Vault, w, active)
	if err != nil || inventory == ([32]byte{}) || inventory == w.CellInventoryMAC {
		return errors.New("missing completion inventory")
	}
	return publish(c, inventory, now)
}
