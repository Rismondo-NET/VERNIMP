package app

import (
	"context"
	"database/sql"
	"os"
	"path/filepath"
	"sync/atomic"

	"github.com/Rismondo-NET/VERNIMP/internal/approval"
	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/splitrecovery"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/tenancy"
)

// reserve commits one forward edge. Only this successful call may begin the
// corresponding effect. A readback of the new phase is never a retry permit.
func (s splitPreviewSource) reserve(ctx context.Context, db *store.DB, ref approval.SplitOrderRef, boundary audit.Head, from, to string) (splitrecovery.Intent, error) {
	var intent splitrecovery.Intent
	if db == nil || db.Path() != s.path || s.keys == nil || s.keys.Vault == nil || s.keys.Clock == nil ||
		(to == "staging_started" && boundary.Seq-ref.ChainHead.Seq != 2) {
		return intent, tenancy.ErrUnavailable
	}
	err := db.Tx(ctx, func(tx *sql.Tx) error {
		if !ownsPlatformTx(ctx, tx, s.path) || !splitDestinationVacant(filepath.Dir(s.path)) || s.verifySplitWriter(ctx, tx) != nil {
			return tenancy.ErrUnavailable
		}
		row, err := s.progress(ctx, tx, ref, from, boundary)
		if err != nil {
			return err
		}
		old := row.phase
		oldTag, err := approval.SealSplitPhase(s.keys.Vault, row.order, old)
		if err != nil {
			return tenancy.ErrUnavailable
		}
		defer oldTag.Zero()
		next := approval.SplitPhase{Phase: to, Revision: old.Revision + 1, AdmittedMS: old.AdmittedMS, ChangedMS: store.Ms(s.keys.Clock.Now())}
		newTag, err := approval.SealSplitPhase(s.keys.Vault, row.order, next)
		if err != nil {
			return tenancy.ErrUnavailable
		}
		defer newTag.Zero()
		if store.AdvanceSplitPhase(ctx, tx, ref.AttemptID, ref.InstallationID, ref.ApprovalID, from, to, old.Revision, old.AdmittedMS, old.ChangedMS, next.ChangedMS, oldTag.Reveal(), newTag.Reveal()) != nil {
			return tenancy.ErrUnavailable
		}
		got, err := s.progress(ctx, tx, ref, to, boundary)
		if err != nil || got.order != row.order || got.phase != next {
			return tenancy.ErrUnavailable
		}
		intent = got.order.Intent
		return nil
	})
	if err != nil || ctx.Err() != nil {
		return splitrecovery.Intent{}, tenancy.ErrUnavailable
	}
	return intent, nil
}

// Only a successful preparation issues this in-process handoff. Copies
// share one claim. A recovered register never recreates it.
type splitFreshPreparation struct {
	dir      string
	ref      approval.SplitOrderRef
	prepared splitrecovery.Prepared
	file     os.FileInfo
	used     *atomic.Bool
}

// prepareAttempt is for a drained, exclusively locked offline source and a
// fresh private attempt with an independent handoff. No recovery or flip.
// Any failure leaves evidence in place for reconciliation, never a retry.
func (s splitPreviewSource) prepareAttempt(ctx context.Context, db *store.DB, dir, attemptID string) (*splitFreshPreparation, error) {
	if ctx == nil || ctx.Err() != nil || db == nil || db.Path() != s.path || s.keys == nil || s.keys.Vault == nil || s.keys.Clock == nil {
		return nil, tenancy.ErrUnavailable
	}
	file, err := os.Lstat(s.path)
	if err != nil || !file.Mode().IsRegular() {
		return nil, tenancy.ErrUnavailable
	}
	ref, err := approval.ReadSplitHandoff(ctx, s.keys.Vault, s.installation, attemptID, dir)
	if err != nil {
		return nil, tenancy.ErrUnavailable
	}
	a := splitBackupAttempt{path: s.path, dir: dir, keys: s.keys, ref: ref.IntentRef}
	i, err := s.reserve(ctx, db, ref, ref.ChainHead, "admitted", "publishing_intent")
	if err != nil || splitrecovery.WriteIntent(ctx, dir, s.keys.Vault, i) != nil {
		return nil, tenancy.ErrUnavailable
	}
	if got, err := splitrecovery.ReadIntent(ctx, dir, s.keys.Vault, ref.IntentRef); err != nil || got != i {
		return nil, tenancy.ErrUnavailable
	}
	if got, err := s.reserve(ctx, db, ref, ref.ChainHead, "publishing_intent", "backup_started"); err != nil || got != i {
		return nil, tenancy.ErrUnavailable
	}
	record, digest, err := a.create(ctx, db, i)
	if err != nil || a.record(ctx, record, digest) != nil {
		return nil, tenancy.ErrUnavailable
	}
	var boundary audit.Head
	if err := a.verify(ctx, nil, "", func(tx *sql.Tx, got splitrecovery.Intent) error {
		head, err := splitSnapshotHead(ctx, tx)
		if err != nil || got != i || head.Seq-i.ChainHead.Seq != 2 {
			return tenancy.ErrUnavailable
		}
		boundary = head
		return nil
	}); err != nil {
		return nil, tenancy.ErrUnavailable
	}
	if got, err := s.reserve(ctx, db, ref, boundary, "backup_started", "staging_started"); err != nil || got != i {
		return nil, tenancy.ErrUnavailable
	}
	var prepared splitrecovery.Prepared
	if err := a.stage(ctx, i, func(p splitrecovery.Prepared) error {
		if p.CombinedHead != boundary {
			return tenancy.ErrUnavailable
		}
		prepared = p
		return splitrecovery.WritePrepared(ctx, dir, s.keys.Vault, p)
	}); err != nil || a.checkPrepared(ctx, i) != nil {
		return nil, tenancy.ErrUnavailable
	}
	current, err := os.Lstat(s.path)
	if err != nil || !os.SameFile(file, current) || ctx.Err() != nil || prepared.Intent != i {
		return nil, tenancy.ErrUnavailable
	}
	return &splitFreshPreparation{dir: dir, ref: ref, prepared: prepared, file: file, used: new(atomic.Bool)}, nil
}
