package app

import (
	"context"
	"database/sql"
	"errors"
	"path/filepath"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/backup"
	"github.com/Rismondo-NET/VERNIMP/internal/keystore"
	"github.com/Rismondo-NET/VERNIMP/internal/splitrecovery"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/tenancy"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

// Server-owned inputs only. Preview is advisory: the admitting writer must
// independently recheck the projection, session, confirmation and authority.
type splitPreviewSource struct {
	directory                   bool
	path, installation, version string
	keys                        *keystore.Keystore
	anchors                     authz.IssuingCAAnchors
	// Explicit offline selection. Never fall back from the first sign-in
	// to accepting a longer history after a confirmation failure.
	usedLocal bool
}

func (s splitPreviewSource) reconstruct(ctx context.Context, tx *sql.Tx, p splitrecovery.Plan, actor string) (splitrecovery.Plan, error) {
	var invalid splitrecovery.Plan
	if actor == "" || actor != p.AdminID || s.installation != p.InstallationID || s.version != p.ServerVersion ||
		s.keys == nil || s.keys.Clock == nil || !splitDestinationVacant(filepath.Dir(s.path)) {
		return invalid, tenancy.ErrUnavailable
	}
	snap := inspectSplitDatabase(ctx, tx, s.path, s.keys)
	if !snap.Verified || snap.InstanceID != s.installation || snap.Role != (store.DatabaseRole{Role: "combined"}) ||
		store.CheckNoSplitAttempt(ctx, tx, false) != nil {
		return invalid, tenancy.ErrUnavailable
	}
	if blockers, err := combinedBlockers(ctx, tx, s.path, s.keys); err != nil || len(blockers) != 0 || !s.certificatesOK(ctx, tx) {
		return invalid, tenancy.ErrUnavailable
	}
	p.SchemaVersion = snap.SchemaVersion
	head, err := splitSnapshotHead(ctx, tx)
	if err != nil || !s.anchorAt(ctx, tx, head) {
		return invalid, tenancy.ErrUnavailable
	}
	p.H0 = head
	projection, err := splitrecovery.PlanProjectionSHA256(ctx, tx, s.installation, actor)
	if err != nil || ctx.Err() != nil {
		return invalid, tenancy.ErrUnavailable
	}
	p.ProjectionSHA256 = projection
	return p, nil
}

var errLocalHistory = errors.New("offline migration requires the first local administrator sign-in without subsequent audit events")

// Keep the interactive bootstrap limit out of the general projection reader.
// In particular a denied password confirmation must stay in the audit log,
// even though this narrow migration profile cannot subsequently admit it.
func (s splitPreviewSource) previewLocal(ctx context.Context, tx *sql.Tx, actor, name string, deadline time.Time) (splitrecovery.Plan, vault.Secret, error) {
	if err := s.localHistory(ctx, tx, actor); err != nil {
		return splitrecovery.Plan{}, vault.Secret{}, err
	}
	return s.preview(ctx, tx, actor, name, deadline)
}

func (s splitPreviewSource) localHistory(ctx context.Context, tx *sql.Tx, actor string) error {
	if s.usedLocal {
		if store.CheckSplitUsedLocalHistory(ctx, tx, actor) != nil {
			return tenancy.ErrUnavailable
		}
		return nil
	}
	if store.CheckSplitFirstLocalHistory(ctx, tx, actor) != nil {
		return errLocalHistory
	}
	return nil
}

func (s splitPreviewSource) preview(ctx context.Context, tx *sql.Tx, actor, name string, deadline time.Time) (splitrecovery.Plan, vault.Secret, error) {
	if s.keys == nil || s.keys.Clock == nil {
		return splitrecovery.Plan{}, vault.Secret{}, tenancy.ErrUnavailable
	}
	p, err := s.reconstruct(ctx, tx, splitrecovery.Plan{
		IntentRef:      splitrecovery.IntentRef{AttemptID: store.NewID("split"), InstallationID: s.installation, ApprovalID: store.NewID("apv")},
		CellInstanceID: store.NewID("inst"), TenantID: store.NewID("tenant"), TenantName: name, AdminID: actor,
		ServerVersion: s.version, PreviewMS: s.keys.Clock.Now().UnixMilli(), DeadlineMS: deadline.UnixMilli(),
	}, actor)
	if err != nil {
		return splitrecovery.Plan{}, vault.Secret{}, tenancy.ErrUnavailable
	}
	proof, err := splitrecovery.NewPreview(s.keys.Vault, p, actor, s.keys.Clock.Now())
	if err != nil || ctx.Err() != nil {
		proof.Zero()
		return splitrecovery.Plan{}, vault.Secret{}, tenancy.ErrUnavailable
	}
	return p, proof, nil
}

// checkWriter rechecks the preview boundary before any admission events in
// the caller's write transaction. It does not replace the offline preflight,
// session and confirmation checks, or the single-use approval.
func (s splitPreviewSource) checkWriter(ctx context.Context, tx *sql.Tx, p splitrecovery.Plan, actor string, proof vault.Secret) error {
	if tx == nil || s.keys == nil || s.keys.Clock == nil || s.keys.Vault == nil || actor != p.AdminID ||
		s.installation != p.InstallationID || s.version != p.ServerVersion || !filepath.IsAbs(s.path) ||
		!ownsPlatformTx(ctx, tx, s.path) || !splitDestinationVacant(filepath.Dir(s.path)) {
		return tenancy.ErrUnavailable
	}
	if s.verifySplitWriter(ctx, tx) != nil || store.CheckNoSplitAttempt(ctx, tx, false) != nil || !s.certificatesOK(ctx, tx) {
		return tenancy.ErrUnavailable
	}
	if head, err := splitSnapshotHead(ctx, tx); err != nil || head != p.H0 || !s.anchorAt(ctx, tx, p.H0) {
		return tenancy.ErrUnavailable
	}
	digest, err := splitrecovery.PlanProjectionSHA256(ctx, tx, s.installation, actor)
	if err != nil || digest != p.ProjectionSHA256 || splitrecovery.CheckPreview(s.keys.Vault, p, actor, s.keys.Clock.Now(), proof) != nil || ctx.Err() != nil {
		return tenancy.ErrUnavailable
	}
	return nil
}

// Admission must be able to advance the original anchor from exactly H0.
// Later phases deliberately verify a prefix instead of the current head.
func (s splitPreviewSource) anchorAt(ctx context.Context, tx *sql.Tx, expected audit.Head) bool {
	pin, err := pinSplitAnchor(ctx, tx, s.path)
	return err == nil && len(pin.raw) <= splitAnchorLimit-splitAnchorReserve &&
		pin.seq == expected.Seq && pin.hash == expected.Hash && pin.stamp <= s.keys.Clock.Now().Unix()
}

func (s splitPreviewSource) verifySplitWriter(ctx context.Context, tx *sql.Tx) error {
	var readOnly int
	if tx.QueryRowContext(ctx, `PRAGMA query_only`).Scan(&readOnly) != nil || readOnly != 0 || backup.VerifyCurrentSchema(ctx, tx) != nil {
		return tenancy.ErrUnavailable
	}
	if proved, err := s.keys.ProveKEK(ctx, tx); err != nil || !proved {
		return tenancy.ErrUnavailable
	}
	lines, err := (&App{Config: Config{Database: s.path}}).anchorLines()
	if err != nil {
		return tenancy.ErrUnavailable
	}
	seq, hash, ok := lastAnchor(lines)
	if !ok || audit.CheckSnapshot(ctx, tx, seq, hash) != nil {
		return tenancy.ErrUnavailable
	}
	return nil
}

// Use a fresh snapshot, not the transaction that issued the preview. The
// original plan stays server-side; the proof supplies no IDs or settings.
func (s splitPreviewSource) check(ctx context.Context, tx *sql.Tx, original splitrecovery.Plan, actor string, proof vault.Secret) error {
	if s.usedLocal && store.CheckSplitUsedLocalHistory(ctx, tx, actor) != nil {
		return tenancy.ErrUnavailable
	}
	p, err := s.reconstruct(ctx, tx, original, actor)
	if err != nil || p != original || splitrecovery.CheckPreview(s.keys.Vault, p, actor, s.keys.Clock.Now(), proof) != nil || ctx.Err() != nil {
		return tenancy.ErrUnavailable
	}
	return nil
}
