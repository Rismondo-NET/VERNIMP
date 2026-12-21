package app

import (
	"context"
	"database/sql"
	"path/filepath"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/authn"
	"github.com/Rismondo-NET/VERNIMP/internal/backup"
	"github.com/Rismondo-NET/VERNIMP/internal/cellpath"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/tenancy"
)

// directoryOrder must be pinned after platform commit, outside this writer.
// A matching snapshot is not proof of commit or of the admission fence.
type directoryOrder struct {
	head   audit.Head
	intent authn.SAMLRevocationIntent
}

func (o directoryOrder) matches(ctx context.Context, tx *sql.Tx, target authn.SAMLRevocationTarget, user string) bool {
	if o.intent.Reason != authn.SAMLRevokeBlocked || o.intent.UserID != user || o.intent.SAMLCellGeneration != target.SAMLCellGeneration {
		return false
	}
	work, err := authn.SAMLRevocationWorkTx(ctx, tx, target.PlatformInstanceID, o.head)
	if err != nil {
		return false
	}
	for _, item := range work {
		if item.Intent == o.intent && item.Target == target {
			return true
		}
	}
	return false
}

// checkDirectoryWithdrawalTx checks one fresh post-commit cell snapshot.
// The caller retains the gate and platform generation lock throughout; this
// does not prove which operation produced the state or release the gate.
func (child *App) checkDirectoryWithdrawalTx(ctx context.Context, tx *sql.Tx, target authn.SAMLRevocationTarget, prior store.SplitCellDirectoryBinding, intent authn.SAMLRevocationIntent, head audit.Head) error {
	if intent.Reason != authn.SAMLRevokeBlocked || intent.UserID != prior.UserID || intent.SAMLCellGeneration != target.SAMLCellGeneration {
		return store.ErrConflict
	}
	if ctx == nil || tx == nil || child == nil || child.Cell == nil || child.DB == nil || child.Approvals == nil || child.Approvals.DB != child.DB ||
		child.admission.open() || child.chainAlert.Load() || target.State != authn.SAMLTargetActive || target.Generation < 1 ||
		child.Generation != target.Generation || child.Default != target.Default || string(child.ID) != target.TenantID ||
		prior.TenantID != target.TenantID || prior.PlatformInstanceID != target.PlatformInstanceID || !ownsPlatformTx(ctx, tx, child.DB.Path()) {
		return tenancy.ErrUnavailable
	}
	latest, err := store.LatestSchemaVersion()
	if err != nil || target.SchemaVersion != latest || backup.VerifyCurrentSchema(ctx, tx) != nil {
		return tenancy.ErrUnavailable
	}
	if held, err := backup.Quarantined(ctx, tx); err != nil || held {
		return tenancy.ErrUnavailable
	}
	if err := store.CheckSplitCellDirectoryWithdrawal(ctx, tx, prior, authn.SourceDirectory); err != nil {
		return err
	}
	if err := child.Approvals.CheckDirectoryApprovalsTx(ctx, tx, prior.UserID); err != nil {
		return err
	}
	return audit.CheckDirectoryWithdrawalTx(ctx, tx, head, audit.DirectoryWithdrawalOrder{
		UserID: prior.UserID, Generation: target.Generation, CorrelationID: intent.CorrelationID,
		PlatformSeq: intent.Seq, PlatformHash: intent.Hash,
	})
}

// recordDirectoryReceiptTx requires the caller to retain both fences and
// supply a new read-only cell transaction after the separate cell commit.
// The platform transaction must roll back on error; a receipt is not a release.
func (a *App) recordDirectoryReceiptTx(ctx context.Context, platform, cell *sql.Tx, work authn.SAMLRevocationWork, prior store.SplitCellDirectoryBinding, platformHead, cellHead audit.Head) error {
	if ctx == nil || ctx.Err() != nil || a == nil || a.Platform == nil || a.Platform.Auth == nil || a.Platform.DB == nil || platform == nil || cell == nil || platform == cell || a.chainAlert.Load() || !ownsPlatformTx(ctx, platform, a.Platform.DB.Path()) {
		return tenancy.ErrUnavailable
	}
	if held, err := backup.Quarantined(ctx, platform); err != nil || held || backup.VerifyCurrentSchema(ctx, platform) != nil {
		return tenancy.ErrUnavailable
	}
	if held, err := tenantChainHeld(ctx, platform, work.Target.TenantID); err != nil || held {
		return tenancy.ErrUnavailable
	}
	row, err := store.GetTenant(ctx, platform, work.Target.TenantID)
	if err != nil {
		return tenancy.ErrUnavailable
	}
	path, err := cellpath.CellPath(a.splitBase, row)
	if err != nil || !ownsPlatformTx(ctx, cell, path) {
		return tenancy.ErrUnavailable
	}
	var child *App
	for _, c := range a.splitCells {
		if string(c.ID) == row.ID {
			if child != nil || c.Platform != a.Platform {
				return tenancy.ErrUnavailable
			}
			child = c
		}
	}
	if child == nil {
		return tenancy.ErrUnavailable
	}
	return a.Platform.Auth.RecordSAMLRevocationReceiptTx(ctx, platform, platformHead, work, prior, cellHead,
		func(ctx context.Context, target authn.SAMLRevocationTarget, binding store.SplitCellDirectoryBinding, intent authn.SAMLRevocationIntent, head audit.Head) error {
			return child.checkDirectoryWithdrawalTx(ctx, cell, target, binding, intent, head)
		})
}

// revokeDirectoryCacheTx is only the cell step, not an authentication path.
// The coordinator must fence admission and re-verification, pin the generation
// in a platform writer, and own the cell writer. It must separately record
// intent, handle other grants and audit, and roll back on any error.
func (a *App) revokeDirectoryCacheTx(ctx context.Context, platform, cell *sql.Tx, expected authn.SAMLRevocationTarget, binding store.SplitCellDirectoryBinding, want store.SplitCellDirectoryState, order directoryOrder) (int64, error) {
	if ctx == nil || a == nil || a.Platform == nil || a.splitCells == nil || platform == nil || cell == nil || platform == cell || ctx.Err() != nil || a.chainAlert.Load() || expected.TenantID != binding.TenantID || expected.PlatformInstanceID != binding.PlatformInstanceID || expected.State != authn.SAMLTargetActive || expected.Generation < 1 || binding.UserRole != "" {
		return 0, tenancy.ErrUnavailable
	}
	var target *App
	for _, child := range a.splitCells {
		if string(child.ID) == expected.TenantID {
			if target != nil {
				return 0, tenancy.ErrUnavailable
			}
			target = child
		}
	}
	if target == nil || target.Platform != a.Platform || target.Generation != expected.Generation || target.Default != expected.Default || target.chainAlert.Load() || target.admission.open() {
		return 0, tenancy.ErrUnavailable
	}
	var readOnly bool
	if !ownsPlatformTx(ctx, platform, filepath.Join(filepath.Dir(a.Config.Database), "platform.db")) || platform.QueryRowContext(ctx, `PRAGMA query_only`).Scan(&readOnly) != nil || readOnly {
		return 0, tenancy.ErrUnavailable
	}
	role, err := store.GetDatabaseRole(ctx, platform)
	if err != nil || role != (store.DatabaseRole{Role: "platform"}) {
		return 0, tenancy.ErrUnavailable
	}
	id, _, err := store.GetInstance(ctx, platform)
	if err != nil || id != binding.PlatformInstanceID {
		return 0, tenancy.ErrUnavailable
	}
	row, err := store.GetTenant(ctx, platform, expected.TenantID)
	if err != nil || row.State != string(expected.State) || row.Generation != expected.Generation || row.Default != expected.Default || row.SchemaVersion != expected.SchemaVersion || !row.StateSince.Equal(expected.StateSince) {
		return 0, tenancy.ErrUnavailable
	}
	path, err := cellpath.CellPath(a.splitBase, row)
	if err != nil || !ownsPlatformTx(ctx, cell, path) {
		return 0, tenancy.ErrUnavailable
	}
	latest, err := store.LatestSchemaVersion()
	if err != nil || row.SchemaVersion != latest {
		return 0, tenancy.ErrUnavailable
	}
	for _, tx := range []*sql.Tx{platform, cell} {
		if held, err := backup.Quarantined(ctx, tx); err != nil || held || backup.VerifyCurrentSchema(ctx, tx) != nil {
			return 0, tenancy.ErrUnavailable
		}
	}
	if held, err := tenantChainHeld(ctx, platform, row.ID); err != nil || held {
		return 0, tenancy.ErrUnavailable
	}
	// A group change alone is not proof of full loss. Only a disabled,
	// non-retired platform account matched by both keys qualifies here.
	var disabled bool
	if platform.QueryRowContext(ctx, `SELECT disabled FROM main.users
		WHERE id=? AND idp_tenant=? AND idp_subject=? AND retired=0 AND password_hash=''
		AND typeof(disabled)='integer' AND disabled IN (0,1)`, binding.UserID, binding.IDPTenant, binding.IDPSubject).Scan(&disabled) != nil {
		return 0, store.ErrConflict
	}
	if disabled {
		if !order.matches(ctx, platform, expected, binding.UserID) {
			return 0, store.ErrConflict
		}
	} else if order != (directoryOrder{}) {
		return 0, store.ErrConflict
	}
	// Never infer absence from a missing mapping or a failed lookup. The
	// coordinator must supply an independent expectation for this generation.
	projection, err := store.LookupSplitCellDirectory(ctx, cell, binding, authn.SourceDirectory)
	if err != nil || projection.State != want {
		return 0, store.ErrConflict
	}
	switch want {
	case store.SplitCellDirectoryAbsent:
		return 0, ctx.Err()
	case store.SplitCellDirectoryPresent:
		// Disabled accounts also require removal of stale group facts.
		binding.UserRole = projection.UserRole
		groups, err := store.RevokeSplitCellDirectory(ctx, cell, binding, authn.SourceDirectory)
		if err != nil {
			return 0, err
		}
		if disabled {
			svc := target.Approvals
			if svc == nil || svc.DB != target.DB || svc.Audit == nil || svc.Clock == nil {
				return 0, tenancy.ErrUnavailable
			}
			ctx = audit.WithoutActingTeam(ctx)
			changed, err := store.DisableSplitCellDirectory(ctx, cell, binding, authn.SourceDirectory)
			if err != nil {
				return 0, err
			}
			tokens, err := store.RevokeSplitCellDirectoryMCP(ctx, cell, binding, authn.SourceDirectory, disabled, svc.Clock.Now())
			if err != nil {
				return 0, err
			}
			const actor = "system:directory"
			given, err := svc.ApproverChanged(ctx, cell, actor, binding.UserID, true)
			if err != nil {
				return 0, err
			}
			if changed || groups != 0 || tokens != 0 || len(given.SingleUse) != 0 {
				err = svc.Audit.AppendDirectoryWithdrawalTx(ctx, cell, audit.DirectoryWithdrawalOrder{
					UserID: binding.UserID, CorrelationID: order.intent.CorrelationID, Generation: expected.Generation,
					PlatformSeq: order.intent.Seq, PlatformHash: order.intent.Hash,
				}, audit.DirectoryWithdrawalEffects{
					Disabled: changed, GroupsRemoved: groups, TokensRevoked: tokens,
					SinglesRevoked: len(given.SingleUse), StandingRetained: len(given.Standing),
				})
				if err != nil {
					return 0, err
				}
			}
		}
		return groups, nil
	default:
		return 0, store.ErrConflict
	}
}
