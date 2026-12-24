package app

import (
	"context"
	"database/sql"
	"os"
	"path/filepath"

	"github.com/Rismondo-NET/VERNIMP/internal/authn"
	"github.com/Rismondo-NET/VERNIMP/internal/backup"
	"github.com/Rismondo-NET/VERNIMP/internal/cellpath"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// checkGuestCellTx is only a current-state check. The caller owns the
// generation fence, independently expects absence and supplies a fresh reader.
// It cannot establish historical absence or settle prior revocation work.
func (a *App) checkGuestCellTx(ctx context.Context, platform, cell *sql.Tx, target authn.SAMLRevocationTarget, b store.SplitCellDirectoryBinding) error {
	if b.UserRole != "" || a.checkDirectoryFenceTx(ctx, platform, cell, target, b) != nil {
		return store.ErrConflict
	}
	return store.CheckSplitCellDirectoryAbsent(ctx, cell, b, authn.SourceDirectory)
}

// checkMigratedCellTx checks only the current cell side of a migrated identity.
// The caller independently pins the migration and the outstanding platform
// order. Success does not settle it or authorize a session.
func (a *App) checkMigratedCellTx(ctx context.Context, platform, cell *sql.Tx, target authn.SAMLRevocationTarget, account store.SplitSAMLAccount, b store.SplitCellDirectoryBinding) error {
	if account.State != store.SplitSAMLAccountEnabled || account.UserID != b.UserID || account.IDPTenant != b.IDPTenant || account.IDPSubject != b.IDPSubject ||
		!target.Default || target.Generation != 1 || a.checkDirectoryFenceTx(ctx, platform, cell, target, b) != nil || len(a.cells()) != 1 {
		return store.ErrConflict
	}
	var readOnly bool
	if platform.QueryRowContext(ctx, `PRAGMA query_only`).Scan(&readOnly) != nil || !readOnly {
		return store.ErrConflict
	}
	u, err := store.GetUserByIdentity(ctx, platform, account.IDPTenant, account.IDPSubject)
	if err != nil || u.ID != account.UserID || u.Disabled || u.Retired || u.Role != store.RequestOnlyRole {
		return store.ErrConflict
	}
	child := a.cells()[0]
	if child.Approvals == nil || child.Approvals.DB != child.DB || store.CheckSplitSAMLCellReconcile(ctx, cell, b, authn.SourceDirectory, store.SplitCellDirectoryPresent) != nil {
		return store.ErrConflict
	}
	return child.Approvals.CheckDirectoryReconcileTx(ctx, cell, b.UserID)
}

func (a *App) checkDirectoryFenceTx(ctx context.Context, platform, cell *sql.Tx, target authn.SAMLRevocationTarget, b store.SplitCellDirectoryBinding) error {
	return a.checkDirectoryGeneration(ctx, platform, cell, target, b, false)
}

// serving is a sign-in. It goes on while a restore waits for its review: people
// sign in to do that review, and one tenant's hold is no matter of another. All
// automatic work checks the holds itself.
func (a *App) checkDirectoryGeneration(ctx context.Context, platform, cell *sql.Tx, target authn.SAMLRevocationTarget, b store.SplitCellDirectoryBinding, serving bool) error {
	if ctx == nil || ctx.Err() != nil || a == nil || a.Platform == nil || a.Platform.DB == nil || platform == nil || cell == nil || platform == cell || a.chainAlert.Load() || !ownsPlatformTx(ctx, platform, a.Platform.DB.Path()) {
		return store.ErrConflict
	}
	if target.State != authn.SAMLTargetActive || target.PlatformInstanceID != b.PlatformInstanceID || target.TenantID != b.TenantID || b.Source != authn.SourceDirectory {
		return store.ErrConflict
	}
	if held, err := backup.Quarantined(ctx, platform); err != nil || held && !serving || backup.VerifyCurrentSchema(ctx, platform) != nil {
		return store.ErrConflict
	}
	id, _, err := store.GetInstance(ctx, platform)
	if err != nil || id != b.PlatformInstanceID {
		return store.ErrConflict
	}
	row, err := store.GetTenant(ctx, platform, b.TenantID)
	if err != nil || row.State != "active" || row.Generation != target.Generation || row.Default != target.Default || row.SchemaVersion != target.SchemaVersion || !row.StateSince.Equal(target.StateSince) {
		return store.ErrConflict
	}
	path, err := cellpath.CellPath(a.splitBase, row)
	if err != nil || !ownsPlatformTx(ctx, cell, path) {
		return store.ErrConflict
	}
	var child *App
	for _, c := range a.cells() {
		if c == nil || c.Cell == nil {
			return store.ErrConflict
		}
		if string(c.ID) == b.TenantID {
			if child != nil {
				return store.ErrConflict
			}
			child = c
		}
	}
	if child == nil || child.Platform != a.Platform || child.Generation != row.Generation || child.Default != row.Default || child.DB == nil || !ownsPlatformTx(ctx, cell, child.DB.Path()) || child.chainAlert.Load() || child.admission.open() != serving {
		return store.ErrConflict
	}
	latest, err := store.LatestSchemaVersion()
	if err != nil || row.SchemaVersion != latest || backup.VerifyCurrentSchema(ctx, cell) != nil {
		return store.ErrConflict
	}
	if held, err := tenantChainHeld(ctx, platform, b.TenantID); err != nil || held {
		return store.ErrConflict
	}
	if held, err := backup.Quarantined(ctx, cell); err != nil || held && !serving {
		return store.ErrConflict
	}
	return nil
}

// guestReader binds a single generation before the platform writer starts.
// The caller owns the publication and admission fences through final readback.
func (a *App) guestReader(target authn.SAMLRevocationTarget, child *App, pin os.FileInfo) func(context.Context) (*store.DB, error) {
	return func(ctx context.Context) (*store.DB, error) {
		if ctx == nil || ctx.Err() != nil || a == nil || a.Platform == nil || a.chainAlert.Load() || child == nil || child.Cell == nil || child.DB == nil || child.Platform != a.Platform || child.chainAlert.Load() || child.admission.open() || pin == nil || !pin.Mode().IsRegular() || pin.Size() == 0 {
			return nil, store.ErrConflict
		}
		if target.State != authn.SAMLTargetActive || target.TenantID != string(child.ID) || target.Generation != child.Generation || target.Default != child.Default {
			return nil, store.ErrConflict
		}
		path, err := cellpath.CellPath(a.splitBase, store.Tenant{ID: target.TenantID, Generation: target.Generation, Default: target.Default})
		if err != nil || child.DB.Path() != path {
			return nil, store.ErrConflict
		}
		return openGuestReader(ctx, path, pin, func() bool {
			return !child.admission.open() && !child.chainAlert.Load() && !a.chainAlert.Load()
		})
	}
}

// guestPlatformReader is for post-commit readback, never for use inside the
// platform writer. The caller retains the registry and file publication fences.
func (a *App) guestPlatformReader(pin os.FileInfo) func(context.Context) (*store.DB, error) {
	return func(ctx context.Context) (*store.DB, error) {
		if a == nil || a.Platform == nil || a.Platform.DB == nil || !filepath.IsAbs(a.splitBase) || len(a.cells()) == 0 {
			return nil, store.ErrConflict
		}
		path := filepath.Join(filepath.Dir(a.splitBase), "platform.db")
		if a.Platform.DB.Path() != path || a.Config.Database != path {
			return nil, store.ErrConflict
		}
		return openGuestReader(ctx, path, pin, func() bool {
			for _, child := range a.cells() {
				if child == nil || child.Cell == nil || child.Platform != a.Platform || child.admission.open() || child.chainAlert.Load() {
					return false
				}
			}
			return !a.chainAlert.Load()
		})
	}
}

func openGuestReader(ctx context.Context, path string, pin os.FileInfo, fenced func() bool) (*store.DB, error) {
	if ctx == nil || pin == nil || !pin.Mode().IsRegular() || pin.Size() == 0 {
		return nil, store.ErrConflict
	}
	matches := func() bool {
		file, err := os.Lstat(path)
		return err == nil && file.Mode().IsRegular() && os.SameFile(file, pin) && ctx.Err() == nil && fenced()
	}
	if !matches() {
		return nil, store.ErrConflict
	}
	r, err := store.OpenReadOnly(ctx, path)
	if err != nil {
		return nil, store.ErrConflict
	}
	if !matches() {
		_ = r.Close()
		return nil, store.ErrConflict
	}
	return r, nil
}
