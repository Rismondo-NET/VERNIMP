package app

import (
	"context"
	"database/sql"
	"path/filepath"

	"github.com/Rismondo-NET/VERNIMP/internal/approval"
	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/authn"
	"github.com/Rismondo-NET/VERNIMP/internal/backup"
	"github.com/Rismondo-NET/VERNIMP/internal/cellpath"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

type directorySnapshot struct {
	tx   *sql.Tx
	head audit.Head
}

// checkDirectoryBatch is an offline consistency check, not permission to start.
// The caller must retain the exclusive fences, authenticate heads and prior
// bindings independently and supply fresh read-only snapshots under those fences.
func checkDirectoryBatch(ctx context.Context, base, platformID string, clk clock.Clock, platform directorySnapshot, cells map[authn.SAMLCellGeneration]directorySnapshot, work []authn.SAMLRevocationWork, bindings []store.SplitCellDirectoryBinding) error {
	return verifyDirectoryBatch(ctx, base, platformID, clk, platform, work, bindings, len(cells), func(key authn.SAMLCellGeneration, _ string, check func(directorySnapshot) error) error {
		return check(cells[key])
	})
}

// Keep the platform snapshot and all locks, but require only one open cell
// reader at a time. Every obligation for that generation shares its snapshot.
func verifyDirectoryBatch(ctx context.Context, base, platformID string, clk clock.Clock, platform directorySnapshot, work []authn.SAMLRevocationWork, bindings []store.SplitCellDirectoryBinding, count int, visit func(authn.SAMLCellGeneration, string, func(directorySnapshot) error) error) error {
	if ctx == nil || clk == nil || platform.tx == nil || !filepath.IsAbs(base) || !ownsPlatformTx(ctx, platform.tx, filepath.Join(filepath.Dir(base), "platform.db")) {
		return store.ErrConflict
	}
	clean := func(tx *sql.Tx) bool {
		held, err := backup.Quarantined(ctx, tx)
		return err == nil && !held && backup.VerifyCurrentSchema(ctx, tx) == nil
	}
	if !clean(platform.tx) {
		return store.ErrConflict
	}
	receipts, err := authn.CheckSAMLRevocationBatchTx(ctx, platform.tx, platformID, platform.head, work, bindings)
	if err != nil {
		return err
	}
	var keys []authn.SAMLCellGeneration
	groups := make(map[authn.SAMLCellGeneration][]int)
	for n, r := range receipts {
		key := r.Work.Intent.SAMLCellGeneration
		if len(groups[key]) == 0 {
			keys = append(keys, key)
		}
		groups[key] = append(groups[key], n)
	}
	if len(keys) != count || visit == nil {
		return store.ErrConflict
	}
	verifier := approval.Service{Clock: clk}
	for _, key := range keys {
		row, err := store.GetTenant(ctx, platform.tx, key.TenantID)
		if err != nil {
			return store.ErrConflict
		}
		path, err := cellpath.CellPath(base, row)
		if err != nil {
			return store.ErrConflict
		}
		if held, err := tenantChainHeld(ctx, platform.tx, key.TenantID); err != nil || held {
			return store.ErrConflict
		}
		checked := false
		err = visit(key, path, func(cell directorySnapshot) error {
			if checked || cell.tx == nil || cell.tx == platform.tx || !ownsPlatformTx(ctx, cell.tx, path) || !clean(cell.tx) {
				return store.ErrConflict
			}
			for _, n := range groups[key] {
				r := receipts[n]
				i := r.Work.Intent
				order := audit.DirectoryWithdrawalOrder{UserID: i.UserID, CorrelationID: i.CorrelationID, Generation: i.Generation, PlatformSeq: i.Seq, PlatformHash: i.Hash}
				var evidence error
				if cell.head == r.CellHead {
					evidence = audit.CheckDirectoryWithdrawalTx(ctx, cell.tx, cell.head, order)
				} else {
					evidence = audit.CheckDirectoryWithdrawalHistoryTx(ctx, cell.tx, cell.head, r.CellHead, order)
				}
				if evidence != nil {
					return evidence
				}
				if err := store.CheckSplitCellDirectoryWithdrawal(ctx, cell.tx, bindings[n], authn.SourceDirectory); err != nil {
					return err
				}
				if err := verifier.CheckDirectoryApprovalsTx(ctx, cell.tx, i.UserID); err != nil {
					return err
				}
			}
			checked = true
			return ctx.Err()
		})
		if err != nil {
			return err
		}
		if !checked {
			return store.ErrConflict
		}
	}
	return ctx.Err()
}
