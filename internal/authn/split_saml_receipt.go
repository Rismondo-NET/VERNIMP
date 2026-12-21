package authn

import (
	"context"
	"database/sql"
	"slices"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/authn/entraid"
	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// SAMLRevocationReceiptAction records an observation, never completion.
const SAMLRevocationReceiptAction = "directory.saml_revocation_receipt"

// SAMLWithdrawalCheck must check the exact arguments against a fresh, fenced
// query-only cell snapshot after commit: physical generation and instance,
// disabled projection including grants and approvals, and the complete audit
// chain with a unique directory.access_revoked for this intent. Bind the cell
// reader in the caller; do not open another platform transaction or write.
type SAMLWithdrawalCheck func(context.Context, SAMLRevocationTarget, store.SplitCellDirectoryBinding, SAMLRevocationIntent, audit.Head) error

// RecordSAMLRevocationReceiptTx appends only to the caller's immediate platform
// transaction. Pin the verified platform file, schema, committed intent, exact
// current platform head and independent cell evidence before calling. Keep the
// admission and generation fences through commit and fresh readback. Roll back
// on ANY error, including observer/readback failure. Never retry an uncertain
// commit blindly. Success does not close work, authorize login or lift a fence.
func (s *Service) RecordSAMLRevocationReceiptTx(ctx context.Context, tx *sql.Tx, expected audit.Head, work SAMLRevocationWork,
	prior store.SplitCellDirectoryBinding, cellHead audit.Head, check SAMLWithdrawalCheck) error {
	i, target := work.Intent, work.Target
	if ctx == nil || ctx.Err() != nil || tx == nil || s == nil || !s.PlatformOnly() || s.DB == nil || s.Audit == nil || s.Clock == nil || check == nil ||
		i.Reason != SAMLRevokeBlocked || target.State != SAMLTargetActive || target.SAMLCellGeneration != i.SAMLCellGeneration ||
		prior.PlatformInstanceID != i.PlatformInstanceID || prior.TenantID != i.TenantID || prior.UserID != i.UserID ||
		prior.Source != SourceDirectory || !entraid.ValidID(prior.IDPTenant) || !entraid.ValidID(prior.IDPSubject) ||
		!authz.ValidAccountRole(authz.Role(prior.UserRole)) || !validSAMLCellEvidence(i, prior.CellInstanceID, cellHead) || cellHead.Hash == expected.Hash {
		return store.ErrConflict
	}
	latest, err := store.LatestSchemaVersion()
	if err != nil || target.SchemaVersion != latest {
		return store.ErrConflict
	}
	ctx = audit.WithoutActingTeam(ctx)
	before, ok := samlReceiptWriter(ctx, tx, prior)
	if !ok {
		return store.ErrConflict
	}
	all, err := SAMLRevocationWorkTx(ctx, tx, prior.PlatformInstanceID, expected)
	if err != nil || !slices.Contains(all, work) || !samlReceiptAvailable(ctx, tx, all, i, prior.CellInstanceID) {
		return store.ErrConflict
	}
	if check(ctx, target, prior, i, cellHead) != nil || ctx.Err() != nil {
		return store.ErrConflict
	}
	// A callback must not change the platform underneath the pinned order.
	if n, ok := samlReceiptWriter(ctx, tx, prior); !ok || n != before {
		return store.ErrConflict
	}
	e := samlReceiptEvent(i, prior.CellInstanceID, cellHead)
	if s.appendSAMLDecisionTx(ctx, tx, e) != nil {
		return store.ErrConflict
	}
	// Exactly the expected suffix, with no additional writes from triggers
	// or observers. CheckSnapshot verifies the new link and the pinned prefix.
	var exact bool
	if tx.QueryRowContext(ctx, `SELECT total_changes()-?=1 AND seq=?+1 AND prev_hash=?
		AND typeof(ts_ms)='integer' AND ts_ms>0 FROM main.audit_log ORDER BY seq DESC LIMIT 1`,
		before, expected.Seq, expected.Hash).Scan(&exact) != nil || !exact ||
		audit.CheckSnapshot(ctx, tx, expected.Seq, expected.Hash) != nil || ctx.Err() != nil {
		return store.ErrConflict
	}
	return nil
}

// Require one disabled, non-retired external account by BOTH identity keys.
// Neither provider identifier is included in the receipt or returned on error.
func samlReceiptWriter(ctx context.Context, tx *sql.Tx, b store.SplitCellDirectoryBinding) (int64, bool) {
	var readOnly, dirty, fk bool
	if tx.QueryRowContext(ctx, `PRAGMA query_only`).Scan(&readOnly) != nil || readOnly ||
		tx.QueryRowContext(ctx, `PRAGMA read_uncommitted`).Scan(&dirty) != nil || dirty ||
		tx.QueryRowContext(ctx, `PRAGMA foreign_keys`).Scan(&fk) != nil || !fk {
		return 0, false
	}
	const query = `SELECT total_changes() WHERE NOT EXISTS(SELECT 1 FROM temp.sqlite_schema)
		AND (SELECT count(*) FROM main.sqlite_schema WHERE type='table' AND sql GLOB 'CREATE TABLE *'
			AND name IN ('users','audit_log'))=2
		AND (SELECT count(*) FROM main.users WHERE cast(id AS TEXT) COLLATE BINARY=?1 OR
			(cast(idp_tenant AS TEXT) COLLATE BINARY=?2 AND cast(idp_subject AS TEXT) COLLATE BINARY=?3))=1
		AND EXISTS(SELECT 1 FROM main.users WHERE id COLLATE BINARY=?1 AND idp_tenant COLLATE BINARY=?2
			AND idp_subject COLLATE BINARY=?3 AND password_hash='' AND idp_login=''
			AND typeof(disabled)='integer' AND disabled=1 AND typeof(retired)='integer' AND retired=0)
		AND NOT EXISTS(SELECT 1 FROM main.audit_log WHERE action COLLATE BINARY=?4 AND
			(typeof(detail)<>'text' OR length(CAST(detail AS BLOB))>?5))`
	var n int64
	err := tx.QueryRowContext(ctx, query, b.UserID, b.IDPTenant, b.IDPSubject, SAMLRevocationReceiptAction, samlReceiptLimit).Scan(&n)
	return n, err == nil
}
