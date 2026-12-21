package store

import (
	"context"
	"database/sql"
)

// CheckSplitSAMLCellReconcile checks one cell for an independently verified,
// enabled migrated SAML account. Pass authn.SourceDirectory and the expected
// prior cell role in b.UserRole for Present, or an empty role for Absent.
// Neither the prior role nor success grants access. The caller binds the
// platform identity, verifies file, schema and generation, opens a fresh
// query-only transaction under the admission fence and checks approvals
// separately. A pinned snapshot cannot establish freshness.
func CheckSplitSAMLCellReconcile(ctx context.Context, tx *sql.Tx, b SplitCellDirectoryBinding, directorySource string, expected SplitCellDirectoryState) error {
	if b.Source != directorySource || b.IDPTenant == LDAPIdentityTenant {
		return ErrConflict
	}
	switch expected {
	case SplitCellDirectoryAbsent:
		return CheckSplitCellDirectoryAbsent(ctx, tx, b, directorySource)
	case SplitCellDirectoryPresent:
		if checkCellDirectoryCleared(ctx, tx, b, directorySource, false) != nil {
			return ErrConflict
		}
	default:
		return ErrConflict
	}
	if !inactiveCheck(ctx, tx, splitSAMLAccountIndex, splitSAMLIdentityIndex) || !splitDirectoryLayout(ctx, tx) ||
		!inactiveCheck(ctx, tx, splitSAMLCellClean, b.UserID, b.IDPTenant, b.IDPSubject) || ctx.Err() != nil {
		return ErrConflict
	}
	return nil
}

// Keep historical actor references and revoked grants distinct from live
// authority. Unlike withdrawal, even an old verification stamp is a conflict.
// The shared reader verifies the other tables and all incoming user FKs.
const splitSAMLCellClean = `SELECT (SELECT count(*) FROM main.sqlite_schema WHERE type='table' AND sql GLOB 'CREATE TABLE *'
		AND name IN ('tenant_members','platform_verified_groups','team_member_sources','sign_in_flows'))=4
	AND EXISTS(SELECT 1 FROM main.users WHERE id COLLATE BINARY=?1 AND directory_verified_ms IS NULL
		AND display_name COLLATE BINARY='')
	AND ` + cellDirectoryNoAccessReferences
