package store

import (
	"context"
	"database/sql"
)

// SplitSAMLAccountState describes only the stored account switch, not access.
type SplitSAMLAccountState uint8

const (
	SplitSAMLAccountUnknown SplitSAMLAccountState = iota
	SplitSAMLAccountEnabled
	SplitSAMLAccountDisabled
)

// SplitSAMLAccount is an internal identity observation. Do not log it or
// expose it through the console. No role, membership or verification follows.
type SplitSAMLAccount struct {
	UserID, IDPTenant, IDPSubject string
	State                         SplitSAMLAccountState
}

// ReadSplitSAMLAccounts extends the directory inventory in a caller-verified,
// fresh query-only Combined snapshot. Pass authn.SourceDirectory and the
// independently expected provider tenant. Historical SAML and OIDC accounts
// share an identity key; this proves neither past protocol nor issuer trust.
// Results are ordered by UserID, non-nil even when empty, nil on any conflict.
func ReadSplitSAMLAccounts(ctx context.Context, source *sql.Tx, installationID, directorySource, expectedTenant string) ([]SplitSAMLAccount, error) {
	class, err := CheckSplitSAMLCompatibility(ctx, source, installationID, directorySource)
	if err != nil || class != SplitSAMLActiveCandidate {
		return nil, ErrConflict
	}
	rows, err := splitSAMLAccountInventory(ctx, source, directorySource, expectedTenant)
	if err != nil {
		return nil, ErrConflict
	}
	out := make([]SplitSAMLAccount, len(rows))
	for i := range rows {
		out[i] = rows[i].SplitSAMLAccount
	}
	if ctx.Err() != nil {
		return nil, ErrConflict
	}
	return out, nil
}

// Preserve the original creation time on disk, not in the identity list.
type splitSAMLAccountRow struct {
	SplitSAMLAccount
	created int64
}

// Both callers have established ActiveCandidate in this same transaction.
func splitSAMLAccountInventory(ctx context.Context, source *sql.Tx, directorySource, expectedTenant string) ([]splitSAMLAccountRow, error) {
	if !directoryGroupID(expectedTenant) ||
		!inactiveCheck(ctx, source, `SELECT tenant_id COLLATE BINARY=? FROM main.sign_in_settings WHERE id=1`, expectedTenant) {
		return nil, ErrConflict
	}

	// The shared inventory has checked storage, unique IDs and pairs, roles,
	// credential separation and absence of other providers. Check the generated
	// name only as a consistency predicate, never as an identity key. Include
	// colon-bearing local rows so a detached directory name cannot disappear.
	rows, err := source.QueryContext(ctx, `SELECT id,idp_tenant,idp_subject,disabled,created_ms,
		typeof(username)='text' AND username COLLATE BINARY=(?||':'||idp_tenant||':'||idp_subject)
		AND typeof(created_ms)='integer' AND typeof(display_name)='text' AND instr(display_name,char(0))=0
		FROM main.users WHERE idp_subject<>'' OR instr(username,':')>0 ORDER BY id COLLATE BINARY`, directorySource)
	if err != nil {
		return nil, ErrConflict
	}
	defer rows.Close()
	var out []splitSAMLAccountRow
	for rows.Next() {
		var a splitSAMLAccountRow
		var disabled, valid bool
		if rows.Scan(&a.UserID, &a.IDPTenant, &a.IDPSubject, &disabled, &a.created, &valid) != nil || !valid ||
			!splitAdminID(a.UserID, "usr_") || a.IDPTenant != expectedTenant || !directoryGroupID(a.IDPSubject) {
			return nil, ErrConflict
		}
		a.State = SplitSAMLAccountEnabled
		if disabled {
			a.State = SplitSAMLAccountDisabled
		}
		out = append(out, a)
	}
	if rows.Err() != nil || ctx.Err() != nil {
		return nil, ErrConflict
	}
	return out, nil
}
