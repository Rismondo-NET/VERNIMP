package store

import (
	"context"
	"database/sql"
)

// StageSplitSAMLLocalUsers adds only the local part of the same locked Combined
// source to the private preparing platform. Commit external accounts only for
// a nonempty inventory. Always call CheckStagedSplitSAMLAccounts with fresh
// readers first. Keep that source pinned and use a new OpenExisting writer
// before registry or audit. As for StageSplitSAMLAccounts, the caller verifies
// files, schemas, source continuity and independent expectations. Roll back the
// entire writer on any error. No grants.
func StageSplitSAMLLocalUsers(ctx context.Context, source, target *sql.Tx, installationID, directorySource string, expected SignInSettings, accounts []SplitSAMLAccount) error {
	external, ok := splitSAMLAccountPair(ctx, source, target, installationID, directorySource, expected, accounts, false)
	if !ok || !inactiveCheck(ctx, target, `PRAGMA foreign_keys`) || !splitSAMLAccountsMatch(ctx, target, directorySource, external) {
		return ErrConflict
	}
	// Check the entire local set before moving the first verifier. Never infer
	// the absence of local users from a filtered view of the destination.
	locals, ok := splitSAMLLocalCount(ctx, source, len(external))
	if !ok {
		return ErrConflict
	}
	rows, err := source.QueryContext(ctx, splitLocalCopyFields+splitSAMLLocalOrder)
	if err != nil || insertSplitLocalUsers(ctx, rows, target) != nil ||
		!inactiveCheck(ctx, target, `SELECT total_changes()=?`, locals) ||
		!splitSAMLUsersMatch(ctx, source, target, directorySource, external, locals) {
		return ErrConflict
	}
	return nil
}

// CheckStagedSplitSAMLUsers checks both complete account sets after commit,
// using fresh query-only snapshots and the same independent expectations.
// A non-nil empty list requires zero external accounts, not zero local users.
// The caller ensures freshness. This is not a registry, access or publication gate.
func CheckStagedSplitSAMLUsers(ctx context.Context, source, target *sql.Tx, installationID, directorySource string, expected SignInSettings, accounts []SplitSAMLAccount) error {
	external, ok := splitSAMLAccountPair(ctx, source, target, installationID, directorySource, expected, accounts, true)
	if !ok {
		return ErrConflict
	}
	locals, ok := splitSAMLLocalCount(ctx, source, len(external))
	if !ok || !splitSAMLUsersMatch(ctx, source, target, directorySource, external, locals) {
		return ErrConflict
	}
	return nil
}

// Complementary predicates cover every row, even malformed NULL subjects.
// Only the SAML path may partition users, after validating the external list.
const splitSAMLLocalPart = ` WHERE idp_subject COLLATE BINARY IS ''`
const splitSAMLLocalOrder = splitSAMLLocalPart + ` ORDER BY id COLLATE BINARY`
const splitSAMLExternalOrder = ` WHERE idp_subject COLLATE BINARY IS NOT '' ORDER BY id COLLATE BINARY`

func splitSAMLLocalCount(ctx context.Context, source *sql.Tx, external int) (int64, bool) {
	const query = `SELECT count(*) FROM main.users` + splitSAMLLocalPart + ` HAVING count(*)+?2=(SELECT count(*) FROM main.users)
		AND (` + splitLocalInput + splitSAMLLocalPart + splitLocalRules + `)`
	var n int64
	err := source.QueryRowContext(ctx, query, splitLocalVerifierPrefix, external).Scan(&n)
	return n, err == nil && n > 0 && ctx.Err() == nil
}

func splitSAMLUsersMatch(ctx context.Context, source, target *sql.Tx, directorySource string, external []splitSAMLAccountRow, locals int64) bool {
	const local = splitUserComparison + splitSAMLLocalOrder
	return inactiveCheck(ctx, target, `SELECT count(*)=? FROM main.users`, locals+int64(len(external))) &&
		matchSplitSAMLRows(ctx, target, directorySource, external, splitSAMLComparison+splitSAMLExternalOrder) &&
		compareSplitUserRows(ctx, source, target, local, local) && ctx.Err() == nil
}
