package store

import (
	"context"
	"database/sql"
	"encoding/binary"

	"github.com/Rismondo-NET/VERNIMP/internal/identitysource"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

const splitCellReferencesPurpose = "offline split projected cell references v1"

// SplitCellReferencesMAC binds the unchanged user and approval references to
// FlipWitness.CellReferencesMAC. Derive the expectation from the pinned combined
// reader. Compare it with the linked, cleaned tenant writer or reader using
// hmac.Equal, only while the same attempt is still at staging_started/3.
// The caller authenticates the order, phase, approvals, files, schema, users
// and installation vault independently. This does not advance the register.
func SplitCellReferencesMAC(ctx context.Context, tx *sql.Tx, installation *vault.Vault, attemptID string) ([32]byte, error) {
	var zero [32]byte
	if ctx == nil || ctx.Err() != nil || tx == nil || installation == nil || installation.CurrentVersion() == 0 ||
		!splitAdminID(attemptID, "split_") || !splitCellReferencesReady(ctx, tx, attemptID) {
		return zero, ErrConflict
	}
	refs, ok := splitUserReferences(ctx, tx)
	defer clear(refs[:])
	if !ok || ctx.Err() != nil {
		return zero, ErrConflict
	}

	// Fixed-width v1 input: big-endian key version, canonical 30-byte attempt
	// ID and the 32-byte internal projection. Never release the bare digest.
	var input [4 + 30 + len(refs)]byte
	defer clear(input[:])
	binary.BigEndian.PutUint32(input[:4], installation.CurrentVersion())
	copy(input[4:], attemptID)
	copy(input[4+len(attemptID):], refs[:])
	mac, err := installation.MAC(splitCellReferencesPurpose, input[:])
	defer clear(mac)
	if err != nil || len(mac) != len(zero) || ctx.Err() != nil {
		return zero, ErrConflict
	}
	return [32]byte(mac), nil
}

func splitCellReferencesReady(ctx context.Context, tx *sql.Tx, attemptID string) bool {
	var role, installationID, approvalID string
	if tx.QueryRowContext(ctx, splitCellReferenceState, attemptID).Scan(&role, &installationID, &approvalID) != nil ||
		!splitAdminID(installationID, "inst_") || !splitAdminID(approvalID, "apv_") {
		return false
	}
	switch role {
	case "combined":
		id, err := splitUsersSource(ctx, tx)
		return err == nil && id == installationID
	case "tenant":
		return CheckSplitInventory(ctx, tx) == nil && retainedTenantReady(ctx, tx)
	default:
		return false
	}
}

// Only the open attempt is eligible, but splitUserReferences also commits to
// all historical rows. The original installation moves from instance to the
// tenant's platform link. Do not normalize the phase or a terminal revision.
const splitCellReferenceState = `SELECT r.role,s.installation_id,s.approval_id
	FROM main.database_role r JOIN main.split_attempts s ON s.attempt_id=?1 COLLATE BINARY
	JOIN main.approvals a ON a.id=s.approval_id COLLATE BINARY
	WHERE r.singleton=1 AND typeof(r.preparing)='integer' AND r.preparing=0
	AND (SELECT count(*) FROM main.database_role)=1 AND (SELECT count(*) FROM main.instance)=1
	AND typeof(s.installation_id)='text' AND typeof(s.approval_id)='text'
	AND s.phase='staging_started' COLLATE BINARY AND typeof(s.revision)='integer' AND s.revision=3
	AND (SELECT count(*) FROM main.split_attempts WHERE phase NOT IN ('aborted','completed'))=1
	AND a.kind='single_use' AND a.state='used' AND a.used_by=?1 COLLATE BINARY
	AND (SELECT count(*) FROM main.approvals WHERE used_by=?1 COLLATE BINARY)=1
	AND (r.role='combined' OR (r.role='tenant' AND r.platform_instance_id=s.installation_id COLLATE BINARY
		AND EXISTS(SELECT 1 FROM main.users WHERE role='admin' AND retired=0 AND disabled=0)
		AND NOT EXISTS(SELECT 1 FROM main.users WHERE password_hash IS NOT '' COLLATE BINARY
			OR idp_login IS NOT '' OR directory_verified_ms IS NOT NULL
 OR (idp_subject='' AND idp_tenant<>'') OR (idp_subject<>'' AND username IS NOT '` + identitysource.Directory + `:'||idp_tenant||':'||idp_subject))))
	AND NOT EXISTS(SELECT 1 FROM main.pragma_foreign_key_check(NULL,'main'))
	AND (r.role='combined' OR NOT EXISTS(SELECT 1 FROM main.verified_team_groups))
	AND NOT EXISTS(SELECT 1 FROM main.team_member_sources m WHERE m.source IS NOT 'local'
		OR m.access NOT IN ('read','manage') OR NOT EXISTS(SELECT 1 FROM main.users u WHERE u.id=m.principal COLLATE BINARY))
	AND NOT EXISTS(SELECT 1 FROM main.approvals p JOIN json_each(p.objects) j
		WHERE lower(j.key)='confirmedby' GROUP BY p.id
		HAVING count(*)<>1 OR j.key<>'confirmedBy' OR j.type<>'text'
			OR j.atom IS NOT json_extract(p.objects,'$.confirmedBy') COLLATE BINARY)`
