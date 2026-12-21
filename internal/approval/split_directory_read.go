package approval

import (
	"context"
	"database/sql"
	"strings"

	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// CheckDirectoryApprovalsTx checks only the approval consequences of disabling
// one external cell account. The caller pins a fresh query-only tenant snapshot
// under the admission fence and independently verifies file, schema, generation,
// identity, other grants and audit. Success is neither commit evidence nor a
// release of the fence. No alert is opened, refreshed or closed here.
func (s *Service) CheckDirectoryApprovalsTx(ctx context.Context, tx *sql.Tx, userID string) error {
	if s == nil || s.Clock == nil || ctx == nil || ctx.Err() != nil || tx == nil || !directoryApprovalReader(ctx, tx, userID, true) {
		return store.ErrConflict
	}
	// Use the writer's current confirmer, live expiry (including open-ended
	// renewals) and scope checks, with a single observation of the service clock.
	given, err := s.GivenBy(ctx, tx, userID)
	if err != nil || len(given.SingleUse) != 0 {
		return store.ErrConflict
	}
	// Match the episode by its durable key, not by rendered operator text.
	const episode = `SELECT count(*)=1 AND count(*) FILTER (WHERE state='open' AND closed_ms IS NULL
		AND typeof(message)='text' AND message<>'' AND typeof(occurrences)='integer' AND occurrences>0
		AND typeof(opened_ms)='integer' AND typeof(updated_ms)='integer' AND updated_ms>=opened_ms)=1
		FROM main.alerts WHERE object_type='approval' AND object_id COLLATE BINARY=? AND condition=?`
	for _, a := range given.Standing {
		var open bool
		if a.Kind != Standing || a.approver() != userID || a.ID == "" ||
			tx.QueryRowContext(ctx, episode, a.ID, ConditionApproverDisabled).Scan(&open) != nil || !open {
			return store.ErrConflict
		}
	}
	if ctx.Err() != nil {
		return store.ErrConflict
	}
	return nil
}

// CheckDirectoryReconcileTx requires a present, enabled external cell account.
// The caller checks the provider pair and generation in the same fenced snapshot.
// Unlike GivenBy, count even a standing grant whose scope could match again.
// This is a refusal check, not a transfer or revocation of responsibility.
func (s *Service) CheckDirectoryReconcileTx(ctx context.Context, tx *sql.Tx, userID string) error {
	if s == nil || s.Clock == nil || ctx == nil || ctx.Err() != nil || tx == nil || !directoryApprovalReader(ctx, tx, userID, false) {
		return store.ErrConflict
	}
	var pending bool
	const query = `SELECT EXISTS(SELECT 1 FROM main.approvals WHERE ` + responsibleApprover + `=?
		AND state='active' AND superseded_by='' AND ` + liveExpiry + `)`
	if tx.QueryRowContext(ctx, query, userID, store.Ms(s.Clock.Now())).Scan(&pending) != nil || pending || ctx.Err() != nil {
		return store.ErrConflict
	}
	return nil
}

func directoryApprovalReader(ctx context.Context, tx *sql.Tx, userID string, disabled bool) bool {
	hex, ok := strings.CutPrefix(userID, "usr_")
	if !ok || len(hex) != 24 || strings.Trim(hex, "0123456789abcdef") != "" {
		return false
	}
	var readOnly, dirty, ignored, deferred bool
	if tx.QueryRowContext(ctx, `PRAGMA query_only`).Scan(&readOnly) != nil || !readOnly ||
		tx.QueryRowContext(ctx, `PRAGMA read_uncommitted`).Scan(&dirty) != nil || dirty ||
		tx.QueryRowContext(ctx, `PRAGMA ignore_check_constraints`).Scan(&ignored) != nil || ignored ||
		tx.QueryRowContext(ctx, `PRAGMA defer_foreign_keys`).Scan(&deferred) != nil || deferred {
		return false
	}
	// GivenBy and scopeMatches read unqualified tables. Refuse TEMP shadows
	// and a connection switched to query_only after writing provisional state.
	const cell = `SELECT total_changes()=0 AND NOT EXISTS(SELECT 1 FROM temp.sqlite_schema)
		AND (SELECT count(*) FROM main.sqlite_schema WHERE type='table' AND sql GLOB 'CREATE TABLE *'
			AND name IN ('database_role','instance','users','approvals','alerts'))=5
		AND NOT EXISTS(SELECT 1 FROM main.sqlite_schema WHERE name='json_each' COLLATE NOCASE)
		AND (SELECT count(*) FROM main.database_role)=1 AND (SELECT count(*) FROM main.instance)=1
		AND EXISTS(SELECT 1 FROM main.database_role r JOIN main.instance i ON i.id=1
			WHERE r.singleton=1 AND r.role='tenant' AND r.preparing=0 AND r.tenant_id<>''
			AND r.platform_instance_id<>'' AND i.instance_id<>'' AND i.instance_id<>r.platform_instance_id)
		AND (SELECT count(*) FROM main.users WHERE cast(id AS TEXT) COLLATE BINARY=?1)=1
		AND EXISTS(SELECT 1 FROM main.users WHERE id COLLATE BINARY=?1 AND disabled=?2 AND retired=0
			AND password_hash='' AND typeof(idp_tenant)='text' AND idp_tenant<>''
			AND idp_tenant=trim(idp_tenant) AND instr(idp_tenant,char(0))=0
			AND typeof(idp_subject)='text' AND idp_subject<>''
			AND idp_subject=trim(idp_subject) AND instr(idp_subject,char(0))=0)`
	var valid bool
	if tx.QueryRowContext(ctx, cell, userID, disabled).Scan(&valid) != nil || !valid {
		return false
	}
	// A malformed owner must not disappear from GivenBy's SQL predicate.
	// Only renewal standing records can transfer responsibility. In particular,
	// json_extract and the decoded record must not see different confirmers.
	const owners = `SELECT NOT EXISTS(SELECT 1 FROM main.approvals WHERE typeof(state)<>'text' OR
		(state='active' AND (typeof(superseded_by)<>'text' OR (superseded_by='' AND (
		typeof(id)<>'text' OR typeof(kind)<>'text' OR typeof(action)<>'text' OR typeof(created_by)<>'text'
		OR typeof(expires_ms)<>'integer' OR typeof(objects)<>'text' OR NOT json_valid(objects)
		OR instr(objects,char(0))<>0)))))
		AND NOT EXISTS(SELECT 1 FROM main.approvals p JOIN main.json_each(p.objects) j
			WHERE p.state='active' AND p.superseded_by='' AND json_type(p.objects)='object'
			AND lower(j.key)='confirmedby' GROUP BY p.id
			HAVING count(*)<>1 OR p.kind<>'standing' OR p.action<>'' OR substr(p.objects,1,1)<>'{'
			OR j.key<>'confirmedBy' OR j.type<>'text' OR j.atom IS NOT json_extract(p.objects,'$.confirmedBy') COLLATE BINARY)`
	return tx.QueryRowContext(ctx, owners).Scan(&valid) == nil && valid
}
