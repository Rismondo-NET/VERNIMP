package store

import (
	"context"
	"database/sql"
	"regexp"
)

// CheckSplitUpdates checks the combined snapshot's update history before
// reserving a destination. It cannot establish the external updater state.
func CheckSplitUpdates(ctx context.Context, source *sql.Tx) error {
	_, err := splitUpdatesSource(ctx, source)
	return err
}

func splitUpdatesSource(ctx context.Context, source *sql.Tx) (splitUpdateHistory, error) {
	if !splitSourceReady(ctx, source, "platform_updates", SplitMovePlatform) {
		return splitUpdateHistory{}, ErrConflict
	}
	from, ok := splitUpdateRow(ctx, source, "combined", 0)
	if !ok || !from.transferable(ctx, source) || ctx.Err() != nil {
		return splitUpdateHistory{}, ErrConflict
	}
	return from, nil
}

// StageSplitUpdates transfers policy and inert observations, never a request.
// The caller owns both transactions, verifies the source schema and audit
// chain, creates the fresh platform, and must independently prove root, hold
// and inbox quiescence. A database snapshot cannot establish those facts.
func StageSplitUpdates(ctx context.Context, source, target *sql.Tx) error {
	if target == nil || source == target {
		return ErrConflict
	}
	from, err := splitUpdatesSource(ctx, source)
	if err != nil {
		return err
	}
	to, ok := splitUpdatesTarget(ctx, target)
	initial := splitUpdateHistory{instance: from.instance, daily: 1, revision: to.revision}
	if !ok || len(to.revision) != 32 || to != initial {
		return ErrConflict
	}
	want := from.staged()
	result, err := target.ExecContext(ctx, `UPDATE main.platform_updates
		SET daily=?,policy_revision=?,checked_ms=?,next_ms=?,check_repository=?,observed_request=?
		WHERE one=1 AND policy_revision=?`, want.daily, want.revision, want.checked, want.next,
		want.repository, want.observed, to.revision)
	if platformChange(result, err) != nil || ctx.Err() != nil {
		return ErrConflict
	}
	return nil
}

// CheckStagedSplitUpdates compares two caller-owned read-only snapshots. Only
// the combined source carries the audit evidence and any completed request.
// The preparing platform must match the exact projection, not the source row.
func CheckStagedSplitUpdates(ctx context.Context, source, target *sql.Tx) error {
	if source == target || !splitSourceReady(ctx, target, "platform_updates", SplitMovePlatform) {
		return ErrConflict
	}
	from, err := splitUpdatesSource(ctx, source)
	if err != nil {
		return err
	}
	to, ok := splitUpdatesTarget(ctx, target)
	if !ok || to != from.staged() || ctx.Err() != nil {
		return ErrConflict
	}
	return nil
}

func splitUpdatesTarget(ctx context.Context, target *sql.Tx) (splitUpdateHistory, bool) {
	to, ok := splitUpdateRow(ctx, target, "platform", 1)
	if !ok {
		return splitUpdateHistory{}, false
	}
	var used bool
	err := target.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM main.audit_log
		WHERE object_type='system' AND object_id='platform_updates') OR EXISTS(SELECT 1 FROM temp.sqlite_schema WHERE type='trigger')`).Scan(&used)
	return to, err == nil && !used
}

// Keep only the root de-duplication marker. Even an observed request ID can
// cause a new reconciliation if root later changes. Bind the installation too.
func (h splitUpdateHistory) staged() splitUpdateHistory {
	return splitUpdateHistory{
		instance: h.instance, daily: h.daily, revision: h.revision, repository: h.repository,
		checked: h.checked, next: h.next, observed: h.observed,
	}
}

type splitUpdateHistory struct {
	instance, revision, repository     string
	request, action, version, observed string
	daily                              int
	checked, next, requested           int64
}

// The initial revision is migration 0054's random hex; policy edits use NewID.
// These formats mirror updates/protocol.go and github.go without importing
// the service (which depends on store).
var splitUpdateRevision = regexp.MustCompile(`^([0-9a-f]{32}|policy_[0-9a-f]{24})$`)
var splitUpdateRepo = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9-]{0,38}/[A-Za-z0-9_][A-Za-z0-9_.-]{0,99}$`)
var splitUpdateID = regexp.MustCompile(`^update_[a-z0-9]{1,64}$`)
var splitUpdateVersion = regexp.MustCompile(`^(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})$`)

func splitUpdateRow(ctx context.Context, tx *sql.Tx, role string, preparing int) (splitUpdateHistory, bool) {
	var h splitUpdateHistory
	// Reject rather than transfer a token reference, cached release, check
	// failure, or reconciliation tied to root's separate journal. Never load
	// token material or candidate JSON. A missing singleton is not empty history.
	err := tx.QueryRowContext(ctx, `SELECT i.instance_id,p.daily,p.policy_revision,p.check_repository,p.checked_ms,p.next_ms,
		p.request_id,p.request_action,p.request_version,p.request_ms,p.observed_request
		FROM main.platform_updates p,main.instance i,main.database_role r
		WHERE i.id=1 AND typeof(i.instance_id)='text' AND i.instance_id=trim(i.instance_id) AND instr(i.instance_id,char(0))=0
		AND r.singleton=1 AND r.role=? AND r.preparing=? AND r.tenant_id IS NULL AND r.platform_instance_id IS NULL
		AND (SELECT count(*) FROM pragma_table_xinfo('platform_updates','main'))=17
		AND (SELECT count(*) FROM main.platform_updates)=1 AND p.one=1
		AND p.daily IN (0,1) AND p.token_id IS NULL AND p.candidate='' AND p.failure=''
		AND p.request_resolution='' AND p.request_installed_version='' AND p.request_resolved_ms=0
		AND typeof(p.policy_revision)='text' AND typeof(p.check_repository)='text'
		AND typeof(p.request_id)='text' AND typeof(p.request_action)='text' AND typeof(p.request_version)='text'
		AND typeof(p.observed_request)='text' AND typeof(p.request_ms)='integer'
		AND typeof(p.checked_ms)='integer' AND typeof(p.next_ms)='integer'
		AND NOT EXISTS(SELECT 1 FROM main.alerts WHERE state='open' AND
			((object_type='system' AND object_id='platform_updates') OR object_type='release'))`, role, preparing).
		Scan(&h.instance, &h.daily, &h.revision, &h.repository, &h.checked, &h.next,
			&h.request, &h.action, &h.version, &h.requested, &h.observed)
	return h, err == nil && h.instance != "" && splitUpdateRevision.MatchString(h.revision)
}

func (h splitUpdateHistory) transferable(ctx context.Context, tx *sql.Tx) bool {
	if h.checked == 0 {
		if h.next != 0 || h.repository != "" || h.request != "" {
			return false
		}
	} else if h.checked < 0 || h.next <= h.checked || !splitUpdateRepo.MatchString(h.repository) {
		return false
	}
	if h.request == "" {
		if h.action != "" || h.requested != 0 || h.version != "" || h.observed != "" {
			return false
		}
	} else if h.action != "install" || !splitUpdateID.MatchString(h.request) || h.observed != h.request ||
		!splitUpdateVersion.MatchString(h.version) || h.requested <= 0 || h.requested > h.checked {
		return false
	}
	var proved bool
	err := tx.QueryRowContext(ctx, splitUpdateEvidence, h.checked, h.request, h.version, h.requested).Scan(&proved)
	return err == nil && proved
}

// Compare the latest check pair and latest non-check pair in chain order.
// Repeated successful checks after an install must not obscure its proof.
// Prepared, Recovery and Failed can all set observed_request too.
const splitUpdateEvidence = `WITH events AS NOT MATERIALIZED (
	SELECT seq,ts_ms,actor,action,outcome,detail FROM main.audit_log
	WHERE object_type='system' AND object_id='platform_updates' AND action<>'update.policy'
), checks AS (
	SELECT seq,ts_ms,actor,action,outcome,detail FROM events
	WHERE action IN ('update.check_intent','update.check_result') ORDER BY seq DESC LIMIT 2
), requests AS (
	SELECT seq,ts_ms,actor,action,outcome,detail FROM events
	WHERE action NOT IN ('update.check_intent','update.check_result') ORDER BY seq DESC LIMIT 2
)
SELECT CASE WHEN ?1=0 THEN NOT EXISTS(SELECT 1 FROM events)
ELSE EXISTS(SELECT 1 FROM checks c JOIN checks i ON i.seq<c.seq
	WHERE c.action='update.check_result' AND c.outcome='ok' AND json_extract(c.detail,'$.cause')=''
	AND i.action='update.check_intent' AND i.outcome='ok' AND i.actor=c.actor
	AND i.ts_ms<=?1 AND c.ts_ms>=?1 AND (
		(?2='' AND NOT EXISTS(SELECT 1 FROM requests))
		OR (?2<>'' AND EXISTS(SELECT 1 FROM requests r JOIN requests a ON a.seq<r.seq
			WHERE r.seq<i.seq AND r.action='update.root_result' AND r.actor='system:update' AND r.outcome='ok'
			AND r.ts_ms<=i.ts_ms AND json_extract(r.detail,'$.request_id')=?2
			AND json_extract(r.detail,'$.state')='Update complete' AND json_extract(r.detail,'$.cause')=''
			AND json_extract(r.detail,'$.installed')=?3 AND json_extract(r.detail,'$.version')=?3
			AND a.action='update.install_requested' AND a.outcome='ok' AND a.ts_ms BETWEEN ?4 AND r.ts_ms
			AND json_extract(a.detail,'$.request_id')=?2 AND json_extract(a.detail,'$.version')=?3))
	)) END`
