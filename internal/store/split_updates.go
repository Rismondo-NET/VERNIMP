package store

import (
	"context"
	"crypto/subtle"
	"database/sql"
	"regexp"
)

// The vault purpose of the release token, exactly as the updates service
// seals it. Its object is the repository the token was entered for. Like the
// sign-in key it stays an installation credential and moves unchanged.
const splitUpdatePurpose = "platform-update-token"

// CheckSplitUpdates checks the combined snapshot's update record before
// reserving a destination. It cannot establish the external updater state.
func CheckSplitUpdates(ctx context.Context, source *sql.Tx) error {
	_, err := splitUpdatesSource(ctx, source)
	return err
}

func splitUpdatesSource(ctx context.Context, source *sql.Tx) (splitUpdateHistory, error) {
	if !splitSourceReady(ctx, source, "platform_updates", SplitMovePlatform) {
		return splitUpdateHistory{}, ErrConflict
	}
	from, ok := splitUpdatesCombined(ctx, source)
	if !ok || ctx.Err() != nil {
		return splitUpdateHistory{}, ErrConflict
	}
	return from, nil
}

// The reader and the clearing writer need the same record.
func splitUpdatesCombined(ctx context.Context, tx *sql.Tx) (splitUpdateHistory, bool) {
	h, ok := splitUpdateRow(ctx, tx, "combined", 0)
	if !ok || !h.transferable() {
		return splitUpdateHistory{}, false
	}
	if h.token != "" {
		var key splitTransferRow
		defer key.clear()
		if !splitUpdateToken(ctx, tx, h.token, &key) {
			return splitUpdateHistory{}, false
		}
	}
	return h, true
}

func splitUpdateToken(ctx context.Context, tx *sql.Tx, id string, key *splitTransferRow) bool {
	return key.read(ctx, tx, id) && key.Purpose == splitUpdatePurpose && splitUpdateRepo.MatchString(key.ObjectID)
}

// StageSplitUpdates transfers the policy, the last observations and the
// release token, never a request, a cached release or a check failure. The
// caller owns both transactions, verifies the source schema and audit chain,
// creates the fresh platform, and must independently prove root, hold and
// inbox quiescence. A database snapshot cannot establish those facts.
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
	if from.token != "" {
		var key splitTransferRow
		defer key.clear()
		if !splitUpdateToken(ctx, source, from.token, &key) || !key.insert(ctx, target) {
			return ErrConflict
		}
	}
	want := from.staged()
	result, err := target.ExecContext(ctx, `UPDATE main.platform_updates
		SET daily=?,policy_revision=?,token_id=nullif(?,''),checked_ms=?,next_ms=?,check_repository=?,observed_request=?
		WHERE one=1 AND policy_revision=?`, want.daily, want.revision, want.token, want.checked, want.next,
		want.repository, want.observed, to.revision)
	if platformChange(result, err) != nil || !sameSplitUpdateToken(ctx, source, target, want.token) || ctx.Err() != nil {
		return ErrConflict
	}
	return nil
}

// CheckStagedSplitUpdates compares two caller-owned read-only snapshots. The
// preparing platform must match the exact projection, not the source row.
func CheckStagedSplitUpdates(ctx context.Context, source, target *sql.Tx) error {
	if source == target || !splitSourceReady(ctx, target, "platform_updates", SplitMovePlatform) {
		return ErrConflict
	}
	from, err := splitUpdatesSource(ctx, source)
	if err != nil {
		return err
	}
	to, ok := splitUpdatesTarget(ctx, target)
	if !ok || to != from.staged() || !sameSplitUpdateToken(ctx, source, target, from.token) || ctx.Err() != nil {
		return ErrConflict
	}
	return nil
}

func splitUpdatesTarget(ctx context.Context, target *sql.Tx) (splitUpdateHistory, bool) {
	to, ok := splitUpdateRow(ctx, target, "platform", 1)
	if !ok || !to.clean {
		return splitUpdateHistory{}, false
	}
	var used bool
	err := target.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM main.audit_log
		WHERE object_type='system' AND object_id='platform_updates') OR EXISTS(SELECT 1 FROM temp.sqlite_schema WHERE type='trigger')`).Scan(&used)
	to.clean = false
	return to, err == nil && !used
}

// Both envelopes stay under the installation key, so they must be identical.
func sameSplitUpdateToken(ctx context.Context, source, target *sql.Tx, id string) bool {
	if id == "" {
		return true
	}
	var from, to splitTransferRow
	defer from.clear()
	defer to.clear()
	return splitUpdateToken(ctx, source, id, &from) && splitUpdateToken(ctx, target, id, &to) && from.same(&to)
}

// Keep only the root de-duplication marker. A finished request that root
// reported, or that an administrator resolved, must not be reconciled again.
func (h splitUpdateHistory) staged() splitUpdateHistory {
	observed := h.observed
	if h.request != "" {
		observed = h.request
	}
	return splitUpdateHistory{
		instance: h.instance, daily: h.daily, revision: h.revision, repository: h.repository, token: h.token,
		checked: h.checked, next: h.next, observed: observed,
	}
}

type splitUpdateHistory struct {
	instance, revision, repository, token string
	request, action, version, observed    string
	resolution, resolvedVersion           string
	daily                                 int
	checked, next, requested, resolved    int64
	clean                                 bool // no request, release, failure or open update alert
}

// The initial revision is migration 0054's random hex; policy edits use NewID.
// These formats mirror updates/protocol.go and github.go without importing
// the service (which depends on store).
var splitUpdateRevision = regexp.MustCompile(`^([0-9a-f]{32}|policy_[0-9a-f]{24})$`)
var splitUpdateRepo = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9-]{0,38}/[A-Za-z0-9_][A-Za-z0-9_.-]{0,99}$`)
var splitUpdateID = regexp.MustCompile(`^update_[a-z0-9]{1,64}$`)

func splitUpdateRow(ctx context.Context, tx *sql.Tx, role string, preparing int) (splitUpdateHistory, bool) {
	var h splitUpdateHistory
	// Never load token material or candidate JSON. A missing singleton is not
	// an empty record.
	err := tx.QueryRowContext(ctx, `SELECT i.instance_id,p.daily,p.policy_revision,coalesce(p.token_id,''),p.check_repository,p.checked_ms,p.next_ms,
		p.request_id,p.request_action,p.request_version,p.request_ms,p.observed_request,
		p.request_resolution,p.request_installed_version,p.request_resolved_ms,
		p.candidate='' AND p.failure='' AND p.request_id='' AND p.request_action='' AND p.request_version='' AND p.request_ms=0
			AND p.request_resolution='' AND p.request_installed_version='' AND p.request_resolved_ms=0
			AND NOT EXISTS(SELECT 1 FROM main.alerts WHERE state='open' AND
			((object_type='system' AND object_id='platform_updates') OR object_type='release'))
		FROM main.platform_updates p,main.instance i,main.database_role r
		WHERE i.id=1 AND typeof(i.instance_id)='text' AND i.instance_id=trim(i.instance_id) AND instr(i.instance_id,char(0))=0
		AND r.singleton=1 AND r.role=? AND r.preparing=? AND r.tenant_id IS NULL AND r.platform_instance_id IS NULL
		AND (SELECT count(*) FROM pragma_table_xinfo('platform_updates','main'))=17
		AND (SELECT count(*) FROM main.platform_updates)=1 AND p.one=1 AND p.daily IN (0,1)
		AND (p.token_id IS NULL OR (typeof(p.token_id)='text' AND p.token_id<>''))
		AND typeof(p.candidate)='text' AND typeof(p.failure)='text'
		AND typeof(p.policy_revision)='text' AND typeof(p.check_repository)='text'
		AND typeof(p.request_id)='text' AND typeof(p.request_action)='text' AND typeof(p.request_version)='text'
		AND typeof(p.request_resolution)='text' AND typeof(p.request_installed_version)='text'
		AND typeof(p.request_resolved_ms)='integer'
		AND typeof(p.observed_request)='text' AND typeof(p.request_ms)='integer'
		AND typeof(p.checked_ms)='integer' AND typeof(p.next_ms)='integer'`, role, preparing).
		Scan(&h.instance, &h.daily, &h.revision, &h.token, &h.repository, &h.checked, &h.next,
			&h.request, &h.action, &h.version, &h.requested, &h.observed,
			&h.resolution, &h.resolvedVersion, &h.resolved, &h.clean)
	return h, err == nil && h.instance != "" && splitUpdateRevision.MatchString(h.revision)
}

// Shape only. Whether the last request ended is a separate finding with its
// own explanation; see updateUnresolved in splitpreflight.
func (h splitUpdateHistory) transferable() bool {
	return h.checked >= 0 && h.next >= 0 && h.requested >= 0 && h.resolved >= 0 &&
		(h.repository == "" || splitUpdateRepo.MatchString(h.repository)) &&
		(h.request == "" || splitUpdateID.MatchString(h.request)) &&
		(h.observed == "" || splitUpdateID.MatchString(h.observed))
}

// insert copies one sealed row that stays under the installation key.
func (r *splitTransferRow) insert(ctx context.Context, target *sql.Tx) bool {
	return platformChange(target.ExecContext(ctx, `INSERT INTO main.secrets
		(id,object_id,purpose,key_version,wrapped_dek,ciphertext,created_ms) VALUES(?,?,?,?,?,?,?)`,
		r.ID, r.ObjectID, r.Purpose, r.Sealed.KeyVersion, r.Sealed.WrappedDEK, r.Sealed.Ciphertext, r.created)) == nil
}

// remove deletes exactly the row that was read, never by ID or purpose alone.
func (r *splitTransferRow) remove(ctx context.Context, tx *sql.Tx) bool {
	return platformChange(tx.ExecContext(ctx, `DELETE FROM main.secrets WHERE id=? AND object_id=? AND purpose=?
		AND key_version=? AND wrapped_dek=? AND ciphertext=? AND created_ms=?`,
		r.ID, r.ObjectID, r.Purpose, r.Sealed.KeyVersion, r.Sealed.WrappedDEK, r.Sealed.Ciphertext, r.created)) == nil
}

func (r *splitTransferRow) same(o *splitTransferRow) bool {
	return r.ID == o.ID && r.ObjectID == o.ObjectID && r.Purpose == o.Purpose && r.created == o.created &&
		r.Sealed.KeyVersion == o.Sealed.KeyVersion &&
		subtle.ConstantTimeCompare(r.Sealed.WrappedDEK, o.Sealed.WrappedDEK) == 1 &&
		subtle.ConstantTimeCompare(r.Sealed.Ciphertext, o.Sealed.Ciphertext) == 1
}
