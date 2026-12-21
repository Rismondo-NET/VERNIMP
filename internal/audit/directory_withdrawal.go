package audit

import (
	"context"
	"database/sql"
	"encoding/json"
	"regexp"

	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// DirectoryWithdrawalOrder identifies the original platform intent row, not
// the possibly later platform head. Its provenance is checked by the caller.
type DirectoryWithdrawalOrder struct {
	UserID, CorrelationID string
	Generation            int
	PlatformSeq           int64
	PlatformHash          string
}

var (
	directoryUser = regexp.MustCompile(`^usr_[0-9a-f]{24}$`)
	directoryHash = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

func (o DirectoryWithdrawalOrder) valid() bool {
	return directoryUser.MatchString(o.UserID) && tenantStatePair.MatchString(o.CorrelationID) && o.Generation > 0 &&
		o.PlatformSeq > 0 && o.PlatformHash != GenesisHash && directoryHash.MatchString(o.PlatformHash)
}

const directoryWithdrawalAction = "directory.access_revoked"

// CheckDirectoryWithdrawalTx verifies the exact independently pinned cell head
// and a unique receipt anywhere in that chain. Supply a fresh query-only cell
// transaction after commit. The caller binds file, schema, tenant and live
// generation, authenticates the platform intent and checks current access
// separately. Neither a receipt nor a missing receipt authorizes admission.
func CheckDirectoryWithdrawalTx(ctx context.Context, tx *sql.Tx, expected Head, order DirectoryWithdrawalOrder) error {
	if ctx == nil || ctx.Err() != nil || tx == nil || !order.valid() || expected.Seq < 1 || int64(expected.Rows) != expected.Seq ||
		expected.Hash == GenesisHash || !directoryHash.MatchString(expected.Hash) || !directoryWithdrawalReader(ctx, tx) {
		return store.ErrConflict
	}
	// CheckSnapshot alone accepts a prefix. Compare the entire verified end.
	v, err := verifyChain(ctx, tx)
	if err != nil || !v.OK || v.HeadSeq != expected.Seq || v.Head != expected.Hash || v.Rows != expected.Rows {
		return store.ErrConflict
	}
	const query = `SELECT object_id, detail FROM main.audit_log WHERE action COLLATE BINARY=? ORDER BY seq`
	rows, err := tx.QueryContext(ctx, query, directoryWithdrawalAction)
	if err != nil {
		return store.ErrConflict
	}
	defer rows.Close()
	found := false
	for rows.Next() {
		var user, raw string
		if rows.Scan(&user, &raw) != nil {
			return store.ErrConflict
		}
		got, ok := parseDirectoryWithdrawal(user, raw)
		if !ok {
			return store.ErrConflict
		}
		// A second claim on this intent or correlation is ambiguous even
		// when only one of the rows matches all expected fields.
		if got.CorrelationID == order.CorrelationID || got.PlatformSeq == order.PlatformSeq || got.PlatformHash == order.PlatformHash {
			if found || got != order {
				return store.ErrConflict
			}
			found = true
		}
	}
	if rows.Err() != nil || rows.Close() != nil || !found || ctx.Err() != nil {
		return store.ErrConflict
	}
	return nil
}

func directoryWithdrawalReader(ctx context.Context, tx *sql.Tx) bool {
	var readOnly, dirty, ignored, deferred, valid bool
	if tx.QueryRowContext(ctx, `PRAGMA query_only`).Scan(&readOnly) != nil || !readOnly ||
		tx.QueryRowContext(ctx, `PRAGMA read_uncommitted`).Scan(&dirty) != nil || dirty ||
		tx.QueryRowContext(ctx, `PRAGMA ignore_check_constraints`).Scan(&ignored) != nil || ignored ||
		tx.QueryRowContext(ctx, `PRAGMA defer_foreign_keys`).Scan(&deferred) != nil || deferred {
		return false
	}
	// verifyChain uses an unqualified table. Reject shadows and actions
	// stored as non-text before filtering. Bound event detail before decoding.
	const check = `SELECT total_changes()=0 AND NOT EXISTS(SELECT 1 FROM temp.sqlite_schema)
		AND (SELECT count(*) FROM main.sqlite_schema WHERE type='table' AND sql GLOB 'CREATE TABLE *'
			AND name IN ('database_role','instance','audit_log'))=3
		AND (SELECT count(*) FROM main.database_role)=1 AND (SELECT count(*) FROM main.instance)=1
		AND EXISTS(SELECT 1 FROM main.database_role r JOIN main.instance i ON i.id=1
			WHERE r.singleton=1 AND r.role='tenant' AND r.preparing=0 AND r.tenant_id<>''
			AND r.platform_instance_id<>'' AND i.instance_id<>'' AND i.instance_id<>r.platform_instance_id)
		AND NOT EXISTS(SELECT 1 FROM main.audit_log WHERE typeof(action)<>'text' OR (action COLLATE BINARY=? AND
			(typeof(ts_ms)<>'integer' OR ts_ms<=0 OR actor IS NOT 'system:directory' OR object_type IS NOT 'user'
			OR outcome IS NOT 'ok' OR typeof(object_id)<>'text' OR typeof(detail)<>'text'
			OR length(CAST(detail AS BLOB))>? OR typeof(prev_hash)<>'text' OR typeof(hash)<>'text')))`
	return tx.QueryRowContext(ctx, check, directoryWithdrawalAction, directoryWithdrawalLimit).Scan(&valid) == nil && valid
}

const directoryWithdrawalLimit = 512 // includes six 19-digit numbers

// Keep keys in the writer's sorted map order. Exact re-encoding excludes null,
// duplicate, missing, unknown and aliased keys, and noncanonical numbers.
type directoryWithdrawalDetail struct {
	CorrelationID string `json:"correlationId"`
	Disabled      bool   `json:"disabled"`
	Generation    int    `json:"generation"`
	Groups        int64  `json:"groups_removed"`
	PlatformHash  string `json:"platformHash"`
	PlatformSeq   int64  `json:"platformSeq"`
	Singles       int    `json:"singles_revoked"`
	Standing      int    `json:"standing_retained"`
	Tokens        int64  `json:"tokens_revoked"`
}

func parseDirectoryWithdrawal(user, raw string) (DirectoryWithdrawalOrder, bool) {
	var d directoryWithdrawalDetail
	if len(raw) > directoryWithdrawalLimit || json.Unmarshal([]byte(raw), &d) != nil ||
		d.Groups < 0 || d.Tokens < 0 || d.Singles < 0 || d.Standing < 0 ||
		(!d.Disabled && d.Groups == 0 && d.Tokens == 0 && d.Singles == 0) {
		return DirectoryWithdrawalOrder{}, false
	}
	o := DirectoryWithdrawalOrder{UserID: user, Generation: d.Generation, CorrelationID: d.CorrelationID,
		PlatformSeq: d.PlatformSeq, PlatformHash: d.PlatformHash}
	encoded, err := json.Marshal(d)
	if err != nil || string(encoded) != raw || !o.valid() {
		return DirectoryWithdrawalOrder{}, false
	}
	return o, true
}
