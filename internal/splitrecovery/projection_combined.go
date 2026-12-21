package splitrecovery

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"hash"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

const combinedMACPurpose = "offline combined to split unchanged combined inventory stream key v1"

// CombinedProjectionMAC commits the logical main inventory at staging_started/3
// and exactly B. Compare the pinned reader with the untouched writer before
// transformation, or with the authenticated FlipWitness before recording abort.
// Use hmac.Equal; never refresh a missing or mismatched expectation from the DB.
// The caller verifies locks, file, schema, anchor, vault, Prepared, order, phase
// and publication evidence independently. This neither writes nor checks a
// deadline: an expired attempt still needs a safe read-only diagnosis.
func CombinedProjectionMAC(ctx context.Context, tx *sql.Tx, installation *vault.Vault, p Prepared) ([32]byte, error) {
	return originalInventoryMAC(ctx, tx, installation, p, combinedMACPurpose, nil)
}

// The original file has the same full table layout before and after the flip.
// Keep the stream identical, but tie its key and checks to the requested phase,
// never to the untrusted role read from the candidate.
func originalInventoryMAC(ctx context.Context, tx *sql.Tx, installation *vault.Vault, p Prepared, purpose string, completion *completedCellBinding) ([32]byte, error) {
	if ctx == nil {
		return [32]byte{}, errProjectionMAC
	}
	refuse := func() ([32]byte, error) {
		if err := ctx.Err(); err != nil {
			return [32]byte{}, err
		}
		return [32]byte{}, errProjectionMAC
	}
	b, i := p.CombinedHead, p.Intent
	if ctx.Err() != nil || tx == nil || installation == nil || installation.CurrentVersion() == 0 ||
		!i.valid() || !p.validBoundaries() || (purpose == completedCellMACPurpose) != (completion != nil) {
		return refuse()
	}
	// Preserve the original Combined and F key headers. C's full witness
	// already contains Prepared, so encode it only once.
	version := installation.CurrentVersion()
	var header []byte
	var err error
	if completion != nil {
		if !completion.valid(ctx, tx, p) {
			return refuse()
		}
		header, err = json.Marshal(struct {
			Version uint32
			*completedCellBinding
		}{version, completion})
	} else {
		header, err = json.Marshal(struct {
			Version  uint32
			Prepared Prepared
		}{version, p})
	}
	defer clear(header)
	if err != nil {
		return refuse()
	}
	key, err := installation.MAC(purpose, header)
	defer clear(key)
	if err != nil || len(key) != sha256.Size {
		return refuse()
	}
	h := hmac.New(sha256.New, key)
	clear(key)
	tables := combinedTables()
	latest, err := store.LatestSchemaVersion()
	args := []any{len(tables), latest, i.InstallationID, i.AttemptID, i.ApprovalID, i.AdminID,
		PlanAction, i.ChainHead.Seq, i.ChainHead.Hash, b.Seq, b.Hash}
	var boundary string
	switch purpose {
	case combinedMACPurpose:
		boundary = combinedBoundary
	case cellMACPurpose:
		boundary = cellBoundary
		args = append(args, i.CellInstanceID, i.TenantID)
	case completedCellMACPurpose:
		boundary = completedCellBoundary
		args = append(args, i.CellInstanceID, i.TenantID, completion.Witness.AdmittedMS, completion.Witness.FlipMS, completion.Witness.FlipHead.Hash)
	default:
		return refuse()
	}
	var ok bool
	if err != nil || tx.QueryRowContext(ctx, boundary, args...).Scan(&ok) != nil || !ok {
		return refuse()
	}
	projectionNumber(h, int64(len(tables)))
	for _, table := range tables {
		if !combinedTable(ctx, tx, h, table) {
			return refuse()
		}
	}
	// Only run the audit reader after bounding every field. CheckSnapshot
	// verifies the chain with B as prefix; each boundary fixes the last row.
	if purpose == combinedMACPurpose {
		err = store.CheckSplitAdministrator(ctx, tx, i.InstallationID, i.AdminID)
	} else {
		err = checkCellBoundary(ctx, tx, p)
		if err == nil && completion != nil {
			err = completion.check(ctx, tx)
		}
	}
	if err != nil || audit.CheckSnapshot(ctx, tx, b.Seq, b.Hash) != nil || ctx.Err() != nil {
		return refuse()
	}
	var result [sha256.Size]byte
	h.Sum(result[:0])
	return result, nil
}

func combinedTable(ctx context.Context, tx *sql.Tx, h hash.Hash, table projectionTable) bool {
	return fullInventoryTable(ctx, tx, h, table, nil)
}

// Check every descriptor, even if there is no row to scan. Schema metadata
// only participates in equality checks; it never supplies an SQL identifier.
// sqlite_sequence declares no types or key. Its two storage classes are enforced
// by the stream and its name uniqueness separately by the phase boundary.
// With a non-nil policy only the listed tables may (and must) contain rows.
func fullInventoryTable(ctx context.Context, tx *sql.Tx, h hash.Hash, table projectionTable, required map[string]int64) bool {
	const shape = `SELECT max(hidden)=0 AND
		CASE WHEN ?1='sqlite_sequence' THEN max(pk)=0 ELSE
			group_concat('s."'||name||'"'||CASE WHEN type='TEXT' THEN ' COLLATE BINARY' ELSE '' END, ',' ORDER BY pk)
				FILTER (WHERE pk>0)=?3 END AND
		group_concat(name||':'||CASE type WHEN 'INTEGER' THEN 'i' WHEN 'TEXT' THEN 't' WHEN 'BLOB' THEN 'b'
			WHEN '' THEN CASE WHEN ?1='sqlite_sequence' AND name='name' THEN 't'
				WHEN ?1='sqlite_sequence' AND name='seq' THEN 'i' ELSE '!' END ELSE '!' END ||
			CASE WHEN pk=0 AND "notnull"=0 AND ?1<>'sqlite_sequence' THEN '?' ELSE '' END, ' ' ORDER BY cid)=?2
		FROM main.pragma_table_xinfo(?1,'main')`
	var ok, populated bool
	if tx.QueryRowContext(ctx, shape, table.name, table.fields, table.order).Scan(&ok) != nil || !ok ||
		tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM main."`+table.name+`")
			FROM main.sqlite_schema WHERE type='table' AND name=?`, table.name).Scan(&populated) != nil {
		return false
	}
	if required != nil {
		rows, listed := required[table.name]
		if populated != listed && (!listed || rows != projectionAnyRows) {
			return false
		}
		table.rows = rows
	}
	if populated {
		return table.write(ctx, tx, h)
	}
	// projectionTable.write requires at least one row. Frame the same header
	// and terminator for an observed empty table, without a synthetic row.
	projectionBytes(h, []byte(table.name))
	projectionBytes(h, []byte(table.fields))
	projectionBytes(h, []byte(table.order))
	h.Write([]byte{'E'})
	projectionNumber(h, 0)
	return true
}

// Both reader and writer must still describe the same original phase. Historical
// terminal attempts remain in the stream. The transition to aborted (or a flip)
// changes the evidence; do not silently omit the register or audit to match it.
const originalBoundary = originalHistory + `
	AND (SELECT count(*) FROM main.split_attempts WHERE phase NOT IN ('aborted','completed'))=1
	AND EXISTS(SELECT 1 FROM main.split_attempts WHERE attempt_id=?4 AND installation_id=?3 AND approval_id=?5
		AND phase='staging_started' AND revision=3 AND changed_ms>=admitted_ms AND admitted_ms>0
		AND length(order_body) BETWEEN 1 AND 16384 AND length(order_tag)=32 AND length(phase_tag)=32)`

const originalHistory = `SELECT
	NOT EXISTS(SELECT 1 FROM temp.sqlite_schema)
	AND (SELECT count(*) FROM main.sqlite_schema WHERE type='table')=?1
	AND (SELECT max(version) FROM main.schema_migrations)=?2
	AND EXISTS(SELECT 1 FROM main.approvals WHERE id=?5 AND used_by=?4 AND created_by=?6
		AND kind='single_use' AND state='used' AND action=?7 AND auto=0 AND via='')
	AND EXISTS(SELECT 1 FROM main.audit_log WHERE seq=?8 AND hash=?9 AND actor=?6 AND outcome='ok'
		AND action='migration.authorized' AND object_type='split_attempt' AND object_id=?4)
	AND EXISTS(SELECT 1 FROM main.audit_log WHERE seq=?8+1 AND actor='system:migration' AND outcome='ok'
		AND action='migration.backup_publish_intent' AND object_type='instance' AND object_id=?3)
	AND EXISTS(SELECT 1 FROM main.audit_log WHERE seq=?10 AND hash=?11 AND actor='system:migration' AND outcome='ok'
		AND action='migration.backup_created' AND object_type='instance' AND object_id=?3)
	AND (SELECT count(*)=count(DISTINCT name COLLATE BINARY) FROM main.sqlite_sequence)`

const combinedBoundary = originalBoundary + `
	AND EXISTS(SELECT 1 FROM main.database_role WHERE singleton=1 AND role='combined' AND preparing=0
		AND tenant_id IS NULL AND platform_instance_id IS NULL)
	AND EXISTS(SELECT 1 FROM main.instance WHERE id=1 AND instance_id=?3)
	AND (SELECT max(seq) FROM main.audit_log)=?10
	AND EXISTS(SELECT 1 FROM main.sqlite_sequence WHERE name='audit_log' AND seq=?10)
	AND NOT EXISTS(SELECT 1 FROM main.pragma_foreign_key_check(NULL,'main'))`
