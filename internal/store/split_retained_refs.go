package store

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"maps"
	"slices"
	"strings"
	"unicode/utf8"
)

// SplitRetainedReferencesSHA256 commits to the probe and every retained use,
// not just the set of secret IDs. Compare the pinned query-only combined source
// with the cleaned, linked tenant writer or a fresh tenant reader. The caller
// verifies files, schema, identity, approved attempt and sealed rows separately.
// No result from an error is usable. This function never ends the transaction.
func SplitRetainedReferencesSHA256(ctx context.Context, tx *sql.Tx) ([32]byte, error) {
	var zero [32]byte
	if ctx == nil || tx == nil || ctx.Err() != nil {
		return zero, ErrConflict
	}
	plan, probe, total, ok := retainedReferenceInventory(ctx, tx)
	if !ok {
		return zero, ErrConflict
	}

	// v1: JSON lines. Section names are strings; records are ordered arrays of
	// IDs and binding metadata. Neither envelope data nor arbitrary documents
	// cross the SQL projection. The order of the compiled slots is significant.
	h := sha256.New()
	enc := json.NewEncoder(h)
	if enc.Encode([2]string{"split-retained-references-v1", probe}) != nil {
		return zero, ErrConflict
	}
	for _, ref := range splitAuthorityOtherRefs() {
		rule, known := splitSecretReference(ref.table, ref.column)
		slot := ref.table + "." + ref.column
		fields, supported := retainedReferenceFields(slot)
		if !known || !supported || !plan.checkReferences(ctx, tx, rule) {
			return zero, ErrConflict
		}
		if fields == "" { // The ownership rule refuses any populated slot.
			continue
		}
		query := `SELECT s.id,s.object_id,s.purpose,` + fields + ` FROM main.` + ref.table + ` r
			JOIN main.secrets s ON s.id=r.` + ref.column + ` ORDER BY 1 COLLATE BINARY,4 COLLATE BINARY`
		if enc.Encode(slot) != nil || !retainedReferenceRows(ctx, tx, enc, query) {
			return zero, ErrConflict
		}
	}
	var conflict bool
	if tx.QueryRowContext(ctx, splitLeafConflicts).Scan(&conflict) != nil || conflict ||
		!plan.checkReferences(ctx, tx, splitLinuxSecretRefs) || !retainedLinuxReferences(ctx, tx, enc) ||
		!retainedUnreferenced(ctx, tx, enc, plan) || len(plan) != total || ctx.Err() != nil {
		return zero, ErrConflict
	}
	var sum [32]byte
	h.Sum(sum[:0])
	return sum, nil
}

// Seed the same ownership checks as splitSecretPlanInTx. Only the combined
// snapshot may (and for this flip must) contain the two platform pairs, and
// only it may contain the moved directory key.
func retainedReferenceInventory(ctx context.Context, tx *sql.Tx) (SplitSecretPlan, string, int, bool) {
	var role, probe string
	var total int
	const state = `SELECT role FROM main.database_role WHERE singleton=1 AND preparing=0
		AND (SELECT count(*) FROM main.database_role)=1
		AND (SELECT count(*) FROM main.pragma_table_xinfo('secrets','main'))=7
		AND NOT EXISTS(SELECT 1 FROM main.pragma_foreign_key_check(NULL,'main'))`
	if tx.QueryRowContext(ctx, state).Scan(&role) != nil || CheckSplitInventory(ctx, tx) != nil ||
		!splitClearSchema(ctx, tx) || !splitSecretColumnsKnown(ctx, tx) ||
		tx.QueryRowContext(ctx, splitSecretInventory).Scan(&probe, &total) != nil {
		return nil, "", 0, false
	}
	plan := SplitSecretPlan{probe: SplitSecretKEKProbe}
	switch role {
	case "combined":
		a, err := ReadSplitAuthority(ctx, tx)
		if err != nil || a.ConsoleSecretID == "" {
			return nil, "", 0, false
		}
		plan[a.InternalCASecretID], plan[a.ConsoleSecretID] = SplitSecretPlatformPair, SplitSecretPlatformPair
		// The moved credentials, if any. They have no retained use to hash.
		if !plan.seedMoved(ctx, tx) {
			return nil, "", 0, false
		}
	case "tenant":
		if !retainedTenantReady(ctx, tx) {
			return nil, "", 0, false
		}
	default:
		return nil, "", 0, false
	}
	return plan, probe, total, true
}

// Credentials without any use are carried too. List them after every use, so
// losing the last reference to a key changes the commitment.
func retainedUnreferenced(ctx context.Context, tx *sql.Tx, enc *json.Encoder, plan SplitSecretPlan) bool {
	used := maps.Clone(plan)
	if !plan.addUnreferenced(ctx, tx) || enc.Encode("unreferenced") != nil {
		return false
	}
	for _, id := range slices.Sorted(maps.Keys(plan)) {
		if used[id] == SplitSecretUnknown && enc.Encode(id) != nil {
			return false
		}
	}
	return true
}

func retainedTenantReady(ctx context.Context, tx *sql.Tx) bool {
	const linked = `SELECT i.instance_id,r.platform_instance_id,r.tenant_id FROM main.instance i,main.database_role r
		WHERE i.id=1 AND (SELECT count(*) FROM main.instance)=1 AND typeof(i.instance_id)='text'
		AND typeof(r.platform_instance_id)='text' AND typeof(r.tenant_id)='text'
		AND NOT EXISTS(SELECT 1 FROM main.idempotent_answers)
		AND NOT EXISTS(SELECT 1 FROM main.secrets WHERE key_version<>1 OR object_id IN ('internal-ca','console-certificate','` + splitDirectoryObject + `')
			OR purpose IN (` + splitInstallationPurposes + `))`
	var cell, platform, tenant string
	if tx.QueryRowContext(ctx, linked).Scan(&cell, &platform, &tenant) != nil || cell == platform ||
		!splitAdminID(cell, "inst_") || !splitAdminID(platform, "inst_") || !splitAdminID(tenant, "tenant_") {
		return false
	}
	for name, class := range tableClasses {
		if class == platformOnly {
			var empty bool
			if tx.QueryRowContext(ctx, `SELECT NOT EXISTS(SELECT 1 FROM main."`+name+`")`).Scan(&empty) != nil || !empty {
				return false
			}
		}
	}
	return true
}

// All projections start with the secret ID, owner and purpose. Only text IDs,
// fixed discriminators and integer indices/generations are permitted; optional
// links use integer zero rather than conflating absence with an empty text ID.
func retainedReferenceRows(ctx context.Context, tx *sql.Tx, enc *json.Encoder, query string) bool {
	rows, err := tx.QueryContext(ctx, query)
	if err != nil {
		return false
	}
	defer rows.Close()
	cols, err := rows.Columns()
	if err != nil {
		return false
	}
	record, dest := make([]any, len(cols)), make([]any, len(cols))
	for i := range record {
		dest[i] = &record[i]
	}
	for rows.Next() {
		if rows.Scan(dest...) != nil {
			return false
		}
		for _, field := range record {
			switch v := field.(type) {
			case string:
				if v == "" || !utf8.ValidString(v) || strings.IndexByte(v, 0) >= 0 || strings.TrimSpace(v) != v {
					return false
				}
			case int64:
				if v < 0 {
					return false
				}
			default:
				return false
			}
		}
		if enc.Encode(record) != nil {
			return false
		}
	}
	return rows.Err() == nil
}
