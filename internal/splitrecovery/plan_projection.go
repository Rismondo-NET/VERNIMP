package splitrecovery

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"

	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// PlanProjectionSHA256 commits the whole combined inventory from the preview
// through the backup snapshot: every table in the compiled list, including
// empty ones, except those that admission itself changes. A new table is
// covered without a change here. The digest binds, it never decides whether
// an installation is eligible.
//
// Admission adds one approval, its register row and three audit events, and
// ends the sessions. The head H0 binds the audit log, and the inventory MAC at
// staging_started binds all of these tables.
func PlanProjectionSHA256(ctx context.Context, tx *sql.Tx, installation, actor string) (string, error) {
	if ctx == nil || ctx.Err() != nil || tx == nil {
		return "", store.ErrConflict
	}
	access, err := store.SplitAccessProjectionSHA256(ctx, tx, installation, actor)
	if err != nil {
		return "", store.ErrConflict
	}
	h := sha256.New()
	projectionBytes(h, []byte("combined-plan-v2"))
	projectionBytes(h, []byte(access))
	count := int64(0)
	for _, t := range combinedTables() {
		if planTransientTable(t.name) {
			continue
		}
		if !fullInventoryTable(ctx, tx, h, t, nil) {
			return "", store.ErrConflict
		}
		count++
	}
	projectionNumber(h, count)
	if count == 0 || ctx.Err() != nil {
		return "", store.ErrConflict
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func planTransientTable(name string) bool {
	switch name {
	case "approvals", "split_attempts", "audit_log", "sqlite_sequence", "sessions", "sign_in_flows":
		return true
	}
	return false
}
