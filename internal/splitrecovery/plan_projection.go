package splitrecovery

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"

	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// PlanProjectionSHA256 keeps the access-only commitment for installations
// without manual requests. The single manual upload profile also commits
// the typed certificate rows and sealed envelopes before confirmation.
// The separate inventory and history checks still determine eligibility.
func PlanProjectionSHA256(ctx context.Context, tx *sql.Tx, installation, actor string) (string, error) {
	if ctx == nil || ctx.Err() != nil || tx == nil {
		return "", store.ErrConflict
	}
	access, err := store.SplitAccessProjectionSHA256(ctx, tx, installation, actor)
	var manual bool
	if err != nil || tx.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM main.manual_certificate_requests)").Scan(&manual) != nil {
		return "", store.ErrConflict
	}
	if !manual {
		return access, nil
	}
	h := sha256.New()
	projectionBytes(h, []byte("manual-staging-plan-v1"))
	projectionBytes(h, []byte(access))
	count := 0
	for _, t := range combinedTables() {
		switch t.name {
		case "ca_profiles", "certificates", "manual_certificate_profiles", "manual_certificate_requests", "versions":
			t.rows = 1
		case "secrets":
			t.rows = 4 // KEK check, internal CA, console TLS and the manual key.
		default:
			continue
		}
		if !t.write(ctx, tx, h) {
			return "", store.ErrConflict
		}
		count++
	}
	if count != 6 || ctx.Err() != nil {
		return "", store.ErrConflict
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}
