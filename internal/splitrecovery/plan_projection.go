package splitrecovery

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"

	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// PlanProjectionSHA256 keeps the access-only commitment for installations
// without manual requests or ACME issuance. The single manual upload profile
// also commits the typed certificate rows and sealed envelopes before
// confirmation; an ACME inventory commits all retained tenant tables.
// The separate inventory and history checks still determine eligibility.
func PlanProjectionSHA256(ctx context.Context, tx *sql.Tx, installation, actor string) (string, error) {
	if ctx == nil || ctx.Err() != nil || tx == nil {
		return "", store.ErrConflict
	}
	access, err := store.SplitAccessProjectionSHA256(ctx, tx, installation, actor)
	var manual, acme bool
	if err != nil || tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM main.manual_certificate_requests),
		EXISTS(SELECT 1 FROM main.acme_orders) OR EXISTS(SELECT 1 FROM main.ca_profiles WHERE source='acme')`).Scan(&manual, &acme) != nil {
		return "", store.ErrConflict
	}
	if acme {
		return acmePlanProjection(ctx, tx, access)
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

// acmePlanProjection commits every table the tenant keeps (certificates,
// orders, profiles, DNS and connection profiles, consumers, bindings,
// deployments, jobs and their history) and the sealed envelopes, in full and
// including empty tables, from preview through backup. Admission itself only
// adds the migration approval, its register row and audit events, so the
// approvals and split_attempts tables and the audit log stay outside; H0 and
// the store's history check bind them. A manual request in the same snapshot
// is covered too. Never derive the table list from the candidate database.
func acmePlanProjection(ctx context.Context, tx *sql.Tx, access string) (string, error) {
	h := sha256.New()
	projectionBytes(h, []byte("acme-plan-v1"))
	projectionBytes(h, []byte(access))
	count := int64(0)
	for _, t := range combinedTables() {
		if !acmePlanTable(t.name) {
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

func acmePlanTable(name string) bool {
	disposition, ok := store.SplitTablePlan(name)
	switch {
	case !ok:
		return false
	case name == "secrets":
		return true
	case name == "split_attempts":
		return false
	}
	return disposition == store.SplitKeepTenant
}
