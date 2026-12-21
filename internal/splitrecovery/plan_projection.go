package splitrecovery

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"strings"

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
	var manual, acme, directory, ldap bool
	if err != nil || tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM main.manual_certificate_requests),
		EXISTS(SELECT 1 FROM main.acme_orders) OR EXISTS(SELECT 1 FROM main.ca_profiles WHERE source='acme'),
		EXISTS(SELECT 1 FROM main.sign_in_settings),EXISTS(SELECT 1 FROM main.ldap_sign_in)`).Scan(&manual, &acme, &directory, &ldap) != nil || ldap {
		return "", store.ErrConflict
	}
	// Local-only installations keep their v1 digests byte for byte. With
	// Entra sign-in the access commitment also covers the settings that
	// become the platform's, and their sealed credentials.
	var credentials int64
	if directory {
		if access, credentials, err = directoryPlanProjection(ctx, tx, access); err != nil {
			return "", store.ErrConflict
		}
	}
	if acme {
		return acmePlanProjection(ctx, tx, access, directory)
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
			t.rows = 4 + credentials // KEK check, internal CA, console TLS, the manual key and any Entra credentials.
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
func acmePlanProjection(ctx context.Context, tx *sql.Tx, access string, directory bool) (string, error) {
	h := sha256.New()
	projectionBytes(h, []byte("acme-plan-v1"))
	projectionBytes(h, []byte(access))
	count := int64(0)
	for _, t := range combinedTables() {
		if !acmePlanTable(t.name, directory) {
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

// verified_team_groups is a sign-in cache the cell discards. A local-only
// installation has none, but its empty framing stays in the stream so that
// earlier ACME plan digests still match; with Entra sign-in it is left out,
// as every sign-in may refresh it.
func acmePlanTable(name string, directory bool) bool {
	disposition, ok := store.SplitTablePlan(name)
	switch {
	case !ok:
		return false
	case name == "secrets":
		return true
	case name == "split_attempts":
		return false
	case name == "verified_team_groups":
		return !directory
	}
	return disposition == store.SplitKeepTenant
}

// directoryPlanProjection binds the access digest to the complete settings
// row and the sealed envelopes it references, in key order. Flows and the
// verified group caches are transient and are discarded, not planned. It
// returns the number of credentials so a fixed secret count can include them.
func directoryPlanProjection(ctx context.Context, tx *sql.Tx, access string) (string, int64, error) {
	h := sha256.New()
	projectionBytes(h, []byte("directory-plan-v1"))
	projectionBytes(h, []byte(access))
	var settings bool
	for _, t := range combinedTables() {
		if t.name == "sign_in_settings" {
			if !fullInventoryTable(ctx, tx, h, t, map[string]int64{t.name: 1}) {
				return "", 0, store.ErrConflict
			}
			settings = true
		}
	}
	if !settings {
		return "", 0, store.ErrConflict
	}
	const fields = "id:t object_id:t purpose:t key_version:i wrapped_dek:b ciphertext:b created_ms:i"
	names := strings.Fields(fields)
	columns := make([]string, len(names))
	values := make([]any, len(names))
	dest := make([]any, len(names))
	for n, field := range names {
		columns[n] = projectionColumn(field)
		dest[n] = &values[n]
	}
	rows, err := tx.QueryContext(ctx, `SELECT `+strings.Join(columns, ",")+` FROM main.secrets AS s
		WHERE s.id IN (SELECT r.id FROM (`+signInSecretRefs+`) r WHERE r.id<>'') ORDER BY s."id" COLLATE BINARY`, projectionFieldLimit)
	if err != nil {
		return "", 0, store.ErrConflict
	}
	defer rows.Close()
	projectionBytes(h, []byte("sign-in secrets"))
	projectionBytes(h, []byte(fields))
	var count int64
	for rows.Next() {
		if !writeProjectionRow(h, rows, names, values, dest) {
			return "", 0, store.ErrConflict
		}
		count++
	}
	if rows.Err() != nil || rows.Close() != nil {
		return "", 0, store.ErrConflict
	}
	h.Write([]byte{'E'})
	projectionNumber(h, count)
	// Every reference must resolve to exactly one Entra credential.
	var exact bool
	if tx.QueryRowContext(ctx, `SELECT (SELECT count(*) FROM (`+signInSecretRefs+`) r WHERE r.id<>'')=?1
		AND NOT EXISTS(SELECT 1 FROM main.secrets s WHERE s.id IN (SELECT r.id FROM (`+signInSecretRefs+`) r)
			AND (s.object_id<>'sign-in' OR s.purpose<>'sign_in_certificate'))`, count).Scan(&exact) != nil || !exact || ctx.Err() != nil {
		return "", 0, store.ErrConflict
	}
	return hex.EncodeToString(h.Sum(nil)), count, nil
}
