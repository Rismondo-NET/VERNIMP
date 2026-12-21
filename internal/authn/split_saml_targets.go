package authn

import (
	"cmp"
	"context"
	"database/sql"
	"slices"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/cellpath"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// SAMLCellGeneration is a reconciliation key, not a physical cell binding.
// Restore may publish a different generation under the same tenant ID.
type SAMLCellGeneration struct {
	PlatformInstanceID, TenantID string
	Generation                   int
}

// SAMLTargetState describes registry evidence only. Even Active says nothing
// about reachability, the account's presence, or completion of a revocation.
type SAMLTargetState string

const (
	SAMLTargetActive          SAMLTargetState = "active"
	SAMLTargetSuspended       SAMLTargetState = "suspended"
	SAMLTargetDeleting        SAMLTargetState = "deleting"
	SAMLTargetDeleted         SAMLTargetState = "deleted"
	SAMLTargetOtherGeneration SAMLTargetState = "other_generation"
	SAMLTargetMissing         SAMLTargetState = "missing"
)

// SAMLRevocationTarget always denotes outstanding work. For OtherGeneration
// and Missing there is no matching row: never borrow the current metadata.
type SAMLRevocationTarget struct {
	SAMLCellGeneration
	State         SAMLTargetState
	Default       bool
	SchemaVersion int
	StateSince    time.Time
}

// SAMLRevocationTargetsTx unions the entire registry with independently
// verified outstanding keys from the caller, sorted by tenant then generation.
// Neither today's mappings nor the set of open cells bounds past access.
// A nil pending list adds no evidence; it does NOT prove an empty history.
// The caller owns the verified platform file, schema and immediate transaction.
// Persist the fence and obligations before dispatch; this read neither locks
// a cell nor authorizes a write, login, or release of the fence.
func SAMLRevocationTargetsTx(ctx context.Context, tx *sql.Tx, platformInstanceID string, pending []SAMLCellGeneration) ([]SAMLRevocationTarget, error) {
	if ctx == nil || ctx.Err() != nil || tx == nil || !samlTargetPlatform(ctx, tx, platformInstanceID, false) {
		return nil, store.ErrConflict
	}
	current, err := samlTargetRegistryTx(ctx, tx, platformInstanceID)
	if err != nil {
		return nil, err
	}
	out := make([]SAMLRevocationTarget, 0, len(current))
	seen := make(map[SAMLCellGeneration]bool, len(current))
	for _, target := range current {
		out = append(out, target)
		seen[target.SAMLCellGeneration] = true
	}
	for _, key := range pending {
		if !key.validFor(platformInstanceID) {
			return nil, store.ErrConflict
		}
		if !seen[key] {
			seen[key] = true
			out = append(out, current.resolve(key))
		}
	}
	slices.SortFunc(out, func(a, b SAMLRevocationTarget) int {
		if n := cmp.Compare(a.TenantID, b.TenantID); n != 0 {
			return n
		}
		return cmp.Compare(a.Generation, b.Generation)
	})
	if ctx.Err() != nil {
		return nil, store.ErrConflict
	}
	return out, nil
}

type samlTargetRegistry map[string]SAMLRevocationTarget

// The caller must have checked samlTargetPlatform in this same transaction.
// Validate the entire registry even when no historical keys refer to a row.
func samlTargetRegistryTx(ctx context.Context, tx *sql.Tx, platformInstanceID string) (samlTargetRegistry, error) {
	registry, err := store.ListTenants(ctx, tx)
	if err != nil {
		return nil, store.ErrConflict
	}
	current := make(samlTargetRegistry, len(registry))
	defaults := 0
	for _, row := range registry {
		key := SAMLCellGeneration{platformInstanceID, row.ID, row.Generation}
		if _, exists := current[row.ID]; exists || !key.validFor(platformInstanceID) || row.SchemaVersion < 1 || row.StateSince.Before(row.Created) {
			return nil, store.ErrConflict
		}
		state := SAMLTargetState(row.State)
		switch state {
		case SAMLTargetActive, SAMLTargetSuspended:
		case SAMLTargetDeleting, SAMLTargetDeleted:
			if row.Default {
				return nil, store.ErrConflict
			}
		default:
			return nil, store.ErrConflict
		}
		if row.Default {
			defaults++
		}
		current[row.ID] = SAMLRevocationTarget{key, state, row.Default, row.SchemaVersion, row.StateSince}
	}
	if defaults != 1 {
		return nil, store.ErrConflict
	}
	return current, nil
}

func (r samlTargetRegistry) resolve(key SAMLCellGeneration) SAMLRevocationTarget {
	target, ok := r[key.TenantID]
	if !ok {
		return SAMLRevocationTarget{SAMLCellGeneration: key, State: SAMLTargetMissing}
	}
	if target.SAMLCellGeneration != key {
		return SAMLRevocationTarget{SAMLCellGeneration: key, State: SAMLTargetOtherGeneration}
	}
	return target
}

func (k SAMLCellGeneration) validFor(platform string) bool {
	return k.PlatformInstanceID == platform && k.Generation > 0 && k.TenantID != store.PlatformTarget && cellpath.ValidID(k.TenantID)
}

func samlTargetPlatform(ctx context.Context, tx *sql.Tx, id string, allowQueryOnly bool) bool {
	if !samlInternalID(id, "inst_") {
		return false
	}
	// OpenReadOnly uses query_only without enabling FK enforcement. Only
	// the intent reader accepts that mode; the actual FK check still runs.
	var foreignKeys, queryOnly, ignored, deferred bool
	if tx.QueryRowContext(ctx, `PRAGMA foreign_keys`).Scan(&foreignKeys) != nil ||
		(!foreignKeys && (!allowQueryOnly || tx.QueryRowContext(ctx, `PRAGMA query_only`).Scan(&queryOnly) != nil || !queryOnly)) ||
		tx.QueryRowContext(ctx, `PRAGMA ignore_check_constraints`).Scan(&ignored) != nil || ignored ||
		tx.QueryRowContext(ctx, `PRAGMA defer_foreign_keys`).Scan(&deferred) != nil || deferred {
		return false
	}
	// ListTenants uses unqualified names and normalizes NULLs. Reject shadow
	// tables and ambiguous raw links. An orphan FK has no known generation
	// and cannot be turned into a usable obligation by guessing one.
	const check = `SELECT NOT EXISTS(SELECT 1 FROM temp.sqlite_schema)
		AND (SELECT count(*) FROM main.sqlite_schema WHERE type='table' AND name IN ('database_role','instance','tenants'))=3
		AND (SELECT count(*) FROM main.database_role)=1
		AND EXISTS(SELECT 1 FROM main.database_role WHERE singleton=1 AND role='platform' AND preparing=0
			AND tenant_id IS NULL AND platform_instance_id IS NULL)
		AND (SELECT count(*) FROM main.instance)=1
		AND EXISTS(SELECT 1 FROM main.instance WHERE id=1 AND instance_id COLLATE BINARY=?)
		AND NOT EXISTS(SELECT 1 FROM main.tenants WHERE typeof(id)<>'text' OR typeof(state)<>'text'
			OR typeof(generation)<>'integer' OR typeof(schema_version)<>'integer'
			OR typeof(is_default)<>'integer' OR is_default NOT IN (0,1)
			OR typeof(state_ms)<>'integer' OR typeof(created_ms)<>'integer' OR (state='deleted')<>(name IS NULL))
		AND NOT EXISTS(SELECT 1 FROM main.sqlite_schema WHERE name='pragma_foreign_key_check' COLLATE NOCASE)
		AND NOT EXISTS(SELECT 1 FROM main.pragma_foreign_key_check(NULL,'main') WHERE parent='tenants' COLLATE NOCASE)`
	var valid bool
	return tx.QueryRowContext(ctx, check, id).Scan(&valid) == nil && valid
}
