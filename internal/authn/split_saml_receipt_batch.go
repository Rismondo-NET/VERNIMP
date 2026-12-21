package authn

import (
	"context"
	"database/sql"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/authn/entraid"
	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// CheckSAMLRevocationBatchTx matches the entire nonempty platform history
// against independent work and prior cell bindings, both in intent order.
// Supply a fresh query-only transaction after commit and an independently
// trusted exact head as for ReadSAMLRevocationReceiptsTx. Keep the fences
// closed: a match neither closes work nor checks current cell state or grants
// admission. The caller must verify file, schema, freshness and each cell.
func CheckSAMLRevocationBatchTx(ctx context.Context, tx *sql.Tx, platformID string, head audit.Head, work []SAMLRevocationWork,
	bindings []store.SplitCellDirectoryBinding) ([]SAMLRevocationReceipt, error) {
	if len(work) == 0 || len(bindings) != len(work) {
		return nil, store.ErrConflict
	}
	receipts, err := ReadSAMLRevocationReceiptsTx(ctx, tx, platformID, head)
	if err != nil || len(receipts) != len(work) {
		return nil, store.ErrConflict
	}
	latest, err := store.LatestSchemaVersion()
	if err != nil {
		return nil, store.ErrConflict
	}
	// The receipt reader already binds each generation to one instance.
	// Do not let two active tenants claim the same instance in reverse.
	cells := make(map[string]SAMLCellGeneration)
	// Repeated obligations stay distinct. Only share the account lookup
	// within this snapshot, never the result of a cell or work comparison.
	type provider struct{ tenant, subject string }
	accounts := make(map[string]provider)
	for n, r := range receipts {
		i, target, b := r.Work.Intent, r.Work.Target, bindings[n]
		if ctx.Err() != nil || r.Work != work[n] || !r.Observed || i.Reason != SAMLRevokeBlocked ||
			target.State != SAMLTargetActive || target.SAMLCellGeneration != i.SAMLCellGeneration || target.SchemaVersion != latest ||
			b.PlatformInstanceID != platformID || b.TenantID != i.TenantID || b.UserID != i.UserID || b.CellInstanceID != r.CellInstanceID ||
			b.Source != SourceDirectory || !entraid.ValidID(b.IDPTenant) || !entraid.ValidID(b.IDPSubject) ||
			!authz.ValidAccountRole(authz.Role(b.UserRole)) {
			return nil, store.ErrConflict
		}
		if key, seen := cells[b.CellInstanceID]; seen && key != i.SAMLCellGeneration {
			return nil, store.ErrConflict
		}
		cells[b.CellInstanceID] = i.SAMLCellGeneration
		pair := provider{b.IDPTenant, b.IDPSubject}
		if previous, seen := accounts[i.UserID]; seen {
			if pair != previous {
				return nil, store.ErrConflict
			}
		} else {
			if !samlBatchAccountBlocked(ctx, tx, b) {
				return nil, store.ErrConflict
			}
			accounts[i.UserID] = pair
		}
	}
	if ctx.Err() != nil {
		return nil, store.ErrConflict
	}
	return receipts, nil
}

// Mirror the receipt writer's two-key check without its writer-only pragmas.
// Count byte-equivalent candidates first, then require one canonical row.
// UserRole belongs to the cell and is not the platform account's role.
func samlBatchAccountBlocked(ctx context.Context, tx *sql.Tx, b store.SplitCellDirectoryBinding) bool {
	const query = `SELECT count(*)=1 AND count(*) FILTER (WHERE
		typeof(id)='text' AND id COLLATE BINARY=?1 AND typeof(idp_tenant)='text' AND idp_tenant COLLATE BINARY=?2
		AND typeof(idp_subject)='text' AND idp_subject COLLATE BINARY=?3
		AND typeof(disabled)='integer' AND disabled=1 AND typeof(retired)='integer' AND retired=0
		AND typeof(password_hash)='text' AND password_hash='' AND typeof(idp_login)='text' AND idp_login='')=1
		AND EXISTS(SELECT 1 FROM main.sqlite_schema WHERE name='users' AND type='table' AND sql GLOB 'CREATE TABLE *')
		FROM main.users WHERE cast(id AS TEXT) COLLATE BINARY=?1 OR
		(cast(idp_tenant AS TEXT) COLLATE BINARY=?2 AND cast(idp_subject AS TEXT) COLLATE BINARY=?3)`
	var blocked bool
	return tx.QueryRowContext(ctx, query, b.UserID, b.IDPTenant, b.IDPSubject).Scan(&blocked) == nil && blocked
}
