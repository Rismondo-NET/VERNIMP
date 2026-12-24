package acmeserver

import (
	"cmp"
	"context"
	"database/sql"
	"encoding/json"
	"slices"

	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// enrolledCertificate finds the inventory entry from the first order that
// issued that certificate. The enrollment keeps its original version link
// while later orders add their own links to new versions. An entry that was
// removed from inventory is not found, so the client gets a new one.
func enrolledCertificate(ctx context.Context, q store.Querier, order Order) (store.Certificate, error) {
	rows, err := q.QueryContext(ctx, `SELECT e.certificate_id,o.identifiers
		FROM acmes_orders o JOIN csr_enrollments e ON e.version_id=o.version_id JOIN certificates c ON c.id=e.certificate_id
		WHERE o.account_id=? AND o.profile_id=? AND c.archived=0
		ORDER BY o.created_ms DESC,o.rowid DESC`, order.AccountID, order.ProfileID)
	if err != nil {
		return store.Certificate{}, err
	}
	defer rows.Close()
	want := sortedIdentifiers(order.Identifiers)
	for rows.Next() {
		var id, raw string
		if err := rows.Scan(&id, &raw); err != nil {
			return store.Certificate{}, err
		}
		var ids []identifier
		if err := json.Unmarshal([]byte(raw), &ids); err != nil {
			return store.Certificate{}, err
		}
		if slices.Equal(sortedIdentifiers(ids), want) {
			if err := rows.Close(); err != nil {
				return store.Certificate{}, err
			}
			return store.GetCertificate(ctx, q, id)
		}
	}
	if err := rows.Err(); err != nil {
		return store.Certificate{}, err
	}
	return store.Certificate{}, store.ErrNotFound
}

func csrInventory(ctx context.Context, tx *sql.Tx, draft store.Certificate, requester string) (store.Certificate, error) {
	rows, err := tx.QueryContext(ctx, `SELECT c.id,c.names FROM csr_enrollments e JOIN certificates c ON c.id=e.certificate_id
		WHERE e.source='csr' AND e.requested_by=? AND e.version_id IS NOT NULL AND c.ca_profile_id=? AND c.environment=? AND c.archived=0
		ORDER BY c.created_ms DESC,c.rowid DESC`, requester, draft.CAProfileID, draft.Environment)
	if err != nil {
		return store.Certificate{}, err
	}
	defer rows.Close()
	want := slices.Clone(draft.Names)
	slices.Sort(want)
	for rows.Next() {
		var id, raw string
		if err := rows.Scan(&id, &raw); err != nil {
			return store.Certificate{}, err
		}
		var names []string
		if err := json.Unmarshal([]byte(raw), &names); err != nil {
			return store.Certificate{}, err
		}
		slices.Sort(names)
		if slices.Equal(names, want) {
			if err := rows.Close(); err != nil {
				return store.Certificate{}, err
			}
			return store.GetCertificate(ctx, tx, id)
		}
	}
	if err := rows.Err(); err != nil {
		return store.Certificate{}, err
	}
	return draft, nil
}

func sortedIdentifiers(ids []identifier) []identifier {
	// Orders already store canonical DNS names and IP literals. Preserve their
	// wire ordering and compare sorted copies, including the identifier type.
	out := slices.Clone(ids)
	slices.SortFunc(out, func(a, b identifier) int {
		return cmp.Or(cmp.Compare(a.Type, b.Type), cmp.Compare(a.Value, b.Value))
	})
	return out
}
