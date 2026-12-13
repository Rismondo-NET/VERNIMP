package dnsprovider

import (
	"context"
	"database/sql"

	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

// WithChallengeJournal supplies the DNS write journal when the server opens
// the store. A registry can still be used without the journal, for example in
// standalone provider tests.
func (r *Registry) WithChallengeJournal(db *sql.DB) *Registry {
	if r == nil {
		return nil
	}
	defs := r.Definitions()
	for i := range defs {
		newProvider := defs[i].New
		if newProvider == nil {
			continue
		}
		defs[i].New = func(credential vault.Secret, env Env) (Provider, error) {
			env.OutstandingChallenges = func(ctx context.Context, owner, removing string) ([]string, error) {
				return outstandingChallenges(ctx, db, owner, removing)
			}
			return newProvider(credential, env)
		}
	}
	return NewRegistry(defs...)
}

func outstandingChallenges(ctx context.Context, db *sql.DB, owner, removing string) ([]string, error) {
	// The journal identifies the profile by the exact outgoing TXT record.
	// If there is no intent or more than one profile matches, no value is
	// eligible. A planned write alone does not establish ownership.
	rows, err := db.QueryContext(ctx, `
		WITH profile AS (
			SELECT MIN(dns_profile_id) AS id FROM dns_records
			WHERE name=?1 AND value=?2 AND state<>'removed'
			HAVING COUNT(DISTINCT dns_profile_id)=1
		)
		SELECT DISTINCT r.value FROM dns_records r JOIN profile p ON r.dns_profile_id=p.id
		WHERE r.name=?1 AND r.value<>?2 AND r.state='created'`, owner, removing)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var values []string
	for rows.Next() {
		var value string
		if err := rows.Scan(&value); err != nil {
			return nil, err
		}
		values = append(values, value)
	}
	return values, rows.Err()
}
