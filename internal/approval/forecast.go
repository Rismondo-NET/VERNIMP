package approval

import (
	"context"
	"maps"
	"slices"

	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// environments holds the environment of objects by table and ID.
type environments map[[2]string]string

func (e environments) of(table, id string) (string, error) {
	env, known := e[[2]string{table, id}]
	if !known {
		return "", store.ErrNotFound
	}
	return env, nil
}

// readEnvironments reads the CA and DNS profiles of these certificates. With
// deliveries it adds the certificates and the consumers and connections they are
// bound to.
func readEnvironments(ctx context.Context, q store.Querier, certs []store.Certificate, deliveries bool) (environments, error) {
	ids, cas, dns := []string{}, map[string]bool{}, map[string]bool{}
	for _, c := range certs {
		ids, cas[c.CAProfileID] = append(ids, c.ID), true
		for _, id := range c.DNSProfileIDs {
			dns[id] = true
		}
	}
	query := `SELECT 'ca_profiles',id,environment FROM ca_profiles WHERE id IN (SELECT key FROM json_each(?1))
		UNION ALL SELECT 'dns_profiles',id,environment FROM dns_profiles WHERE id IN (SELECT key FROM json_each(?2))`
	args := []any{store.JSONString(cas), store.JSONString(dns)}
	if deliveries {
		query = `WITH wanted AS (SELECT value AS id FROM json_each(?3)),
			receivers AS (SELECT id,environment,connection_profile_id FROM consumers WHERE id IN (
				SELECT consumer_id FROM bindings WHERE certificate_id IN (SELECT id FROM wanted))) ` + query + `
			UNION ALL SELECT 'certificates',id,environment FROM certificates WHERE id IN (SELECT id FROM wanted)
			UNION ALL SELECT 'consumers',id,environment FROM receivers
			UNION ALL SELECT 'connection_profiles',id,environment FROM connection_profiles WHERE id IN (SELECT connection_profile_id FROM receivers)`
		args = append(args, store.JSONString(ids))
	}
	rows, err := q.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := environments{}
	for rows.Next() {
		var key [2]string
		var env string
		if err := rows.Scan(&key[0], &key[1], &env); err != nil {
			return nil, err
		}
		out[key] = env
	}
	return out, rows.Err()
}

// Forecast is what the next renewals and deliveries of some certificates are
// judged by, read once for all of them.
type Forecast struct {
	environments environments
	agents       map[string]enrollment
	computers    keyComputers
}

// ReadForecast reads it. The scopes it is asked about may name only these
// certificates, their CA and DNS profiles and what they are bound to.
// Read the bindings from the same snapshot: a consumer bound since then is not
// known here and would count as one that is not production.
func ReadForecast(ctx context.Context, q store.Querier, certs []store.Certificate) (Forecast, error) {
	var f Forecast
	cas, ids := map[string]bool{}, make([]string, len(certs))
	for i, c := range certs {
		cas[c.CAProfileID], ids[i] = true, c.ID
	}
	var err error
	if f.computers, err = readKeyComputers(ctx, q, ids); err != nil {
		return f, err
	}
	if f.environments, err = readEnvironments(ctx, q, certs, true); err != nil {
		return f, err
	}
	f.agents, err = enrollments(ctx, q, slices.Collect(maps.Keys(cas)))
	return f, err
}

// Needs returns the scope with the agents an approval has to name, and whether
// it needs one, because an object of it is production.
func (f Forecast) Needs(ctx context.Context, q store.Querier, sc Scope) (Scope, bool, error) {
	sc.chosenAgent, sc.agents = "", nil
	if templateBoundAction(sc.Action) && sc.CAProfile != "" {
		sc.chosenAgent, sc.agents = f.agents[sc.CAProfile].chosen, f.agents[sc.CAProfile].named
	}
	production, err := productionObjects(ctx, q, sc, f.computers, f.environments.of)
	return sc, len(production) > 0, err
}
