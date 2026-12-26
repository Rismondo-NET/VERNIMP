package acmeserver

import (
	"context"
	"encoding/json"
	"net/netip"
	"strings"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/issuingca"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// PolicyUsers are the profiles of a VERNIMP CA, the orders that are open there
// and the CSRs that wait for a signature, for the review of another policy.
func PolicyUsers(ctx context.Context, q store.Querier, caID string, now time.Time) ([]issuingca.Prospect, error) {
	var out []issuingca.Prospect
	// Each approval belongs to the credential that an account was opened with.
	const versions = `(SELECT json_group_array(DISTINCT a.ca_policy) FROM acmes_eab e JOIN approvals a ON a.id=e.enrollment_approval_id
		WHERE e.profile_id=p.id AND e.revoked_ms IS NULL AND a.state='active' AND a.ca_policy<>'' AND 'production' IN (p.environment,c.environment)`
	err := eachRow(ctx, q, `SELECT p.id,p.name,p.policy,`+versions+`) FROM acmes_profiles p JOIN ca_profiles c ON c.id=p.ca_id WHERE p.ca_id=? ORDER BY p.name,p.id`, []any{caID},
		func(scan func(...any) error) error {
			var raw, given string
			u, p := issuingca.Prospect{Kind: "acme"}, Profile{}
			if err := scan(&u.ID, &u.Name, &raw, &given); err != nil {
				return err
			}
			if err := json.Unmarshal([]byte(raw), &p); err != nil {
				return err
			}
			store.DecodeJSON(given, &u.Versions)
			for _, value := range p.Identifiers {
				if _, err := netip.ParseAddr(value); err == nil {
					if err := addAsk(&u, p.KeyTypes, value, leafRequest(parsedCSR{IDs: []identifier{{"ip", value}}}, p.ValidityDays, nil, nil, "")); err != nil {
						return err
					}
					continue
				}
				u.Patterns = append(u.Patterns, value)
			}
			if len(u.Patterns) > 0 {
				keys, days := p.KeyTypes, p.ValidityDays
				u.OrderFor = func(name string) (issuingca.Order, error) {
					return issuingca.ProfileOrder(keys, leafRequest(parsedCSR{IDs: []identifier{{"dns", name}}}, days, nil, nil, ""))
				}
			}
			out = append(out, u)
			return nil
		})
	if err != nil {
		return nil, err
	}
	err = eachRow(ctx, q, `SELECT p.id,o.id,p.policy,o.identifiers,o.not_before_ms,o.not_after_ms,`+versions+` AND e.id=(SELECT eab_id FROM acmes_accounts WHERE id=o.account_id))
		FROM acmes_orders o JOIN acmes_profiles p ON p.id=o.profile_id JOIN ca_profiles c ON c.id=p.ca_id
		WHERE p.ca_id=? AND o.version_id IS NULL AND o.expires_ms>? ORDER BY o.created_ms,o.id`, []any{caID, store.Ms(now)},
		func(scan func(...any) error) error {
			var raw, ids, given string
			var before, after *int64
			u, p, csr := issuingca.Prospect{Kind: "acme_order"}, Profile{}, parsedCSR{}
			if err := scan(&u.ID, &u.ItemID, &raw, &ids, &before, &after, &given); err != nil {
				return err
			}
			if err := json.Unmarshal([]byte(raw), &p); err != nil {
				return err
			}
			if err := json.Unmarshal([]byte(ids), &csr.IDs); err != nil {
				return err
			}
			store.DecodeJSON(given, &u.Versions)
			names := make([]string, len(csr.IDs))
			for i, id := range csr.IDs {
				names[i] = id.Value
			}
			u.Name = strings.Join(names, ", ")
			at := func(ms *int64) *time.Time {
				if ms == nil {
					return nil
				}
				t := store.T(*ms)
				return &t
			}
			if err := addAsk(&u, p.KeyTypes, u.Name, leafRequest(csr, p.ValidityDays, at(before), at(after), "")); err != nil {
				return err
			}
			out = append(out, u)
			return nil
		})
	if err != nil {
		return nil, err
	}
	err = eachRow(ctx, q, `SELECT c.id,c.name,e.csr_der,e.validity_days FROM csr_enrollments e JOIN certificates c ON c.id=e.certificate_id
		WHERE c.ca_profile_id=? AND e.source='csr' AND e.version_id IS NULL AND c.created_ms>? ORDER BY c.name,c.id`, []any{caID, store.Ms(now.Add(-store.CSRDraftLifetime))},
		func(scan func(...any) error) error {
			var der []byte
			var days int
			u := issuingca.Prospect{Kind: "unsigned"}
			if err := scan(&u.ID, &u.Name, &der, &days); err != nil {
				return err
			}
			csr, err := parseCSR(der)
			if err != nil {
				return err
			}
			if err := addAsk(&u, []string{csr.KeyType}, u.Name, leafRequest(csr, days, nil, nil, "")); err != nil {
				return err
			}
			out = append(out, u)
			return nil
		})
	return out, err
}

func addAsk(u *issuingca.Prospect, keys []string, name string, leaf issuingca.CSRLeaf) error {
	order, err := issuingca.ProfileOrder(keys, leaf)
	u.Asks = append(u.Asks, issuingca.Ask{Name: name, Order: order})
	return err
}

func eachRow(ctx context.Context, q store.Querier, query string, args []any, read func(func(...any) error) error) error {
	rows, err := q.QueryContext(ctx, query, args...)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		if err := read(rows.Scan); err != nil {
			return err
		}
	}
	return rows.Err()
}
