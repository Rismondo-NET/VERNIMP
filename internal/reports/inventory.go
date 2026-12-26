// Package reports builds exports from the server's stored, operator-visible facts.
package reports

import (
	"cmp"
	"context"
	"database/sql"
	"encoding/json"
	"io"
	"strconv"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/acmeserver"
	"github.com/Rismondo-NET/VERNIMP/internal/adapters"
	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

type Certificate struct {
	acmeserver.InventorySource
	ID                  string     `json:"id"`
	Name                string     `json:"name"`
	Names               []string   `json:"names"`
	Environment         string     `json:"environment"`
	CAProfile           string     `json:"ca_profile"`
	KeyType             string     `json:"key_type"`
	NotAfter            *time.Time `json:"not_after"`
	RenewalStart        *time.Time `json:"renewal_start"`
	RenewalSource       string     `json:"renewal_source"`
	State               string     `json:"state"`
	VerifiedBindings    int        `json:"bindings_verified"`
	TotalBindings       int        `json:"bindings_total"`
	UnprobedBindings    int        `json:"bindings_unprobed"`
	FailedBindings      int        `json:"bindings_failed"`
	InProgressBindings  int        `json:"bindings_in_progress"`
	NotVerifiedBindings int        `json:"bindings_not_verified"`
	// Category is the answer of the one rule, see store.Categories.
	Category store.Category `json:"category"`
	// profile is its name, empty for a reader who may not see profiles.
	profile string
}

// origin is how it came into the inventory, for a column of an export.
func (c Certificate) origin() string { return cmp.Or(c.Source, "vernimp") }

type RenewalPlanner func(context.Context, store.Certificate, store.Version, time.Time) (time.Time, string, error)

// Revocation follows the leaf, including a re-import of the same leaf.
const revokedLeaves = `SELECT leaf.fingerprint FROM issuing_ca_revocations r
	JOIN versions leaf ON leaf.id=r.version_id UNION ALL SELECT fingerprint FROM acme_revocations WHERE state='revoked'
	UNION ALL SELECT leaf.fingerprint FROM adcs_requests r JOIN versions leaf ON leaf.order_id=r.job_id WHERE r.revoked_ms IS NOT NULL`

// RevokedFingerprints lets the console check a snapshot without scanning
// all stored versions separately for each certificate.
func RevokedFingerprints(ctx context.Context, q store.Querier) (map[string]bool, error) {
	rows, err := q.QueryContext(ctx, revokedLeaves)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	set := make(map[string]bool)
	for rows.Next() {
		var fingerprint string
		if err := rows.Scan(&fingerprint); err != nil {
			return nil, err
		}
		set[fingerprint] = true
	}
	return set, rows.Err()
}

// Inventory associates the latest certificate version and latest attempt per
// still-paired place. Only stored live verification of that version counts.
// Metrics passes a nil planner to group by operational state.
func Inventory(ctx context.Context, q store.Querier, now time.Time, renewal RenewalPlanner, registry *adapters.Registry) ([]Certificate, error) {
	return InventoryOf(ctx, q, now, renewal, registry, nil)
}

// InventoryOf limits the inventory to the certificates only names. Nil selects
// all; an empty set selects none.
func InventoryOf(ctx context.Context, q store.Querier, now time.Time, renewal RenewalPlanner, registry *adapters.Registry, only map[string]bool) ([]Certificate, error) {
	entries, err := inventoryEntries(ctx, q, now, renewal, only)
	if err != nil {
		return nil, err
	}
	out := make([]Certificate, 0, len(entries))
	for _, e := range entries {
		if renewal != nil {
			counts, err := CountBindings(ctx, q, e.data.ID, e.version.ID, nil, registry)
			if err != nil {
				return nil, err
			}
			e.data.TotalBindings, e.data.VerifiedBindings = counts.Total, counts.Verified
			e.data.UnprobedBindings, e.data.FailedBindings = counts.Unprobed, counts.Failed
			e.data.InProgressBindings, e.data.NotVerifiedBindings = counts.InProgress, counts.NotVerified
		}
		out = append(out, e.data)
	}
	return out, nil
}

type inventoryEntry struct {
	data    Certificate
	cert    store.Certificate
	version store.Version
	revoked bool
}

// Both exports use the same scoped certificate selection, version and renewal plan.
// The CA and key type shown are those of the version. Its renewal follows what
// is configured, which can already be another CA.
func inventoryEntries(ctx context.Context, q store.Querier, now time.Time, renewal RenewalPlanner, only map[string]bool) ([]inventoryEntry, error) {
	teams, limited := authz.ReadableTeams(ctx)
	ids, err := json.Marshal(teams)
	if err != nil {
		return nil, err
	}
	rows, err := q.QueryContext(ctx, `SELECT c.id,c.name,c.names,c.environment,issuer.name,COALESCE(v.key_policy,c.key_policy),
		c.ca_profile_id,ca.source,c.renew_before_days,c.paused,
		COALESCE(e.source,json_extract(sp.policy,'$.protocol'),CASE WHEN sp.id IS NOT NULL THEN 'scep' END,''),COALESCE(e.profile_id,''),COALESCE(e.account_id,''),COALESCE(sp.id,''),
		v.id,v.order_id,v.not_before_ms,v.not_after_ms,v.created_ms,v.received_ms,v.clock_disagreement_ms,v.clock_setback_ms,v.renewal_hold_ms,
		COALESCE(v.fingerprint IN (`+revokedLeaves+`), 0),
		EXISTS(SELECT 1 FROM alerts a WHERE a.object_type='certificate' AND a.object_id=c.id AND a.state='open')
	FROM certificates c JOIN ca_profiles ca ON ca.id=c.ca_profile_id
	LEFT JOIN versions v ON v.id=`+store.CurrentVersionID+`
	JOIN ca_profiles issuer ON issuer.id=COALESCE(v.ca_profile_id,c.ca_profile_id)
	LEFT JOIN csr_enrollments e ON e.certificate_id=c.id
	LEFT JOIN (SELECT certificate_id,min(profile_id) AS profile_id FROM scep_requests WHERE certificate_id IS NOT NULL GROUP BY certificate_id) sc ON sc.certificate_id=c.id
	LEFT JOIN scep_profiles sp ON sp.id=sc.profile_id
	WHERE c.archived=0 AND (NOT ? OR c.owner_team_id IN (SELECT value FROM json_each(?)))
	ORDER BY c.name,c.id`, limited, string(ids))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var entries []inventoryEntry
	for rows.Next() {
		var e inventoryEntry
		var names string
		var source string
		var versionID, orderID sql.NullString
		var notBefore, notAfter, created, received, disagree, setback, hold sql.NullInt64
		var attention bool
		d := &e.data
		if err := rows.Scan(&d.ID, &d.Name, &names, &d.Environment, &d.CAProfile, &d.KeyType, &e.cert.CAProfileID, &source,
			&e.cert.RenewBeforeDays, &e.cert.Paused, &d.Source, &d.ACMEProfileID, &d.ACMEAccountID, &d.SCEPProfileID, &versionID, &orderID, &notBefore, &notAfter, &created, &received,
			&disagree, &setback, &hold, &e.revoked, &attention); err != nil {
			return nil, err
		}
		if only != nil && !only[d.ID] {
			continue
		}
		if err := json.Unmarshal([]byte(names), &d.Names); err != nil {
			return nil, err
		}
		e.cert.ID = d.ID
		e.cert.Names = d.Names
		if source == store.CASourceManual && d.Source == "" {
			d.RenewalSource = source
		}
		e.version = store.Version{
			ID: versionID.String, OrderID: orderID.String, CertificateID: d.ID,
			NotBefore: store.FromNullMs(notBefore), NotAfter: store.FromNullMs(notAfter), Created: store.FromNullMs(created),
			Received: store.FromNullMs(received), ClockDisagreement: store.FromNullMs(disagree), ClockSetback: store.FromNullMs(setback), RenewalHold: store.FromNullMs(hold),
		}
		if renewal == nil {
			switch {
			case e.revoked:
				d.State = StateRevoked
			case notAfter.Valid && !now.Before(e.version.NotAfter):
				d.State = "expired"
			case e.cert.Paused && d.Source == "": // one that its client renews is stored as paused
				d.State = "paused"
			case attention:
				d.State = "needs_attention"
			case !versionID.Valid:
				d.State = "not_issued"
			default:
				d.State = "active"
			}
		}
		entries = append(entries, e)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	// The planning callback makes independent read queries. Release the
	// inventory cursor first so concurrent exports cannot exhaust the pool.
	if err := rows.Close(); err != nil {
		return nil, err
	}
	of := make([]string, 0, len(only))
	for id := range only {
		of = append(of, id)
	}
	if only == nil {
		of = nil
	}
	categories, err := store.Categories(ctx, q, of)
	if err != nil {
		return nil, err
	}
	for i := range entries {
		e := &entries[i]
		e.data.Category = store.CategoryOf(categories, e.data.ID)
		if !limited {
			e.data.profile = categories[e.data.ID].ProfileName
		}
		if e.version.ID != "" {
			expiry := e.version.NotAfter
			e.data.NotAfter = &expiry
		}
		if renewal != nil {
			if e.version.ID != "" && e.data.Source == "" {
				start, source, err := renewal(ctx, e.cert, e.version, now)
				if err != nil {
					return nil, err
				}
				e.data.RenewalSource = source
				if !start.IsZero() {
					e.data.RenewalStart = &start
				}
			}
			e.data.State = CertificateState(now, e.data.NotAfter, e.data.RenewalStart, e.cert.Paused, e.data.Source != "", e.revoked)
		}
	}
	return entries, nil
}

func WriteInventoryCSV(w io.Writer, certs []Certificate) error {
	rows := newCSV(w)
	if err := rows.write([]string{"id", "name", "names", "environment", "ca_profile", "key_type", "not_after", "renewal_start",
		"state", "bindings_verified", "bindings_total", "renewal_source", "bindings_unprobed", "bindings_failed", "bindings_in_progress", "bindings_not_verified",
		"category", "origin"}); err != nil {
		return err
	}
	for _, c := range certs {
		names, err := json.Marshal(c.Names)
		if err != nil {
			return err
		}
		row := []string{c.ID, c.Name, string(names), c.Environment, c.CAProfile, c.KeyType, csvDate(c.NotAfter), csvDate(c.RenewalStart),
			c.State, strconv.Itoa(c.VerifiedBindings), strconv.Itoa(c.TotalBindings), c.RenewalSource,
			strconv.Itoa(c.UnprobedBindings), strconv.Itoa(c.FailedBindings), strconv.Itoa(c.InProgressBindings), strconv.Itoa(c.NotVerifiedBindings),
			string(c.Category), c.origin()}
		for i, cell := range row {
			row[i], _ = spreadsheetCell(cell)
		}
		if err := rows.write(row); err != nil {
			return err
		}
	}
	return nil
}

func csvDate(t *time.Time) string {
	if t == nil {
		return ""
	}
	return t.UTC().Format(time.RFC3339Nano)
}
