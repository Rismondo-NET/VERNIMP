package store

import (
	"context"
	"time"
)

// versionRevoked holds for a version v that is revoked for certain. A request the
// CA did not confirm is not.
const versionRevoked = `EXISTS(SELECT 1 FROM issuing_ca_revocations r WHERE r.version_id=v.id)
			OR EXISTS(SELECT 1 FROM acme_revocations r WHERE r.fingerprint=v.fingerprint AND r.state='revoked')
			OR EXISTS(SELECT 1 FROM adcs_requests r WHERE r.job_id=v.order_id AND r.revoked_ms IS NOT NULL)`

// usedLeaves needs a CTE chosen(certificate_id) before it. The newest evidence
// counts, whatever its kind: an earlier check says nothing about a selection
// that was read back later. Each endpoint of a binding is judged by itself.
const usedLeaves = `
	seen AS (
		SELECT b.id binding,x.served_leaf_fp leaf,x.checked_ms ms,json_array_length(b.endpoints) configured,x.deployment_id delivery,
			ROW_NUMBER() OVER (PARTITION BY b.id,x.host,x.port,x.sni ORDER BY x.checked_ms DESC,x.rowid DESC) nth,
			FIRST_VALUE(x.deployment_id) OVER (PARTITION BY b.id ORDER BY x.checked_ms DESC,x.rowid DESC) newest
		FROM bindings b JOIN deployments d ON d.consumer_id=b.consumer_id AND d.certificate_id=b.certificate_id
		JOIN observations x ON x.deployment_id=d.id AND x.binding_id=b.id AND x.error='' AND x.served_leaf_fp<>''
		WHERE b.certificate_id IN (SELECT certificate_id FROM chosen)
			AND (json_array_length(b.endpoints)=0 OR EXISTS (SELECT 1 FROM json_each(b.endpoints) ep
				WHERE json_extract(ep.value,'$.host')=x.host AND json_extract(ep.value,'$.port')=x.port
				AND x.sni IN (json_extract(ep.value,'$.sni'),COALESCE(NULLIF(json_extract(ep.value,'$.sni'),''),json_extract(ep.value,'$.host')))))),
	-- Without endpoints of its own the target names them. Those of an earlier delivery may be gone.
	checked AS (SELECT binding,leaf,ms FROM seen WHERE nth=1 AND (configured>0 OR delivery=newest)),
	selected AS (
		SELECT p.binding_id binding,COALESCE(NULLIF(p.configured_fp,''),v.fingerprint) leaf,COALESCE(p.configured_read_ms,d.bound_ms,d.updated_ms) ms,
			ROW_NUMBER() OVER (PARTITION BY p.binding_id ORDER BY COALESCE(p.configured_read_ms,d.bound_ms,d.updated_ms) DESC,d.created_ms DESC,d.rowid DESC) nth
		FROM deployment_bindings p JOIN deployments d ON d.id=p.deployment_id JOIN versions v ON v.id=d.version_id
		WHERE d.certificate_id IN (SELECT certificate_id FROM chosen) AND (p.configured_fp<>'' OR p.superseded_by='' AND p.state IN ('bound','verified'))),
	used AS (
		SELECT c.binding,c.leaf,1 observed,c.ms FROM checked c LEFT JOIN selected s ON s.binding=c.binding AND s.nth=1 WHERE s.ms IS NULL OR c.ms>=s.ms OR c.leaf=s.leaf
		UNION ALL
		SELECT s.binding,s.leaf,0,s.ms FROM selected s WHERE s.nth=1 AND NOT EXISTS (SELECT 1 FROM checked c WHERE c.binding=s.binding AND (c.ms>=s.ms OR c.leaf=s.leaf)))
`

// RevokedPlace is a binding whose service still uses a revoked version.
type RevokedPlace struct {
	CertificateID, BindingID string
	Version                  int
	// Observed says that a TLS check saw it. Otherwise the last read-back of the
	// selection is all there is. Seen is when.
	Observed bool
	Seen     time.Time
}

// RevokedInUse lists where revoked versions are still used, of one certificate
// or, with "", of all that are not archived. A binding with several endpoints
// can use several versions. A revocation that the CA did not confirm does not
// count.
func RevokedInUse(ctx context.Context, q Querier, certificateID string) ([]RevokedPlace, error) {
	rows, err := q.QueryContext(ctx, `WITH gone AS MATERIALIZED (
		SELECT v.certificate_id,v.fingerprint,v.deleted_before+(SELECT COUNT(*) FROM versions n WHERE n.certificate_id=v.certificate_id
			AND (n.created_ms,n.rowid)<=(v.created_ms,v.rowid)) number
		FROM versions v JOIN certificates c ON c.id=v.certificate_id AND c.archived=0
		WHERE (?1='' OR v.certificate_id=?1) AND (`+versionRevoked+`)),
	chosen AS (SELECT DISTINCT certificate_id FROM gone),`+usedLeaves+`
	SELECT b.certificate_id,b.id,gone.number,MAX(used.observed),MAX(used.ms) FROM used
		JOIN bindings b ON b.id=used.binding JOIN active_consumers c ON c.id=b.consumer_id
		JOIN gone ON gone.certificate_id=b.certificate_id AND gone.fingerprint=used.leaf
		GROUP BY b.id,gone.number ORDER BY b.certificate_id,gone.number,b.id`, certificateID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []RevokedPlace
	for rows.Next() {
		var p RevokedPlace
		var ms int64
		if err := rows.Scan(&p.CertificateID, &p.BindingID, &p.Version, &p.Observed, &ms); err != nil {
			return nil, err
		}
		p.Seen = T(ms)
		out = append(out, p)
	}
	return out, rows.Err()
}

// ADCSListsInUse shares the delivery and observation rules of RevokedInUse.
// The result is deliberately CA-wide and contains no service names.
func ADCSListsInUse(ctx context.Context, q Querier, now time.Time) ([]string, error) {
	rows, err := q.QueryContext(ctx, `WITH gone AS MATERIALIZED (
    SELECT p.ca_profile_id,v.certificate_id,v.fingerprint
    FROM adcs_revocation_proofs p JOIN versions v ON v.id=p.version_id
    JOIN certificates c ON c.id=v.certificate_id AND c.archived=0
    JOIN ca_profiles ca ON ca.id=p.ca_profile_id AND ca.retired_ms IS NULL
    WHERE p.until_ms IS NULL OR (p.from_ms<=?1 AND ?1<p.until_ms)),
 chosen AS (SELECT DISTINCT certificate_id FROM gone),`+usedLeaves+`
 SELECT DISTINCT gone.ca_profile_id FROM used
 JOIN bindings b ON b.id=used.binding JOIN active_consumers c ON c.id=b.consumer_id
 JOIN gone ON gone.certificate_id=b.certificate_id AND gone.fingerprint=used.leaf`, Ms(now))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var ids []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		ids = append(ids, id)
	}
	return ids, rows.Err()
}
