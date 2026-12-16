package reports

import (
	"context"
	"encoding/json"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters"
	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/deploy"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

type BindingCounts struct {
	Total, Verified, Unprobed, Failed, InProgress, NotVerified int
	// Paused counts visible bindings whose consumer is paused. They stay
	// included in Total and in their delivery-state count.
	Paused int
}

// CountBindings uses each currently paired binding's newest delivery plan,
// since a later delivery can affect a different binding of the same consumer.
// The historical "verified" step needs current evidence for every endpoint.
// Both a later configuration read-back and a rollback probe supersede older
// observations. A failed current probe takes precedence over missing evidence.
// Paused counts the same rows whose consumer is paused, without excluding them.
// If provided, visibleIDs receives the current pairings from those same rows.
func CountBindings(ctx context.Context, q store.Querier, certificateID, versionID string, visibleIDs *[]string, registry *adapters.Registry) (BindingCounts, error) {
	byCert, err := CountBindingsByCertificate(ctx, q, map[string]string{certificateID: versionID}, visibleIDs != nil, registry)
	if err != nil {
		return BindingCounts{}, err
	}
	result := byCert[certificateID]
	if visibleIDs != nil {
		*visibleIDs = append(*visibleIDs, result.IDs...)
	}
	return result.BindingCounts, nil
}

type CertificateBindings struct {
	BindingCounts
	IDs []string
}

// CountBindingsByCertificate pairs each requested certificate with its
// snapshot version ID (empty before first issuance). Drive the indexed lookup
// from that selection and check both owners even for a prefiltered list.
func CountBindingsByCertificate(ctx context.Context, q store.Querier, versions map[string]string, includeIDs bool, registry *adapters.Registry) (map[string]CertificateBindings, error) {
	results := make(map[string]CertificateBindings, len(versions))
	if len(versions) == 0 {
		return results, nil
	}
	teams, limited := authz.ReadableTeams(ctx)
	ids, err := json.Marshal(teams)
	if err != nil {
		return nil, err
	}
	rows, err := q.QueryContext(ctx, `SELECT b.certificate_id, b.id,
		COALESCE(d.version_id=wanted.value AND p.superseded_by='', 0),
		COALESCE(p.state, ''), COALESCE(d.state, ''), COALESCE(json_array_length(p.endpoints), 0),
		COALESCE(d.failure_code, ''),
		COALESCE(json_extract(d.failure_evidence, '$.bindingId')=b.id OR
			json_extract(d.failure_evidence, '$.binding') IN (b.id, p.binding_key), 0),
		(SELECT COUNT(*) FROM deployment_bindings WHERE deployment_id=d.id),
		COALESCE((SELECT MAX(CASE
			WHEN o.id IS NULL OR o.purpose<>'deploy' OR o.checked_ms<p.configured_read_ms THEN 1
			WHEN o.fingerprint_match=0 OR o.error<>'' THEN 2
			ELSE 0 END) FROM json_each(p.endpoints) ep
			LEFT JOIN observations o ON o.rowid=(`+store.LatestEndpointObservationSQL+`)), 1),
		COALESCE(c.paused, 0), json_array(c.adapter,b.kind) IN (SELECT value FROM json_each(?))
		FROM json_each(?) wanted CROSS JOIN bindings b ON b.certificate_id=wanted.key
		LEFT JOIN consumers c ON c.id=b.consumer_id
		LEFT JOIN deployment_bindings p ON p.rowid=(`+store.LatestBindingPlanSQL+`)
		LEFT JOIN deployments d ON d.id=p.deployment_id
		WHERE (NOT ? OR (
			b.certificate_id IN (SELECT id FROM certificates WHERE owner_team_id IN (SELECT value FROM json_each(?)))
			AND b.consumer_id IN (SELECT id FROM consumers WHERE owner_team_id IN (SELECT value FROM json_each(?)))
		)) ORDER BY b.id`, registry.ReadBackOnlyKinds(), store.JSONString(versions), deploy.ModeImport, limited, string(ids), string(ids))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var current, named, paused, readBack bool
		var certificateID, bindingID, placeState, deliveryState, failureCode string
		var endpoints, places, evidence int
		if err := rows.Scan(&certificateID, &bindingID, &current, &placeState, &deliveryState, &endpoints, &failureCode, &named, &places, &evidence, &paused, &readBack); err != nil {
			return nil, err
		}
		if readBack {
			endpoints, evidence = 0, 1
			if placeState == store.BindVerified {
				placeState = store.BindBound
			}
		}
		counts := results[certificateID]
		if includeIDs {
			counts.IDs = append(counts.IDs, bindingID)
		}
		counts.Total++
		if paused {
			counts.Paused++
		}
		stopped := deliveryState == deploy.StateFailed || deliveryState == deploy.StateNeedsAttention ||
			(deliveryState == deploy.StateRolledBack && failureCode != "")
		switch {
		case !current || failureCode == cause.RolledBackByAdmin:
			counts.NotVerified++
		case placeState == store.BindVerified && evidence == 0:
			counts.Verified++
		case deliveryState == deploy.StatePending || deliveryState == deploy.StateRunning || deliveryState == deploy.StateRollingBack:
			counts.InProgress++
		case evidence == 2:
			counts.Failed++
		case placeState == store.BindBound && endpoints == 0 && deliveryState == deploy.StateSucceeded:
			counts.Unprobed++
		case stopped && (named || places == 1):
			counts.Failed++
		default:
			counts.NotVerified++
		}
		results[certificateID] = counts
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return results, nil
}
