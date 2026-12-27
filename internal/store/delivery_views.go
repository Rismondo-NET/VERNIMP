package store

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/pki"
)

// VersionHead pairs the latest version with its display number. Read both
// in one statement so an issuance cannot change the count between reads.
type VersionHead struct {
	Version Version
	Number  int
}

func CertificateVersionHeads(ctx context.Context, q Querier, ids []string) (map[string]VersionHead, error) {
	rows, err := q.QueryContext(ctx, `SELECT `+verCols+`,
		deleted_before+(SELECT count(*) FROM versions n WHERE n.certificate_id=v.certificate_id AND (n.created_ms,n.rowid)<=(v.created_ms,v.rowid))
		FROM versions v WHERE v.rowid IN (
			SELECT (SELECT rowid FROM versions WHERE certificate_id=wanted.value AND NOT `+UnreleasedDeviceVersion+`
				ORDER BY created_ms DESC,rowid DESC LIMIT 1) FROM json_each(?) wanted
		)`, jsonString(ids))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	heads := make(map[string]VersionHead, len(ids))
	for rows.Next() {
		var number int
		v, err := scanVersion(rows, &number)
		if err != nil {
			return nil, err
		}
		heads[v.CertificateID] = VersionHead{Version: v, Number: number}
	}
	return heads, rows.Err()
}

// LastDeliveries returns when a delivery last bound a certificate on each
// consumer. Reading what is already installed there is not a delivery. Only
// certificates of an owner that visible accepts count.
func LastDeliveries(ctx context.Context, q Querier, visible func(owner string) bool) (map[string]time.Time, error) {
	rows, err := q.QueryContext(ctx, `SELECT d.consumer_id,COALESCE(c.owner_team_id,''),max(d.bound_ms) FROM deployments d JOIN certificates c ON c.id=d.certificate_id
		WHERE d.mode<>'import' AND d.bound_ms IS NOT NULL GROUP BY 1,2`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	last := map[string]time.Time{}
	for rows.Next() {
		var id, owner string
		var ms int64
		if err := rows.Scan(&id, &owner, &ms); err != nil {
			return nil, err
		}
		if at := T(ms); visible(owner) && at.After(last[id]) {
			last[id] = at
		}
	}
	return last, rows.Err()
}

// GetDeliveryConsumer also resolves a removed consumer's historical identity.
// Only for displaying evidence, never for starting work.
func GetDeliveryConsumer(ctx context.Context, q Querier, id string) (Consumer, error) {
	return oneConsumer(ctx, q, `SELECT `+readConsCols+` FROM consumers WHERE id=?`, id)
}

// CertificateDeliveryConsumers includes new pairings without a delivery and
// removed consumers whose identities still appear in the requested history.
func CertificateDeliveryConsumers(ctx context.Context, q Querier, certificateID string) ([]Consumer, error) {
	return listConsumers(ctx, q, `SELECT `+readConsCols+` FROM consumers WHERE id IN (
		SELECT consumer_id FROM bindings WHERE certificate_id=?1
		UNION SELECT consumer_id FROM deployments WHERE certificate_id=?1
	)`, certificateID)
}

// ListCertificateDeployments includes retired attempts in the certificate's history.
func ListCertificateDeployments(ctx context.Context, q Querier, certificateID string) ([]Deployment, error) {
	return listDeployments(ctx, q, `SELECT `+readDepCols+` FROM deployments d WHERE certificate_id=?`, certificateID)
}

// LatestPairDeployment returns the last non-retired attempt, possibly before
// planning. An import can explain a failure but cannot affect live serving.
func LatestPairDeployment(ctx context.Context, q Querier, consumerID, certificateID, excludedMode string) (Deployment, error) {
	d, err := scanDeployment(q.QueryRowContext(ctx, `SELECT `+readDepCols+` FROM deployments d
 WHERE certificate_id=? AND consumer_id=? AND mode<>?
 AND NOT EXISTS (SELECT 1 FROM retired_deliveries r WHERE r.id=d.id)
 ORDER BY created_ms DESC,rowid DESC LIMIT 1`, certificateID, consumerID, excludedMode))
	return d, notFound(err)
}

// BindingPlanDeployment applies the same per-binding selection as CountBindings.
// Check both owners of the pairing in case the current binding changed.
func BindingPlanDeployment(ctx context.Context, q Querier, b Binding, importMode string) (Deployment, error) {
	d, err := scanDeployment(q.QueryRowContext(ctx, `SELECT `+readDepCols+` FROM deployments d
 WHERE d.id=(SELECT p.deployment_id FROM bindings b
 JOIN deployment_bindings p ON p.rowid=(`+LatestBindingPlanSQL+`)
 WHERE b.id=? AND b.consumer_id=? AND b.certificate_id=?)`, importMode, b.ID, b.ConsumerID, b.CertificateID))
	return d, notFound(err)
}

// BindingKeyInUse returns the key type and size read back from this selection.
// A planned delivery, the latest issued version and a downstream TLS endpoint
// can each name a different certificate. None establishes what is selected.
func BindingKeyInUse(ctx context.Context, q Querier, b Binding) (pki.KeyPolicy, error) {
	var fp string
	err := q.QueryRowContext(ctx, `SELECT p.configured_fp FROM deployment_bindings p
		JOIN deployments d ON d.id=p.deployment_id
		WHERE p.binding_id=? AND d.consumer_id=? AND d.certificate_id=? AND p.configured_read_ms IS NOT NULL
		ORDER BY p.configured_read_ms DESC,d.created_ms DESC,d.rowid DESC LIMIT 1`,
		b.ID, b.ConsumerID, b.CertificateID).Scan(&fp)
	if errors.Is(err, sql.ErrNoRows) {
		// Before the first read-back the setup may have inspected the place.
		var key string
		err = q.QueryRowContext(ctx, `SELECT COALESCE((SELECT json_extract(p.value,'$.keepsKey')
			FROM system_setups s, json_each(s.plan,'$.places') p
			WHERE s.connection_profile_id=? AND s.certificate_id=? AND s.state<>'draft'
				AND json_extract(p.value,'$.bindingId')=? AND json_extract(p.value,'$.consumerId')=?
			ORDER BY s.updated_ms DESC,s.id LIMIT 1),'')`, b.ConnectionProfileID, b.CertificateID, b.ID, b.ConsumerID).Scan(&key)
		return pki.KeyPolicy(key), err
	}
	if err != nil || fp == "" {
		return "", err
	}
	leaves, err := KnownLeaves(ctx, q, []string{fp})
	if err != nil {
		return "", err
	}
	for _, saved := range leaves {
		chain, err := pki.ParseCertificatesPEM([]byte(saved.PEM))
		if err == nil && len(chain) > 0 && pki.Fingerprint(chain[0]) == fp {
			return pki.KeyPolicyOf(chain[0].PublicKey), nil
		}
	}
	return "", nil
}

// DeploymentViewPlaces reads the plans for a batch of visible deliveries.
func DeploymentViewPlaces(ctx context.Context, q Querier, ids []string) ([]DeploymentBinding, error) {
	return listDeploymentBindings(ctx, q, `deployment_id IN (SELECT value FROM json_each(?))`, jsonString(ids))
}

// DeploymentViewObservations keeps the latest recorded result per exact endpoint
// and purpose. Retain row order across explicit and default SNI spellings.
// The delivery detail's observation history still uses ListObservations.
func DeploymentViewObservations(ctx context.Context, q Querier, ids []string) ([]Observation, error) {
	return listObservations(ctx, q, `rowid IN (SELECT MAX(rowid) FROM observations
 WHERE deployment_id IN (SELECT value FROM json_each(?))
 GROUP BY deployment_id,binding_id,host,port,sni,purpose)`, jsonString(ids))
}
