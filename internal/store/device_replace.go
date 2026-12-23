package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"time"
)

// DeviceReplaced stands in superseded_by for the later delivery that otherwise
// releases a place: the device that the delivery wrote to was replaced.
const DeviceReplaced = "device_replaced"

const DeviceReplacedEvent = "connection_profile.device_replaced"

// EndDeviceDeliveries releases every place that a delivery through the
// connection still holds, and ends the deliveries that were not finished. What
// they planned, read and wrote stays as it was recorded. The caller has made
// sure that none of their jobs runs, and settles the jobs.
func EndDeviceDeliveries(ctx context.Context, q Querier, connectionID string, at time.Time) error {
	const own = `consumer_id IN (SELECT id FROM consumers WHERE connection_profile_id=?1)`
	for _, stmt := range []string{
		`UPDATE deployment_bindings SET superseded_by=?2 WHERE superseded_by='' AND deployment_id IN (SELECT id FROM deployments WHERE ` + own + `)`,
		`UPDATE deployments SET superseded_by=?2,updated_ms=CASE WHEN state IN ('succeeded','rolled_back') THEN updated_ms ELSE ?3 END,
			state=CASE WHEN state IN ('succeeded','rolled_back') THEN state ELSE 'superseded' END WHERE superseded_by='' AND ` + own,
		`UPDATE service_apply_journal SET state='superseded',decided_ms=?3 WHERE state IN ('intended','restart')
			AND job_id IN (SELECT id FROM jobs WHERE lock_key='connection:'||?1)`,
	} {
		if _, err := q.ExecContext(ctx, stmt, connectionID, DeviceReplaced, Ms(at)); err != nil {
			return err
		}
	}
	return nil
}

// AwaitsNewDevice reports whether a place that had the certificate on a
// replaced device asks for it on the new one, which has not got it yet.
func AwaitsNewDevice(ctx context.Context, q Querier, consumerID, certificateID string) (awaits bool, err error) {
	err = q.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM deployments d JOIN deployment_bindings p ON p.deployment_id=d.id JOIN bindings b ON b.id=p.binding_id
			WHERE d.consumer_id=?1 AND d.certificate_id=?2 AND d.superseded_by=?3 AND b.certificate_id=?2 AND b.first_delivery=?4)
		AND NOT EXISTS(SELECT 1 FROM deployments WHERE consumer_id=?1 AND certificate_id=?2 AND mode<>'import' AND job_id<>'' AND superseded_by<>?3)`,
		consumerID, certificateID, DeviceReplaced, FirstDeliveryAutomatic).Scan(&awaits)
	return awaits, err
}

// MissingOnDevice are the places that the last replacement of the device put on
// hold, because the new device did not have them. Any other hold is a person's.
func MissingOnDevice(ctx context.Context, q Querier, connectionID string) (bindings []string, err error) {
	var stored string
	err = q.QueryRowContext(ctx, `SELECT COALESCE(json_extract(detail,'$.missingPlaces'),'[]') FROM audit_log
		WHERE object_id=? AND action=? ORDER BY seq DESC LIMIT 1`, connectionID, DeviceReplacedEvent).Scan(&stored)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	} else if err != nil {
		return nil, err
	}
	return bindings, json.Unmarshal([]byte(stored), &bindings)
}

// DeliveriesOfReplacedDevice counts what the consumer got on a device that was
// replaced since.
func DeliveriesOfReplacedDevice(ctx context.Context, q Querier, consumerID string) (n int, err error) {
	err = q.QueryRowContext(ctx, `SELECT COUNT(*) FROM deployments WHERE consumer_id=? AND superseded_by=?`, consumerID, DeviceReplaced).Scan(&n)
	return n, err
}

// DeviceReplacements is when the device of a connection was last replaced, for
// those where it was after since.
func DeviceReplacements(ctx context.Context, q Querier, since time.Time) (map[string]time.Time, error) {
	rows, err := q.QueryContext(ctx, `SELECT object_id,MAX(ts_ms) FROM audit_log WHERE ts_ms>? AND action=? GROUP BY object_id`, Ms(since), DeviceReplacedEvent)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]time.Time{}
	for rows.Next() {
		var id string
		var ms int64
		if err := rows.Scan(&id, &ms); err != nil {
			return nil, err
		}
		out[id] = T(ms)
	}
	return out, rows.Err()
}

// SetConnectionDevice stores the address, trust and identity of the device that
// replaces the recorded one. Another connection that holds the identity or the
// address is ErrConflict.
func SetConnectionDevice(ctx context.Context, q Querier, p ConnectionProfile) error {
	return mapUnique(changedOne(q.ExecContext(ctx, `UPDATE connection_profiles SET host=?,port=?,pins=?,trusted_roots_pem=?,device_identity=? WHERE id=?`,
		p.Host, p.Port, jsonString(p.Pins), p.TrustedRootsPEM, p.DeviceIdentity, p.ID)))
}
