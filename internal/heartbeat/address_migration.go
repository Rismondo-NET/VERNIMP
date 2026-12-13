package heartbeat

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/netguard"
)

// BackfillPrivateAddresses snapshots the heartbeat destination once after
// upgrading. A lookup failure leaves it pending for a later pass.
func (s *Service) BackfillPrivateAddresses(ctx context.Context) error {
	var id string
	err := s.DB.SQL().QueryRowContext(ctx, `SELECT url_secret_id FROM heartbeat_settings
		WHERE id=1 AND private_addresses_pending=1`).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	addresses, lookupErr := s.snapshotAddresses(ctx, id)
	if lookupErr != nil && !errors.Is(lookupErr, netguard.ErrBlockedAddress) {
		return nil
	}
	addresses = append([]string{}, addresses...)
	encoded, err := json.Marshal(addresses)
	if err != nil {
		return err
	}
	return s.DB.Tx(ctx, func(tx *sql.Tx) error {
		result, err := tx.ExecContext(ctx, `UPDATE heartbeat_settings SET private_addresses=?,private_addresses_pending=0
			WHERE id=1 AND url_secret_id=? AND private_addresses_pending=1`, string(encoded), id)
		if err != nil {
			return err
		}
		if n, err := result.RowsAffected(); err != nil || n == 0 {
			return err
		}
		return s.Audit.AppendTx(ctx, tx, audit.Event{Actor: "system", Action: "heartbeat.private_addresses_migrated",
			ObjectType: "system", ObjectID: objectID, Detail: map[string]any{"private_addresses": addresses, "resolved": lookupErr == nil}})
	})
}

func (s *Service) snapshotAddresses(ctx context.Context, id string) ([]string, error) {
	secret, err := s.Keys.Get(ctx, s.DB.SQL(), id, objectID, purpose)
	if err != nil {
		return nil, err
	}
	defer secret.Zero()
	endpoint, err := parseURL(string(secret.Reveal()))
	if err != nil {
		return nil, err
	}
	return s.Guard.SnapshotPrivateAddresses(ctx, endpoint.Hostname())
}
