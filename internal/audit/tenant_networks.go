package audit

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"

	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// TenantNetworksChanged is the event of an assignment, in the platform and in
// the tenant that it is about.
const TenantNetworksChanged = "tenant.networks_changed"

// ReplayTenantNetworks copies the committed assignments of a tenant from the
// platform into its own audit log: right after a change, and when the tenant
// opens. The correlation keeps a crash or a restart from repeating one.
func (w *Writer) ReplayTenantNetworks(ctx context.Context, platform store.Querier, tenant string) error {
	ctx = WithoutActingTeam(ctx)
	rows, err := platform.QueryContext(ctx, `SELECT actor,detail FROM audit_log
		WHERE action=? AND outcome='ok' AND object_type='tenant' AND object_id=? ORDER BY seq`, TenantNetworksChanged, tenant)
	if err != nil {
		return err
	}
	defer rows.Close()
	var events []Event
	for rows.Next() {
		var raw []byte
		e := Event{Action: TenantNetworksChanged, ObjectType: "tenant", ObjectID: tenant, Outcome: OutcomeOK}
		if err := rows.Scan(&e.Actor, &raw); err != nil {
			return err
		}
		if err := json.Unmarshal(raw, &e.Detail); err != nil {
			return errors.New("audit: invalid tenant network detail")
		}
		if id, _ := e.Detail["correlationId"].(string); !tenantStatePair.MatchString(id) {
			return errors.New("audit: invalid tenant network correlation")
		}
		events = append(events, e)
	}
	if err := errors.Join(rows.Err(), rows.Close()); err != nil || len(events) == 0 {
		return err
	}
	return w.db.Tx(ctx, func(tx *sql.Tx) error {
		for _, e := range events {
			var exists bool
			if err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM audit_log WHERE action=? AND object_id=? AND json_extract(detail,'$.correlationId')=?)`,
				TenantNetworksChanged, tenant, e.Detail["correlationId"]).Scan(&exists); err != nil {
				return err
			}
			if exists {
				continue
			}
			if err := w.AppendTx(ctx, tx, e); err != nil {
				return err
			}
		}
		return nil
	})
}
