package deploy

import (
	"context"
	"database/sql"
	"fmt"
	"slices"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// BackfillSupersessions applies the same ownership rule to deliveries already
// on disk. A recorded takeover is never repeated, including after a restart.
func (d *Deployer) BackfillSupersessions(ctx context.Context) error {
	return d.DB.Tx(ctx, func(tx *sql.Tx) error {
		takenOver, err := d.takeOverIn(ctx, tx, "")
		if err != nil {
			return err
		}
		stale, err := store.DeliveryFailureAlertsAfterCompletion(ctx, tx, ConditionFailed)
		if err != nil {
			return err
		}
		for _, alert := range stale {
			takenOver = append(takenOver, takeoverAlert{key: deliveryAlertKey{alert.ConsumerID, alert.CertificateID}})
		}
		return d.finishDeliveryAlerts(ctx, tx, takenOver, store.Deployment{}, "")
	})
}

func (d *Deployer) completeWithReadBack(ctx context.Context, dep store.Deployment, change func(*store.Deployment), failure string) error {
	return d.DB.Tx(ctx, func(tx *sql.Tx) error {
		if err := d.updateIn(ctx, tx, dep.ID, change); err != nil {
			return err
		}
		takenOver, err := d.takeOverIn(ctx, tx, dep.ID)
		if err != nil {
			return err
		}
		return d.finishDeliveryAlerts(ctx, tx, takenOver, dep, failure)
	})
}

type deliveryAlertKey struct{ consumer, certificate string }

type takeoverAlert struct {
	key       deliveryAlertKey
	successor string
}

func (d *Deployer) takeOverIn(ctx context.Context, tx *sql.Tx, id string) ([]takeoverAlert, error) {
	takeovers, err := store.DeliveryTakeovers(ctx, tx, id)
	if err != nil {
		return nil, err
	}
	var alerts []takeoverAlert
	for _, took := range takeovers {
		bindingID, completed, err := store.TakeOverPlace(ctx, tx, took, d.Clock.Now())
		if err != nil {
			return nil, err
		}
		if bindingID == "" {
			continue
		}
		if !completed {
			if err := d.Audit.AppendTx(ctx, tx, audit.Event{Actor: "system", Action: "deployment.place_superseded",
				ObjectType: "deployment", ObjectID: took.Older,
				Detail: map[string]any{"binding": bindingID, "supersededBy": took.Later}}); err != nil {
				return nil, err
			}
			continue
		}
		older, err := store.GetDeployment(ctx, tx, took.Older)
		if err != nil {
			return nil, err
		}
		if err := d.Audit.AppendTx(ctx, tx, audit.Event{Actor: "system", Action: "deployment.superseded",
			ObjectType: "deployment", ObjectID: older.ID, Detail: map[string]any{"supersededBy": took.Later}}); err != nil {
			return nil, err
		}
		alerts = append(alerts, takeoverAlert{key: deliveryAlertKey{older.ConsumerID, older.CertificateID}, successor: took.Later})
	}
	return alerts, nil
}

// finishDeliveryAlerts reconciles each affected shared alert once. A live
// rollback supplies its own failure message when it still needs attention.
func (d *Deployer) finishDeliveryAlerts(ctx context.Context, tx *sql.Tx, alerts []takeoverAlert, dep store.Deployment, failure string) error {
	current := deliveryAlertKey{dep.ConsumerID, dep.CertificateID}
	if dep.ID != "" {
		alerts = append(alerts, takeoverAlert{key: current})
	}
	done := make(map[deliveryAlertKey]bool, len(alerts))
	for _, alert := range alerts {
		if done[alert.key] {
			continue
		}
		done[alert.key] = true
		if alert.key == current && failure != "" {
			if err := d.Audit.RaiseAlert(ctx, tx, "consumer", current.consumer, ConditionFailed+current.certificate, failure); err != nil {
				return err
			}
		} else if err := d.settleDeliveryAlert(ctx, tx, alert); err != nil {
			return err
		}
	}
	return nil
}

func (d *Deployer) settleDeliveryAlert(ctx context.Context, tx *sql.Tx, alert takeoverAlert) error {
	consumer, certificate := alert.key.consumer, alert.key.certificate
	condition := ConditionFailed + certificate
	message, unresolved, err := store.LatestUnresolvedDeliveryFailure(ctx, tx, consumer, certificate)
	if err != nil {
		return err
	}
	if unresolved {
		if message == "" {
			return nil
		}
		var refresh bool
		err := tx.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM alerts
			WHERE object_type='consumer' AND object_id=? AND condition=? AND state='open' AND message<>?)`,
			consumer, condition, message).Scan(&refresh)
		if err != nil || !refresh {
			return err
		}
		return d.Audit.RaiseAlertEpisode(ctx, tx, "consumer", consumer, condition, message, nil)
	}
	if alert.successor != "" {
		note := " Superseded by delivery " + alert.successor + "."
		// On startup the open message may already belong to a rollback that
		// replaced an older delivery but still needs attention itself.
		result, err := tx.ExecContext(ctx, `UPDATE alerts SET message=message || ?
			WHERE object_type='consumer' AND object_id=? AND condition=? AND state='open'
			AND NOT EXISTS (SELECT 1 FROM deployments WHERE id=? AND certificate_id=? AND state='rolled_back' AND last_error=alerts.message)`,
			note, consumer, condition, alert.successor, certificate)
		if err != nil {
			return err
		}
		updated, err := result.RowsAffected()
		if err != nil || updated == 0 {
			return err
		}
	}
	return d.Audit.CloseAlert(ctx, tx, "consumer", consumer, condition)
}

// CheckRollbackOwnership protects newer selections and saved plans, including
// when read-back cannot distinguish two writes of the same certificate.
func CheckRollbackOwnership(ctx context.Context, q store.Querier, dep store.Deployment, places []store.DeploymentBinding) error {
	if dep.State == StateSuperseded {
		return supersededError(dep.SupersededBy)
	}
	paired, err := store.ListBindings(ctx, q, dep.ConsumerID, dep.CertificateID)
	if err != nil {
		return err
	}
	for _, p := range places {
		if !slices.ContainsFunc(paired, func(b store.Binding) bool { return b.ID == p.BindingID }) {
			return fmt.Errorf("binding %s was removed or paired again since this delivery started", p.BindingID)
		}
	}
	return checkNewerPlaces(ctx, q, dep, places)
}

func checkNewerPlaces(ctx context.Context, q store.Querier, dep store.Deployment, places []store.DeploymentBinding) error {
	for _, p := range places {
		id, err := store.NewerPlaceConflict(ctx, q, dep.ID, p.Key)
		if err != nil {
			return err
		}
		if id != "" {
			return fmt.Errorf("newer delivery %s has a plan or write for binding %s; resolve that delivery first", id, p.BindingID)
		}
	}
	return nil
}

func supersededError(id string) error {
	return fmt.Errorf("this delivery was superseded by delivery %s", id)
}
