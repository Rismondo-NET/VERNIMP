package deploy

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"slices"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	causes "github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/remote"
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
	if id != "" {
		done, err := store.ListDeploymentBindings(ctx, tx, id)
		if err != nil {
			return nil, err
		}
		for _, p := range done {
			if p.State != store.BindBound && p.State != store.BindVerified {
				continue
			}
			if err := d.supersedeWaiting(ctx, tx, id, p.BindingID); err != nil {
				return nil, err
			}
		}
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
	if err := checkNewerPlaces(ctx, q, dep, places); err != nil {
		return fmt.Errorf("%w; only the newest change of a place can be rolled back", err)
	}
	return nil
}

func checkNewerPlaces(ctx context.Context, q store.Querier, dep store.Deployment, places []store.DeploymentBinding) error {
	for _, p := range places {
		id, err := store.NewerPlaceConflict(ctx, q, dep.ID, p.Key)
		if err != nil {
			return err
		}
		if id != "" {
			return fmt.Errorf("newer delivery %s changed or still plans to change binding %s", id, p.BindingID)
		}
	}
	return nil
}

// checkStillRestored compares what a repeated delivery found selected with what
// the rolled back one had found and put back. Somebody else's choice since then
// is not replaced without a person. The new certificate itself is no conflict.
func (d *Deployer) checkStillRestored(ctx context.Context, follows string, found []store.DeploymentBinding) error {
	if follows == "" {
		return nil
	}
	before, err := store.ListDeploymentBindings(ctx, d.DB.SQL(), follows)
	if err != nil {
		return remote.New(remote.Retryable, "load the rolled back delivery", err)
	}
	for _, now := range found {
		i := slices.IndexFunc(before, func(p store.DeploymentBinding) bool { return p.BindingID == now.BindingID && p.Key == now.Key })
		if i < 0 || now.Replaces == "" && now.Factory == nil && len(now.Previous) > 0 {
			continue // a place of its own, or the new certificate is there already
		}
		was := before[i]
		same := slices.Equal(slices.Sorted(slices.Values(was.Previous)), slices.Sorted(slices.Values(now.Previous)))
		if a, b := rollbackFingerprint(was), rollbackFingerprint(now); a != "" && b != "" {
			same = a == b
		}
		if !same {
			return causes.With(remote.Errorf(remote.Conflict, "%s was changed by someone else since the last rollback; it is left as it is", now.Key),
				causes.ServedChangedOutside, map[string]any{"binding": now.Key, "bindingId": now.BindingID})
		}
	}
	return nil
}

func supersededError(id string) error {
	if id == store.DeviceReplaced {
		return errors.New("this delivery ended when its device was replaced")
	}
	return fmt.Errorf("this delivery was superseded by delivery %s", id)
}
