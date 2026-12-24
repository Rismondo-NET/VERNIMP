package lifecycle

import (
	"context"
	"database/sql"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/deploy"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/workerchan"
)

// doRemoveBinding ends a pairing. It writes nothing to the target: whatever the
// place selects there stays selected, and VERNIMP stops delivering to it and
// verifying it. A delivery that still holds the place and is not finished would
// write it again on a retry, so it has to be finished or cancelled first. A
// stopped delivery that planned only places removed by now, and never started
// to change the target, is retired with it: nothing could resolve it any more.
func (s *Service) doRemoveBinding(ctx context.Context, actor, consumerID, bindingID string) error {
	consumer, err := store.GetConsumer(ctx, s.DB.SQL(), consumerID)
	if err != nil {
		return err
	}
	return s.DB.Tx(ctx, func(tx *sql.Tx) error {
		if err := recheckTeamAuthorization(ctx, tx); err != nil {
			return err
		}
		b, err := consumerBinding(ctx, tx, consumer.ID, bindingID)
		if err != nil {
			return err
		}
		if err := deploy.CheckServiceApply(ctx, tx, b.ConnectionProfileID, []string{b.ID}, ""); err != nil {
			return serviceApplyConflict(err)
		}
		// A preparation has no delivery row. Keep its approved binding
		// while it can be leased or is waiting for its read-back.
		pin, safe, err := workerchan.BindingPreparation(ctx, tx, b.ID)
		if err != nil {
			return err
		}
		if pin != "" && !safe {
			return conflictf("finish setup job %s before removing this binding", pin)
		}
		if pin != "" {
			if err := s.Engine.CancelIn(ctx, tx, pin, actor, "binding removed after the preparation stopped"); err != nil {
				return err
			}
		}
		working, err := store.DeliveryAtWork(ctx, tx, consumer.ID, b.CertificateID)
		if err != nil {
			return err
		}
		if working {
			return conflictf("a delivery to this binding is being worked on right now; try again when it has finished")
		}
		// A place an unfinished delivery only planned is dropped from it, so a
		// retry does not write it. One it started to write, or wrote, is that
		// delivery's to resolve.
		held, err := store.UnfinishedPlaces(ctx, tx, consumer.ID, b.ID)
		if err != nil {
			return err
		}
		for _, h := range held {
			if h.State != store.BindPlanned {
				return conflictf("delivery %s changed this binding (state %s) and still holds it; open that delivery in Deliveries for available actions", h.DeploymentID, h.State)
			}
		}
		// The stopped deliveries that planned this place, before it is dropped
		// from them: once nothing of theirs is paired they are retired.
		planned, err := store.DeliveriesPlanning(ctx, tx, b.ID)
		if err != nil {
			return err
		}
		for _, h := range held {
			if err := store.DropPlannedPlace(ctx, tx, h.DeploymentID, b.ID); err != nil {
				return err
			}
		}
		if err := store.DeleteBinding(ctx, tx, b.ID); err != nil {
			return err
		}
		if err := s.Approvals.EndFirstDelivery(ctx, tx, actor, b.ID, ""); err != nil {
			return err
		}
		if err := s.Deployer.BindingRemoved(ctx, tx, consumer.ID, b.CertificateID); err != nil {
			return err
		}
		retired, err := s.retireAfterRemoval(ctx, tx, actor, consumer.ID, b.CertificateID, planned)
		if err != nil {
			return err
		}
		if err := s.Audit.CloseAlert(ctx, tx, "consumer", consumer.ID, liveExpiring+b.ID); err != nil {
			return err
		}
		detail := map[string]any{"consumer": consumer.ID, "certificate": b.CertificateID, "kind": b.Kind, "params": b.Params,
			"endpoints": append([]store.Endpoint{}, b.Endpoints...)}
		if len(retired) > 0 {
			detail["retiredDeliveries"] = retired
		}
		return s.Audit.AppendTx(ctx, tx, audit.Event{Actor: actor, Action: "binding.removed", ObjectType: "binding", ObjectID: b.ID, Detail: detail})
	})
}
