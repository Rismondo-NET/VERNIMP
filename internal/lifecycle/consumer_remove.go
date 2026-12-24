package lifecycle

import (
	"context"
	"database/sql"
	"fmt"
	"strings"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// RemoveConsumer deletes a consumer that nothing uses, for example one created
// by mistake. Only a global administrator may: a team grant does not cover it.
//
// It writes nothing to the target and changes nothing but the consumer: its
// connection, worker host, certificates, approvals, audit log and the system
// it names stay as they are. Anything that still depends on the consumer is
// named in the refusal and has to be resolved first; nothing is removed along
// with it. Its open alerts are closed, since nothing can resolve them any more.
func (a Acting) RemoveConsumer(ctx context.Context, id string) error {
	if err := a.allowWork(ctx, authz.Manage); err != nil {
		return err
	}
	return a.s.doRemoveConsumer(ctx, a.who.ID, id, "")
}

// ArchiveConsumer removes an inactive target from inventory without deleting
// completed deliveries. The name binds the action to the consumer reviewed.
func (a Acting) ArchiveConsumer(ctx context.Context, id, name string) error {
	if err := a.allowWork(ctx, authz.Manage); err != nil {
		return err
	}
	if name == "" {
		return invalid("supply the current name of the consumer")
	}
	return a.s.doRemoveConsumer(ctx, a.who.ID, id, name)
}

// ConsumerRemoval says whether RemoveConsumer would remove the consumer now
// and, if not, what holds it, from exactly the check RemoveConsumer makes,
// preauthorized request rules of the server configuration included. It
// changes nothing. Only a global administrator may remove a consumer, so only
// one asks.
type ConsumerRemoval struct {
	Removable  bool
	Archivable bool
	// Managed: the console manages the consumer; it is never removed.
	Managed bool
	// RetireDeliveryID names a stopped attempt the administrator can retire.
	// Removing a consumer never cancels a job on the administrator's behalf.
	RetireDeliveryID string
	// Use is what still depends on the consumer in the database.
	Use store.ConsumerUse
	// HistoryClosed: every recorded delivery is settled, so the consumer can
	// leave the inventory and its history stays.
	HistoryClosed bool
	// Drafts are the claimed certificates whose draft plans a delivery here.
	Drafts []store.ConsumerDraft
	// RequestRules are the preauthorized request rules naming the consumer.
	RequestRules int
	// Reasons are the sentences the refusal of RemoveConsumer gives, each
	// with how to resolve it.
	Reasons []string
}

// ConsumerRemoval reads whether the consumer can be removed now.
func (a Acting) ConsumerRemoval(ctx context.Context, id string) (ConsumerRemoval, error) {
	if err := a.allow(authz.Manage); err != nil {
		return ConsumerRemoval{}, err
	}
	q := a.s.DB.SQL()
	c, err := store.GetConsumer(ctx, q, id)
	if err != nil {
		return ConsumerRemoval{}, err
	}
	return a.s.consumerRemoval(ctx, q, c)
}

func (s *Service) consumerRemoval(ctx context.Context, q store.Querier, c store.Consumer) (ConsumerRemoval, error) {
	adapter, err := s.Adapters.Get(c.Adapter)
	if err != nil {
		return ConsumerRemoval{}, err
	}
	if adapter.Manifest().Capabilities.InProcess {
		return ConsumerRemoval{Managed: true, Reasons: []string{"the console manages this consumer and it cannot be removed"}}, nil
	}
	r := ConsumerRemoval{RequestRules: s.requestGrantsFor(c.ID)}
	if r.Use, err = store.GetConsumerUse(ctx, q, c.ID, s.Clock.Now()); err != nil {
		return ConsumerRemoval{}, err
	}
	use := r.Use
	if use.DiscoveryDrafts > 0 {
		if r.Drafts, err = store.ConsumerDrafts(ctx, q, c.ID); err != nil {
			return ConsumerRemoval{}, err
		}
	}
	if use.Deliveries > 0 {
		if r.HistoryClosed, err = store.ClosedDeliveryHistory(ctx, q, c.ID, invalidatedPlanRead); err != nil {
			return ConsumerRemoval{}, err
		}
	}
	if use.Bindings == 0 && use.Deliveries > 0 {
		candidates, err := store.RetirableDeliveries(ctx, q, c.ID, "")
		if err != nil {
			return ConsumerRemoval{}, err
		}
		for _, d := range candidates {
			why, _, err := retireBlocker(ctx, q, d)
			if err != nil {
				return ConsumerRemoval{}, err
			}
			if why == "" {
				r.RetireDeliveryID = d.ID
				// Closing an attempt is useful even if other dependencies
				// remain. A pause would leave this attempt unresolved.
				r.Reasons = append(r.Reasons, "a delivery to it is recorded (retire the stopped delivery first, then check removal again)")
				use.Deliveries = 0
				break
			}
		}
	}
	r.Reasons = append(r.Reasons, consumerInUse(use, r.RequestRules, r.HistoryClosed, r.Drafts)...)
	r.Removable = len(r.Reasons) == 0
	r.Archivable = r.HistoryClosed && r.RequestRules == 0 && use == (store.ConsumerUse{Deliveries: use.Deliveries})
	if r.Reasons == nil {
		r.Reasons = []string{}
	}
	return r, nil
}

func (s *Service) doRemoveConsumer(ctx context.Context, actor, id, archiveName string) error {
	return s.DB.Tx(ctx, func(tx *sql.Tx) error {
		c, err := store.GetConsumer(ctx, tx, id)
		if err != nil {
			return err
		}
		check, err := s.consumerRemoval(ctx, tx, c)
		if err != nil {
			return err
		}
		if check.Managed {
			return conflictf("the console manages this consumer and it cannot be removed")
		}
		action := "consumer.deleted"
		remove := store.DeleteConsumer
		if archiveName != "" {
			if err := s.checkRestoreIn(ctx, tx); err != nil {
				return err
			}
			admin, err := store.GetUser(ctx, tx, actor)
			if err != nil {
				return err
			}
			if admin.Disabled || !authz.Allow(authz.Role(admin.Role), authz.Manage) {
				return authz.ErrRole
			}
			if archiveName != c.Name || !check.Archivable {
				return conflictf("the consumer changed or still has work to finish. Refresh the consumer to review it")
			}
			action = "consumer.archived"
			remove = func(ctx context.Context, q store.Querier, id string) error {
				return store.ArchiveConsumer(ctx, q, id, invalidatedPlanRead)
			}
		} else if !check.Removable {
			return conflictf("consumer %q is still in use and was not removed: %s", c.Name, strings.Join(check.Reasons, "; "))
		}
		conditions, err := s.Audit.CloseRemovedObject(ctx, tx, "consumer", c.ID, c.Name)
		if err != nil {
			return err
		}
		if err := remove(ctx, tx, c.ID); err != nil {
			return err
		}
		detail := map[string]any{"name": c.Name, "adapter": c.Adapter, "connection_profile": c.ConnectionProfileID,
			"environment": c.Environment, "paused": c.Paused, "closed_alerts": conditions}
		if c.OwnerTeamID != "" {
			detail["ownerTeamId"] = c.OwnerTeamID
		}
		return s.Audit.AppendTx(ctx, tx, audit.Event{Actor: actor, Action: action, ObjectType: "consumer", ObjectID: c.ID, Detail: detail})
	})
}

// requestGrantsFor counts the preauthorized request rules of the server
// configuration that name the consumer.
func (s *Service) requestGrantsFor(id string) int {
	n := 0
	for _, g := range s.RequestPolicy.Preauthorized {
		if g.ConsumerID == id {
			n++
		}
	}
	return n
}

// consumerInUse says, for each kind of dependency, what holds the consumer
// and, where the console offers a way, how to resolve it.
func consumerInUse(use store.ConsumerUse, grants int, historyClosed bool, drafts []store.ConsumerDraft) []string {
	var out []string
	add := func(n int, one, many string) {
		switch {
		case n == 1:
			out = append(out, one)
		case n > 1:
			out = append(out, fmt.Sprintf(many, n))
		}
	}
	add(use.Bindings, "it has a binding (remove it on the consumer first)",
		"it has %d bindings (remove them on the consumer first)")
	if historyClosed {
		add(use.Deliveries, "a delivery to it is recorded (choose Remove from inventory on the consumer, which keeps the history)",
			"%d deliveries to it are recorded (choose Remove from inventory on the consumer, which keeps the history)")
	} else {
		add(use.Deliveries, "a delivery to it is not settled (open it in Deliveries and finish it, roll it back or retire it)",
			"%d deliveries to it are recorded and not all of them are settled (open them in Deliveries and finish them, roll them back or retire them)")
	}
	add(use.OpenJobs, "a job for it is queued, running or waiting for attention (let it finish or resolve it in Jobs)",
		"%d jobs for it are queued, running or waiting for attention (let them finish or resolve them in Jobs)")
	add(use.OpenRequests, "an open certificate request asks for delivery to it (let it finish or reject it in Requests)",
		"%d open certificate requests ask for delivery to it (let them finish or reject them in Requests)")
	add(use.LiveApprovals-use.UnreadableApprovals, "an active approval names it or one of its bindings (revoke it in Approvals or let it expire)",
		"%d active approvals name it or its bindings (revoke them in Approvals or let them expire)")
	add(use.UnreadableApprovals, "an active approval is stored in a form this server cannot read, so it may name it (revoke it in Approvals or let it expire)",
		"%d active approvals are stored in a form this server cannot read, so they may name it (revoke them in Approvals or let them expire)")
	for _, d := range drafts {
		out = append(out, fmt.Sprintf("the draft for certificate %q plans a delivery to it (open the certificate in Discovery and choose Remove draft)", d.CertificateName))
	}
	add(grants, "a rule for automatic review names it (remove the rule under Settings > Server settings > Certificate requests first)",
		"%d rules for automatic review name it (remove the rules under Settings > Server settings > Certificate requests first)")
	return out
}
