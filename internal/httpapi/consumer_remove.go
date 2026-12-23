package httpapi

import (
	"errors"
	"fmt"
	"strings"

	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/backup"
	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/lifecycle"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// removeConsumer deletes a consumer that nothing uses. The service decides
// whether it may go: a refusal names what still depends on it.
func (s *Server) removeConsumer(c *call) (int, any, error) {
	if err := s.as(c).RemoveConsumer(c.r.Context(), c.id()); err != nil {
		return failed(err)
	}
	return nothing()
}

func (s *Server) archiveConsumer(c *call) (int, any, error) {
	var in struct {
		Name string `json:"name"`
	}
	if err := decode(c, &in); err != nil {
		return failed(err)
	}
	if err := s.as(c).ArchiveConsumer(c.r.Context(), c.id(), in.Name); err != nil {
		return failed(err)
	}
	return nothing()
}

// consumerRemoval says, on the detail of one consumer, whether removing it
// would be refused and what holds it. It reads the service's own check
// (lifecycle ConsumerRemoval), the one DELETE makes: preauthorized request
// rules of the server configuration, approvals in every stored form and the
// console's own consumer included, so the detail never offers a removal that
// DELETE refuses. It runs for one consumer only, never for each row of a list,
// and only for a global administrator: nobody else may remove a consumer, so
// nobody else is told what holds it. It shows counts and kinds; DELETE still
// decides, and its refusal names each dependency and how to resolve it.
func (s *Server) consumerRemoval(c *call, consumer store.Consumer, out *consumerDetail) (allowedView, string, error) {
	ctx := c.r.Context()
	const adminOnly = "Only an administrator can remove a consumer."
	// Removal takes a global administrator; a team grant does not cover it.
	if !authz.Allow(authz.Role(c.user.Role), authz.Manage) || !authz.VisibleOwner(ctx, "") {
		return allowed(false, adminOnly), "", nil
	}
	check, err := s.as(c).ConsumerRemoval(ctx, consumer.ID)
	switch {
	case errors.Is(err, authz.ErrRole):
		return allowed(false, adminOnly), "", nil
	case err != nil:
		if ctx.Err() != nil || errors.Is(err, store.ErrNotFound) {
			return allowedView{}, "", err
		}
		// The detail stays readable: this answer only advises, and DELETE
		// decides with the same check.
		s.Log.Warn("cannot check whether a consumer can be removed", "consumer", consumer.ID, "error", err.Error())
		return allowed(false, "Whether this consumer can be removed could not be checked. Removing it says what still holds it."), "", nil
	case check.Managed:
		return allowed(false, "The console manages this consumer and it cannot be removed."), "", nil
	case !check.Removable:
		out.DiscoveryDrafts = check.Drafts
		if check.Archivable {
			if held, err := s.workHeld(c, "Remove the consumer from inventory"); err != nil || held != "" {
				return allowed(false, held), "", err
			}
			out.Actions["archive"] = allowed(true, "")
		}
		if check.RetireDeliveryID != "" {
			if held, err := s.workHeld(c, "Retire the delivery"); err != nil || held != "" {
				return allowed(false, held), "", err
			}
			return allowed(false, "A stopped delivery has no destinations left. Retire it, then check removal again."), check.RetireDeliveryID, nil
		}
		return allowed(false, removalHeldBy(check)), "", nil
	}
	// Nothing holds it, but DELETE also waits while outbound work is held.
	if reason, err := s.workHeld(c, "Remove the consumer"); err != nil || reason != "" {
		return allowed(false, reason), "", err
	}
	return allowed(true, ""), "", nil
}

// workHeld says why an action that waits for held outbound work would be
// refused now, as the service's own check does (update hold, then restore
// quarantine), or "" when nothing holds it. what names the action for the
// sentence. A check that cannot be read is said as such.
func (s *Server) workHeld(c *call, what string) (string, error) {
	ctx := c.r.Context()
	if held, err := s.Service.UpdatePending(); err != nil {
		s.Log.Warn("cannot check the update hold", "error", err.Error())
		return "Whether a platform update holds changes could not be checked. Trying it says whether it can go ahead.", nil
	} else if held {
		return "A platform update holds changes for now. " + what + " once the update has finished.", nil
	}
	paused, err := backup.Quarantined(ctx, s.db())
	switch {
	case err != nil && ctx.Err() != nil:
		return "", err
	case err != nil:
		s.Log.Warn("cannot check the restore quarantine", "error", err.Error())
		return "Whether a restore holds changes could not be checked. Trying it says whether it can go ahead.", nil
	case paused:
		return cause.Sentence(cause.Cause{Code: cause.Restored}, false) + " " + what + " after that.", nil
	}
	return "", nil
}

// removalHeldBy is the short reason of the detail: what holds the consumer,
// counted, and where history decides, what to do instead.
func removalHeldBy(check lifecycle.ConsumerRemoval) string {
	use, requestRules := check.Use, check.RequestRules
	history := ""
	if check.HistoryClosed {
		history = " Its delivery history is kept."
	}
	if use == (store.ConsumerUse{Bindings: use.Bindings, Deliveries: use.Deliveries}) && use.Bindings > 0 && requestRules == 0 && (check.HistoryClosed || use.Deliveries == 0) {
		if use.Bindings == 1 {
			return "Remove its binding first." + history
		}
		return fmt.Sprintf("Remove its %d bindings first.", use.Bindings) + history
	}
	var held []string
	count := func(n int, one, many string) {
		switch {
		case n == 1:
			held = append(held, one)
		case n > 1:
			held = append(held, fmt.Sprintf(many, n))
		}
	}
	count(use.Bindings, "1 binding", "%d bindings")
	if !check.HistoryClosed {
		count(use.Deliveries, "1 delivery that is not settled", "%d deliveries, not all of them settled")
	}
	count(use.OpenJobs, "1 open job", "%d open jobs")
	count(use.OpenRequests, "1 open certificate request", "%d open certificate requests")
	count(use.LiveApprovals-use.UnreadableApprovals, "1 active approval", "%d active approvals")
	count(use.UnreadableApprovals, "1 active approval in a form this server cannot read", "%d active approvals in a form this server cannot read")
	count(use.DiscoveryDrafts, "1 discovery draft", "%d discovery drafts")
	count(requestRules, "1 rule for automatic review", "%d rules for automatic review")
	if len(held) == 0 && check.HistoryClosed {
		return "All deliveries are closed. Remove it from inventory; its delivery history is kept."
	}
	if len(held) == 0 {
		// Removable is false but nothing was counted: say so rather than
		// claim an empty list.
		return "Still in use. Removing it says what holds it."
	}
	reason := "Still in use: " + strings.Join(held, ", ") + "." + history
	if requestRules > 0 {
		reason += " A server administrator removes the rule under Settings > Server settings > Certificate requests."
	}
	return reason
}
