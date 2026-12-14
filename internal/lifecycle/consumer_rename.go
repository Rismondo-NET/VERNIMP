package lifecycle

import (
	"context"
	"database/sql"
	"errors"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// RenameConsumer changes the name a consumer is shown under. Only a global
// administrator may: a team grant does not cover it.
//
// The name is a label. The consumer keeps its id, so its bindings, renewal
// schedule, deliveries, jobs, approvals, alerts, owning team and audit
// history stay attached to it, and nothing is written to the target. current
// is the name the administrator saw: when another administrator renamed the
// consumer since, nothing changes and the refusal names the name it has now.
func (a Acting) RenameConsumer(ctx context.Context, id, current, name string) error {
	if err := a.allowWork(ctx, authz.Manage); err != nil {
		return err
	}
	return a.s.doRenameConsumer(ctx, a.who.ID, id, current, name)
}

func (s *Service) doRenameConsumer(ctx context.Context, actor, id, current, name string) error {
	if err := checkName(name); err != nil {
		return err
	}
	return s.DB.Tx(ctx, func(tx *sql.Tx) error {
		c, err := store.GetConsumer(ctx, tx, id)
		if err != nil {
			return err
		}
		adapter, err := s.Adapters.Get(c.Adapter)
		if err != nil {
			return err
		}
		if adapter.Manifest().Capabilities.InProcess {
			return conflictf("the console manages this consumer and its name cannot be changed")
		}
		if c.Name != current {
			return conflictf("another administrator renamed this consumer to %q. Review the new name and try again", c.Name)
		}
		if name == c.Name {
			return nil
		}
		err = store.RenameConsumer(ctx, tx, c.ID, current, name)
		if errors.Is(err, store.ErrConflict) {
			return conflictf("another consumer is already named %q. Choose a different name", name)
		}
		if err != nil {
			return err
		}
		detail := map[string]any{"name": name, "previous_name": c.Name}
		if c.OwnerTeamID != "" {
			detail["ownerTeamId"] = c.OwnerTeamID
		}
		return s.Audit.AppendTx(ctx, tx, audit.Event{Actor: actor, Action: "consumer.renamed", ObjectType: "consumer", ObjectID: c.ID, Detail: detail})
	})
}
