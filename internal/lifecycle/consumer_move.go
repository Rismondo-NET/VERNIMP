package lifecycle

import (
	"context"
	"database/sql"
	"errors"
	"slices"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/backup"
	"github.com/Rismondo-NET/VERNIMP/internal/netguard"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/workerchan"
)

// ConsumerMove uses the scope the administrator saw. A replacement has a
// distinct name and ID. Never silently turn a move into a second consumer.
type ConsumerMove struct {
	CurrentConnectionProfileID, ConnectionProfileID string
	Environment, OwnerTeamID, ReplacementName       string
}

func (a Acting) MoveConsumer(ctx context.Context, id string, in ConsumerMove) (store.Consumer, error) {
	var out store.Consumer
	if err := a.allowWork(ctx, authz.Manage); err != nil {
		return out, err
	}
	if in.ConnectionProfileID == "" || in.CurrentConnectionProfileID == "" || in.Environment == "" {
		return out, invalid("choose a connection and include the current connection and environment")
	}
	if in.ReplacementName != "" {
		if err := checkName(in.ReplacementName); err != nil {
			return out, err
		}
	}
	s := a.s
	// Resolve outside the write transaction, then recheck the same answers
	// against the live environment after acquiring the write lock.
	target, err := store.GetConnectionProfile(ctx, s.DB.SQL(), in.ConnectionProfileID)
	if err != nil {
		return out, err
	}
	adapter, err := s.Adapters.Get(target.Adapter)
	if err != nil {
		return out, err
	}
	m := adapter.Manifest()
	var answers checkedAnswer
	if m.Connection == nil && !m.Capabilities.AsyncExternalActor && !m.Capabilities.InProcess {
		if target.Environment != in.Environment || target.Status != store.StatusOK || target.ID == in.CurrentConnectionProfileID {
			return out, conflictf("choose another available connection in the same environment")
		}
		answers, err = s.Environments.ResolveDevice(ctx, s.Guard, target.Environment, target.Host, target.AllowLoopback)
		if err != nil {
			return out, err
		}
	}
	err = s.DB.Tx(ctx, func(tx *sql.Tx) error {
		if err := requireGlobalAdministrator(ctx, tx, a.who.ID); err != nil {
			return err
		}
		c, err := store.GetConsumer(ctx, tx, id)
		if err != nil {
			return err
		}
		if c.ConnectionProfileID != in.CurrentConnectionProfileID || c.OwnerTeamID != in.OwnerTeamID || c.Environment != in.Environment {
			return conflictf("the consumer changed. Reload it and review the connection, team and environment")
		}
		if err := s.checkMoveTarget(ctx, tx, c, target, answers); err != nil {
			return err
		}
		detail := map[string]any{"previous_connection": c.ConnectionProfileID, "connection": in.ConnectionProfileID, "environment": c.Environment, "ownerTeamId": c.OwnerTeamID}
		action := "consumer.moved"
		if in.ReplacementName != "" {
			// A new place needs its own pairing and approvals. Do not copy
			// adapter configuration, jobs, schedules or delivery state.
			out = store.Consumer{ID: store.NewID("cns"), Name: in.ReplacementName, Adapter: c.Adapter,
				ConnectionProfileID: in.ConnectionProfileID, Environment: c.Environment,
				OwnerTeamID: c.OwnerTeamID, Created: s.Clock.Now(), Paused: true}
			if err := store.CreateConsumer(ctx, tx, out); err != nil {
				if errors.Is(err, store.ErrConflict) {
					return conflictf("that consumer name is already in use. Choose another name for the replacement")
				}
				return err
			}
			action = "consumer.created"
			detail["replaces"], detail["name"], detail["paused"] = id, out.Name, true
		} else {
			use, err := store.GetConsumerUse(ctx, tx, id, s.Clock.Now())
			if err != nil {
				return err
			}
			history, err := store.ConsumerHasDeliveryHistory(ctx, tx, id)
			if err != nil {
				return err
			}
			if history || use.InUse() || s.requestGrantsFor(id) != 0 {
				return conflictf("the consumer has links, delivery history or an authorization. Create a replacement to keep them on the original connection")
			}
			if _, err := tx.ExecContext(ctx, `UPDATE consumers SET connection_profile_id=? WHERE id=?`, in.ConnectionProfileID, id); err != nil {
				return err
			}
			out = c
			out.ConnectionProfileID = in.ConnectionProfileID
		}
		return s.Audit.AppendTx(ctx, tx, audit.Event{Actor: a.who.ID, Action: action, ObjectType: "consumer", ObjectID: out.ID, Detail: detail})
	})
	return out, err
}

func (s *Service) checkMoveTarget(ctx context.Context, q store.Querier, c store.Consumer, target store.ConnectionProfile, answers checkedAnswer) error {
	id := target.ID
	adapter, err := s.Adapters.Get(c.Adapter)
	if err != nil {
		return err
	}
	capabilities := adapter.Manifest().Capabilities
	if capabilities.InProcess {
		return conflictf("manage this server's certificate under Console address")
	}
	p, err := store.GetConnectionProfile(ctx, q, id)
	if err != nil {
		return err
	}
	if p.ID == c.ConnectionProfileID || p.Adapter != c.Adapter || p.Environment != c.Environment {
		return invalid("choose another connection for the same system type and environment")
	}
	if p.Host != target.Host || p.Port != target.Port || p.AllowLoopback != target.AllowLoopback || p.Adapter != target.Adapter || p.Environment != target.Environment {
		return conflictf("the target changed. Review the connection again")
	}
	if adapter.Manifest().Connection == nil && !capabilities.AsyncExternalActor {
		if err := s.Environments.CheckDevice(ctx, &netguard.Guard{Resolver: answers}, p.Environment, p.Host, p.AllowLoopback); err != nil {
			return err
		}
	}
	teams, err := store.ConnectionTeamIDs(ctx, q, id)
	if err != nil {
		return err
	}
	if (c.OwnerTeamID != "" && !slices.Contains(teams, c.OwnerTeamID)) || (c.OwnerTeamID == "" && len(teams) != 0) {
		return conflictf("choose a connection available to the same owner team. Review target connection access in Settings → Teams")
	}
	uncontacted, err := backup.NotContactedProfiles(ctx, q)
	if err != nil {
		return err
	}
	if p.Status != store.StatusOK || uncontacted[id] {
		return conflictf("check the destination in Connections and resolve its status before moving this consumer")
	}
	if capabilities.AsyncExternalActor {
		from, err := workerchan.ConnectionPlatform(ctx, q, c.ConnectionProfileID)
		if err != nil {
			return err
		}
		to, err := workerchan.ConnectionPlatform(ctx, q, id)
		if err != nil {
			return err
		}
		var active bool
		if err := q.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM worker_hosts WHERE connection_id=? AND state='active' AND expires_ms>?)`, id, store.Ms(s.Clock.Now())).Scan(&active); err != nil {
			return err
		}
		if !active || to == "" || from != to {
			return conflictf("choose an active host on the same platform. Check enrollment and inventory under Agents")
		}
	}
	return nil
}
