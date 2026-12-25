package lifecycle

import (
	"context"
	"database/sql"
	"errors"

	"github.com/Rismondo-NET/VERNIMP/internal/approval"
	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/engine"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/workerchan"
)

func (a Acting) GetWorkerHost(ctx context.Context, id string) (workerchan.Host, error) {
	if err := a.allow(authz.Read); err != nil {
		return workerchan.Host{}, err
	}
	h, err := workerchan.GetHost(ctx, a.s.DB.SQL(), id)
	return a.s.Workers.Placed(h), err
}

func (a Acting) WorkerInventory(ctx context.Context, id string) (workerchan.InspectionView, error) {
	if err := a.allow(authz.Read); err != nil {
		return workerchan.InspectionView{}, err
	}
	// Observation reads do not require the worker listener to be enabled.
	c := workerchan.Channel{DB: a.s.DB}
	return c.Observations(ctx, id)
}

func (a Acting) InspectWorkerHost(ctx context.Context, id, requestKey string) (engine.Job, bool, error) {
	if err := a.allowWork(ctx, authz.Deploy); err != nil {
		return engine.Job{}, false, err
	}
	if a.s.Workers == nil {
		return engine.Job{}, false, workerchan.ErrUnavailable
	}
	j, created, err := a.s.Workers.SubmitInspection(ctx, a.s.Engine, id, a.who.ID, requestKey)
	if errors.Is(err, workerchan.ErrConflict) {
		err = conflictf("inspection requires an active host with a valid identity and an acknowledged restore")
	}
	return j, created, err
}

func (a Acting) SetWorkerHostMode(ctx context.Context, id, mode string) (workerchan.Host, error) {
	if err := a.allow(authz.Deploy); err != nil {
		return workerchan.Host{}, err
	}
	switch mode {
	case workerchan.ModeDeliver:
		if err := a.allowWork(ctx, authz.Manage); err != nil {
			return workerchan.Host{}, err
		}
	case workerchan.ModeInspect:
	default:
		return workerchan.Host{}, invalid("mode must be inspect or deliver")
	}
	channel := a.s.Workers
	if channel == nil {
		if mode == workerchan.ModeDeliver {
			return workerchan.Host{}, workerchan.ErrUnavailable
		}
		channel = &workerchan.Channel{DB: a.s.DB, Audit: a.s.Audit, Clock: a.s.Clock}
	}
	h, err := channel.SetMode(ctx, a.who.ID, id, mode, func(tx *sql.Tx, h workerchan.Host) error {
		if err := a.s.workerAddressAllowed(h); err != nil {
			return err
		}
		sc, err := enableWorkerScope(ctx, tx, h, "")
		if err != nil {
			return err
		}
		_, err = a.s.Approvals.Admit(ctx, tx, sc, a.who.ID, "worker_host:"+h.ID)
		return err
	})
	if errors.Is(err, workerchan.ErrSuspended) {
		err = conflictf("this computer is paused after a restore; compare its key and resume it before enabling delivery")
	}
	if errors.Is(err, workerchan.ErrConflict) {
		err = conflictf("delivery requires an active host with a valid identity and an acknowledged restore")
	}
	return h, err
}

func (a Acting) SetWorkerHostRoles(ctx context.Context, id, roles, previous, report string) (workerchan.Host, error) {
	if err := a.allowWork(ctx, authz.Manage); err != nil {
		return workerchan.Host{}, err
	}
	if a.s.Workers == nil {
		return workerchan.Host{}, workerchan.ErrUnavailable
	}
	h, err := a.s.Workers.SetWindowsRoles(ctx, a.who.ID, id, roles, previous, report, func(tx *sql.Tx, h workerchan.Host) error {
		if err := a.s.workerAddressAllowed(h); err != nil {
			return err
		}
		sc, err := enableWorkerScope(ctx, tx, h, roles)
		if err != nil {
			return err
		}
		_, err = a.s.Approvals.Admit(ctx, tx, sc, a.who.ID, "worker_host:"+h.ID)
		return err
	})
	if errors.Is(err, workerchan.ErrInvalid) {
		return h, invalid("choose the Windows service roles from the list of the host")
	}
	if errors.Is(err, workerchan.ErrConflict) {
		return h, conflictf("Refresh the host and check its roles. The Windows agent must support role changes, delivery must be enabled and pending writes must finish first.")
	}
	return h, err
}

// enableWorkerScope is the scope of allowing delivery to the host, or with roles
// of replacing its Windows service roles by them. That names the roles it gains.
func enableWorkerScope(ctx context.Context, q store.Querier, h workerchan.Host, roles string) (approval.Scope, error) {
	sc := approval.Scope{Action: approval.ActionEnableWorkerDelivery, WorkerHost: h.ID}
	if roles != "" {
		added, err := h.AddedWindowsRoles(roles)
		if err != nil {
			return sc, invalid("choose the Windows service roles from the list of the host")
		}
		sc.WindowsRoles = added
	}
	if h.ConnectionID == "" {
		return sc, nil
	}
	rows, err := q.QueryContext(ctx, `SELECT id FROM active_consumers WHERE connection_profile_id=? AND environment='production' ORDER BY id`, h.ConnectionID)
	if err != nil {
		return sc, err
	}
	defer rows.Close()
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return sc, err
		}
		sc.Consumers = append(sc.Consumers, id)
	}
	return sc, rows.Err()
}

// RenameWorkerHost changes only the label. An empty display name restores the reported hostname.
func (a Acting) RenameWorkerHost(ctx context.Context, id, previous, name string) error {
	if err := a.allowWork(ctx, authz.Manage); err != nil {
		return err
	}
	if name != "" {
		if err := checkName(name); err != nil {
			return err
		}
	}
	return a.s.DB.Tx(ctx, func(tx *sql.Tx) error {
		h, err := workerchan.GetHost(ctx, tx, id)
		if err != nil {
			return err
		}
		if h.State != "active" && h.State != "suspended" {
			return conflictf("Only enrolled hosts can be renamed.")
		}
		if h.DisplayName != previous {
			return conflictf("The display name changed. Refresh the host and try again.")
		}
		if name == previous {
			return nil
		}
		if _, err := tx.ExecContext(ctx, "UPDATE worker_hosts SET display_name=? WHERE id=?", name, id); err != nil {
			return err
		}
		return a.s.Audit.AppendTx(ctx, tx, audit.Event{Actor: a.who.ID, Action: "worker.renamed", ObjectType: "worker_host", ObjectID: id, Detail: map[string]any{"previous_name": previous, "name": name}})
	})
}
