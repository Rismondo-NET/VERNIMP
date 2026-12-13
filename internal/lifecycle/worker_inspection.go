package lifecycle

import (
	"context"
	"database/sql"
	"errors"

	"github.com/Rismondo-NET/VERNIMP/internal/approval"
	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/engine"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/workerchan"
)

func (a Acting) GetWorkerHost(ctx context.Context, id string) (workerchan.Host, error) {
	if err := a.allow(authz.Read); err != nil {
		return workerchan.Host{}, err
	}
	return workerchan.GetHost(ctx, a.s.DB.SQL(), id)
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
		if _, err := a.s.workerAddress(h.Environment, h.Address); err != nil {
			return err
		}
		sc, err := enableWorkerScope(ctx, tx, h)
		if err != nil {
			return err
		}
		_, err = a.s.Approvals.Admit(ctx, tx, sc, a.who.ID, "worker_host:"+h.ID)
		return err
	})
	if errors.Is(err, workerchan.ErrSuspended) {
		err = conflictf("this host is suspended after a restore; confirm its key and reinstate it before enabling delivery")
	}
	if errors.Is(err, workerchan.ErrConflict) {
		err = conflictf("delivery requires an active host with a valid identity and an acknowledged restore")
	}
	return h, err
}

func enableWorkerScope(ctx context.Context, q store.Querier, h workerchan.Host) (approval.Scope, error) {
	sc := approval.Scope{Action: approval.ActionEnableWorkerDelivery, WorkerHost: h.ID}
	if h.ConnectionID == "" {
		return sc, nil
	}
	rows, err := q.QueryContext(ctx, `SELECT id FROM consumers WHERE connection_profile_id=? AND environment='production' ORDER BY id`, h.ConnectionID)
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
