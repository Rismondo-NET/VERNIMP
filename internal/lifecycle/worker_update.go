package lifecycle

import (
	"context"
	"errors"

	"github.com/Rismondo-NET/VERNIMP/internal/agentrelease"
	"github.com/Rismondo-NET/VERNIMP/internal/approval"
	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/workerchan"
)

func (a Acting) WorkerAgentUpdates(ctx context.Context, id string) (workerchan.AgentUpdateStatus, error) {
	if err := a.allow(authz.Read); err != nil {
		return workerchan.AgentUpdateStatus{}, err
	}
	c := a.s.Workers
	if c == nil {
		c = &workerchan.Channel{DB: a.s.DB}
	}
	return c.AgentUpdateStatus(ctx, id)
}

func (a Acting) SetWorkerAgentUpdatePolicy(ctx context.Context, id, policy string) error {
	if err := a.allowWork(ctx, authz.Manage); err != nil {
		return err
	}
	c := a.s.Workers
	if c == nil {
		return workerchan.ErrUnavailable
	}
	if err := c.SetAgentUpdatePolicy(ctx, a.who.ID, id, policy); errors.Is(err, workerchan.ErrInvalid) {
		return invalid("production update policy must be inherit, automatic, manual or off. Lab and staging policy must be automatic, manual or off")
	} else {
		return err
	}
}

func (a Acting) SetAutomaticAgentUpdates(ctx context.Context, enabled bool) error {
	if err := a.allowWork(ctx, authz.Manage); err != nil {
		return err
	}
	if a.s.Workers == nil {
		return workerchan.ErrUnavailable
	}
	return a.s.Workers.SetAutomaticAgentUpdates(ctx, a.who.ID, enabled)
}

func (a Acting) QueueWorkerAgentUpdate(ctx context.Context, id string, target workerchan.AgentUpdateTarget) (workerchan.AgentUpdateView, error) {
	if err := a.allowWork(ctx, authz.Manage); err != nil {
		return workerchan.AgentUpdateView{}, err
	}
	if a.s.Workers == nil {
		return workerchan.AgentUpdateView{}, workerchan.ErrUnavailable
	}
	update, err := a.s.Workers.QueueAgentUpdate(ctx, a.who.ID, id, target)
	switch {
	case errors.Is(err, workerchan.ErrInvalid):
		return update, invalid("invalid agent version or SHA-256")
	case errors.Is(err, workerchan.ErrAgentUpdateReleaseChanged), errors.Is(err, workerchan.ErrAgentUpdatesOff):
		return update, conflictf("%s", err)
	case errors.Is(err, workerchan.ErrAgentUpdateReleaseHalted):
		return update, conflictf("%s", err)
	case errors.Is(err, workerchan.ErrConflict):
		return update, conflictf("the host or installed release is not ready for this update")
	default:
		return update, err
	}
}

func (s *Service) workerAgentUpdateApproval(ctx context.Context, q ApprovalQuestion) (approval.Scope, error) {
	h, err := workerchan.GetHost(ctx, s.DB.SQL(), q.WorkerHostID)
	if err != nil {
		return approval.Scope{}, err
	}
	if s.Workers == nil {
		return approval.Scope{}, conflictf("the worker channel is unavailable")
	}
	a, err := s.Workers.AgentReleases.LatestFor(h.AgentPlatform())
	if err != nil {
		return approval.Scope{}, conflictf("the server has no installed agent release to approve")
	}
	if (q.AgentVersion != "" && q.AgentVersion != a.Version) || (q.AgentSHA256 != "" && q.AgentSHA256 != a.SHA256) {
		return approval.Scope{}, conflictf("%s", workerchan.ErrAgentUpdateReleaseChanged)
	}
	return approval.Scope{Action: approval.ActionAgentUpdate, WorkerHost: h.ID,
		AgentRelease: approval.AgentRelease{Version: a.Version, SHA256: a.SHA256}}, nil
}

type WorkerAgentBinary struct {
	File   *agentrelease.File // closed by whoever sends it
	SHA256 string
	CutOff func(context.Context) error // for a file that was not sent whole
}
