package lifecycle

import (
	"context"
	"errors"
	"fmt"

	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/engine"
	"github.com/Rismondo-NET/VERNIMP/internal/monitor"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

func monitorError(err error) error {
	if errors.Is(err, monitor.ErrArchived) || errors.Is(err, monitor.ErrProbing) {
		return conflictf("%s", err)
	}
	if errors.Is(err, monitor.ErrInvalid) {
		return fmt.Errorf("%w: %w", ErrInvalid, err)
	}
	return err
}

func (a Acting) SaveMonitorEndpoint(ctx context.Context, id string, in monitor.EndpointInput, sightingID string) (monitor.Endpoint, error) {
	if err := a.allow(authz.Manage); err != nil {
		return monitor.Endpoint{}, err
	}
	out, err := a.s.Monitor.Save(ctx, a.who.ID, id, in, sightingID)
	return out, monitorError(err)
}

func (a Acting) RemoveMonitorEndpoint(ctx context.Context, id string) error {
	if err := a.allow(authz.Manage); err != nil {
		return err
	}
	return monitorError(a.s.Monitor.Remove(ctx, a.who.ID, id))
}

func (a Acting) MonitorEndpoints(ctx context.Context) ([]monitor.Endpoint, error) {
	if err := a.allow(authz.Read); err != nil {
		return nil, err
	}
	return a.s.Monitor.List(ctx)
}

func (a Acting) MonitorEndpoint(ctx context.Context, id string, before int64) (monitor.Endpoint, []monitor.Observation, []monitor.Finding, error) {
	if err := a.allow(authz.Read); err != nil {
		return monitor.Endpoint{}, nil, nil, err
	}
	e, err := a.s.Monitor.Detail(ctx, id)
	if err != nil {
		return e, nil, nil, err
	}
	history, err := a.s.Monitor.History(ctx, id, before)
	if err != nil {
		return e, nil, nil, err
	}
	findings, err := a.s.Monitor.Findings(ctx, id)
	return e, history, findings, err
}

func (a Acting) MonitorPolicy(ctx context.Context) ([]int, error) {
	if err := a.allow(authz.Read); err != nil {
		return nil, err
	}
	return a.s.Monitor.Policy(ctx, a.s.DB.SQL())
}

func (a Acting) ProbeMonitorEndpoint(ctx context.Context, id string) (engine.Job, error) {
	if err := a.allowWork(ctx, authz.Deploy); err != nil {
		return engine.Job{}, err
	}
	job, err := a.s.Monitor.Queue(ctx, a.who.ID, id)
	return job, monitorError(err)
}

func (a Acting) SetMonitorPolicy(ctx context.Context, days []int) error {
	if err := a.allow(authz.Manage); err != nil {
		return err
	}
	return monitorError(a.s.Monitor.SetPolicy(ctx, a.who.ID, days))
}

func (a Acting) CreateManualCertificate(ctx context.Context, in monitor.ManualInput) (monitor.ManualCertificate, error) {
	if err := a.allowWork(ctx, authz.Manage); err != nil {
		return monitor.ManualCertificate{}, err
	}
	out, err := a.s.Monitor.CreateManual(ctx, a.who.ID, in)
	return out, monitorError(err)
}

func (a Acting) ManualCertificate(ctx context.Context, id string) (monitor.ManualCertificate, error) {
	if err := a.allow(authz.Read); err != nil {
		return monitor.ManualCertificate{}, err
	}
	return a.s.Monitor.Manual(ctx, id)
}

func (a Acting) DownloadManualCSR(ctx context.Context, certificate, request string) ([]byte, error) {
	if err := a.allow(authz.Manage); err != nil {
		return nil, err
	}
	return a.s.Monitor.DownloadCSR(ctx, a.who.ID, certificate, request)
}

func (a Acting) GenerateManualCSR(ctx context.Context, certificate string) (monitor.Request, error) {
	if err := a.allowWork(ctx, authz.Manage); err != nil {
		return monitor.Request{}, err
	}
	out, err := a.s.Monitor.GenerateCSR(ctx, a.who.ID, certificate)
	return out, monitorError(err)
}

func (a Acting) CancelManualCSR(ctx context.Context, certificate, request string) error {
	if err := a.allowWork(ctx, authz.Manage); err != nil {
		return err
	}
	return monitorError(a.s.Monitor.CancelCSR(ctx, a.who.ID, certificate, request))
}

func (a Acting) UploadManualCertificate(ctx context.Context, certificate, request, pem string, acknowledged bool) (monitor.Version, error) {
	if err := a.allowWork(ctx, authz.Manage); err != nil {
		return monitor.Version{}, err
	}
	out, err := a.s.Monitor.Upload(ctx, a.who.ID, certificate, request, pem, acknowledged)
	return out, monitorError(err)
}

func (a Acting) DownloadCertificateBundle(ctx context.Context, certificate, version string, options monitor.ExportOptions, pfxPassword vault.Secret, confirm func(context.Context) (context.Context, error)) (monitor.Artifact, error) {
	if err := a.allow(authz.Manage); err != nil {
		return monitor.Artifact{}, err
	}
	out, err := a.s.Monitor.Export(ctx, a.who.ID, certificate, version, options, pfxPassword, confirm)
	return out, monitorError(err)
}
