package lifecycle

import (
	"context"
	"errors"

	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/heartbeat"
	"github.com/Rismondo-NET/VERNIMP/internal/metrics"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

type MonitoringStatus struct {
	Heartbeat heartbeat.Status `json:"heartbeat"`
	Metrics   metrics.Status   `json:"metrics"`
}

func (a Acting) MonitoringStatus(ctx context.Context) (MonitoringStatus, error) {
	var status MonitoringStatus
	if err := a.allow(authz.Read); err != nil {
		return status, err
	}
	hb, err := a.s.Heartbeat.Status(ctx)
	if err != nil {
		return status, err
	}
	if !authz.Allow(a.who.Role, authz.Manage) {
		hb.HTTPStatus = 0
	}
	scrape, err := a.s.Metrics.Status(ctx)
	return MonitoringStatus{Heartbeat: hb, Metrics: scrape}, err
}

func (a Acting) SetMetricsCertificateNames(ctx context.Context, include bool) error {
	if err := a.allow(authz.Manage); err != nil {
		return err
	}
	return a.s.Metrics.SetCertificateNames(ctx, a.who.ID, include)
}

func (a Acting) SetHeartbeat(ctx context.Context, cfg heartbeat.Settings, url vault.Secret) error {
	if err := a.allow(authz.Manage); err != nil {
		return err
	}
	// Disabling remains available in restore quarantine.
	if cfg.Enabled {
		if err := a.s.checkRestore(ctx); err != nil {
			return err
		}
	}
	err := a.s.Heartbeat.Configure(ctx, a.who.ID, cfg, url)
	if errors.Is(err, heartbeat.ErrPrivateAddresses) {
		return invalid("%s", err)
	}
	if errors.Is(err, heartbeat.ErrInvalid) {
		return invalid("provide an HTTPS URL without user information or a fragment, a 1 to 1440 minute interval, and an optional failure suffix such as /fail")
	}
	return err
}

func (a Acting) RotateMetricsToken(ctx context.Context) (vault.Secret, error) {
	if err := a.allow(authz.Manage); err != nil {
		return vault.Secret{}, err
	}
	return a.s.Metrics.Rotate(ctx, a.who.ID)
}

func (a Acting) RevokeMetricsToken(ctx context.Context) error {
	if err := a.allow(authz.Manage); err != nil {
		return err
	}
	return a.s.Metrics.Revoke(ctx, a.who.ID)
}
