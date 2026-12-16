package lifecycle

import (
	"context"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// Each certificate is visited once per serialized schedule. Use durable open
// rows, including on the first pass after restart. A failed read falls back
// to normal audited writes and is reported as a failed pass.
type scheduledAlert struct{ certificate, condition string }
type scheduledAlerts map[scheduledAlert]string

func (s *Service) openScheduledAlerts(ctx context.Context) (scheduledAlerts, error) {
	rows, err := s.DB.SQL().QueryContext(ctx, `SELECT object_id,condition,message FROM alerts
		WHERE object_type='certificate' AND state='open' AND condition IN (?,?,?,?)`,
		ConditionExpiring, conditionRenewalTooSoon, conditionClockSkew, conditionRenewalNotExtended)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	open := scheduledAlerts{}
	for rows.Next() {
		var key scheduledAlert
		var message string
		if err := rows.Scan(&key.certificate, &key.condition, &message); err != nil {
			return nil, err
		}
		open[key] = message
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return open, nil
}

func (s *Service) closeScheduledAlert(ctx context.Context, open scheduledAlerts, id, condition string) error {
	if _, ok := open[scheduledAlert{id, condition}]; open != nil && !ok {
		return nil
	}
	return s.Audit.CloseAlert(ctx, s.DB.SQL(), "certificate", id, condition)
}

func (s *Service) checkExpiry(ctx context.Context, open scheduledAlerts, v store.Version, left time.Duration, manual bool) error {
	if left >= expiringWithin {
		return s.closeScheduledAlert(ctx, open, v.CertificateID, ConditionExpiring)
	}
	message := "the newest version expires " + v.NotAfter.UTC().Format(time.RFC3339)
	if manual {
		message = "The newest manual certificate version is due to expire or has expired."
	}
	if open[scheduledAlert{v.CertificateID, ConditionExpiring}] == message {
		return nil
	}
	return s.Audit.RaiseAlert(ctx, s.DB.SQL(), "certificate", v.CertificateID, ConditionExpiring, message)
}
