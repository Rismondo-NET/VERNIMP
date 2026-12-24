package lifecycle

import (
	"context"
	"database/sql"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/acmeserver"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// Each certificate is visited once per serialized schedule. Use durable open
// rows, including on the first pass after restart. A failed read falls back
// to normal audited writes and is reported as a failed pass.
type scheduledAlert struct{ certificate, condition string }
type scheduledAlerts map[scheduledAlert]string

func (s *Service) openScheduledAlerts(ctx context.Context) (scheduledAlerts, error) {
	rows, err := s.DB.SQL().QueryContext(ctx, `SELECT object_id,condition,message FROM alerts
		WHERE object_type='certificate' AND state='open' AND condition IN (?,?,?,?,?,?)`,
		ConditionExpiring, conditionRenewalTooSoon, conditionClockSkew, conditionRenewalNotExtended, ConditionApprovalDue, ConditionApproval)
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

// nearExpiry reports whether a certificate with this much time left is due for
// the warning. Clients renew what was enrolled over ACME or by request.
func nearExpiry(ctx context.Context, q store.Querier, policy store.Policy, id string, manual bool, left, life time.Duration) (bool, error) {
	if left >= policy.ExpiryNotice(life, false) {
		return false, nil
	}
	if manual || left < policy.ExpiryNotice(life, true) {
		return true, nil
	}
	source, err := acmeserver.CertificateSource(ctx, q, id)
	return source.Source != "", err
}

func (s *Service) checkExpiry(ctx context.Context, open scheduledAlerts, policy store.Policy, v store.Version, left time.Duration, manual bool) error {
	near, err := nearExpiry(ctx, s.DB.SQL(), policy, v.CertificateID, manual, left, v.NotAfter.Sub(v.NotBefore))
	if err != nil {
		return err
	}
	if !near {
		return s.closeScheduledAlert(ctx, open, v.CertificateID, ConditionExpiring)
	}
	ended := left <= 0
	message := newestExpiryMessage(v.NotAfter, ended)
	if manual {
		message = "The newest manual certificate version is due to expire."
		if ended {
			message = "The newest manual certificate version has ended."
		}
	}
	if open[scheduledAlert{v.CertificateID, ConditionExpiring}] == message {
		return nil
	}
	return s.DB.Tx(ctx, func(tx *sql.Tx) error {
		if err := s.Audit.RaiseAlertWithEvidence(ctx, tx, "certificate", v.CertificateID, ConditionExpiring, message, expiryEvidence(ended)); err != nil {
			return err
		}
		return store.SetAlertEvidence(ctx, tx, "certificate", v.CertificateID, ConditionExpiring, expiryEvidence(ended))
	})
}

func newestExpiryMessage(end time.Time, ended bool) string {
	verb := "expires "
	if ended {
		verb = "ended "
	}
	return "the newest version " + verb + end.UTC().Format(time.RFC3339)
}

// expiryEvidence tells the title of an alert whether the certificate ends soon
// or has ended.
func expiryEvidence(ended bool) map[string]any { return map[string]any{"ended": ended} }
