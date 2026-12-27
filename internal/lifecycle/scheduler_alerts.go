package lifecycle

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/acmeserver"
	"github.com/Rismondo-NET/VERNIMP/internal/notify"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// Each certificate is visited once per serialized schedule. Use durable open
// rows, including on the first pass after restart. A failed read falls back
// to normal audited writes and is reported as a failed pass.
type scheduledAlert struct{ certificate, condition string }
type scheduledAlerts map[scheduledAlert]string // the message and the date in its facts

func (s *Service) openScheduledAlerts(ctx context.Context) (scheduledAlerts, error) {
	// A held check updates the console but cannot queue a notification.
	rows, err := s.DB.SQL().QueryContext(ctx, `SELECT object_id,condition,
		CASE WHEN json_extract(renewal_evidence,'$.deviceWindow')='due' THEN '' ELSE message||' '||COALESCE(json_extract(renewal_evidence,'$.expires_at'),'') END FROM alerts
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

// An issued Intune renewal can still be unavailable to the device. Only
// expiry monitoring looks back. The inventory and collection rules keep
// their current version. Preserve the scheduler's choice of clock.
func expiryLeaf(ctx context.Context, q store.Querier, v *store.Version, left *time.Duration) (string, error) {
	var report, id string
	var start, end int64
	err := q.QueryRowContext(ctx, `SELECT blocked.report_state,v.id,v.not_before_ms,v.not_after_ms
		FROM scep_requests blocked JOIN versions v ON v.id=(
			SELECT prior.id FROM scep_requests r JOIN versions prior ON prior.id=r.version_id
			WHERE r.certificate_id=blocked.certificate_id AND r.state='issued' AND r.report_state IN ('','sent')
			ORDER BY prior.created_ms DESC,prior.rowid DESC LIMIT 1)
		WHERE blocked.version_id=? AND blocked.report_state IN ('pending','failed')`, v.ID).Scan(&report, &id, &start, &end)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	*left += store.T(end).Sub(v.NotAfter)
	v.ID, v.NotBefore, v.NotAfter = id, store.T(start), store.T(end)
	return report, nil
}

func (s *Service) checkExpiry(ctx context.Context, open scheduledAlerts, policy store.Policy, v store.Version, left time.Duration, manual bool) error {
	report, err := expiryLeaf(ctx, s.DB.SQL(), &v, &left)
	if err != nil {
		return err
	}
	near, err := nearExpiry(ctx, s.DB.SQL(), policy, v.CertificateID, manual, left, v.NotAfter.Sub(v.NotBefore))
	if err != nil {
		return err
	}
	if !near {
		return s.closeScheduledAlert(ctx, open, v.CertificateID, ConditionExpiring)
	}
	ended := left <= 0
	message, facts, err := expiryWarning(ctx, s.DB.SQL(), v.CertificateID, v.ID, v.NotAfter, left, report)
	if err != nil {
		return err
	}
	if manual {
		message = "The newest manual certificate version is due to expire."
		if ended {
			message = "The newest manual certificate version has ended."
		}
	}
	if open[scheduledAlert{v.CertificateID, ConditionExpiring}] == fmt.Sprint(message, " ", facts["expires_at"]) {
		return nil
	}
	return s.DB.Tx(ctx, func(tx *sql.Tx) error {
		if facts["deviceRenewal"] != nil {
			if err := deviceWindowNotice(ctx, tx, v.CertificateID, facts, false); err != nil {
				return err
			}
			if err := s.Audit.RaiseAlertEpisode(ctx, tx, "certificate", v.CertificateID, ConditionExpiring, message, facts); err != nil {
				return err
			}
		} else if err := s.Audit.RaiseAlertWithEvidence(ctx, tx, "certificate", v.CertificateID, ConditionExpiring, message, facts); err != nil {
			return err
		}
		return store.SetAlertEvidence(ctx, tx, "certificate", v.CertificateID, ConditionExpiring, facts)
	})
}

// Only an early warning earns a second notification. Carry that decision
// across profile changes in the same alert transaction as the outbox.
// Older alerts have the reason but no deviceWindow field.
func deviceWindowNotice(ctx context.Context, tx *sql.Tx, id string, facts map[string]any, held bool) error {
	reason, _ := facts["deviceRenewal"].(string)
	if reason == "" {
		return nil
	}
	var prior string
	err := tx.QueryRowContext(ctx, `SELECT COALESCE(json_extract(renewal_evidence,'$.deviceWindow'),json_extract(renewal_evidence,'$.deviceRenewal'),'')
		FROM alerts WHERE object_type='certificate' AND object_id=? AND condition=? AND state='open'
		AND json_extract(renewal_evidence,'$.expires_at')=?`, id, ConditionExpiring, facts["expires_at"]).Scan(&prior)
	if errors.Is(err, sql.ErrNoRows) {
		prior = reason
	} else if err != nil {
		return err
	}
	facts["deviceWindow"] = "done"
	if prior == "early" || prior == "due" {
		facts["deviceWindow"] = "early"
		if reason == "est" || reason == "scep" {
			facts["deviceWindow"] = "opened"
			if held {
				facts["deviceWindow"] = "due"
			}
		}
	}
	return nil
}

// Keep the configured expiry notice even when it precedes the profile's
// renewal window. Only the current accepted version can explain this alert.
// The same stored facts suffice while an update holds the scheduler.
func expiryWarning(ctx context.Context, q store.Querier, id, version string, end time.Time, left time.Duration, report string) (string, map[string]any, error) {
	ended := left <= 0
	facts := expiryEvidence(ended)
	facts["expires_at"] = end.UTC().Format(time.RFC3339)
	var profile, protocol, auth, fingerprint string
	var enabled, renew, missingCA bool
	var days int
	err := q.QueryRowContext(ctx, `SELECT p.id,COALESCE(json_extract(p.policy,'$.protocol'),'scep'),
		COALESCE(json_extract(p.policy,'$.authorization'),''),p.enabled,COALESCE(json_extract(p.policy,'$.allowRenewal'),0),
		COALESCE(json_extract(p.policy,'$.renewalDays'),0),v.fingerprint,
		ca.source=? AND NOT EXISTS(SELECT 1 FROM issuing_ca_generations WHERE ca_profile_id=p.ca_id AND active=1)
		FROM scep_requests r JOIN scep_profiles p ON p.id=r.profile_id JOIN ca_profiles ca ON ca.id=p.ca_id JOIN versions v ON v.id=r.version_id
		WHERE r.certificate_id=? AND r.version_id=? AND r.state='issued'`, store.CASourceVernimp, id, version).
		Scan(&profile, &protocol, &auth, &enabled, &renew, &days, &fingerprint, &missingCA)
	if errors.Is(err, sql.ErrNoRows) {
		return expiryMessage("the newest version", end, ended), facts, nil
	}
	if err != nil {
		return "", nil, err
	}
	reason := protocol
	subject := "the newest version"
	switch {
	case report != "":
		reason = "intune_" + report
		subject = "The last certificate available to the device"
	case !enabled:
		reason = "disabled"
	case missingCA:
		reason = "missing_ca"
	case auth == "intune":
		reason = "intune"
	case !renew:
		reason = "enroll_again"
	case left > time.Duration(days)*24*time.Hour:
		reason = "early"
	}
	facts["deviceRenewal"], facts["scepProfileId"] = reason, profile
	if reason == "est" {
		facts["deviceFingerprint"] = fingerprint // our issued leaf, never data from the listener
	}
	_, summary := notify.Words(store.Alert{ObjectType: "certificate", Condition: ConditionExpiring, RenewalEvidence: facts})
	return expiryMessage(subject, end, ended) + ". " + summary, facts, nil
}

func expiryMessage(subject string, end time.Time, ended bool) string {
	verb := "expires "
	if ended {
		verb = "ended "
	}
	return subject + " " + verb + end.UTC().Format(time.RFC3339)
}

// expiryEvidence tells the title of an alert whether the certificate ends soon
// or has ended.
func expiryEvidence(ended bool) map[string]any { return map[string]any{"ended": ended} }
