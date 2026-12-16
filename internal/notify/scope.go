package notify

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"slices"
	"strings"

	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

func (r Rule) scoped() bool { return r.TeamID != "" || r.Environment != "" }

// A notification can name several certificates (e.g. a shared consumer).
// Never authorize the full payload from just one matching certificate.
func (r Rule) covers(ctx context.Context, q store.Querier, m Message) (bool, error) {
	if len(r.CertificateIDs) > 0 {
		if len(m.CertificateIDs) == 0 {
			return false, nil
		}
		for _, id := range m.CertificateIDs {
			if !slices.Contains(r.CertificateIDs, id) {
				return false, nil
			}
		}
	}
	if !r.scoped() {
		return true, nil
	}
	if m.Object == nil {
		return false, nil
	}
	certificates := m.CertificateIDs
	if m.Cause != nil {
		if cert := m.Cause.Evidence["certificate"]; cert != "" && !slices.Contains(certificates, cert) {
			return false, nil
		}
		if consumer := m.Cause.Evidence["consumer"]; consumer != "" && (m.Object.Type != "consumer" || consumer != m.Object.ID) {
			var ok bool
			err := q.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM consumers WHERE id=? AND (?='' OR owner_team_id=?) AND (?='' OR environment=?))`, consumer, r.TeamID, r.TeamID, r.Environment, r.Environment).Scan(&ok)
			if err != nil || !ok {
				return false, err
			}
		}
	}
	ids, err := jsonText(certificates)
	if err != nil {
		return false, err
	}
	if len(m.CertificateIDs) > 0 {
		var ok bool
		// New requests reserve an ID before issuance. Only the exact ID
		// recorded on this request may be missing from inventory.
		err = q.QueryRowContext(ctx, `SELECT NOT EXISTS (
   SELECT 1 FROM json_each(?) j LEFT JOIN certificates c ON c.id=j.value
   WHERE (c.id IS NULL AND NOT EXISTS (
     SELECT 1 FROM certificate_requests WHERE ?='request' AND id=? AND kind='new_certificate'
       AND json_extract(input,'$.certificateId')=j.value))
   OR (c.id IS NOT NULL AND ((?<>'' AND c.owner_team_id IS NOT ?) OR (?<>'' AND c.environment<>?))))`,
			ids, m.Object.Type, m.Object.ID, r.TeamID, r.TeamID, r.Environment, r.Environment).Scan(&ok)
		if err != nil || !ok {
			return false, err
		}
	}
	// Requests may precede the certificate. Consumers and deployments can
	// carry a target's name or endpoint, so check the target independently.
	var query string
	switch m.Object.Type {
	case "request":
		query = `SELECT 1 FROM certificate_requests WHERE id=? AND (?='' OR team_id=?) AND (?='' OR environment=?)`
	case "consumer":
		query = `SELECT 1 FROM consumers WHERE id=? AND (?='' OR owner_team_id=?) AND (?='' OR environment=?)`
	case "deployment":
		var ok bool
		err = q.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM deployments d JOIN consumers u ON u.id=d.consumer_id
			WHERE d.id=? AND d.certificate_id IN (SELECT value FROM json_each(?))
			AND (?='' OR u.owner_team_id=?) AND (?='' OR u.environment=?))`, m.Object.ID, ids, r.TeamID, r.TeamID, r.Environment, r.Environment).Scan(&ok)
		return ok, err
	case "connection_profile":
		// A shared connection has no unique owner.
		if r.TeamID != "" {
			return false, nil
		}
		var ok bool
		err = q.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM connection_profiles WHERE id=? AND environment=?)`, m.Object.ID, r.Environment).Scan(&ok)
		return ok, err
	case "certificate":
		return slices.Contains(m.CertificateIDs, m.Object.ID), nil
	case "monitored_endpoint":
		var ok bool
		err = q.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM monitored_endpoints WHERE id=? AND certificate_id IN (SELECT value FROM json_each(?)))`, m.Object.ID, ids).Scan(&ok)
		return ok, err
	case "approval":
		var ok bool
		err = q.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM approvals WHERE id=? AND certificate_id IN (SELECT value FROM json_each(?)))`, m.Object.ID, ids).Scan(&ok)
		return ok, err
	default:
		return false, nil
	}
	var ok bool
	err = q.QueryRowContext(ctx, `SELECT EXISTS(`+query+`)`, m.Object.ID, r.TeamID, r.TeamID, r.Environment, r.Environment).Scan(&ok)
	return ok, err
}

// Keep [] exclusively for unrestricted queries. JSON null is an empty
// intersection and must not accidentally expand a digest to the whole fleet.
func (r Rule) certificateScope(ctx context.Context, q store.Querier) (string, error) {
	ids, err := jsonText(r.CertificateIDs)
	if err != nil {
		return "", err
	}
	if len(r.CertificateIDs) == 0 {
		ids = "[]"
	}
	if !r.scoped() {
		return ids, nil
	}
	var scope string
	err = q.QueryRowContext(ctx, `SELECT COALESCE(NULLIF(json_group_array(id ORDER BY id),'[]'),'null') FROM certificates
 WHERE (?='[]' OR id IN (SELECT value FROM json_each(?))) AND (?='' OR owner_team_id=?) AND (?='' OR environment=?)`, ids, ids, r.TeamID, r.TeamID, r.Environment, r.Environment).Scan(&scope)
	return scope, err
}

// A queued digest is an immutable snapshot. Discard it if membership changes
// while it waits on a channel, rather than trying to redact rendered text.
func (r Rule) digestScope(ctx context.Context, q store.Querier) (string, error) {
	scope, err := r.certificateScope(ctx, q)
	if err != nil {
		return "", err
	}
	var consumers, endpoints string
	err = q.QueryRowContext(ctx, `SELECT
 (SELECT json_group_array(id ORDER BY id) FROM consumers WHERE (?='' OR owner_team_id=?) AND (?='' OR environment=?)),
 (SELECT json_group_array(json_array(id,certificate_id) ORDER BY id) FROM monitored_endpoints WHERE certificate_id IN (SELECT value FROM json_each(?)))`,
		r.TeamID, r.TeamID, r.Environment, r.Environment, scope).Scan(&consumers, &endpoints)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256([]byte(scope + "\n" + consumers + "\n" + endpoints))
	return hex.EncodeToString(sum[:]), nil
}

func (s *Service) queueRule(ctx context.Context, tx *sql.Tx, r Rule, channel string, m Message) (string, error) {
	id, err := s.queue(ctx, tx, channel, "system", m)
	if err != nil {
		return id, err
	}
	var stamp string
	if r.scoped() && (m.Summary != nil || m.ExpiryWindow != nil) {
		stamp, err = r.digestScope(ctx, tx)
		if err != nil {
			return "", err
		}
	}
	// Retain the original restrictions even when the rule is later removed.
	route, err := jsonText(Rule{ID: r.ID, RuleInput: RuleInput{CertificateIDs: r.CertificateIDs, TeamID: r.TeamID, Environment: r.Environment}})
	if err != nil {
		return "", err
	}
	_, err = tx.ExecContext(ctx, `UPDATE notification_outbox SET route_rule=?,digest_scope=? WHERE id=?`, route, stamp, id)
	return id, err
}

func eligible(ctx context.Context, tx *sql.Tx, id string) (bool, error) {
	var rule, stamp, raw, eventID, channel string
	err := tx.QueryRowContext(ctx, `SELECT route_rule,digest_scope,payload,event_id,channel_id FROM notification_outbox WHERE id=? AND state IN ('pending','retrying','unknown') AND route_rule<>''`, id).Scan(&rule, &stamp, &raw, &eventID, &channel)
	if err == sql.ErrNoRows {
		return true, nil
	}
	if err != nil {
		return false, err
	}
	reminder := strings.HasPrefix(eventID, "reminder:")
	if reminder {
		var active bool
		err = tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM notification_reminders n JOIN alerts a USING(object_type,object_id,condition)
   JOIN notification_alert_state f USING(object_type,object_id,condition) WHERE n.message_id=? AND a.state='open' AND f.severity='error' AND json_extract(f.payload,'$.event')='failure')`, id).Scan(&active)
		if err != nil || !active {
			return false, err
		}
	}
	var original Rule
	if err := json.Unmarshal([]byte(rule), &original); err != nil {
		return false, err
	}
	r, err := ruleRow(tx.QueryRowContext(ctx, selectRule+` WHERE r.id=?`, original.ID))
	if err == store.ErrNotFound {
		// Deleting a rule leaves previously queued ordinary sends intact.
		if reminder {
			return false, nil
		}
		r = original
	} else if err != nil {
		return false, err
	} else if !slices.Contains(r.ChannelIDs, channel) || (reminder && r.ReminderHours == 0) ||
		r.TeamID != original.TeamID || r.Environment != original.Environment || !slices.Equal(r.CertificateIDs, original.CertificateIDs) {
		return false, nil
	}
	if stamp != "" {
		current, err := r.digestScope(ctx, tx)
		return stamp == current, err
	}
	var m Message
	if err := json.Unmarshal([]byte(raw), &m); err != nil {
		return false, err
	}
	if m.Summary != nil || m.ExpiryWindow != nil {
		return !r.scoped(), nil
	}
	return r.covers(ctx, tx, m)
}
