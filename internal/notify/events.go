package notify

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

const alertInterval = time.Hour

type localAlertKey struct{}

// WithLocalAlerts keeps the alert classification in sync for existing
// summaries without scheduling a delivery from an offline evaluation.
func WithLocalAlerts(ctx context.Context) context.Context {
	return context.WithValue(ctx, localAlertKey{}, true)
}

// Observe runs synchronously on the producer's transaction. Audit and alert
// writers call it after the fact has changed, but before it is committed.
func (s *Service) Observe(ctx context.Context, tx *sql.Tx, a audit.Event, at time.Time) error {
	switch a.Action {
	case "request.submitted", "request.approved", "request.rejected", "request.done", "request.failed":
		return s.observeCertificateRequest(ctx, tx, a, at)
	case "alert.opened", "alert.updated", "alert.closed":
		return s.observeAlert(ctx, tx, a, at)
	case "version.issued":
		v, _ := a.Detail["version"].(string)
		if _, err := tx.ExecContext(ctx, `INSERT INTO notification_renewals(version_id,certificate_id)
   SELECT v.id,v.certificate_id FROM versions v WHERE v.id=? AND EXISTS
   (SELECT 1 FROM versions previous WHERE previous.certificate_id=v.certificate_id AND previous.id<>v.id)
   ON CONFLICT DO NOTHING`, v); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO notification_renewal_bindings(version_id,binding_id)
   SELECT n.version_id,b.id FROM notification_renewals n JOIN bindings b ON b.certificate_id=n.certificate_id
   WHERE n.version_id=? AND n.completed_ms IS NULL ON CONFLICT DO NOTHING`, v); err != nil {
			return err
		}
		return s.completeRenewal(ctx, tx, v, at)
	case "deployment.verified":
		v, _ := a.Detail["version"].(string)
		return s.completeRenewal(ctx, tx, v, at)
	case "deployment.state":
		// A delivery with a binding that is not probed never reaches verified:
		// its success is what completes that binding.
		if stringField(a.Detail, "to") != "succeeded" {
			return nil
		}
		var v string
		if err := tx.QueryRowContext(ctx, `SELECT version_id FROM deployments WHERE id=?`, a.ObjectID).Scan(&v); err != nil {
			return err
		}
		return s.completeRenewal(ctx, tx, v, at)
	default:
		return nil
	}
}

const readBack = `WITH readback AS (SELECT b.id FROM bindings b JOIN consumers c ON c.id=b.consumer_id
  WHERE json_array(c.adapter,b.kind) IN (SELECT value FROM json_each(?))) `

// notProbed is true for a binding b of a renewal that names no endpoint, so
// that its delivery ended at bound and nothing was seen being served.
const notProbed = `(EXISTS (SELECT 1 FROM deployments d JOIN deployment_bindings p ON p.deployment_id=d.id JOIN consumers u ON u.id=d.consumer_id
   WHERE d.version_id=b.version_id AND d.mode='deploy' AND p.binding_id=b.binding_id AND json_array(u.adapter,p.kind) IN (SELECT value FROM json_each(?)))
  OR EXISTS (SELECT 1 FROM deployments d JOIN deployment_bindings p ON p.deployment_id=d.id
   WHERE d.version_id=b.version_id AND d.mode='deploy' AND p.binding_id=b.binding_id AND json_array_length(p.endpoints)=0)
  AND NOT EXISTS (SELECT 1 FROM deployments d JOIN deployment_bindings p ON p.deployment_id=d.id
   WHERE d.version_id=b.version_id AND d.mode='deploy' AND p.binding_id=b.binding_id AND p.state='verified'))`

func (s *Service) completeRenewal(ctx context.Context, tx *sql.Tx, v string, at time.Time) error {
	// Every binding snapshotted for this renewal must be done by a deployment
	// of this version: proved on the wire, or, where it is not probed, bound by
	// a delivery that succeeded as a whole. An import or a partially checked
	// deployment cannot satisfy it, even if other consumers have completed.
	var id, name, fp string
	// An older in-flight delivery may still name a listener for a kind
	// that can only be read back. Never describe that renewal as verified.
	kinds := s.Adapters.ReadBackOnlyKinds()
	err := tx.QueryRowContext(ctx, readBack+`UPDATE notification_renewals AS n SET completed_ms=?
 WHERE version_id=? AND completed_ms IS NULL AND NOT EXISTS (
  SELECT 1 FROM notification_renewal_bindings b WHERE b.version_id=n.version_id AND NOT EXISTS (
   SELECT 1 FROM deployments d JOIN deployment_bindings p ON p.deployment_id=d.id
   WHERE d.version_id=n.version_id AND d.mode='deploy' AND p.binding_id=b.binding_id AND (
    (d.stage='verified' AND d.state NOT IN ('failed','needs_attention','rolling_back','rolled_back') AND p.state='verified' AND b.binding_id NOT IN (SELECT id FROM readback))
    OR (d.state='succeeded' AND d.stage IN ('bound','verified') AND NOT EXISTS (
     SELECT 1 FROM deployment_bindings q WHERE q.deployment_id=d.id AND q.state<>'verified'
      AND NOT (q.state='bound' AND (json_array_length(q.endpoints)=0 OR q.binding_id IN (SELECT id FROM readback))))))))
 RETURNING certificate_id`, kinds, store.Ms(at), v).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	if err := tx.QueryRowContext(ctx, `SELECT c.name,v.fingerprint FROM certificates c JOIN versions v ON v.certificate_id=c.id WHERE v.id=?`, v).Scan(&name, &fp); err != nil {
		return err
	}
	var total, unprobed int
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*),COALESCE(SUM(`+notProbed+`),0) FROM notification_renewal_bindings b WHERE b.version_id=?`, kinds, v).Scan(&total, &unprobed); err != nil {
		return err
	}
	code, text := "renewal_verified", "The certificate was renewed and every required delivery was verified."
	if unprobed > 0 {
		code = "renewal_bound_not_probed"
		text = fmt.Sprintf("The certificate was renewed. Bound, not probed (no endpoint): %d of %d required deliveries.", unprobed, total)
		if unprobed < total {
			text += " The rest were verified."
		}
	}
	o := Object{Type: "certificate", ID: id, Name: display(name, 64)}
	m := Message{Version: 1, Event: Success, EventID: "renewal:" + v, OccurredAt: at.UTC(), Object: &o, CertificateIDs: []string{id},
		Subject: "Renewal complete: " + o.Name, URL: s.link(o), Cause: &MessageCause{Code: code, Severity: "info", Summary: text, Evidence: evidence(map[string]any{"version": v, "expectedFingerprint": fp})},
		NextAction: "No action is required."}
	return s.route(ctx, tx, m, nil)
}

func stringField(m map[string]any, k string) string { v, _ := m[k].(string); return v }

func (s *Service) observeAlert(ctx context.Context, tx *sql.Tx, a audit.Event, at time.Time) error {
	condition := stringField(a.Detail, "condition")
	var beforeCode, beforeSeverity, old string
	args := []any{a.ObjectType, a.ObjectID, condition}
	err := tx.QueryRowContext(ctx, `SELECT code,severity,payload FROM notification_alert_state WHERE object_type=? AND object_id=? AND condition=?`, args...).Scan(&beforeCode, &beforeSeverity, &old)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	m, err := s.alert(ctx, tx, a.ObjectType, a.ObjectID, condition, a.Detail)
	if err != nil {
		return err
	}
	// A stored reading can open a warning for summaries while probes are
	// stopped. An empty event in that projection leaves the first live
	// confirmation eligible for routing, even across a restart.
	firstLive := false
	if m.Cause.Code == "live_expiring" && a.Action != "alert.closed" {
		var previous struct{ Event string }
		if old != "" {
			if err := json.Unmarshal([]byte(old), &previous); err != nil {
				return err
			}
		}
		if previous.Event == "" {
			if ctx.Value(localAlertKey{}) == true {
				m.Event = ""
			} else {
				firstLive = old != ""
			}
		}
	}
	if a.Action == "alert.closed" {
		if old != "" {
			if err := json.Unmarshal([]byte(old), &m); err != nil {
				return err
			}
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM notification_alert_state WHERE object_type=? AND object_id=? AND condition=?`, args...); err != nil {
			return err
		}
		m.Event = Resolved
		m.Subject = "Resolved: " + m.Object.Name
		m.Cause = &MessageCause{Code: m.Cause.Code, Severity: "info", Summary: "The alert is no longer open.", Evidence: m.Cause.Evidence}
		m.NextAction = "No action is required unless the condition returns."
	} else if !firstLive && a.Action == "alert.updated" && m.Cause.Code == beforeCode && m.Cause.Severity == beforeSeverity {
		// Preserve current safe evidence for a later resolution or summary without
		// treating a change in the detail alone as a new notification.
		body, err := jsonText(m)
		if err != nil {
			return err
		}
		_, err = tx.ExecContext(ctx, `UPDATE notification_alert_state SET payload=? WHERE object_type=? AND object_id=? AND condition=?`, append([]any{body}, args...)...)
		return err
	} else {
		// A change of classification ends the previous reminder chain, even
		// if the new notification must wait for the hourly throttle.
		if _, err := tx.ExecContext(ctx, `DELETE FROM notification_reminders WHERE object_type=? AND object_id=? AND condition=?`, args...); err != nil {
			return err
		}
		body, err := jsonText(m)
		if err != nil {
			return err
		}
		_, err = tx.ExecContext(ctx, `INSERT INTO notification_alert_state(object_type,object_id,condition,code,severity,payload) VALUES(?,?,?,?,?,?)
   ON CONFLICT(object_type,object_id,condition) DO UPDATE SET code=excluded.code,severity=excluded.severity,payload=excluded.payload`, append(args, m.Cause.Code, m.Cause.Severity, body)...)
		if err != nil {
			return err
		}
		// Older installations may already have open alerts: establish their initial
		// classification silently, rather than replaying every old failure.
		if a.Action == "alert.updated" && beforeCode == "" {
			return nil
		}
	}
	if m.Event == "" || ctx.Value(localAlertKey{}) == true {
		return nil
	}
	m.EventID = store.NewID("nevent")
	m.OccurredAt = at.UTC()
	return s.route(ctx, tx, m, &condition)
}

func (s *Service) route(ctx context.Context, tx *sql.Tx, m Message, condition *string) error {
	rs, err := rules(ctx, tx, ` WHERE EXISTS (SELECT 1 FROM notification_rule_channels rc WHERE rc.rule_id=r.id) ORDER BY r.id`)
	if err != nil || len(rs) == 0 {
		return err
	}
	var throttled bool
	sent := map[string]bool{}
	for _, r := range rs {
		if !slices.Contains(r.Events, m.Event) {
			continue
		}
		ok, err := r.covers(ctx, tx, m)
		if err != nil {
			return err
		}
		if !ok {
			continue
		}
		if condition != nil && !throttled {
			key := *condition
			if m.Event == Resolved {
				key += ":resolved" // keep one resolution without consuming the opening allowance
			}
			allowed, err := s.throttle(ctx, tx, *m.Object, key, m.OccurredAt)
			if err != nil {
				return err
			}
			if !allowed {
				if m.Event == Resolved {
					return nil
				}
				_, err = tx.ExecContext(ctx, `INSERT INTO notification_deferred_alerts(object_type,object_id,condition,due_ms)
  SELECT object_type,object_id,condition,last_ms+? FROM notification_alert_throttle
  WHERE object_type=? AND object_id=? AND condition=? ON CONFLICT DO NOTHING`, alertInterval.Milliseconds(), m.Object.Type, m.Object.ID, key)
				return err
			}
			if m.Event != Resolved {
				if _, err := tx.ExecContext(ctx, `DELETE FROM notification_deferred_alerts WHERE object_type=? AND object_id=? AND condition=?`, m.Object.Type, m.Object.ID, key); err != nil {
					return err
				}
			}
			throttled = true
		}
		if r.Delivery == Collected {
			body, err := jsonText(m)
			if err != nil {
				return err
			}
			if _, err := tx.ExecContext(ctx, `INSERT INTO notification_collected(rule_id,event_id,occurred_ms,payload) VALUES(?,?,?,?) ON CONFLICT DO NOTHING`, r.ID, m.EventID, store.Ms(m.OccurredAt), body); err != nil {
				return err
			}
			continue
		}
		for _, id := range r.ChannelIDs {
			if sent[id] || (m.Object.Type == "notification_channel" && m.Object.ID == id) {
				continue
			}
			sent[id] = true
			msg, err := s.queueRule(ctx, tx, r, id, m)
			if err != nil {
				return err
			}
			if condition != nil && canRemind(m) {
				if err := trackFailure(ctx, tx, m, *condition, id, msg); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

func (s *Service) throttle(ctx context.Context, tx *sql.Tx, o Object, condition string, at time.Time) (bool, error) {
	res, err := tx.ExecContext(ctx, `INSERT INTO notification_alert_throttle(object_type,object_id,condition,last_ms) VALUES(?,?,?,?)
 ON CONFLICT(object_type,object_id,condition) DO UPDATE SET last_ms=excluded.last_ms
 WHERE last_ms<=?`, o.Type, o.ID, condition, store.Ms(at), store.Ms(at.Add(-alertInterval)))
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n == 1, err
}

// SetMessageHint binds an opaque platform-derived hint during construction.
// It stays in the fragment, never in an HTTP request for console assets.
func (s *Service) SetMessageHint(hint string) { s.linkHint = hint }

func (s *Service) consoleLink(route string) string {
	link := s.publicURL + "/#" + route
	if s.linkHint != "" {
		link += "?linkHint=" + url.QueryEscape(s.linkHint)
	}
	return link
}

func (s *Service) link(o Object) string {
	if o.Type == "discovery_ct_watch" {
		return s.consoleLink("discovery/ct-watches/" + url.PathEscape(o.ID))
	}
	route := map[string]string{"certificate": "certificates", "consumer": "consumers", "deployment": "deployments", "connection_profile": "consumers/connections", "notification_channel": "settings/notifications", "approval": "approvals", "monitored_endpoint": "discovery/monitored-endpoints"}[o.Type]
	if route == "" {
		return s.consoleLink("alerts")
	}
	if o.Type == "notification_channel" || o.Type == "approval" {
		return s.consoleLink(route)
	}
	return s.consoleLink(route + "/" + url.PathEscape(o.ID))
}

func (s *Service) alert(ctx context.Context, q store.Querier, kind, id, condition string, detail map[string]any) (Message, error) {
	o := Object{Type: kind, ID: id, Name: id}
	m := Message{Version: 1, Object: &o, URL: s.link(o), NextAction: "Open the console and inspect the alert before retrying the work."}
	code, cert, _ := strings.Cut(condition, ":")
	var nameQuery string
	bindingScoped := kind == "consumer" && (code == "live_stale" || code == "delivery_window_expiry" || code == "live_expiring")
	switch kind {
	case "certificate":
		m.CertificateIDs = []string{id}
		nameQuery = `SELECT name FROM certificates WHERE id=?`
	case "consumer":
		nameQuery = `SELECT COALESCE(removed_name,name) FROM consumers WHERE id=?`
		// The suffix is a binding ID. Both live notifications and summaries
		// must follow only its certificate, including on shared consumers.
		if bindingScoped {
			var owner string
			err := q.QueryRowContext(ctx, `SELECT certificate_id FROM bindings WHERE id=? AND consumer_id=?`, cert, id).Scan(&owner)
			if err != nil && !errors.Is(err, sql.ErrNoRows) {
				return m, err
			}
			if owner != "" {
				m.CertificateIDs = []string{owner}
			}
		}
	case "deployment":
		nameQuery = `SELECT c.name||' on '||COALESCE(u.removed_name,u.name) FROM deployments d JOIN certificates c ON c.id=d.certificate_id JOIN consumers u ON u.id=d.consumer_id WHERE d.id=?`
	case "connection_profile":
		nameQuery = `SELECT name FROM connection_profiles WHERE id=?`
	case "approval":
		nameQuery = `SELECT c.name FROM approvals a JOIN certificates c ON c.id=a.certificate_id WHERE a.id=?`
	case "notification_channel":
		nameQuery = `SELECT name FROM notification_channels WHERE id=?`
	case "discovery_ct_watch":
		nameQuery = `SELECT domain FROM discovery_ct_watches WHERE id=?`
	case "monitored_endpoint":
		nameQuery = `SELECT name FROM monitored_endpoints WHERE id=?`
	}
	if nameQuery != "" {
		if err := q.QueryRowContext(ctx, nameQuery, id).Scan(&o.Name); err != nil && !errors.Is(err, sql.ErrNoRows) {
			return m, err
		}
	}
	o.Name = display(o.Name, 128)
	if cert == "" {
		cert = stringField(detail, "certificate")
	}
	if !bindingScoped && cert != "" && len(m.CertificateIDs) == 0 {
		m.CertificateIDs = []string{cert}
	}
	if !bindingScoped && len(m.CertificateIDs) == 0 {
		var query string
		switch kind {
		case "deployment":
			query = `SELECT certificate_id FROM deployments WHERE id=?`
		case "consumer":
			query = `SELECT DISTINCT certificate_id FROM bindings WHERE consumer_id=? ORDER BY certificate_id`
		case "connection_profile":
			query = `SELECT DISTINCT certificate_id FROM bindings WHERE connection_profile_id=? ORDER BY certificate_id`
		case "monitored_endpoint":
			query = `SELECT certificate_id FROM monitored_endpoints WHERE id=? AND certificate_id IS NOT NULL`
		}
		if query != "" {
			rows, err := q.QueryContext(ctx, query, id)
			if err != nil {
				return m, err
			}
			m.CertificateIDs, err = listRows(rows, func(r rowScanner) (v string, e error) { e = r.Scan(&v); return })
			if err != nil {
				return m, err
			}
		}
	}
	ev := map[string]any{}
	maps.Copy(ev, detail)
	sev := "error"
	rolledBack := false
	summary := ""
	switch code {
	case cause.ManualCSRReady:
		sev = "warning"
		summary = "A fresh CSR is ready to download and send to the signing CA."
		m.NextAction = "Open the certificate, download its CSR, and upload the signed certificate and chain."
	case cause.DiscoveryExpiring:
		sev = "warning"
		if days, ok := detail["expiringDays"].(int); ok {
			summary = fmt.Sprintf("The served certificate expires within %d days.", days)
		} else {
			summary = "The served certificate is close to expiry."
		}
	case cause.DiscoveryCTExternal:
		summary = "Certificate Transparency reported unknown issuances for " + o.Name + "."
		m.NextAction = "Open the CT watch and review the issuances. Acknowledge a certificate once you have accounted for it."
	case ApprovalDue:
		sev = "warning"
		summary = "The next renewal needs an approval before it can proceed."
		m.NextAction = "Open the certificate and give the required approval before the renewal is due."
		if stringField(ev, "action") == "deliver" {
			summary = "Automatic delivery needs approval. Renewal can proceed."
			m.NextAction = "Open the certificate and review the bindings for automatic delivery."
		}
	case cause.ApprovalMissing:
		sev = "warning"
		m.NextAction = "Open the console and give an approval covering the named work."
	case "chain_problem", "name_mismatch", "expiring":
		sev = "warning"
		summary = map[string]string{"chain_problem": "The endpoint serves the intended certificate, but its chain could not be verified.", "name_mismatch": "The endpoint serves the intended certificate, but the certificate does not cover its name.", "expiring": "The newest certificate version is close to expiry."}[code]
	case "live_stale", "live_expiring", "delivery_window_expiry", "delivery_window_invalid":
		sev = "warning"
		summary = map[string]string{
			"live_stale":              "The last endpoint check is missing or out of date.",
			"live_expiring":           "The last observed certificate is close to expiry or has expired.",
			"delivery_window_expiry":  "A certificate expires before the next maintenance window can admit delivery.",
			"delivery_window_invalid": "The maintenance window is invalid.",
		}[code]
		m.NextAction = "Review the consumer in the console."
	case "device_identity":
		code = cause.DeviceIdentityChanged
	case "approver_disabled":
		sev = "warning"
		summary = "The approver no longer has global administrator access. The standing approval stays in force."
		m.NextAction = "Ask a global administrator to replace or revoke the grant."
		if cert != "" {
			m.NextAction = "Ask a global administrator to re-confirm, replace or revoke the renewal approval."
		}
	case "issuance_failed":
		summary = "The certificate could not be issued."
		if err := q.QueryRowContext(ctx, `SELECT cause_code,cause_evidence FROM jobs WHERE subject_type='certificate' AND subject_id=? AND state IN ('failed','needs_attention') AND cause_code<>'' ORDER BY updated_ms DESC,rowid DESC LIMIT 1`, id).Scan(&code, newEvidence{&ev}); err != nil && !errors.Is(err, sql.ErrNoRows) {
			return m, err
		}
		if code != "issuance_failed" {
			summary = ""
		}
	case "deploy_failed", "not_serving":
		var deployment, state, typed string
		err := q.QueryRowContext(ctx, `SELECT id,state,failure_code,failure_evidence FROM deployments d WHERE consumer_id=? AND certificate_id=?
			AND NOT EXISTS (SELECT 1 FROM retired_deliveries r WHERE r.id=d.id)
			ORDER BY created_ms DESC,rowid DESC LIMIT 1`, id, cert).Scan(&deployment, &state, &typed, newEvidence{&ev})
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return m, err
		}
		if code == "not_serving" {
			code = cause.ServedOtherCertificate
			if deployment != "" {
				var host, served, expected string
				var port int
				err = q.QueryRowContext(ctx, `SELECT o.host,o.port,o.served_leaf_fp,o.expected_fp FROM observations o
     JOIN deployment_bindings p ON p.deployment_id=o.deployment_id AND p.binding_id=o.binding_id
     JOIN consumers c ON c.id=?
     WHERE o.deployment_id=? AND o.purpose='deploy' AND o.fingerprint_match=0
       AND json_array(c.adapter,p.kind) NOT IN (SELECT value FROM json_each(?))
     ORDER BY o.checked_ms DESC,o.rowid DESC LIMIT 1`, id, deployment, s.Adapters.ReadBackOnlyKinds()).Scan(&host, &port, &served, &expected)
				if err == nil {
					ev["endpoint"] = net.JoinHostPort(host, strconv.Itoa(port))
					ev["servedFingerprint"] = served
					ev["expectedFingerprint"] = expected
				}
				if err != nil && !errors.Is(err, sql.ErrNoRows) {
					return m, err
				}
			}
		} else if typed != "" {
			code = typed
		} else {
			summary = "The certificate delivery failed."
		}
		if state == "rolled_back" {
			var unproved int
			if err := q.QueryRowContext(ctx, `SELECT COUNT(*) FROM deployment_bindings p JOIN consumers c ON c.id=?
    WHERE p.deployment_id=? AND p.state='restored' AND (p.replaces_fp='' OR json_array_length(p.endpoints)=0 OR json_array(c.adapter,p.kind) IN (SELECT value FROM json_each(?)))`, id, deployment, s.Adapters.ReadBackOnlyKinds()).Scan(&unproved); err != nil {
				return m, err
			}
			if unproved == 0 {
				rolledBack = true
				sev = "warning"
			}
		}
	case ConditionFailed:
		summary = "The notification channel could not confirm delivery."
		m.NextAction = "Check the channel settings and send a test message before relying on it again."
		if reason := stringField(detail, "delivery_cause"); knownDeliveryCode.MatchString(reason) {
			ev["deliveryCause"] = reason
		}
	case "audit_chain":
		summary = "The audit chain could not be verified against its stored history."
	case "console_certificate":
		summary = "The server could not renew its console certificate."
	case "renewal_not_extended":
		sev = "warning"
		summary = "The last automatic renewal did not extend the certificate’s expiry date."
		m.NextAction = "Check the CA subscription. Reissue after repairing this account. If a new account is required, create a CA profile and certificate and review the bindings."
	case "renewal_too_soon":
		summary = "The CA asks to replace another certificate after an early replacement already occurred."
		m.NextAction = "Use force renewal if this replacement is wanted."
	case "clock_skew":
		summary = "This server's clock and the dates the CA put in a certificate disagree."
		m.NextAction = "Check the time synchronisation of the server."
	}
	// A producer may provide a structured classification for its own condition.
	// Never use its free-form alert message as the notification summary.
	if c := stringField(detail, "cause_code"); codePattern.MatchString(c) {
		code, summary = c, ""
	}
	switch severity := stringField(detail, "severity"); severity {
	case "error", "warning", "info":
		sev = severity
	}
	safe := evidence(ev)
	if summary == "" {
		causeEv := map[string]any{}
		for k, v := range safe {
			causeEv[k] = v
		}
		summary = cause.Sentence(cause.Cause{Code: code, Evidence: causeEv}, rolledBack)
	}
	if !codePattern.MatchString(code) {
		code = cause.Failed
	}
	m.Cause = &MessageCause{Code: code, Severity: sev, Summary: summary, Evidence: safe}
	switch {
	case code == ApprovalDue || code == cause.ApprovalMissing:
		m.Event = ApprovalDue
		m.Subject = "Approval needed: " + o.Name
	case sev == "warning":
		m.Event = Warning
		m.Subject = "Warning: " + o.Name
	case sev == "info":
		m.Subject = "Notice: " + o.Name
	default:
		m.Event = Failure
		m.Subject = "Failure: " + o.Name
	}
	return m, nil
}

type newEvidence struct{ into *map[string]any }

func (n newEvidence) Scan(v any) error {
	raw, ok := v.(string)
	if !ok {
		return errors.New("notification evidence was not stored as JSON text")
	}
	return json.Unmarshal([]byte(raw), n.into)
}

var codePattern = regexp.MustCompile(`^[a-z][a-z0-9_]{0,63}$`)
var knownDeliveryCode = regexp.MustCompile(`^notification_[a-z_]{1,40}$`)
var idPattern = regexp.MustCompile(`^[a-z]+_[0-9a-f]{24}$`)
var fingerprintPattern = regexp.MustCompile(`^[0-9A-Fa-f]{64}$`)

func evidence(ev map[string]any) map[string]string {
	out := map[string]string{}
	for _, k := range []string{"expectedFingerprint", "servedFingerprint"} {
		if v := stringField(ev, k); fingerprintPattern.MatchString(v) {
			out[k] = v
		}
	}
	if v := stringField(ev, "endpoint"); v != "" {
		h, p, err := net.SplitHostPort(v)
		if err == nil {
			n, e := strconv.Atoi(p)
			if e == nil && n > 0 && n <= 65535 && validHost(h) {
				out["endpoint"] = v
			}
		} else if validHost(v) {
			out["endpoint"] = v
		}
	}
	for _, k := range []string{"certificate", "version", "approval", "consumer"} {
		if v := stringField(ev, k); idPattern.MatchString(v) {
			out[k] = v
		}
	}
	switch a := stringField(ev, "action"); a {
	case "issue", "renew", "deliver", "deploy", "force_renew", "redeploy", "rollback", "import", "pair", "retry":
		out["action"] = a
	}
	switch a := stringField(ev, "approval_kind"); a {
	case "standing", "single_use", "standing_or_single_use":
		out["approvalKind"] = a
	}
	for _, k := range []string{"due_at", "expires_at", "previous_expires_at", "renewal_starts_at", "issued_at"} {
		if t, err := time.Parse(time.RFC3339, stringField(ev, k)); err == nil {
			out[k] = date(t)
		}
	}
	if v := stringField(ev, "deliveryCause"); knownDeliveryCode.MatchString(v) {
		out["deliveryCause"] = v
	}
	return out
}

func eventID(rule string, t time.Time) string { return fmt.Sprintf("summary:%s:%d", rule, store.Ms(t)) }
