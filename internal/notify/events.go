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
	"github.com/Rismondo-NET/VERNIMP/internal/deploy"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

const alertInterval = time.Hour

type localAlertKey struct{}

// WithLocalAlerts keeps the alert classification in sync for existing
// summaries without scheduling a delivery from an offline evaluation.
func WithLocalAlerts(ctx context.Context) context.Context {
	return context.WithValue(ctx, localAlertKey{}, true)
}

// Told lists the open alerts with this prefix. It is false for one that only an
// offline evaluation has raised: raising it again outside WithLocalAlerts sends
// its first message.
func Told(ctx context.Context, q store.Querier, objectType, prefix string) (map[[2]string]bool, error) {
	rows, err := q.QueryContext(ctx, `SELECT object_id,condition,json_extract(payload,'$.event')<>'' FROM notification_alert_state
		WHERE object_type=? AND substr(condition,1,?)=?`, objectType, len(prefix), prefix)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[[2]string]bool{}
	for rows.Next() {
		var key [2]string
		var told bool
		if err := rows.Scan(&key[0], &key[1], &told); err != nil {
			return nil, err
		}
		out[key] = told
	}
	return out, rows.Err()
}

// Observe runs synchronously on the producer's transaction. Audit and alert
// writers call it after the fact has changed, but before it is committed.
func (s *Service) Observe(ctx context.Context, tx *sql.Tx, a audit.Event, at time.Time) error {
	switch a.Action {
	case "request.submitted", "request.approved", "request.rejected", "request.done", "request.failed":
		return s.observeCertificateRequest(ctx, tx, a, at)
	case "alert.opened", "alert.updated", "alert.closed":
		return s.observeAlert(ctx, tx, a, at)
	case "version.issued", "scep.request_issued", "est.request_issued":
		// The version of an ACME order for a device, and that of a device
		// identity profile, is stored before its release check. Only acceptance
		// can complete the renewal. A withheld predecessor also
		// cannot turn the first accepted certificate into a renewal.
		v, _ := a.Detail["version"].(string)
		if _, err := tx.ExecContext(ctx, `INSERT INTO notification_renewals(version_id,certificate_id)
   SELECT v.id,v.certificate_id FROM (SELECT id,certificate_id,rowid AS seq FROM versions
     WHERE id=? AND NOT `+store.UnreleasedDeviceVersion+`) v WHERE EXISTS
   (SELECT 1 FROM versions WHERE certificate_id=v.certificate_id AND rowid<v.seq AND NOT `+store.UnreleasedDeviceVersion+`)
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
	var device bool
	// A local CA emits version.issued before the new request has its version
	// ID. The previous request already identifies this inventory entry.
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*),COALESCE(SUM(`+notProbed+`),0),
		EXISTS(SELECT 1 FROM scep_requests WHERE certificate_id=?)
		FROM notification_renewal_bindings b WHERE b.version_id=?`, kinds, id, v).Scan(&total, &unprobed, &device); err != nil {
		return err
	}
	code, text := "renewal_verified", "The certificate was renewed and every required delivery was verified."
	next := "No action is required."
	subject := "Renewal complete"
	if device {
		subject = "Device certificate issued"
		code, text = "device_certificate_issued", "VERNIMP issued a new certificate. Device installation is unconfirmed."
		next = "Compare the fingerprint on the device with the new certificate."
	} else if unprobed > 0 {
		code = "renewal_bound_not_probed"
		next = "Check the services without a live check yourself, for example by connecting a client."
		text = fmt.Sprintf("The certificate was renewed. Bound, not probed (no endpoint): %d of %d required deliveries.", unprobed, total)
		if unprobed < total {
			text += " The rest were verified."
		}
	}
	o := Object{Type: "certificate", ID: id, Name: display(name, 64)}
	m := Message{Version: 1, Event: Success, EventID: "renewal:" + v, OccurredAt: at.UTC(), Object: &o, CertificateIDs: []string{id},
		Subject: subject + ": " + o.Name, URL: s.link(o), Cause: &MessageCause{Code: code, Severity: "info", Summary: text, Evidence: evidence(map[string]any{"version": v, "expectedFingerprint": fp})},
		NextAction: next}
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
	// The scheduler repeats a failure to update its attempt count. What was
	// said about the failure stays.
	if a.Action == "alert.updated" && beforeCode != "" && a.Detail[audit.AlertRefreshed] == true {
		return nil
	}
	m, err := s.alert(ctx, tx, a.ObjectType, a.ObjectID, condition, a.Detail)
	if err != nil {
		return err
	}
	if s.installation {
		if err := s.describe(ctx, tx, &m, condition); err != nil {
			return err
		}
	}
	// A stored reading can open a warning for summaries while probes are
	// stopped. An empty event in that projection leaves the first live
	// confirmation eligible for routing, even across a restart.
	firstLive := false
	if (m.Cause.Code == "live_expiring" || m.Cause.Code == "delivery_window_expiry") && a.Action != "alert.closed" {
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
		removed := m.removed || stringField(a.Detail, "reason") == audit.ObjectRemoved
		if old != "" {
			if m, err = s.storedAlert(ctx, tx, old, condition); err != nil {
				return err
			}
		}
		untold := old != "" && m.Event == ""
		if removed {
			m.URL = s.consoleLink("alerts")
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM notification_alert_state WHERE object_type=? AND object_id=? AND condition=?`, args...); err != nil {
			return err
		}
		if untold || stringField(a.Detail, "reason") == audit.AlertReplaced {
			return nil // Nobody heard of it, or the other alert has its own message.
		}
		m.Event = Resolved
		m.Subject = "Resolved: " + m.Object.Name
		m.Cause = &MessageCause{Code: m.Cause.Code, Severity: "info", Summary: "The alert is no longer open. It reported: " + m.Cause.Summary, Evidence: m.Cause.Evidence}
		m.NextAction = "No action is required unless the condition returns."
		if stringField(a.Detail, "reason") == audit.NotWatched {
			m.Cause.Summary = "VERNIMP does not warn about this any more. It reported: " + strings.TrimPrefix(m.Cause.Summary, "The alert is no longer open. It reported: ")
			m.NextAction = "VERNIMP does not know whether the certificate was renewed. No action is required if somebody else takes care of it."
		}
	} else if !firstLive && a.Detail["deviceWindow"] != "opened" && a.Action == "alert.updated" && m.Cause.Code == beforeCode && m.Cause.Severity == beforeSeverity {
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

// windowInvalid is the condition of a maintenance window that cannot be used.
// Without a suffix it is the one of a system, which holds the certificates that
// have none of their own there.
const (
	windowInvalid   = "delivery_window_invalid"
	windowFollowers = `SELECT DISTINCT certificate_id FROM bindings b WHERE consumer_id=?
		AND NOT EXISTS (SELECT 1 FROM delivery_windows w WHERE w.consumer_id=b.consumer_id AND w.certificate_id=b.certificate_id) ORDER BY certificate_id`
)

// openAlert is storedAlert for an alert that is still open. Who is affected by
// the window of a system changes without a new message, so it is read now.
func (s *Service) openAlert(ctx context.Context, q store.Querier, payload, condition string) (Message, error) {
	m, err := s.storedAlert(ctx, q, payload, condition)
	if err != nil || condition != windowInvalid || m.Object == nil {
		return m, err
	}
	rows, err := q.QueryContext(ctx, windowFollowers, m.Object.ID)
	if err != nil {
		return m, err
	}
	m.CertificateIDs, err = listRows(rows, func(r rowScanner) (v string, e error) { e = r.Scan(&v); return })
	return m, err
}

// storedAlert reads the message kept with an open alert. An alert that was
// opened by an older version can hold a text without a cause or a name; it
// gets the current text and keeps its classification.
func (s *Service) storedAlert(ctx context.Context, q store.Querier, payload, condition string) (Message, error) {
	var m Message
	if err := json.Unmarshal([]byte(payload), &m); err != nil {
		return m, err
	}
	if m.Object == nil || m.Cause == nil {
		return m, nil
	}
	untold := m.Cause.Summary == cause.Sentence(cause.Cause{Code: cause.Failed}, false)
	if !untold && m.Object.Name != m.Object.ID {
		return m, nil
	}
	detail := map[string]any{}
	for k, v := range m.Cause.Evidence {
		detail[k] = v
	}
	fresh, err := s.alert(ctx, q, m.Object.Type, m.Object.ID, condition, detail)
	if err != nil {
		return m, err
	}
	prefix, _, _ := strings.Cut(m.Subject, ": ")
	m.Object, m.Title, m.NextAction, m.URL = fresh.Object, fresh.Title, fresh.NextAction, fresh.URL
	if untold {
		m.Cause.Summary = fresh.Cause.Summary
	}
	m.Subject = prefix + ": " + m.Object.Name
	return m, nil
}

func (s *Service) route(ctx context.Context, tx *sql.Tx, m Message, condition *string) error {
	rs, err := rules(ctx, tx, ` WHERE EXISTS (SELECT 1 FROM notification_rule_channels rc WHERE rc.rule_id=r.id) ORDER BY r.id`)
	if err != nil || len(rs) == 0 {
		return err
	}
	var throttled bool
	sent := map[string]bool{}
	for i, r := range rs {
		if !slices.Contains(r.Events, m.Event) {
			continue
		}
		m, ok, err := r.limit(ctx, tx, m)
		if err != nil {
			return err
		}
		if !ok {
			continue
		}
		// The record of each channel limits the messages about silent computers.
		// Summaries have none and keep the hourly limit.
		recorded := aboutSilence(m) && r.Delivery != Collected
		if condition != nil && !throttled && !recorded {
			key := *condition
			if m.Event == Resolved {
				key += ":resolved" // keep one resolution without consuming the opening allowance
			}
			allowed, err := s.throttle(ctx, tx, *m.Object, key, m.OccurredAt)
			if err != nil {
				return err
			}
			if !allowed && aboutSilence(m) {
				continue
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
			m, err := forReaders(ctx, tx, rs, id, m)
			if err != nil {
				return err
			}
			var also []Rule
			if aboutSilence(m) {
				if also, err = alsoSending(ctx, tx, rs[i+1:], id, m); err != nil {
					return err
				}
			}
			msg, err := s.queueRule(ctx, tx, r, id, m, also...)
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

// alsoSending returns the rules that would send this message to the channel too.
func alsoSending(ctx context.Context, tx *sql.Tx, rs []Rule, channel string, m Message) (also []Rule, err error) {
	for _, r := range rs {
		if r.Delivery == Collected || !slices.Contains(r.Events, m.Event) || !slices.Contains(r.ChannelIDs, channel) {
			continue
		}
		if _, ok, err := r.limit(ctx, tx, m); err != nil {
			return nil, err
		} else if ok {
			also = append(also, r)
		}
	}
	return also, nil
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
		separator := "?"
		if strings.Contains(route, "?") {
			separator = "&"
		}
		link += separator + "linkHint=" + url.QueryEscape(s.linkHint)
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
	m := Message{Version: 1, Object: &o}
	code, cert, _ := strings.Cut(condition, ":")
	entry, _ := explain(code, kind, detail)
	summary := entry.summary
	m.Title, m.NextAction = entry.title, s.nextStep(code, kind, detail)
	bindingScoped := kind == "consumer" && (code == "live_stale" || code == "delivery_window_expiry" || code == "live_expiring")
	switch {
	case kind == "certificate":
		m.CertificateIDs = []string{id}
	case bindingScoped:
		// The suffix is a binding ID. Both live notifications and summaries
		// must follow only its certificate, including on shared consumers.
		var owner string
		err := q.QueryRowContext(ctx, `SELECT certificate_id FROM bindings WHERE id=? AND consumer_id=?`, cert, id).Scan(&owner)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return m, err
		}
		if owner != "" {
			m.CertificateIDs = []string{owner}
		}
	}
	object, err := describeObject(ctx, q, o, detail)
	if err != nil {
		return m, err
	}
	switch kind {
	case CustomerReport:
		object.route, cert = object.route+"/"+url.PathEscape(cert), "" // The suffix is a period.
	case "system":
		cert = "" // The suffix is a backup folder.
	}
	o.Name, m.removed = object.name, object.removed
	page, err := s.page(ctx, q, code, o, object.route, detail)
	if err != nil {
		return m, err
	}
	if bindingScoped && cert != "" && !object.removed {
		page += "?binding=" + url.QueryEscape(cert)
	}
	m.URL = s.consoleLink(page)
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
			if code == windowInvalid { // of the system
				query = windowFollowers
			}
		case "connection_profile":
			query = `SELECT DISTINCT certificate_id FROM bindings WHERE connection_profile_id=? ORDER BY certificate_id`
		case "monitored_endpoint":
			query = `SELECT certificate_id FROM monitored_endpoints WHERE id=? AND certificate_id IS NOT NULL`
		case "job":
			query = `SELECT c.id FROM jobs j LEFT JOIN deployments d ON d.id=j.subject_id JOIN certificates c ON c.id=COALESCE(d.certificate_id,j.subject_id) WHERE j.id=?`
		case "dns_record":
			query = `SELECT o.certificate_id FROM dns_records r JOIN acme_orders o ON o.id=r.order_id WHERE r.id=?`
		case "system_setup":
			query = `SELECT certificate_id FROM system_setups WHERE id=? AND certificate_id<>''`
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
	if code == "expiring" && kind == "certificate" && stringField(ev, "expires_at") == "" {
		v, err := store.CurrentVersion(ctx, q, id)
		if err != nil && !errors.Is(err, store.ErrNotFound) {
			return m, err
		}
		if err == nil && !v.NotAfter.IsZero() {
			ev["expires_at"] = v.NotAfter.UTC().Format(time.RFC3339)
		}
	}
	sev := "error"
	rolledBack := false
	var services, host, certificateName string
	switch code {
	case cause.ManualCSRReady, "chain_problem", "name_mismatch", "expiring", cause.UnmanagedExpiring, cause.RenewalUnseen, cause.FoundExpiring, "live_stale", "live_expiring", "delivery_window_expiry", "delivery_window_invalid", "renewal_not_extended", cause.ApprovalMissing, ApprovalDue, cause.HostIdentityExpiring, cause.HostIdentityCopied, cause.HostIdentityReturned, cause.NameUnreachable:
		sev = "warning"
		if (code == cause.ApprovalMissing || code == ApprovalDue) && cert != "" && cert == stringField(detail, "certificate") {
			certificateName = stringField(detail, "certificateName")
		}
	case cause.ADCSListUnknown:
		sev = "warning"
	case cause.SetupWaits:
		sev = "warning"
		who := map[string]any{}
		for _, key := range []string{"person", "system", "certificateName"} {
			who[key] = display(stringField(detail, key), 128)
		}
		summary = cause.Sentence(cause.Cause{Code: code, Evidence: who}, false)
	case cause.CAReissueWaits:
		sev = "warning"
		facts := map[string]any{}
		for _, key := range []string{"caProfile", "reissueState", "waits"} {
			facts[key] = display(stringField(detail, key), 256)
		}
		summary = cause.Sentence(cause.Cause{Code: code, Evidence: facts}, false)
	case cause.DiscoveryExpiring:
		sev = "warning"
		if days, ok := detail["expiringDays"].(int); ok {
			summary = fmt.Sprintf("The served certificate expires within %d days.", days)
		}
	case cause.DiscoveryCTExternal:
		summary = "Certificate Transparency reported unknown issuances for " + o.Name + "."
	case "device_identity":
		code = cause.DeviceIdentityChanged
	case "host_silent":
		if seen, err := time.Parse(time.RFC3339, stringField(detail, "lastSeen")); err == nil {
			summary += " Last contact: " + date(seen) + "."
		}
	case "approver_disabled":
		sev = "warning"
		if cert != "" {
			m.NextAction = "Ask a global administrator to re-confirm, replace or revoke the renewal approval."
		}
	case "issuance_failed":
		problem := orderProblem(detail)
		if problem.Code != "" {
			code, summary = problem.Code, problem.Summary
			maps.Copy(ev, problem.Evidence)
		}
		if problem.Next != "" {
			m.NextAction = problem.Next
		}
		if problem.Page != "" && !object.removed {
			m.URL = s.consoleLink(problem.Page)
		}
	case "not_serving":
		problem, deployment, err := s.servingProblem(ctx, q, id, cert)
		if err != nil {
			return m, err
		}
		if deployment != "" {
			if services, host, err = s.openPlaces(ctx, q, deployment); err != nil {
				return m, err
			}
		}
		ev = problem.Evidence
		switch problem.Code {
		case cause.ServedOtherCertificate:
			code, summary = problem.Code, "A live check found a different certificate."
			m.Title = "Endpoint does not serve the certificate"
		case cause.EndpointNotObservable:
			code, summary = problem.Code, "The TLS check did not return a certificate. Check DNS, connectivity and the listener."
			m.Title = "Could not check the endpoint certificate"
		}
		if binding := stringField(ev, "bindingId"); binding != "" && !object.removed {
			m.URL = s.consoleLink(page + "?binding=" + url.QueryEscape(binding))
		}
	case "deploy_failed":
		var deployment, state, typed, adapter string
		err := q.QueryRowContext(ctx, `SELECT d.id,d.state,d.failure_code,d.failure_evidence,c.name,u.adapter FROM deployments d
			JOIN consumers u ON u.id=d.consumer_id
			JOIN certificates c ON c.id=d.certificate_id WHERE d.consumer_id=? AND d.certificate_id=?
			AND NOT EXISTS (SELECT 1 FROM retired_deliveries r WHERE r.id=d.id)
			ORDER BY d.created_ms DESC,(d.failure_code<>'') DESC,d.rowid DESC LIMIT 1`, id, cert).Scan(&deployment, &state, &typed, newEvidence{&ev}, &certificateName, &adapter)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return m, err
		}
		if typed != "" {
			code, summary = typed, ""
			if slices.Contains(cause.HeldServices(), typed) {
				policy, err := store.GetPolicy(ctx, q)
				if err != nil {
					return m, err
				}
				m.NextAction = cause.HeldNext(policy.ContinueHeld)
			}
		}
		if deployment != "" {
			if services, host, err = s.openPlaces(ctx, q, deployment); err != nil {
				return m, err
			}
		}
		if state == "rolled_back" {
			places, err := store.ListDeploymentBindings(ctx, q, deployment)
			if err != nil {
				return m, err
			}
			deploy.ApplyProbePolicy(s.Adapters, adapter, places)
			m.Title = "Delivery failed and rollback could not be verified"
			m.NextAction = "Open the system and check the previous selection before attempting another delivery."
			if !slices.ContainsFunc(places, store.DeploymentBinding.RestoredUnverified) {
				rolledBack = true
				sev = "warning"
				m.Title = "Delivery failed and was rolled back"
				m.NextAction = "Open the system and choose Check live to see what the service serves."
			}
		}
		retry, reason := stringField(detail, "redelivery"), stringField(detail, "redeliveryReason")
		switch {
		case state == "rolling_back":
			m.NextAction = "VERNIMP requested restoration of the previous certificate. Open the system to check whether it succeeded."
		case retry == "scheduled":
			m.NextAction = "VERNIMP scheduled another attempt. Open the system to check the result."
		case retry == "held" && reason == "approval":
			m.NextAction = "An automatic attempt needed approval. Ask an administrator to review delivery on the system."
		default:
			if note := cause.RedeliveryNote(retry, reason); note != "" {
				m.NextAction = note
			}
		}
	case ConditionFailed:
		if reason := stringField(detail, "delivery_cause"); knownDeliveryCode.MatchString(reason) {
			ev["deliveryCause"] = reason
			switch reason {
			case "notification_auth_failed":
				summary = "The receiver refused authentication or access, or did not offer authentication. The notification could not be delivered."
			case "notification_outcome_unknown":
				summary = "The receiver may have accepted the notification."
				m.NextAction = "Check the destination before sending again to avoid a duplicate."
			case "notification_rejected":
				summary = "The receiver rejected the notification. Messages on this channel may not reach you."
			}
		}
	}
	// A producer may provide a structured classification for its own condition.
	// Never use its free-form alert message as the notification summary.
	if c := stringField(detail, "cause_code"); codePattern.MatchString(c) && c != code {
		specific, _ := explain(c, kind, detail)
		code, summary = c, specific.summary
		if specific.title != "" {
			m.Title = specific.title
		}
		if next := s.nextStep(c, kind, detail); next != "" {
			m.NextAction = next
		}
	}
	if m.NextAction == "" {
		m.NextAction = "Open the alert in the console and read its details."
	}
	switch severity := stringField(detail, "severity"); severity {
	case "error", "warning", "info":
		sev = severity
	}
	safe := evidence(ev)
	if certificateName != "" {
		safe["certificateName"] = display(certificateName, 128)
	}
	if summary == "" {
		causeEv := map[string]any{}
		for k, v := range safe {
			causeEv[k] = v
		}
		summary = cause.Sentence(cause.Cause{Code: code, Evidence: causeEv}, rolledBack)
		if _, known := explain(code, kind, detail); !known && summary == cause.Sentence(cause.Cause{Code: cause.Failed}, rolledBack) {
			// A newer producer than this table still says which condition it is.
			summary = "VERNIMP reports: " + strings.ReplaceAll(code, "_", " ") + "."
		}
	}
	if !codePattern.MatchString(code) {
		code = cause.Failed
	}
	if services != "" {
		safe["service"] = services
	}
	if host != "" {
		safe["host"] = host
	}
	if code == cause.UnmanagedExpiring {
		summary = unmanagedSummary(ev, o.Name, summary)
	}
	if code == cause.FoundExpiring {
		summary = foundSummary(ev, o.Name, summary)
	}
	m.Cause = &MessageCause{Code: code, Severity: sev, Summary: at(services, host, summary), Evidence: safe}
	switch {
	case code == ApprovalDue || code == cause.ApprovalMissing || code == cause.SetupWaits:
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
	for _, k := range []string{"due_at", "expires_at", "previous_expires_at", "renewal_starts_at", "issued_at", "next_attempt_at", "served_until"} {
		if t, err := time.Parse(time.RFC3339, stringField(ev, k)); err == nil {
			out[k] = t.UTC().Format(time.RFC3339)
		}
	}
	// A failed order names its provider. The page of the certificate does too.
	if v := stringField(ev, "dnsProfile"); v != "" {
		out["dnsProfile"] = display(v, 128)
	}
	if v := stringField(ev, "deliveryCause"); knownDeliveryCode.MatchString(v) {
		out["deliveryCause"] = v
	}
	return out
}

func eventID(rule string, t time.Time) string { return fmt.Sprintf("summary:%s:%d", rule, store.Ms(t)) }
