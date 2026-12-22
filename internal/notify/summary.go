package notify

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// Bound the size of each section, keeping the complete history in the console.
const sectionLimit = 100

func (s *Service) schedule(ctx context.Context) error {
	now := s.clk.Now()
	var found bool
	if err := s.db.SQL().QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM notification_rules WHERE next_ms<=?)`, store.Ms(now)).Scan(&found); err != nil || !found {
		return err
	}
	return s.db.Tx(ctx, func(tx *sql.Tx) error {
		rs, err := rules(ctx, tx, ` WHERE r.next_ms<=? ORDER BY r.next_ms,r.id LIMIT 16`, store.Ms(now))
		if err != nil {
			return err
		}
		for _, r := range rs {
			if err := s.scheduleRule(ctx, tx, r, now); err != nil {
				return err
			}
		}
		return nil
	})
}

func (s *Service) scheduleRule(ctx context.Context, tx *sql.Tx, r Rule, now time.Time) error {
	due := *r.NextAt
	next, err := r.Schedule.next(due)
	if err != nil {
		return err
	}
	if !next.After(now) {
		// Collapse missed slots into one digest. Compute future windows
		// from the next actual slot, not a date before the service restarted.
		due = now
		next, err = r.Schedule.next(now)
		if err != nil {
			return err
		}
	}
	if slices.Contains(r.Events, ExpiryDigest) {
		return s.scheduleExpiryDigest(ctx, tx, r, now, due, next)
	}
	var from int64
	if err := tx.QueryRowContext(ctx, `SELECT since_ms FROM notification_rules WHERE id=?`, r.ID).Scan(&from); err != nil {
		return err
	}
	// Let any in-flight send record its outcome before replacing its digest.
	var sending bool
	prefix := "summary:" + r.ID + ":"
	if err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM notification_outbox WHERE event='summary' AND instr(event_id,?)=1 AND state='sending')`, prefix).Scan(&sending); err != nil || sending {
		return err
	}
	for _, channel := range r.ChannelIDs {
		var accepted sql.NullInt64
		if err := tx.QueryRowContext(ctx, `SELECT summary_through_ms FROM notification_rule_channels WHERE rule_id=? AND channel_id=?`, r.ID, channel).Scan(&accepted); err != nil {
			return err
		}
		start := from
		if accepted.Valid {
			start = max(start, accepted.Int64)
		}
		// Only the newest summary should remain eligible.
		if _, err := tx.ExecContext(ctx, `UPDATE notification_outbox SET state='cancelled',next_ms=NULL,updated_ms=?,
 result='{"state":"cancelled","steps":[],"cause":{"code":"notification_summary_superseded","severity":"info","summary":"A newer summary covers this period."}}'
 WHERE channel_id=? AND event='summary' AND instr(event_id,?)=1 AND state IN ('pending','retrying','unknown') AND next_ms IS NOT NULL`, store.Ms(now), channel, prefix); err != nil {
			return err
		}
		d, err := s.digest(ctx, tx, r, store.T(start), due, next)
		if err != nil {
			return err
		}
		d.OpenAlerts = withoutChannel(d.OpenAlerts, channel)
		d.CollectedEvents = withoutChannel(d.CollectedEvents, channel)
		m := Message{Version: 1, Event: Summary, EventID: eventID(r.ID, due), OccurredAt: due, Subject: "VERNIMP summary: " + r.Name,
			URL: s.consoleLink("alerts"), Summary: &d}
		if _, err := s.queueRule(ctx, tx, r, channel, m); err != nil {
			return err
		}
	}
	_, err = tx.ExecContext(ctx, `UPDATE notification_rules SET next_ms=? WHERE id=?`, store.Ms(next), r.ID)
	return err
}

func recordSummaryAccepted(ctx context.Context, tx *sql.Tx, a attempt) error {
	key, ok := strings.CutPrefix(a.m.EventID, "summary:")
	rule, _, valid := strings.Cut(key, ":")
	if !ok || !valid || a.m.Summary == nil {
		return nil
	}
	through := store.Ms(a.m.Summary.Through)
	// Do not move a replacement rule's fresh collection window back to one
	// of the old rule's periods.
	if _, err := tx.ExecContext(ctx, `UPDATE notification_rule_channels SET summary_through_ms=?
 WHERE rule_id=? AND channel_id=? AND (summary_through_ms IS NULL OR summary_through_ms<?)
 AND EXISTS (SELECT 1 FROM notification_rules WHERE id=? AND since_ms<?)`, through, rule, a.channel, through, rule, through); err != nil {
		return err
	}
	_, err := tx.ExecContext(ctx, `DELETE FROM notification_collected WHERE rule_id=? AND occurred_ms<(
 SELECT MIN(rc.summary_through_ms) FROM notification_rule_channels rc WHERE rc.rule_id=?
 HAVING COUNT(*)=COUNT(rc.summary_through_ms))`, rule, rule)
	return err
}

func withoutChannel(items []DigestItem, channel string) []DigestItem {
	return slices.DeleteFunc(slices.Clone(items), func(i DigestItem) bool { return i.Object.Type == "notification_channel" && i.Object.ID == channel })
}

func (s *Service) digest(ctx context.Context, q store.Querier, r Rule, from, due, next time.Time) (Digest, error) {
	d := Digest{From: from, Through: due, Next: next, AuditHead: AuditHead{Hash: audit.GenesisHash}}
	fromMS, dueMS, nextMS := store.Ms(from), store.Ms(due), store.Ms(next)
	scope, err := r.certificateScope(ctx, q)
	if err != nil {
		return d, err
	}
	allow := ` AND (?='[]' OR c.id IN (SELECT value FROM json_each(?))) `
	section := func(kind, query string, args ...any) ([]DigestItem, error) {
		rows, err := q.QueryContext(ctx, query+` LIMIT 101`, args...)
		if err != nil {
			return nil, err
		}
		items, err := listRows(rows, func(row rowScanner) (DigestItem, error) {
			var i DigestItem
			var ms int64
			i.Object.Type = kind
			err := row.Scan(&i.Object.ID, &i.Object.Name, &i.Detail, &ms)
			i.Object.Name, i.Detail = display(i.Object.Name, 128), display(i.Detail, 128)
			i.At, i.URL = store.T(ms), s.link(i.Object)
			return i, err
		})
		if len(items) > sectionLimit {
			d.Truncated = true
			items = items[:sectionLimit]
		}
		return items, err
	}
	kinds := s.Adapters.ReadBackOnlyKinds()
	d.Renewals, err = section("certificate", `SELECT c.id,c.name,CASE WHEN EXISTS (SELECT 1 FROM notification_renewal_bindings b WHERE b.version_id=n.version_id AND `+notProbed+`)
   THEN 'Renewed; bound, not probed (no endpoint)' ELSE 'Renewed and required deliveries verified' END,n.completed_ms
  FROM notification_renewals n JOIN certificates c ON c.id=n.certificate_id WHERE n.completed_ms>=? AND n.completed_ms<?`+allow+`ORDER BY n.completed_ms,n.version_id`, kinds, fromMS, dueMS, scope, scope)
	if err != nil {
		return d, err
	}
	d.Deliveries, err = section("deployment", `SELECT d.id,c.name||' on '||coalesce(u.removed_name,u.name),'Verified on the wire',d.verified_ms
  FROM deployments d JOIN certificates c ON c.id=d.certificate_id JOIN consumers u ON u.id=d.consumer_id
  WHERE d.stage='verified' AND NOT EXISTS (SELECT 1 FROM deployment_bindings p WHERE p.deployment_id=d.id
    AND json_array(u.adapter,p.kind) IN (SELECT value FROM json_each(?))) AND d.verified_ms>=? AND d.verified_ms<?
  AND (?='' OR u.owner_team_id=?) AND (?='' OR u.environment=?)`+allow+`ORDER BY d.verified_ms,d.id`, kinds, fromMS, dueMS, r.TeamID, r.TeamID, r.Environment, r.Environment, scope, scope)
	if err != nil {
		return d, err
	}
	// A single-use approval can name the certificate in its structured object list.
	d.UpcomingApprovals, err = section("approval", `SELECT a.id,COALESCE(c.name,a.id),CASE a.kind WHEN 'standing' THEN 'Standing approval ends' ELSE 'Single-use approval ends' END,a.expires_ms
  FROM approvals a LEFT JOIN certificates c ON c.id=COALESCE(NULLIF(a.certificate_id,''),
   (SELECT json_extract(value,'$.id') FROM json_each(a.objects) WHERE json_extract(value,'$.type')='certificate' LIMIT 1))
  WHERE a.state='active' AND a.superseded_by='' AND NOT (a.kind='standing' AND a.expires_ms=0)
    AND a.expires_ms>=? AND a.expires_ms<?`+allow+`
    AND (?='[]' OR NOT EXISTS (SELECT 1 FROM json_each(a.objects) obj WHERE json_extract(obj.value,'$.type')='certificate'
      AND json_extract(obj.value,'$.id') NOT IN (SELECT value FROM json_each(?))))
    ORDER BY a.expires_ms,a.id`, dueMS, nextMS, scope, scope, scope, scope)
	if err != nil {
		return d, err
	}
	d.UpcomingExpiries, err = section("certificate", `SELECT c.id,c.name,'Newest certificate version expires',v.not_after_ms
  FROM certificates c JOIN versions v ON v.id=(SELECT id FROM versions WHERE certificate_id=c.id ORDER BY created_ms DESC,rowid DESC LIMIT 1)
  WHERE c.archived=0 AND v.not_after_ms>=? AND v.not_after_ms<?`+allow+`ORDER BY v.not_after_ms,c.id`, dueMS, nextMS, scope, scope)
	if err != nil {
		return d, err
	}
	d.OpenAlerts, err = s.openDigestAlerts(ctx, q, r, &d.Truncated)
	if err != nil {
		return d, err
	}
	d.CollectedEvents, err = s.collectedDigestEvents(ctx, q, r, fromMS, dueMS, &d.Truncated)
	if err != nil {
		return d, err
	}
	err = q.QueryRowContext(ctx, `SELECT seq,hash FROM audit_log ORDER BY seq DESC LIMIT 1`).Scan(&d.AuditHead.Seq, &d.AuditHead.Hash)
	if errors.Is(err, sql.ErrNoRows) {
		err = nil
	}
	return d, err
}

func (s *Service) openDigestAlerts(ctx context.Context, q store.Querier, r Rule, truncated *bool) ([]DigestItem, error) {
	rows, err := q.QueryContext(ctx, `SELECT a.object_type,a.object_id,a.condition,a.opened_ms,COALESCE(f.payload,'') FROM alerts a
 LEFT JOIN notification_alert_state f ON f.object_type=a.object_type AND f.object_id=a.object_id AND f.condition=a.condition
 WHERE a.state='open' ORDER BY a.opened_ms,a.id`)
	if err != nil {
		return nil, err
	}
	// Close the cursor before querying the same transaction for older, unclassified alerts.
	type entry struct {
		kind, id, condition, payload string
		at                           int64
	}
	list, err := listRows(rows, func(row rowScanner) (e entry, err error) {
		err = row.Scan(&e.kind, &e.id, &e.condition, &e.at, &e.payload)
		return
	})
	if err != nil {
		return nil, err
	}
	out := []DigestItem{}
	for _, e := range list {
		var m Message
		if e.payload != "" {
			m, err = s.storedAlert(ctx, q, e.payload, e.condition)
		} else {
			m, err = s.alert(ctx, q, e.kind, e.id, e.condition, nil)
		}
		if err != nil {
			return nil, err
		}
		m, ok, err := r.limit(ctx, q, m)
		if err != nil {
			return nil, err
		}
		if !ok {
			continue
		}
		if len(out) == sectionLimit {
			*truncated = true
			break
		}
		out = append(out, DigestItem{Object: *m.Object, Detail: m.Subject, At: store.T(e.at), URL: m.URL, Cause: m.Cause})
	}
	return out, nil
}

func (s *Service) collectedDigestEvents(ctx context.Context, q store.Querier, rule Rule, from, due int64, truncated *bool) ([]DigestItem, error) {
	rows, err := q.QueryContext(ctx, `SELECT payload FROM notification_collected WHERE rule_id=? AND occurred_ms>=? AND occurred_ms<?
 ORDER BY occurred_ms,event_id LIMIT ?`, rule.ID, from, due, sectionLimit+1)
	if err != nil {
		return nil, err
	}
	messages, err := listRows(rows, func(row rowScanner) (Message, error) {
		var raw string
		var m Message
		if err := row.Scan(&raw); err != nil {
			return m, err
		}
		if err := json.Unmarshal([]byte(raw), &m); err != nil {
			return m, err
		}
		if m.Object == nil {
			return m, fmt.Errorf("collected event has no object")
		}
		return m, nil
	})
	if err != nil {
		return nil, err
	}
	if len(messages) > sectionLimit {
		*truncated = true
		messages = messages[:sectionLimit]
	}
	items := []DigestItem{}
	for _, m := range messages {
		m, ok, err := rule.limit(ctx, q, m)
		if err != nil {
			return nil, err
		}
		if ok {
			items = append(items, DigestItem{Object: *m.Object, Detail: m.Subject, At: m.OccurredAt, URL: m.URL, Cause: m.Cause})
		}
	}
	return items, nil
}
