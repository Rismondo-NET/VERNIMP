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

// againAfter is when a summary that no attempt could deliver is written afresh.
const againAfter = 6 * time.Hour

// missedSummaries are the newest summaries of a rule on a channel that were
// given up. A new one follows after a while, or as soon as a person has tested
// the channel with success. The regular one replaces it. One that may have
// arrived, as an attempt before the last ended without an answer, is not missed.
const missedSummaries = `SELECT rc.rule_id,rc.channel_id FROM notification_rule_channels rc
 JOIN notification_rules r ON r.id=rc.rule_id AND r.next_ms>?1
 JOIN notification_channels c ON c.id=rc.channel_id AND c.deleted=0
 JOIN notification_outbox o ON o.rowid=(` + newestSummary + `)
 WHERE o.state='parked' AND o.unknown_repeats=0 AND o.created_ms>=r.since_ms AND (o.updated_ms<=?2 OR EXISTS(
  SELECT 1 FROM notification_outbox t WHERE t.channel_id=rc.channel_id AND t.event='test' AND t.state='sent' AND t.updated_ms>=o.updated_ms))`

// newestSummary finds the last summary of the rule rc on its channel.
const newestSummary = `SELECT n.rowid FROM notification_outbox n WHERE n.channel_id=rc.channel_id AND n.event='summary'
  AND n.event_id>='summary:'||rc.rule_id||':' AND n.event_id<'summary:'||rc.rule_id||';' ORDER BY n.created_ms DESC,n.rowid DESC LIMIT 1`

// schedule writes the summaries whose time has come. The overview is read
// before the transaction, which then checks that it is still the right one.
func (s *Service) schedule(ctx context.Context) error {
	now := s.clk.Now().Truncate(time.Millisecond) // as stored: the next one starts exactly here
	due, err := rules(ctx, s.db.SQL(), ` WHERE r.next_ms<=? ORDER BY r.next_ms,r.id LIMIT 16`, store.Ms(now))
	if err != nil {
		return err
	}
	rows, err := s.db.SQL().QueryContext(ctx, missedSummaries, store.Ms(now), store.Ms(now.Add(-againAfter)))
	if err != nil {
		return err
	}
	missed, err := listRows(rows, func(r rowScanner) (m [2]string, err error) { return m, r.Scan(&m[0], &m[1]) })
	if err != nil {
		return err
	}
	for _, r := range due {
		if err := s.scheduleSummary(ctx, r, now, r.ChannelIDs); err != nil {
			return err
		}
	}
	for _, m := range missed {
		r, err := s.Rule(ctx, m[0])
		if errors.Is(err, store.ErrNotFound) {
			continue
		}
		if err != nil {
			return err
		}
		if err := s.scheduleSummary(ctx, r, now, m[1:]); err != nil {
			return err
		}
	}
	return nil
}

// after is the time of the summary that follows one that is written now. That
// one covers what happened until now, however late it is: missed slots
// are one summary, and one that was given up follows between two slots.
func (r Rule) after(now time.Time) (time.Time, error) {
	if r.NextAt.After(now) {
		return *r.NextAt, nil
	}
	return r.Schedule.next(now)
}

// summaryStart is the end of the last summary that this channel accepted.
func summaryStart(ctx context.Context, q store.Querier, rule, channel string) (time.Time, error) {
	var from int64
	err := q.QueryRowContext(ctx, `SELECT max(r.since_ms,coalesce(rc.summary_through_ms,0)) FROM notification_rules r
 JOIN notification_rule_channels rc ON rc.rule_id=r.id AND rc.channel_id=? WHERE r.id=?`, channel, rule).Scan(&from)
	return store.T(from), notFound(err)
}

func (s *Service) scheduleSummary(ctx context.Context, r Rule, now time.Time, channels []string) error {
	overviews := map[string]*Overview{}
	if r.Plain() && s.Overview != nil {
		next, err := r.after(now)
		if err != nil {
			return err
		}
		for _, channel := range channels {
			from, err := summaryStart(ctx, s.db.SQL(), r.ID, channel)
			if errors.Is(err, store.ErrNotFound) {
				return nil // changed just now
			}
			if err != nil {
				return err
			}
			if overviews[channel], err = s.readOverview(ctx, r, OverviewWindow{From: from, Through: now, Next: next, Channel: channel}); err != nil {
				return err
			}
		}
	}
	return s.db.Tx(ctx, func(tx *sql.Tx) error {
		current, err := ruleRow(tx.QueryRowContext(ctx, selectRule+` WHERE r.id=?`, r.ID))
		if errors.Is(err, store.ErrNotFound) {
			return nil
		}
		if err != nil {
			return err
		}
		// Somebody changed the rule while its mail was written. The next tick
		// writes the one that they want.
		before, err := jsonText(r)
		if err != nil {
			return err
		}
		if after, err := jsonText(current); err != nil || after != before {
			return err
		}
		return s.scheduleRule(ctx, tx, r, now, channels, overviews)
	})
}

func (s *Service) scheduleRule(ctx context.Context, tx *sql.Tx, r Rule, now time.Time, channels []string, overviews map[string]*Overview) error {
	next, err := r.after(now)
	if err != nil {
		return err
	}
	if slices.Contains(r.Events, ExpiryDigest) {
		return s.scheduleExpiryDigest(ctx, tx, r, now, next)
	}
	// Let any in-flight send record its outcome before replacing its digest.
	var sending bool
	prefix := "summary:" + r.ID + ":"
	if err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM notification_outbox WHERE event='summary' AND instr(event_id,?)=1 AND state='sending')`, prefix).Scan(&sending); err != nil || sending {
		return err
	}
	all, err := rules(ctx, tx, ` ORDER BY r.id`)
	if err != nil {
		return err
	}
	for _, channel := range channels {
		start, err := summaryStart(ctx, tx, r.ID, channel)
		if err != nil {
			return err
		}
		// Only the newest summary should remain eligible.
		if err := stopWaiting(ctx, tx, now, "notification_summary_superseded", "A newer summary covers this period.",
			`channel_id=? AND event='summary' AND instr(event_id,?)=1`, channel, prefix); err != nil {
			return err
		}
		d, err := s.digest(ctx, tx, r, start, now, next)
		if err != nil {
			return err
		}
		d.OpenAlerts = withoutChannel(d.OpenAlerts, channel)
		d.CollectedEvents = withoutChannel(d.CollectedEvents, channel)
		for _, items := range [][]DigestItem{d.OpenAlerts, d.CollectedEvents} {
			for i, item := range items {
				if item.Object.Type != "certificate" {
					continue
				}
				m, err := forReaders(ctx, tx, all, channel, Message{Object: &item.Object, CertificateIDs: []string{item.Object.ID}, Cause: item.Cause, URL: item.URL})
				if err != nil {
					return err
				}
				items[i].URL = m.URL
			}
		}
		m := Message{Version: 1, Event: Summary, EventID: eventID(r.ID, now), OccurredAt: now, Subject: "VERNIMP summary: " + r.Name,
			URL: s.consoleLink("alerts"), Summary: &d}
		if o := overviews[channel]; o != nil {
			m.Subject, m.URL, m.Overview = o.subject(), s.consoleLink("overview"), o
		}
		if _, err := s.queueRule(ctx, tx, r, channel, m); err != nil {
			return err
		}
	}
	// One that was missed leaves the schedule as it is.
	_, err = tx.ExecContext(ctx, `UPDATE notification_rules SET next_ms=? WHERE id=?`, store.Ms(next), r.ID)
	return err
}

// stopWaiting ends the messages that still wait for an attempt. One that the
// receiver may have accepted stays unknown, and nobody repeats it.
func stopWaiting(ctx context.Context, tx *sql.Tx, now time.Time, code, reason, where string, args ...any) error {
	_, err := tx.ExecContext(ctx, `UPDATE notification_outbox SET next_ms=NULL,updated_ms=?,state=CASE WHEN state='unknown' THEN state ELSE 'cancelled' END,
 result=CASE WHEN state='unknown' THEN result ELSE json_object('state','cancelled','steps',json('[]'),'cause',json_object('code',?,'severity','info','summary',?)) END
 WHERE state IN ('pending','retrying','unknown') AND next_ms IS NOT NULL AND `+where, append([]any{store.Ms(now), code, reason}, args...)...)
	return err
}

// stopSummaries ends what waits of a rule for channels that it no longer has.
func stopSummaries(ctx context.Context, tx *sql.Tx, now time.Time, rule string, channels []string) error {
	return stopWaiting(ctx, tx, now, "notification_route_changed", "The summary was turned off before delivery.",
		`event IN ('summary','expiry_digest') AND instr(event_id,':'||?||':')>0 AND channel_id NOT IN (SELECT value FROM json_each(?))`, rule, store.JSONString(channels))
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

// servicesFirst puts the certificates of clients and devices behind the others.
// A section ends after some entries, and a thousand phones must not push a
// server out of it.
func servicesFirst(ctx context.Context, q store.Querier, items []DigestItem) error {
	if len(items) <= sectionLimit {
		return nil
	}
	categories, err := store.Categories(ctx, q, nil)
	device := func(i DigestItem) int {
		if store.CategoryOf(categories, i.Object.ID) == store.Devices {
			return 1
		}
		return 0
	}
	slices.SortStableFunc(items, func(a, b DigestItem) int { return device(a) - device(b) })
	return err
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
		limit := sectionLimit + 1
		if kind == "certificate" {
			limit = -1 // see servicesFirst
		}
		rows, err := q.QueryContext(ctx, query+` LIMIT ?`, append(args, limit)...)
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
		if err == nil && kind == "certificate" {
			err = servicesFirst(ctx, q, items)
		}
		if len(items) > sectionLimit {
			d.Truncated = true
			items = items[:sectionLimit]
		}
		return items, err
	}
	kinds := s.Adapters.ReadBackOnlyKinds()
	d.Renewals, err = section("certificate", `SELECT c.id,c.name,CASE
   WHEN EXISTS (SELECT 1 FROM scep_requests WHERE certificate_id=c.id) THEN 'Issued for a device. Device installation is unconfirmed'
   WHEN EXISTS (SELECT 1 FROM notification_renewal_bindings b WHERE b.version_id=n.version_id AND `+notProbed+`)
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
  FROM certificates c JOIN versions v ON v.id=`+store.CurrentVersionID+`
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
		out = append(out, DigestItem{Object: *m.Object, Detail: m.Subject, At: store.T(e.at), URL: m.URL, Cause: m.Cause})
	}
	if out, err = s.joinSilence(ctx, q, out, r.limited()); err != nil {
		return nil, err
	}
	return cutSection(out, truncated), nil
}

func (s *Service) collectedDigestEvents(ctx context.Context, q store.Querier, rule Rule, from, due int64, truncated *bool) ([]DigestItem, error) {
	rows, err := q.QueryContext(ctx, `SELECT payload FROM notification_collected WHERE rule_id=? AND occurred_ms>=? AND occurred_ms<?
 ORDER BY occurred_ms,event_id LIMIT ?`, rule.ID, from, due, crowdLimit+1)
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
	if len(messages) > crowdLimit {
		*truncated, messages = true, messages[:crowdLimit]
	}
	items := []DigestItem{}
	for _, m := range messages {
		m, ok, err := rule.limit(ctx, q, m)
		if err != nil {
			return nil, err
		}
		if ok {
			items = append(items, DigestItem{Object: *m.Object, Detail: m.Subject, At: m.OccurredAt, URL: m.URL, Cause: m.Cause, event: m.Event})
		}
	}
	if items, err = s.joinSilenceEvents(ctx, q, items); err != nil {
		return nil, err
	}
	return cutSection(items, truncated), nil
}

func cutSection(items []DigestItem, truncated *bool) []DigestItem {
	if len(items) > sectionLimit {
		*truncated = true
		items = items[:sectionLimit]
	}
	return items
}
