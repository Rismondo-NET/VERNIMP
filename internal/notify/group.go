package notify

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"slices"
	"strings"

	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

const (
	// From this many waiting alerts of one kind, a channel gets one message.
	groupFrom = 4
	// More alerts than this wait for the next message.
	groupLimit = 500
	groupShown = 50

	groupPrefix = "group:"
)

// A group is an outbox row of its own. Its route names the rows it stands for.
// They stay pending without a next attempt and take the outcome of the group,
// so reminders and history work as for messages sent one by one.
type groupRoute struct {
	Members []string `json:"members"`
	// Compares is true if the text says something about other computers.
	Compares bool `json:"compares,omitempty"`
}

func groupable(m Message) bool {
	switch m.Event {
	case Failure, Warning, ApprovalDue, Resolved:
		// An alert about a channel is handled on its own to avoid a loop.
		return m.Object != nil && m.Cause != nil && m.Object.Type != "notification_channel"
	}
	return false
}

// group replaces the waiting alerts of the same kind as the given message by
// one message. It returns the message to send: the group or the given one.
func (s *Service) group(ctx context.Context, tx *sql.Tx, id string) (string, error) {
	const waiting = `state='pending' AND next_ms<=? AND route_rule<>''`
	now := s.clk.Now()
	var channel, event, eventID, raw string
	var attempts int
	err := tx.QueryRowContext(ctx, `SELECT channel_id,event,event_id,payload,attempts FROM notification_outbox WHERE id=? AND `+waiting, id, store.Ms(now)).Scan(&channel, &event, &eventID, &raw, &attempts)
	if err == sql.ErrNoRows {
		return id, nil
	}
	if err != nil {
		return "", err
	}
	var first Message
	if err := json.Unmarshal([]byte(raw), &first); err != nil {
		return "", err
	}
	if !groupable(first) {
		return id, nil
	}
	reminder := strings.HasPrefix(eventID, "reminder:")
	from, limit, silence, wait := groupFrom, groupLimit, aboutSilence(first), silenceWait(first)
	if silence {
		limit = crowdLimit
		if event == Resolved {
			from = 2
		}
	}
	// One that is due, and still true, takes along those that only wait for
	// others, but none that waits for the end of its hour.
	// Messages of an earlier group that was split keep its attempts. They share
	// a message again, but not with those that have not been tried yet.
	rows, err := tx.QueryContext(ctx, `SELECT id,payload,next_ms<=? FROM notification_outbox WHERE channel_id=? AND event=? AND `+waiting+` AND next_ms<=max(?,created_ms+?) AND attempts=?
 AND (instr(event_id,'reminder:')=1)=? AND json_extract(payload,'$.object.type')=? AND json_extract(payload,'$.cause.code')=?
 AND coalesce(json_extract(payload,'$.title'),'')=? AND coalesce(json_extract(payload,'$.next_action'),'')=?
 ORDER BY rowid LIMIT ?`, store.Ms(now), channel, event, store.Ms(now.Add(wait)), store.Ms(now), wait.Milliseconds(), attempts, reminder, first.Object.Type, first.Cause.Code, first.Title, first.NextAction, limit)
	if err != nil {
		return "", err
	}
	type member struct {
		id  string
		m   Message
		due bool
	}
	list, err := listRows(rows, func(r rowScanner) (v member, err error) {
		var body string
		if err = r.Scan(&v.id, &body, &v.due); err == nil {
			err = json.Unmarshal([]byte(body), &v.m)
		}
		return
	})
	if err != nil || len(list) < from {
		return id, err
	}
	members, due, limited := list[:0], false, false
	for _, v := range list {
		// A message that no longer qualifies is cancelled on its own turn. Those
		// about silent computers can be thousands and end here, except the given one.
		by, ok, err := s.eligible(ctx, tx, v.id, false)
		if err == nil && !ok && silence && v.id != id {
			err = s.withdraw(ctx, tx, v.id)
		}
		if err != nil {
			return "", err
		}
		if ok {
			members, due, limited = append(members, v), due || v.due, limited || by.limited()
		}
	}
	if len(members) < from || !due {
		return id, nil
	}
	first = members[0].m // the oldest message may no longer qualify
	c := MessageCause{Code: first.Cause.Code, Severity: first.Cause.Severity, Summary: first.Cause.Summary}
	g := AlertGroup{Count: len(members), Truncated: len(members) > groupShown}
	m := Message{Version: 1, Event: event, EventID: groupPrefix + store.NewID("nevent"), OccurredAt: first.OccurredAt, Title: first.Title, NextAction: first.NextAction,
		URL: s.consoleLink("alerts"), Cause: &c, Group: &g}
	verb, _, _ := strings.Cut(first.Subject, ": ")
	m.Subject = fmt.Sprintf("%s: %d %s", verb, len(members), objectWords[first.Object.Type].many())
	var ids, objects []string
	for i, v := range members {
		ids, objects = append(ids, v.id), append(objects, v.m.Object.ID)
		if v.m.Cause.Summary != c.Summary {
			// The details differ. They follow for each object.
			if event == Resolved {
				c.Summary = "These alerts are no longer open."
			} else if entry, _ := explain(c.Code, first.Object.Type, nil); entry.summary != "" {
				c.Summary = entry.summary
			} else {
				c.Summary = "Several alerts of the same kind are open."
			}
		}
		for _, cert := range v.m.CertificateIDs {
			if !slices.Contains(m.CertificateIDs, cert) {
				m.CertificateIDs = append(m.CertificateIDs, cert)
			}
		}
		if i < groupShown {
			g.Alerts = append(g.Alerts, DigestItem{Object: *v.m.Object, Detail: v.m.Cause.Summary, At: v.m.OccurredAt, URL: v.m.URL, Cause: v.m.Cause})
		}
	}
	if silence {
		if err := s.sayTogether(ctx, tx, &m, objects, limited); err != nil {
			return "", err
		}
	}
	lead, err := s.queue(ctx, tx, channel, "system", m)
	if err != nil {
		return "", err
	}
	route, err := jsonText(groupRoute{Members: ids, Compares: silence && event != Resolved && !limited})
	if err != nil {
		return "", err
	}
	if _, err := tx.ExecContext(ctx, `UPDATE notification_outbox SET route_rule=?,attempts=? WHERE id=?`, route, attempts, lead); err != nil {
		return "", err
	}
	_, err = tx.ExecContext(ctx, `UPDATE notification_outbox SET next_ms=NULL,updated_ms=?
 WHERE id IN (SELECT value FROM json_each(?,'$.members'))`, store.Ms(now), route)
	return lead, err
}

// groupEligible rechecks every message of a group before each attempt. A text
// that compares with other computers is not for a limited rule.
func (s *Service) groupEligible(ctx context.Context, tx *sql.Tx, route string, repeat bool) (bool, error) {
	var g groupRoute
	if err := json.Unmarshal([]byte(route), &g); err != nil {
		return false, err
	}
	for _, id := range g.Members {
		if by, ok, err := s.eligible(ctx, tx, id, repeat); err != nil || !ok || g.Compares && by.limited() {
			return false, err
		}
	}
	return true, nil
}

// releaseGroup sends the messages of a cancelled group on their own again. The
// attempts of the group count for each of them.
func (s *Service) releaseGroup(ctx context.Context, tx *sql.Tx, id string) error {
	now := store.Ms(s.clk.Now())
	if _, err := tx.ExecContext(ctx, `UPDATE notification_outbox SET next_ms=?,updated_ms=?,attempts=max(attempts,(SELECT attempts FROM notification_outbox WHERE id=?))
 WHERE state='pending' AND id IN (
 SELECT j.value FROM notification_outbox g,json_each(g.route_rule,'$.members') j WHERE g.id=? AND g.state='cancelled' AND instr(g.event_id,?)=1)`, now, now, id, id, groupPrefix); err != nil {
		return err
	}
	_, err := tx.ExecContext(ctx, `UPDATE notification_outbox SET route_rule='' WHERE id=? AND state='cancelled' AND instr(event_id,?)=1`, id, groupPrefix)
	return err
}

// settleGroups gives the messages of finished groups the outcome of the group.
func (s *Service) settleGroups(ctx context.Context, tx *sql.Tx) error {
	const waiting = `SELECT m.id FROM json_each(%s,'$.members') j JOIN notification_outbox m ON m.id=j.value WHERE m.state='pending' AND m.next_ms IS NULL`
	rows, err := tx.QueryContext(ctx, `SELECT g.state,g.event,g.result,g.route_rule FROM notification_outbox g
 WHERE instr(g.event_id,?)=1 AND g.route_rule<>'' AND g.next_ms IS NULL AND g.state<>'sending' AND EXISTS(`+fmt.Sprintf(waiting, "g.route_rule")+`) ORDER BY g.rowid`, groupPrefix)
	if err != nil {
		return err
	}
	type settled struct{ state, event, result, route string }
	list, err := listRows(rows, func(r rowScanner) (v settled, err error) {
		err = r.Scan(&v.state, &v.event, &v.result, &v.route)
		return
	})
	if err != nil {
		return err
	}
	now := s.clk.Now()
	members := fmt.Sprintf(waiting, "?")
	for _, v := range list {
		if v.state == Sent {
			v.result, err = jsonText(Result{State: Sent, Steps: []Step{},
				Cause: &MessageCause{Code: "notification_grouped", Severity: "info", Summary: "Sent in one message with other alerts of the same kind."}})
			if err != nil {
				return err
			}
			if v.event == Failure {
				if err := scheduleReminders(ctx, tx, now, members, v.route); err != nil {
					return err
				}
			}
		}
		if _, err := tx.ExecContext(ctx, `UPDATE notification_outbox SET state=?,result=?,updated_ms=? WHERE id IN (`+members+`)`, v.state, v.result, store.Ms(now), v.route); err != nil {
			return err
		}
	}
	return nil
}
