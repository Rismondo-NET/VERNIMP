package notify

import (
	"context"
	"database/sql"
	"slices"
	"strings"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// stillOpen starts the subject of a reminder.
const stillOpen = "Still open: "

func canRemind(m Message) bool {
	return m.Event == Failure && m.Object != nil && m.Cause != nil && m.Cause.Severity == "error" &&
		m.Cause.Code != "expired" && !strings.HasSuffix(m.Cause.Code, "_expired")
}

// Remember the last message, never its body. Only an accepted send can
// start the next interval. Ambiguous or failed sends belong to the outbox.
func trackFailure(ctx context.Context, tx *sql.Tx, m Message, condition, channel, id string) error {
	_, err := tx.ExecContext(ctx, `INSERT INTO notification_reminders(object_type,object_id,condition,channel_id,message_id)
 VALUES(?,?,?,?,?) ON CONFLICT(object_type,object_id,condition,channel_id)
 DO UPDATE SET message_id=excluded.message_id,due_ms=NULL`, m.Object.Type, m.Object.ID, condition, channel, id)
	return err
}

// scheduleReminders starts the interval of accepted failures. messages is a
// placeholder or a query written in the source.
func scheduleReminders(ctx context.Context, tx *sql.Tx, now time.Time, messages string, arg any) error {
	_, err := tx.ExecContext(ctx, `UPDATE notification_reminders SET due_ms=? WHERE message_id IN (`+messages+`)`, store.Ms(now.Add(time.Hour)), arg)
	return err
}

func (s *Service) releaseReminders(ctx context.Context, tx *sql.Tx, now time.Time) error {
	rows, err := tx.QueryContext(ctx, `SELECT n.channel_id,n.condition,n.message_id,f.payload,o.updated_ms
 FROM notification_reminders n JOIN notification_alert_state f USING(object_type,object_id,condition)
 JOIN alerts a USING(object_type,object_id,condition)
 JOIN notification_outbox o ON o.id=n.message_id
 WHERE n.due_ms<=? AND a.state='open' AND f.severity='error' AND o.state='sent'
 ORDER BY n.due_ms,n.rowid LIMIT ?`, store.Ms(now), crowdLimit)
	if err != nil {
		return err
	}
	type cursor struct {
		channel, condition, id, payload string
		accepted                        int64
	}
	due, err := listRows(rows, func(row rowScanner) (c cursor, err error) {
		err = row.Scan(&c.channel, &c.condition, &c.id, &c.payload, &c.accepted)
		return
	})
	if err != nil || len(due) == 0 {
		return err
	}
	rs, err := rules(ctx, tx, ` ORDER BY r.id`)
	if err != nil {
		return err
	}
	for _, c := range due {
		m, err := s.openAlert(ctx, tx, c.payload, c.condition)
		if err != nil {
			return err
		}
		var selected Rule
		var allowed Message
		var next time.Time
		for _, r := range rs {
			if r.ReminderHours == 0 || !canRemind(m) || !slices.Contains(r.ChannelIDs, c.channel) {
				continue
			}
			limited, ok, err := r.limit(ctx, tx, m)
			if err != nil {
				return err
			}
			if !ok {
				continue
			}
			at := store.T(c.accepted).Add(time.Duration(r.ReminderHours) * time.Hour)
			if next.IsZero() || at.Before(next) {
				next, selected, allowed = at, r, limited
			}
		}
		if next.IsZero() || next.After(now) {
			// Disabled or out of scope. A rule change can wake this cursor.
			if _, err := tx.ExecContext(ctx, `UPDATE notification_reminders SET due_ms=? WHERE message_id=?`, store.NullMs(next), c.id); err != nil {
				return err
			}
			continue
		}
		if m, err = forReaders(ctx, tx, rs, c.channel, allowed); err != nil {
			return err
		}
		m.EventID = "reminder:" + c.id
		m.Subject = stillOpen + m.Object.Name
		m.OccurredAt = now.UTC()
		id, err := s.queueRule(ctx, tx, selected, c.channel, m)
		if err != nil {
			return err
		}
		if err := trackFailure(ctx, tx, m, c.condition, c.channel, id); err != nil {
			return err
		}
	}
	return nil
}
