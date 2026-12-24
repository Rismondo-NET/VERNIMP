package customer

import (
	"context"
	"database/sql"
	"fmt"
	"net/mail"
	"slices"
	"strings"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// Schedule says who receives the report, and when. Without one, nobody does.
type Schedule struct {
	Frequency  string   `json:"frequency"` // monthly, quarterly or never
	Day        int      `json:"day"`
	ChannelID  string   `json:"channelId"`
	Recipients []string `json:"recipients"`
	// SendUnexplained sends a report also if it names an interruption without
	// a cause. Otherwise such a report waits for the explanation.
	SendUnexplained bool `json:"sendUnexplained"`
}

const (
	monthly   = "monthly"
	quarterly = "quarterly"
	never     = "never"
)

// Scheduled says whether the report is sent without anybody asking for it.
func (s Spec) Scheduled() bool { return s.Delivery != nil && s.Delivery.Frequency != never }

// sendHour is the local hour of a scheduled email.
const sendHour = 8

func (d Schedule) normalize() (*Schedule, error) {
	if d.Frequency != monthly && d.Frequency != quarterly && d.Frequency != never {
		return nil, invalid("send the report monthly, quarterly or never")
	}
	if d.Day < 1 || d.Day > 28 {
		return nil, invalid("the day must be between 1 and 28")
	}
	var err error
	if d.Recipients, err = Recipients(d.Recipients); err != nil {
		return nil, err
	}
	if d.Frequency == never {
		return &d, nil
	}
	if d.ChannelID == "" {
		return nil, invalid("choose the email channel")
	}
	if len(d.Recipients) == 0 {
		return nil, invalid("enter at least one recipient")
	}
	return &d, nil
}

// Recipients checks a list of email addresses. It can be empty.
func Recipients(list []string) ([]string, error) {
	to := []string{}
	for _, address := range list {
		if address = strings.TrimSpace(address); address == "" {
			continue
		}
		if a, err := mail.ParseAddress(address); err != nil || a.Address != address {
			return nil, invalid("%s is not one complete email address", display(address))
		}
		if !slices.Contains(to, address) {
			to = append(to, address)
		}
	}
	if len(to) > 20 {
		return nil, invalid("enter at most 20 recipients")
	}
	return to, nil
}

// display makes an entry that was refused safe to repeat in a sentence.
func display(s string) string {
	s = strings.Map(func(r rune) rune {
		if unprintable(r) {
			return ' '
		}
		return r
	}, strings.ToValidUTF8(s, ""))
	if r := []rune(s); len(r) > 80 {
		s = string(r[:80]) + "…"
	}
	return s
}

// nextSend is the first send date after after. Every one follows the end of a
// month or quarter.
func (s Spec) nextSend(after time.Time) (time.Time, error) {
	loc, err := location(s.TimeZone)
	if err != nil {
		return time.Time{}, err
	}
	year, month, _ := after.In(loc).Date()
	for i := range 5 {
		at := time.Date(year, month+time.Month(i), s.Delivery.Day, sendHour, 0, 0, 0, loc)
		if at.After(after) && (s.Delivery.Frequency == monthly || (at.Month()-1)%3 == 0) {
			return at, nil
		}
	}
	return time.Time{}, fmt.Errorf("no send date after %s", after)
}

// Completed names the last month or quarter that ended before at.
func (s Spec) Completed(at time.Time, byQuarter bool) (string, error) {
	loc, err := location(s.TimeZone)
	if err != nil {
		return "", err
	}
	year, month, _ := at.In(loc).Date()
	if !byQuarter {
		return time.Date(year, month-1, 1, 0, 0, 0, 0, time.UTC).Format("2006-01"), nil
	}
	last := time.Date(year, month-(month-1)%3-1, 1, 0, 0, 0, 0, time.UTC)
	return fmt.Sprintf("%d-Q%d", last.Year(), (int(last.Month())+2)/3), nil
}

// TakeDue plans one sending for every report whose date has passed and moves
// each to its next date. After an interruption only the newest missed period
// is sent. Nobody receives a period twice: one that was already sent, also by
// hand, or whose outcome is unknown, is not planned again.
func TakeDue(ctx context.Context, tx *sql.Tx, now time.Time) error {
	list, err := query(ctx, tx, ` WHERE next_ms<=? ORDER BY next_ms,id LIMIT 16`, store.Ms(now))
	if err != nil {
		return err
	}
	for _, d := range list {
		slot := *d.NextAt
		next, err := d.nextSend(slot)
		for err == nil && !next.After(now) {
			slot = next
			next, err = d.nextSend(slot)
		}
		if err != nil {
			return err
		}
		period, err := d.Completed(slot, d.Delivery.Frequency == quarterly)
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `UPDATE customer_reports SET next_ms=? WHERE id=?`, store.Ms(next), d.ID); err != nil {
			return err
		}
		if err := Plan(ctx, tx, d.ID, period, now); err != nil {
			return err
		}
	}
	return nil
}

// ChannelUser names the customer of a report that sends over a channel.
func ChannelUser(ctx context.Context, q store.Querier, channel string) (string, error) {
	var name string
	err := q.QueryRowContext(ctx, `SELECT coalesce(min(customer),'') FROM customer_reports
		WHERE json_extract(spec,'$.delivery.channelId')=? AND json_extract(spec,'$.delivery.frequency')<>'never'`, channel).Scan(&name)
	return name, err
}
