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

// Schedule sends the report by email after each completed period. A report
// without one is never sent.
type Schedule struct {
	Frequency  string   `json:"frequency"` // monthly or quarterly
	Day        int      `json:"day"`
	ChannelID  string   `json:"channelId"`
	Recipients []string `json:"recipients"`
}

// sendHour is the local hour of a scheduled email.
const sendHour = 8

func (d Schedule) normalize() (*Schedule, error) {
	if d.Frequency != "monthly" && d.Frequency != "quarterly" {
		return nil, invalid("send the report monthly or quarterly")
	}
	if d.Day < 1 || d.Day > 28 {
		return nil, invalid("the day must be between 1 and 28")
	}
	if d.ChannelID == "" {
		return nil, invalid("choose the email channel")
	}
	var to []string
	for _, address := range d.Recipients {
		if address = strings.TrimSpace(address); address == "" {
			continue
		}
		if a, err := mail.ParseAddress(address); err != nil || a.Address != address {
			return nil, invalid("enter each recipient as one email address without a display name")
		}
		if !slices.Contains(to, address) {
			to = append(to, address)
		}
	}
	if len(to) == 0 || len(to) > 20 {
		return nil, invalid("enter between 1 and 20 recipients")
	}
	d.Recipients = to
	return &d, nil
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
		if at.After(after) && (s.Delivery.Frequency == "monthly" || (at.Month()-1)%3 == 0) {
			return at, nil
		}
	}
	return time.Time{}, fmt.Errorf("no send date after %s", after)
}

// Completed names the last month or quarter that ended before at.
func (s Spec) Completed(at time.Time, quarterly bool) (string, error) {
	loc, err := location(s.TimeZone)
	if err != nil {
		return "", err
	}
	year, month, _ := at.In(loc).Date()
	if !quarterly {
		return time.Date(year, month-1, 1, 0, 0, 0, 0, time.UTC).Format("2006-01"), nil
	}
	last := time.Date(year, month-(month-1)%3-1, 1, 0, 0, 0, 0, time.UTC)
	return fmt.Sprintf("%d-Q%d", last.Year(), (int(last.Month())+2)/3), nil
}

// Due is one report to send for one completed period.
type Due struct {
	Definition
	Period string
}

// TakeDue returns the reports whose send date has passed and moves each to its
// next date. After an interruption only the newest missed period is sent.
func TakeDue(ctx context.Context, tx *sql.Tx, now time.Time) ([]Due, error) {
	list, err := query(ctx, tx, ` WHERE next_ms<=? ORDER BY next_ms,id LIMIT 16`, store.Ms(now))
	if err != nil {
		return nil, err
	}
	var out []Due
	for _, d := range list {
		slot := *d.NextAt
		next, err := d.nextSend(slot)
		for err == nil && !next.After(now) {
			slot = next
			next, err = d.nextSend(slot)
		}
		if err != nil {
			return nil, err
		}
		period, err := d.Completed(slot, d.Delivery.Frequency == "quarterly")
		if err != nil {
			return nil, err
		}
		if _, err := tx.ExecContext(ctx, `UPDATE customer_reports SET next_ms=? WHERE id=?`, store.Ms(next), d.ID); err != nil {
			return nil, err
		}
		out = append(out, Due{Definition: d, Period: period})
	}
	return out, nil
}

// StillSends says whether a queued email may leave: the report exists, its
// schedule is on and it still uses this channel.
func StillSends(ctx context.Context, q store.Querier, id, channel string) (bool, error) {
	var ok bool
	err := q.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM customer_reports WHERE id=? AND next_ms IS NOT NULL AND json_extract(spec,'$.delivery.channelId')=?)`, id, channel).Scan(&ok)
	return ok, err
}

// ChannelUser names the customer of a report that sends over a channel.
func ChannelUser(ctx context.Context, q store.Querier, channel string) (string, error) {
	var name string
	err := q.QueryRowContext(ctx, `SELECT coalesce(min(customer),'') FROM customer_reports WHERE json_extract(spec,'$.delivery.channelId')=?`, channel).Scan(&name)
	return name, err
}

// MailText is the message around the attached report.
func (r *Report) MailText(test bool) string {
	var b strings.Builder
	if test {
		b.WriteString(r.T("mail.test") + "\n\n")
	}
	fmt.Fprintf(&b, "%s\n%s: %s\n%s: %s\n\n%s: %s\n%s\n\n", r.PageLine(), r.T("period"), r.PeriodDays(), r.T("created"), r.Time(r.At)+" ("+r.TimeZone+")",
		r.T("status"), r.T("status."+r.Overall()), r.T("status."+r.Overall()+".text"))
	if r.Overall() != "none" || len(r.Issues)+len(r.Deliveries)+len(r.Incidents) > 0 {
		for _, s := range r.Sentences() {
			b.WriteString("- " + s + "\n")
		}
		if points := r.ForCustomer(); len(points)+len(r.Paragraphs()) > 0 {
			fmt.Fprintf(&b, "\n%s\n", r.T("open.you"))
			for _, p := range r.Paragraphs() {
				b.WriteString(p + "\n")
			}
			for i, p := range points {
				if i == 20 {
					b.WriteString("- " + r.T("mail.more", len(points)-i) + "\n")
					break
				}
				fmt.Fprintf(&b, "- %s: %s\n", p.Subject, p.Text)
			}
		}
		b.WriteString("\n")
	}
	b.WriteString(r.T("mail.attached") + "\n\n" + r.Provider.Name + "\n")
	for _, s := range []string{r.Provider.Contact, r.Provider.Email, r.Provider.Phone, r.Provider.Website} {
		if s != "" {
			b.WriteString(s + "\n")
		}
	}
	return strings.TrimRight(b.String(), "\n") + "\n"
}
