package notify

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/backup"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// CustomerReport is the event of a scheduled customer report. Rules cannot
// select it. Its recipients come from the report, not from the channel.
const CustomerReport = "customer_report"

const (
	reportPrefix = "customer-report:"
	// Common mail servers accept 10 MB after encoding, which adds a third.
	reportLimit   = 7 << 20
	reportTimeout = time.Minute
)

var (
	// ErrInUse refuses to delete a channel that a customer report still needs.
	ErrInUse = errors.New("notification channel in use")
	// ErrNotRepeatable refuses to send an email again.
	ErrNotRepeatable = errors.New("customer report cannot be sent again")
	// ErrReport wraps a sentence that says why a report cannot be sent until
	// somebody changes it. Any other error is tried again.
	ErrReport = errors.New("customer report not sent")
)

// ReportRef is stored in the outbox. The document is written when it is sent,
// so a retry never carries older facts than its cut-off says.
type ReportRef struct {
	ID     string `json:"id"`
	Period string `json:"period"`
	// To is the recipient of a test. A scheduled email reads the saved list.
	To string `json:"to,omitempty"`
}

type ReportFile struct {
	Name, Type string
	Data       []byte
}

type ReportMail struct {
	Subject, Text, ReplyTo string
	To                     []string
	Files                  []ReportFile
}

type DueReport struct {
	ReportRef
	Customer, ChannelID string
}

// ReportSource owns the saved reports and writes their documents.
type ReportSource interface {
	TakeDue(ctx context.Context, tx *sql.Tx, now time.Time) ([]DueReport, error)
	StillSends(ctx context.Context, q store.Querier, id, channel string) (bool, error)
	ChannelUser(ctx context.Context, q store.Querier, channel string) (string, error)
	Mail(ctx context.Context, ref ReportRef) (ReportMail, error)
}

// CheckReportRoute refuses a channel that cannot carry a report.
func (s *Service) CheckReportRoute(ctx context.Context, q store.Querier, channel string, recipients []string) error {
	c, err := s.channel(ctx, q, channel)
	if errors.Is(err, store.ErrNotFound) || err == nil && c.Kind != (smtpKind{}).Definition().ID {
		return invalid("channel", "must be an existing SMTP mail channel")
	}
	if err != nil {
		return err
	}
	for _, a := range recipients {
		if _, err := address(a); err != nil {
			return invalid("recipient", "must be an email address")
		}
	}
	return nil
}

func (s *Service) scheduleReports(ctx context.Context) error {
	if s.Reports == nil {
		return nil
	}
	return s.db.Tx(ctx, func(tx *sql.Tx) error {
		due, err := s.Reports.TakeDue(ctx, tx, s.clk.Now())
		if err != nil {
			return err
		}
		for _, d := range due {
			// The event ID keeps a customer from getting a period twice, also
			// after the report moved to another channel. An email that certainly
			// never left does not count.
			event, sent := reportPrefix+d.ID+":"+d.Period, false
			// An email that still waits on the previous channel would be
			// cancelled there after the period had been taken for sent.
			if _, err := tx.ExecContext(ctx, `UPDATE notification_outbox SET state='cancelled',next_ms=NULL,updated_ms=?,
				result='{"state":"cancelled","steps":[],"cause":{"code":"notification_route_changed","severity":"info","summary":"The customer report uses another channel now."}}'
				WHERE event=? AND event_id=? AND channel_id<>? AND state IN ('pending','retrying')`, store.Ms(s.clk.Now()), CustomerReport, event, d.ChannelID); err != nil {
				return err
			}
			if err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM notification_outbox WHERE event=? AND event_id=?
				AND (state NOT IN ('cancelled','parked') OR unknown_repeats>0))`, CustomerReport, event).Scan(&sent); err != nil {
				return err
			}
			if sent {
				continue
			}
			m := s.reportMessage(CustomerReport, event, d.Customer, d.ReportRef)
			if _, err := s.queue(ctx, tx, d.ChannelID, "system", m); err != nil {
				return err
			}
		}
		return nil
	})
}

// SendReportAgain queues the last scheduled email of a report once more, after
// an operator decided on an unknown outcome or removed the reason for a stop.
func (s *Service) SendReportAgain(ctx context.Context, tx *sql.Tx, id, channel string) (period string, err error) {
	if paused, err := backup.Quarantined(ctx, tx); err != nil {
		return "", err
	} else if paused {
		return "", backup.QuarantineError()
	}
	// An unknown email keeps its state until it is claimed, so that the next
	// attempt is recorded as a possible duplicate and is not repeated.
	err = tx.QueryRowContext(ctx, `UPDATE notification_outbox SET next_ms=?1,updated_ms=?1,state=CASE state WHEN 'parked' THEN 'retrying' ELSE state END
		WHERE rowid=(SELECT rowid FROM notification_outbox WHERE event=?2 AND json_extract(payload,'$.customer_report.id')=?3 ORDER BY created_ms DESC,rowid DESC LIMIT 1)
		AND channel_id=?4 AND state IN ('unknown','parked') AND next_ms IS NULL RETURNING json_extract(payload,'$.customer_report.period')`,
		store.Ms(s.clk.Now()), CustomerReport, id, channel).Scan(&period)
	if errors.Is(err, sql.ErrNoRows) {
		return "", fmt.Errorf("%w: the last email of this report is not waiting for a decision, or the report now uses another channel. Reload the page. You can still create the report and send it yourself", ErrNotRepeatable)
	}
	return period, err
}

func (s *Service) reportMessage(event, eventID, customer string, ref ReportRef) Message {
	return Message{Version: 1, Event: event, EventID: eventID, OccurredAt: s.clk.Now().UTC(), Object: &Object{Type: CustomerReport, ID: ref.ID, Name: customer},
		Subject: "Customer report " + ref.Period, URL: s.consoleLink("reports"), Report: &ref}
}

// TestReport sends one report to one address and returns the transport facts.
func (s *Service) TestReport(ctx context.Context, actor, channel, customer string, ref ReportRef) (Result, error) {
	return s.test(ctx, actor, channel, func(ctx context.Context, tx *sql.Tx, _ Channel) (Message, error) {
		if err := s.CheckReportRoute(ctx, tx, channel, []string{ref.To}); err != nil {
			return Message{}, err
		}
		return s.reportMessage(Test, store.NewID("ntest"), customer, ref), nil
	})
}

// addReport writes the document into the message. It reports false with the
// result to record when nothing can be sent.
func (s *Service) addReport(ctx context.Context, p *profile, m *Message) (Result, bool) {
	const code = "customer_report_failed"
	if s.Reports == nil {
		return Result{}.failed(Parked, "message", code, "Customer reports are unavailable on this server."), false
	}
	v, err := s.Reports.Mail(ctx, *m.Report)
	if errors.Is(err, ErrReport) {
		return Result{}.failed(Parked, "message", code, sentence(err)), false
	}
	if err != nil {
		return Result{}.failed(Retrying, "message", code, "The customer report could not be created."), false
	}
	size := 0
	for _, f := range v.Files {
		size += len(f.Data)
	}
	if size > reportLimit {
		return Result{}.failed(Parked, "message", code, "The customer report is too large for an email. Create it on the Reports page and send it another way."), false
	}
	to, err := json.Marshal(v.To)
	if err != nil {
		return Result{}.failed(Parked, "message", code, "The customer report has invalid recipients."), false
	}
	settings := make(map[string]json.RawMessage, len(p.Settings))
	for k, raw := range p.Settings {
		settings[k] = raw
	}
	settings["to"] = to
	p.Settings, m.Subject, m.mail = settings, v.Subject, &v
	return Result{}, true
}

func sentence(err error) string {
	text := strings.TrimPrefix(err.Error(), ErrReport.Error()+": ")
	return strings.ToUpper(text[:1]) + strings.TrimSuffix(text[1:], ".") + "."
}

// ReportSend is the last scheduled email of a report.
type ReportSend struct {
	Period string     `json:"period"`
	State  string     `json:"state"`
	At     time.Time  `json:"at"`
	NextAt *time.Time `json:"nextAt,omitempty"`
	Reason string     `json:"reason,omitempty"`
}

// ReportSends returns the newest scheduled email of every report.
func (s *Service) ReportSends(ctx context.Context) (map[string]ReportSend, error) {
	rows, err := s.db.SQL().QueryContext(ctx, `SELECT event_id,state,updated_ms,next_ms,result FROM notification_outbox WHERE event=? ORDER BY created_ms,rowid`, CustomerReport)
	if err != nil {
		return nil, err
	}
	type entry struct {
		id string
		ReportSend
	}
	list, err := listRows(rows, func(r rowScanner) (e entry, err error) {
		var event, raw string
		var updated int64
		var next sql.NullInt64
		if err := r.Scan(&event, &e.State, &updated, &next, &raw); err != nil {
			return e, err
		}
		e.id, e.Period, _ = strings.Cut(strings.TrimPrefix(event, reportPrefix), ":")
		e.At = store.T(updated)
		if next.Valid {
			at := store.T(next.Int64)
			e.NextAt = &at
		}
		var result Result
		if err := json.Unmarshal([]byte(raw), &result); err != nil {
			return e, err
		}
		if result.Cause != nil {
			e.Reason = result.Cause.Summary
		}
		return e, nil
	})
	out := map[string]ReportSend{}
	for _, e := range list {
		out[e.id] = e.ReportSend
	}
	return out, err
}

func (s *Service) reportStillSends(ctx context.Context, q store.Querier, id, channel string) (bool, error) {
	if s.Reports == nil {
		return false, nil
	}
	return s.Reports.StillSends(ctx, q, id, channel)
}

func (s *Service) refuseChannelInUse(ctx context.Context, q store.Querier, id string) error {
	if s.Reports == nil {
		return nil
	}
	customer, err := s.Reports.ChannelUser(ctx, q, id)
	if err != nil || customer == "" {
		return err
	}
	return fmt.Errorf("%w: it sends the customer report for %s. Turn off email for that report under Reports, or choose another channel there", ErrInUse, customer)
}
