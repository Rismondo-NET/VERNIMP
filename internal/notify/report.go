package notify

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/reports/customer"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// CustomerReport is the event of a report that leaves by email. Rules cannot
// select it. Its recipients come from the report, not from the channel.
const CustomerReport = "customer_report"

// ConditionReportNotSent and ConditionReportHeld carry the period as suffix.
const (
	ConditionReportNotSent = "report_not_sent:"
	ConditionReportHeld    = "report_held:"
)

const (
	// Common mail servers accept 10 MB after encoding, which adds a third.
	reportLimit   = 7 << 20
	reportTimeout = time.Minute
)

// ErrInUse refuses to delete a channel that a customer report still needs.
var ErrInUse = errors.New("notification channel in use")

// ReportRef is stored in the outbox. The copy it names was written before, so
// every attempt sends the same bytes.
type ReportRef struct {
	ID     string `json:"id"`
	Period string `json:"period"`
	Send   string `json:"send"`
}

// ReportSource writes the reports whose date has come and queues them.
type ReportSource interface {
	Run(ctx context.Context) error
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

func (s *Service) runReports(ctx context.Context) error {
	if s.Reports == nil {
		return nil
	}
	return s.Reports.Run(ctx)
}

func (s *Service) reportMessage(event, name string, c customer.Send) Message {
	return Message{Version: 1, Event: event, EventID: customer.EventPrefix + c.ID, OccurredAt: s.clk.Now().UTC(), Object: &Object{Type: CustomerReport, ID: c.ReportID, Name: name},
		Subject: "Customer report " + c.Period, URL: s.consoleLink("reports"), Report: &ReportRef{ID: c.ReportID, Period: c.Period, Send: c.ID}}
}

// QueueReport hands a stored copy to the outbox, in the transaction that
// stored it.
func (s *Service) QueueReport(ctx context.Context, tx *sql.Tx, channel, name string, c customer.Send) error {
	_, err := s.queue(ctx, tx, channel, c.Actor, s.reportMessage(CustomerReport, name, c))
	return err
}

// SendReport stores the copy, sends it and returns the transport facts. What
// the mail server did not take for now is tried again, unless it is a test.
// before runs in the transaction that stores the copy.
func (s *Service) SendReport(ctx context.Context, channel, name string, c customer.Send, before func(context.Context, *sql.Tx) error) (Result, error) {
	return s.test(ctx, c.Actor, channel, func(ctx context.Context, tx *sql.Tx, _ Channel) (Message, error) {
		if err := s.CheckReportRoute(ctx, tx, channel, c.Recipients); err != nil {
			return Message{}, err
		}
		if err := before(ctx, tx); err != nil {
			return Message{}, err
		}
		if err := customer.AddSend(ctx, tx, c, s.clk.Now()); err != nil {
			return Message{}, err
		}
		event := CustomerReport
		if c.Test {
			event = Test
		}
		return s.reportMessage(event, name, c), nil
	})
}

// RecallReport takes a report back that waits for the mail server. It reports
// false while an attempt runs, because the server may already have it.
func (s *Service) RecallReport(ctx context.Context, tx *sql.Tx, send string) (bool, error) {
	res, err := tx.ExecContext(ctx, `UPDATE notification_outbox SET state='cancelled',next_ms=NULL,updated_ms=?,
		result='{"state":"cancelled","steps":[],"cause":{"code":"notification_route_changed","severity":"info","summary":"The report was changed before the mail server took it."}}'
		WHERE event=? AND event_id=? AND state IN ('pending','retrying')`, store.Ms(s.clk.Now()), CustomerReport, customer.EventPrefix+send)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n > 0, err
}

// ReportFits says whether common mail servers accept the mail with its files.
func ReportFits(c customer.Copy) bool {
	size := len(c.Text) + len(c.HTML) // the logo is in the HTML
	for _, f := range c.Files {
		if f.Kind != customer.Page {
			size += len(f.Data)
		}
	}
	return size <= reportLimit
}

// addReport puts the stored copy into the message. It reports false with the
// result to record when nothing can be sent.
func (s *Service) addReport(ctx context.Context, p *profile, m *Message) (Result, bool) {
	const code = "customer_report_failed"
	c, err := customer.ReadCopy(ctx, s.db.SQL(), m.Report.Send)
	if errors.Is(err, store.ErrNotFound) {
		return Result{}.failed(Parked, "message", code, "The copy of this report no longer exists."), false
	}
	if err != nil {
		return Result{}.failed(Retrying, "message", code, "The copy of this report could not be read."), false
	}
	to, err := json.Marshal(c.Recipients)
	if err != nil {
		return Result{}.failed(Parked, "message", code, "The customer report has invalid recipients."), false
	}
	settings := make(map[string]json.RawMessage, len(p.Settings))
	for k, raw := range p.Settings {
		settings[k] = raw
	}
	settings["to"] = to
	p.Settings, m.Subject, m.mail = settings, c.Subject, &c.Copy
	return Result{}, true
}

// settleReport records the answer of the mail server with the copy. One alert
// leads to the report if a sending that nobody watches did not arrive.
func (s *Service) settleReport(ctx context.Context, tx *sql.Tx, a attempt, r Result) error {
	ref := a.m.Report
	if ref.Send == "" {
		return nil // Written before copies were kept.
	}
	state := map[string]string{Sent: customer.Sent, Unknown: customer.Unknown, Parked: customer.Failed, Retrying: customer.Queued}[r.State]
	reason := ""
	if r.Cause != nil {
		reason = r.Cause.Summary
	}
	if r.Refused != "" {
		// The address is shown with the report. The alert also goes elsewhere.
		reason = "The mail server refused one of the addresses. Nobody received this report."
	}
	if err := customer.Settle(ctx, tx, ref.Send, state, reason, r.Refused, s.clk.Now()); err != nil || a.m.Event == Test {
		return err
	}
	switch {
	case r.State == Sent:
		return s.CloseReportAlerts(ctx, tx, ref.ID, ref.Period)
	case r.State == Retrying || a.actor != "system" && a.tries == 1:
		return nil
	}
	return s.aud.RaiseAlertEpisode(ctx, tx, CustomerReport, ref.ID, ConditionReportNotSent+ref.Period, reason, map[string]any{"delivery_cause": r.Cause.Code})
}

// CloseReportAlerts ends what waited for one period.
func (s *Service) CloseReportAlerts(ctx context.Context, tx *sql.Tx, id, period string) error {
	return errors.Join(s.aud.CloseAlert(ctx, tx, CustomerReport, id, ConditionReportHeld+period), s.aud.CloseAlert(ctx, tx, CustomerReport, id, ConditionReportNotSent+period))
}

func (s *Service) refuseChannelInUse(ctx context.Context, q store.Querier, id string) error {
	name, err := customer.ChannelUser(ctx, q, id)
	if err != nil || name == "" {
		return err
	}
	return fmt.Errorf("%w: it sends the report for %s. Choose another channel under Reports, or send that report only by hand", ErrInUse, name)
}
