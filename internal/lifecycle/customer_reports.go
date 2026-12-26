package lifecycle

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"errors"
	"fmt"
	"io/fs"
	"slices"
	"strings"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/backup"
	"github.com/Rismondo-NET/VERNIMP/internal/notify"
	"github.com/Rismondo-NET/VERNIMP/internal/reports/customer"
	"github.com/Rismondo-NET/VERNIMP/internal/reports/document"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// SaveReportProvider replaces the sender of all customer reports. A nil logo
// keeps the stored one, an empty one removes it.
func (a Acting) SaveReportProvider(ctx context.Context, in customer.Provider, logo *string) (customer.Provider, error) {
	if err := a.allow(authz.Manage); err != nil {
		return customer.Provider{}, err
	}
	if err := a.s.printable("the sender", in.Name, in.Contact, in.Email, in.Phone, in.Website); err != nil {
		return customer.Provider{}, err
	}
	var out customer.Provider
	err := a.s.DB.Tx(ctx, func(tx *sql.Tx) error {
		var err error
		if out, err = customer.SaveProvider(ctx, tx, in, logo); err != nil {
			return err
		}
		return a.s.Audit.AppendTx(ctx, tx, audit.Event{Actor: a.who.ID, Action: "customer_report.provider.updated", ObjectType: "report_provider", ObjectID: "installation",
			Detail: map[string]any{"revision": out.Revision, "logo": out.Logo != "", "logo_changed": logo != nil}})
	})
	return out, err
}

// SaveCustomerReport creates a report when in.ID is empty. seen are the stored
// recipients as the person saw them, needed to change whom a report is about.
func (a Acting) SaveCustomerReport(ctx context.Context, in customer.Definition, seen []string) (customer.Definition, error) {
	if err := a.allow(authz.Manage); err != nil {
		return customer.Definition{}, err
	}
	action := "customer_report.updated"
	if in.ID == "" {
		action = "customer_report.created"
	}
	if err := a.s.printable("the customer name", in.Customer); err != nil {
		return customer.Definition{}, err
	}
	var out customer.Definition
	err := a.s.DB.Tx(ctx, func(tx *sql.Tx) error {
		var before customer.Definition
		var err error
		if in.ID != "" {
			if before, err = customer.Get(ctx, tx, in.ID); err != nil {
				return err
			}
		}
		if out, err = customer.Save(ctx, tx, in, a.s.Clock.Now()); err != nil {
			return err
		}
		detail := map[string]any{"customer": out.Customer, "scope": out.Scope, "team": out.TeamID, "domains": out.Domains, "language": out.Language, "show_targets": out.ShowTargets, "revision": out.Revision, "email": "off"}
		now := a.s.Clock.Now()
		if d := out.Delivery; d != nil {
			if out.Scheduled() {
				if err := a.s.reportRoute(ctx, tx, out, d.ChannelID, d.Recipients); err != nil {
					return err
				}
			}
			detail["email"], detail["channel"], detail["recipients"], detail["send_unexplained"] = d.Frequency, d.ChannelID, len(d.Recipients), d.SendUnexplained
		}
		// Otherwise the certificates of a new customer would go to the former one.
		if d := before.Delivery; d != nil && !slices.Equal(d.Recipients, seen) && !before.SameSubject(out) {
			return conflictf("to change the customer or the certificates of a report, confirm who gets it. Reload the page and look at its recipients")
		}
		if in.ID != "" && before.Customer != out.Customer {
			if err := customer.Forget(ctx, tx, out.ID); err != nil {
				return err
			}
		}
		if err := a.s.followSettings(ctx, tx, out, now); err != nil {
			return err
		}
		return a.s.Audit.AppendTx(ctx, tx, audit.Event{Actor: a.who.ID, Action: action, ObjectType: "customer_report", ObjectID: out.ID,
			Detail: detail})
	})
	return out, err
}

// printable refuses a text that the PDF could not show in full.
func (s *Service) printable(what string, texts ...string) error {
	missing, err := document.Missing(s.ReportFiles.Fonts, strings.Join(texts, " "))
	if err != nil {
		return err
	}
	if missing != "" {
		return invalid("%s has characters that the PDF cannot show: %s. Write them in Latin, Greek or Cyrillic letters", what, missing)
	}
	return nil
}

// followSettings makes what still waits follow the saved settings, so that no
// period leaves for an address that is no longer listed.
func (s *Service) followSettings(ctx context.Context, tx *sql.Tx, d customer.Definition, now time.Time) error {
	if err := s.takeBack(ctx, tx, d, "", now); err != nil {
		return err
	}
	if d.Scheduled() {
		return customer.Release(ctx, tx, d.ID, "", now)
	}
	return s.endWaiting(ctx, tx, d.ID, "", now)
}

// takeBack replaces what no mail server has yet, for one period or for all, so
// that a corrected report never leaves in its old form or for an old address. One
// that somebody sent by hand ends with a reason: its recipients were chosen for
// that copy.
func (s *Service) takeBack(ctx context.Context, tx *sql.Tx, d customer.Definition, period string, now time.Time) error {
	return s.recall(ctx, tx, d.ID, period, func(x customer.Send) error {
		if x.Actor == "system" {
			return errors.Join(customer.TakeBack(ctx, tx, x.ID, customer.Cancelled, "", now), customer.Plan(ctx, tx, d.ID, x.Period, now))
		}
		return customer.TakeBack(ctx, tx, x.ID, customer.Failed, "The report was changed before the mail server took it. Send it again.", now)
	})
}

func (s *Service) recall(ctx context.Context, tx *sql.Tx, id, period string, each func(customer.Send) error) error {
	list, err := customer.Queue(ctx, tx, id, period)
	if err != nil {
		return err
	}
	for _, x := range list {
		if ok, err := s.Notifications.RecallReport(ctx, tx, x.ID); err != nil {
			return err
		} else if !ok {
			return conflictf("the report for %s is being handed to the mail server right now. Try again in a minute", x.Period)
		}
		if err := each(x); err != nil {
			return err
		}
	}
	return nil
}

// endWaiting gives up what was planned for one period, or for all, and closes
// its alert.
func (s *Service) endWaiting(ctx context.Context, tx *sql.Tx, id, period string, now time.Time) error {
	held, err := customer.Waiting(ctx, tx, id)
	if err != nil {
		return err
	}
	for _, p := range held {
		if period == "" || p == period {
			if err := s.Audit.CloseAlert(ctx, tx, notify.CustomerReport, id, notify.ConditionReportHeld+p); err != nil {
				return err
			}
		}
	}
	return customer.Withdraw(ctx, tx, id, period, now)
}

// reportAsRead returns a report if it is still the one that the person read.
// Somebody can have made it a report about another customer since then. Whoever
// changes or sends something calls it inside the transaction.
func reportAsRead(ctx context.Context, q store.Querier, id string, revision int) (customer.Definition, error) {
	d, err := customer.Get(ctx, q, id)
	if err == nil && d.Revision != revision {
		err = conflictf("somebody changed this report in the meantime. Read it as it is now and confirm again")
	}
	return d, err
}

func (a Acting) DeleteCustomerReport(ctx context.Context, id string, revision int) error {
	if err := a.allow(authz.Manage); err != nil {
		return err
	}
	return a.s.DB.Tx(ctx, func(tx *sql.Tx) error {
		d, err := reportAsRead(ctx, tx, id, revision)
		if err != nil {
			return err
		}
		if _, err := a.s.Audit.CloseRemovedObject(ctx, tx, notify.CustomerReport, id, d.Customer); err != nil {
			return err
		}
		if err := customer.Delete(ctx, tx, id); err != nil {
			return err
		}
		return a.s.Audit.AppendTx(ctx, tx, audit.Event{Actor: a.who.ID, Action: "customer_report.deleted", ObjectType: "customer_report", ObjectID: id, Detail: map[string]any{"customer": d.Customer}})
	})
}

// reportRoute checks where a report may be sent. An email without a sender
// would not tell the customer who wrote it.
func (s *Service) reportRoute(ctx context.Context, q store.Querier, d customer.Definition, channel string, recipients []string) error {
	provider, err := customer.GetProvider(ctx, q)
	if err != nil {
		return err
	}
	if provider.Name == "" && !d.Own {
		return fmt.Errorf("%w: enter the name of the sender before you send a report. Choose Sender and logo on the Reports page", ErrInvalid)
	}
	return s.Notifications.CheckReportRoute(ctx, q, channel, recipients)
}

// CustomerReportFiles is what the console serves and a report needs: its
// stylesheet and the fonts that the stylesheet names.
type CustomerReportFiles struct {
	Style string
	Fonts fs.FS
}

func (s *Service) CustomerReportSource(now time.Time) customer.Source {
	return customer.Source{DB: s.DB, Now: now, Registry: s.Adapters,
		Renewal: func(ctx context.Context, q store.Querier, cert store.Certificate, version store.Version, at time.Time) (time.Time, string, error) {
			plans, err := s.renewalPlansForReport(ctx, q, []store.Certificate{cert}, map[string]store.VersionHead{cert.ID: {Version: version}}, at)
			plan := plans[cert.ID]
			return plan.OrderAt(), plan.Source, err
		}}
}

// CustomerReport reads one report as it would be written now.
func (s *Service) CustomerReport(ctx context.Context, d customer.Definition, period string) (*customer.Report, error) {
	now := s.Clock.Now()
	p, err := d.ParsePeriod(period, "", "", now)
	if err != nil {
		return nil, err
	}
	return customer.Build(ctx, s.CustomerReportSource(now), d, p)
}

// copyReport writes everything that leaves, and the page for the console.
func (s *Service) copyReport(ctx context.Context, r *customer.Report, test bool) (customer.Copy, error) {
	var out customer.Copy
	var err error
	if out.Mail, err = r.Mail(test); err != nil {
		return out, err
	}
	out.ReplyTo = r.Provider.Email
	pdf, err := r.WritePDF(ctx, s.ReportFiles.Style, s.ReportFiles.Fonts)
	if err != nil {
		return out, err
	}
	var table, page bytes.Buffer
	if err := errors.Join(r.WriteCSV(&table), r.WriteHTML(&page, customer.Layout{Style: s.ReportFiles.Style})); err != nil {
		return out, err
	}
	out.Files = []customer.File{{Kind: customer.PDF, Name: r.Filename("pdf"), Data: pdf}, {Kind: customer.CSV, Name: r.Filename("csv"), Data: table.Bytes()},
		{Kind: customer.Page, Name: r.Filename("html"), Data: page.Bytes()}}
	return out, nil
}

// ReportNote is the explanation of one period, and what readers call the
// services in it.
type ReportNote struct {
	Revision       int               // Of the report that the author read.
	Cause, Message *string           // Nil keeps what is stored.
	Covers         []string          // The interruptions that the author of the cause saw.
	Labels         map[string]string // By interruption.
}

// SaveReportNote puts the cause and the message into the report of one period.
// A report that waited for the cause leaves then, once.
func (a Acting) SaveReportNote(ctx context.Context, id, period string, in ReportNote) error {
	if err := a.allow(authz.Manage); err != nil {
		return err
	}
	s := a.s
	d, err := reportAsRead(ctx, s.DB.SQL(), id, in.Revision)
	if err != nil {
		return err
	}
	r, err := s.CustomerReport(ctx, d, period)
	if err != nil {
		return err
	}
	var written customer.Note
	if in.Message != nil {
		if written.Message, err = customer.Text("the message", *in.Message, 2000); err != nil {
			return err
		}
	}
	if in.Cause != nil {
		if written.Cause, err = customer.Text("the cause", *in.Cause, 1000); err != nil {
			return err
		}
	}
	if err := s.printable("the text", written.Message, written.Cause); err != nil {
		return err
	}
	labels := map[*customer.Interruption]string{}
	for _, i := range r.Down {
		// The cause explains only what its author saw.
		if written.Cause != "" && slices.Contains(in.Covers, i.Key) {
			written.Covers = append(written.Covers, i.Key)
		}
		if label, ok := in.Labels[i.Key]; ok && i.Certificate != nil {
			if err := s.printable("the name", label); err != nil {
				return err
			}
			labels[i] = label
		}
	}
	err = s.DB.Tx(ctx, func(tx *sql.Tx) error {
		now := s.Clock.Now()
		if _, err := reportAsRead(ctx, tx, id, in.Revision); err != nil {
			return err
		}
		// Somebody else can have written the other text since the report was read.
		if r.Note, err = customer.ReadNote(ctx, tx, d, r.Period.Key()); err != nil {
			return err
		}
		if in.Message != nil {
			r.Note.Message = written.Message
		}
		if in.Cause != nil {
			r.Note.Cause, r.Note.Covers = written.Cause, written.Covers
		}
		if err := customer.SaveNote(ctx, tx, d, r.Period.Key(), r.Note); err != nil {
			return err
		}
		for i, label := range labels {
			if err := customer.SaveLabel(ctx, tx, d, i, label); err != nil {
				return err
			}
		}
		if err := s.takeBack(ctx, tx, d, r.Period.Key(), now); err != nil {
			return err
		}
		if len(r.Unexplained()) == 0 {
			if err := customer.Release(ctx, tx, id, r.Period.Key(), now); err != nil {
				return err
			}
			if err := s.Audit.CloseAlert(ctx, tx, notify.CustomerReport, id, notify.ConditionReportHeld+r.Period.Key()); err != nil {
				return err
			}
		}
		return s.Audit.AppendTx(ctx, tx, audit.Event{Actor: a.who.ID, Action: "customer_report.explained", ObjectType: "customer_report", ObjectID: id,
			Detail: map[string]any{"customer": d.Customer, "period": r.Period.Key(), "cause": r.Note.Cause != "", "message": r.Note.Message != "", "interruptions": len(r.Note.Covers), "names": len(labels)}})
	})
	if err != nil {
		return err
	}
	// If this fails, the scheduler goes on with it.
	if err := s.writeDueReports(ctx); err != nil && s.Log != nil {
		s.Log.Warn("a released customer report could not be written yet", "report", id, "error", err)
	}
	return nil
}

// ReportSending is one sending that somebody asks for.
type ReportSending struct {
	Revision   int // Of the report that the person read.
	Period     string
	ChannelID  string
	Recipients []string
	Subject    string // Empty: the one of the report.
	Keep       bool   // Use these recipients for the next ones as well.
	Test       bool
	Fresh      bool // Write a sent report again from the records of today.
	// LastSend is what the person saw about this period, nil for "not sent". If
	// it left in the meantime, or may have, that needs a new decision.
	LastSend *SendState
}

type SendState struct {
	ID    string `json:"id"`
	State string `json:"state"`
}

// ReportSent is the outcome, and the revision of the report after it.
type ReportSent struct {
	notify.Result
	Revision int `json:"revision"`
}

// SendCustomerReport sends one report now. The copy of a report that already
// left, or may have left, is sent as it is, unless a fresh one is asked for.
func (a Acting) SendCustomerReport(ctx context.Context, id string, in ReportSending) (ReportSent, error) {
	var none ReportSent
	if err := a.allow(authz.Manage); err != nil {
		return none, err
	}
	s := a.s
	q := s.DB.SQL()
	d, err := reportAsRead(ctx, q, id, in.Revision)
	if err != nil {
		return none, err
	}
	send := customer.Send{ID: store.NewID("crs"), ReportID: id, Test: in.Test, Actor: a.who.ID}
	if send.Recipients, err = customer.Recipients(in.Recipients); err != nil {
		return none, err
	}
	if len(send.Recipients) == 0 {
		return none, invalid("enter at least one recipient")
	}
	if in.Subject, err = customer.Text("the subject", in.Subject, 200); err != nil {
		return none, err
	}
	if strings.Contains(in.Subject, "\n") {
		return none, invalid("the subject must be on one line")
	}
	if err := s.reportRoute(ctx, q, d, in.ChannelID, send.Recipients); err != nil {
		return none, err
	}
	now := s.Clock.Now()
	period, err := d.ParsePeriod(in.Period, "", "", now)
	if err != nil {
		return none, err
	}
	if !in.Test && now.Before(period.To) {
		return none, conflictf("this period has not ended. Its report can be sent after its last day")
	}
	send.Period, send.MadeFor = period.Key(), d.MadeFor()
	if send.Basis, err = customer.Basis(ctx, q, d, send.Period); err != nil {
		return none, err
	}
	last, err := customer.LastSend(ctx, q, id, send.Period)
	if err != nil {
		return none, err
	}
	// A test is always written anew. So is what was made for another customer.
	again := !in.Fresh && !in.Test && last.Left() && last.Copied && last.MadeFor == send.MadeFor
	if again {
		old, err := customer.ReadCopy(ctx, q, last.ID)
		if err != nil {
			return none, err
		}
		send.Copy, send.Finding = old.Copy, old.Finding
	} else {
		r, err := customer.Build(ctx, s.CustomerReportSource(now), d, period)
		if err != nil {
			return none, err
		}
		if !in.Test && len(r.Unexplained()) > 0 && (d.Delivery == nil || !d.Delivery.SendUnexplained) {
			return none, conflictf("the report names an interruption without a cause. Explain the cause first")
		}
		if send.Copy, err = s.copyReport(ctx, r, in.Test); err != nil {
			return none, err
		}
		send.Finding = r.Finding()
	}
	if !notify.ReportFits(send.Files) {
		return none, conflictf(reportTooLarge)
	}
	if in.Subject != "" {
		if send.Subject = in.Subject; in.Test {
			send.Subject = "TEST: " + in.Subject
		}
	}
	out := ReportSent{Revision: in.Revision}
	out.Result, err = s.Notifications.SendReport(ctx, in.ChannelID, d.Customer, send, func(ctx context.Context, tx *sql.Tx) error {
		if _, err := reportAsRead(ctx, tx, id, in.Revision); err != nil {
			return err
		}
		detail := map[string]any{"customer": d.Customer, "period": send.Period, "send": send.ID, "channel": in.ChannelID, "recipients": len(send.Recipients), "test": in.Test, "same_copy": again, "sha256": reportDigest(send.Files)}
		if last != nil {
			detail["before"] = last.State
		}
		if !in.Test {
			var saw SendState
			if in.LastSend != nil {
				saw = *in.LastSend
			}
			if left, err := customer.LeftSince(ctx, tx, id, send.Period, saw.ID); err != nil {
				return err
			} else if left != nil && (left.ID != saw.ID || left.State != saw.State) {
				return conflictf("%s", sentMeanwhile(left.State))
			}
			if ok, err := s.upToDate(ctx, tx, send); err != nil {
				return err
			} else if !ok {
				return conflictf("somebody changed this report in the meantime. Close this dialog and look at the report before you send it")
			}
			if err := s.recall(ctx, tx, id, send.Period, func(x customer.Send) error {
				return customer.TakeBack(ctx, tx, x.ID, customer.Cancelled, "", now)
			}); err != nil {
				return err
			}
			if err := s.endWaiting(ctx, tx, id, send.Period, now); err != nil {
				return err
			}
			if in.Keep {
				kept, err := keepRecipients(ctx, tx, d, in.ChannelID, send.Recipients, now)
				if err != nil {
					return err
				}
				if kept.Revision != d.Revision {
					if err := s.followSettings(ctx, tx, kept, now); err != nil {
						return err
					}
				}
				out.Revision = kept.Revision
			}
		}
		return s.Audit.AppendTx(ctx, tx, audit.Event{Actor: a.who.ID, Action: "customer_report.send", ObjectType: "customer_report", ObjectID: id, Detail: detail})
	})
	return out, err
}

// sentMeanwhile says why a decision to send is out of date.
func sentMeanwhile(state string) string {
	what := "this report is on its way to the mail server"
	switch state {
	case customer.Sent:
		what = "this report was sent in the meantime"
	case customer.Unknown:
		what = "this report may have been sent in the meantime"
	}
	return what + ". Close this dialog and look at it before you send it again"
}

// upToDate says whether nobody changed what a report was made from while it was
// written.
func (s *Service) upToDate(ctx context.Context, tx *sql.Tx, x customer.Send) (bool, error) {
	d, err := customer.Get(ctx, tx, x.ReportID)
	if errors.Is(err, store.ErrNotFound) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	basis, err := customer.Basis(ctx, tx, d, x.Period)
	return basis == x.Basis, err
}

func keepRecipients(ctx context.Context, tx *sql.Tx, d customer.Definition, channel string, to []string, now time.Time) (customer.Definition, error) {
	next := customer.Schedule{Frequency: "never", Day: 1}
	if d.Delivery != nil {
		next = *d.Delivery
	}
	if slices.Equal(next.Recipients, to) && next.ChannelID == channel {
		return d, nil
	}
	next.Recipients, next.ChannelID = to, channel
	d.Delivery = &next
	return customer.Save(ctx, tx, d, now)
}

// reportDigest identifies the attached files in the audit log.
func reportDigest(files []customer.File) map[string]string {
	out := map[string]string{}
	for _, f := range files {
		if f.Kind != customer.Page {
			out[f.Kind] = fmt.Sprintf("%x", sha256.Sum256(f.Data))
		}
	}
	return out
}

const reportTooLarge = "the report is too large for an email. Leave out the list of all certificates, or save the PDF and send it another way"

// SetReportRetention changes how long copies of sent reports stay.
func (a Acting) SetReportRetention(ctx context.Context, days *int) error {
	if err := a.allow(authz.Manage); err != nil {
		return err
	}
	return a.s.DB.Tx(ctx, func(tx *sql.Tx) error {
		before, err := customer.KeepDays(ctx, tx)
		if err != nil {
			return err
		}
		if err := customer.SetKeepDays(ctx, tx, days); err != nil {
			return err
		}
		return a.s.Audit.AppendTx(ctx, tx, audit.Event{Actor: a.who.ID, Action: "customer_report.retention.changed", ObjectType: "policy", ObjectID: "customer_reports",
			Detail: map[string]any{"fromDays": before, "toDays": days}})
	})
}

// CustomerReportMail writes the scheduled reports.
type CustomerReportMail struct{ *Service }

// Run plans what is due, writes the copies and removes old ones.
func (m CustomerReportMail) Run(ctx context.Context) error {
	if err := m.DB.Tx(ctx, func(tx *sql.Tx) error {
		now := m.Clock.Now()
		return errors.Join(customer.TakeDue(ctx, tx, now), customer.Prune(ctx, tx, now))
	}); err != nil {
		return err
	}
	return m.writeDueReports(ctx)
}

func (s *Service) writeDueReports(ctx context.Context) error {
	if paused, err := backup.Quarantined(ctx, s.DB.SQL()); paused || err != nil {
		return err
	}
	list, err := customer.NextDue(ctx, s.DB.SQL(), s.Clock.Now())
	if err != nil {
		return err
	}
	for _, x := range list {
		if err := s.writeDueReport(ctx, x); err != nil {
			return err
		}
	}
	return nil
}

// writeDueReport brings one planned report to its next state: queued with its
// copy, held for an explanation, or failed. Each of them happens once, because
// it leaves the state "due" in the same transaction. If somebody changed the
// report while it was written, it stays due and the next run writes it again.
func (s *Service) writeDueReport(ctx context.Context, x customer.Send) error {
	d, err := customer.Get(ctx, s.DB.SQL(), x.ReportID)
	if err != nil {
		return err
	}
	x.MadeFor = d.MadeFor()
	if x.Basis, err = customer.Basis(ctx, s.DB.SQL(), d, x.Period); err != nil {
		return err
	}
	stop := func(condition, message, severity string, change func(*sql.Tx) (bool, error)) error {
		return s.DB.Tx(ctx, func(tx *sql.Tx) error {
			ok, err := s.upToDate(ctx, tx, x)
			if err == nil && ok {
				ok, err = change(tx)
			}
			if err != nil || !ok {
				return err
			}
			if condition == notify.ConditionReportNotSent {
				if err := s.Audit.CloseAlert(ctx, tx, notify.CustomerReport, d.ID, notify.ConditionReportHeld+x.Period); err != nil {
					return err
				}
			}
			return s.Audit.RaiseAlertEpisode(ctx, tx, notify.CustomerReport, d.ID, condition+x.Period, message, map[string]any{"severity": severity})
		})
	}
	fail := func(reason string) error {
		return stop(notify.ConditionReportNotSent, reason, "error", func(tx *sql.Tx) (bool, error) { return customer.Fail(ctx, tx, x.ID, reason, s.Clock.Now()) })
	}
	if d.Delivery == nil || !d.Scheduled() {
		return s.DB.Tx(ctx, func(tx *sql.Tx) error {
			if ok, err := s.upToDate(ctx, tx, x); err != nil || !ok {
				return err
			}
			return s.endWaiting(ctx, tx, d.ID, x.Period, s.Clock.Now())
		})
	}
	x.Recipients = d.Delivery.Recipients
	if err := s.reportRoute(ctx, s.DB.SQL(), d, d.Delivery.ChannelID, x.Recipients); errors.Is(err, notify.ErrInvalid) {
		return fail("The mail server chosen for this report no longer exists. Choose another one.")
	} else if errors.Is(err, ErrInvalid) {
		return fail("The report has no sender yet. Enter the name under Sender and logo.")
	} else if err != nil {
		return err
	}
	r, err := s.CustomerReport(ctx, d, x.Period)
	if errors.Is(err, customer.ErrTeamMissing) {
		return fail("The team chosen for this report no longer exists. Choose its certificates again.")
	}
	if err == nil {
		if x.Finding = r.Finding(); len(r.Unexplained()) > 0 && !d.Delivery.SendUnexplained {
			return stop(notify.ConditionReportHeld, "The report names an interruption, but not its cause.", "warning", func(tx *sql.Tx) (bool, error) { return customer.Hold(ctx, tx, x, s.Clock.Now()) })
		}
		x.Copy, err = s.copyReport(ctx, r, false)
	}
	if err != nil {
		if ctx.Err() != nil {
			return err
		}
		if s.Log != nil {
			s.Log.Warn("a customer report could not be written", "report", d.ID, "period", x.Period, "error", err)
		}
		return stop(notify.ConditionReportNotSent, reportNotWritten, "error", func(tx *sql.Tx) (bool, error) {
			if again, err := customer.Postpone(ctx, tx, x, s.Clock.Now()); again || err != nil {
				return false, err
			}
			return customer.Fail(ctx, tx, x.ID, reportNotWritten, s.Clock.Now())
		})
	}
	if !notify.ReportFits(x.Files) {
		return fail(strings.ToUpper(reportTooLarge[:1]) + reportTooLarge[1:] + ".")
	}
	return s.DB.Tx(ctx, func(tx *sql.Tx) error {
		if ok, err := s.upToDate(ctx, tx, x); err != nil || !ok {
			return err
		}
		if ok, err := customer.WriteCopy(ctx, tx, x, s.Clock.Now()); err != nil || !ok {
			return err
		}
		if err := s.Audit.AppendTx(ctx, tx, audit.Event{Actor: x.Actor, Action: "customer_report.send", ObjectType: "customer_report", ObjectID: d.ID,
			Detail: map[string]any{"customer": d.Customer, "period": x.Period, "send": x.ID, "channel": d.Delivery.ChannelID, "recipients": len(x.Recipients), "sha256": reportDigest(x.Files)}}); err != nil {
			return err
		}
		return s.Notifications.QueueReport(ctx, tx, d.Delivery.ChannelID, d.Customer, x)
	})
}

const reportNotWritten = "The report could not be written. The server log has the reason."
