package lifecycle

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/notify"
	"github.com/Rismondo-NET/VERNIMP/internal/reports/customer"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// SaveReportProvider replaces the sender of all customer reports. A nil logo
// keeps the stored one, an empty one removes it.
func (a Acting) SaveReportProvider(ctx context.Context, in customer.Provider, logo *string) (customer.Provider, error) {
	if err := a.allow(authz.Manage); err != nil {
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

// SaveCustomerReport creates a report when in.ID is empty.
func (a Acting) SaveCustomerReport(ctx context.Context, in customer.Definition) (customer.Definition, error) {
	if err := a.allow(authz.Manage); err != nil {
		return customer.Definition{}, err
	}
	action := "customer_report.updated"
	if in.ID == "" {
		action = "customer_report.created"
	}
	var out customer.Definition
	err := a.s.DB.Tx(ctx, func(tx *sql.Tx) error {
		var err error
		if out, err = customer.Save(ctx, tx, in, a.s.Clock.Now()); err != nil {
			return err
		}
		detail := map[string]any{"customer": out.Customer, "scope": out.Scope, "team": out.TeamID, "domains": out.Domains, "language": out.Language, "show_targets": out.ShowTargets, "revision": out.Revision, "email": "off"}
		if d := out.Delivery; d != nil {
			if err := a.s.reportRoute(ctx, tx, d.ChannelID, d.Recipients); err != nil {
				return err
			}
			detail["email"], detail["channel"], detail["recipients"] = d.Frequency, d.ChannelID, len(d.Recipients)
		}
		return a.s.Audit.AppendTx(ctx, tx, audit.Event{Actor: a.who.ID, Action: action, ObjectType: "customer_report", ObjectID: out.ID,
			Detail: detail})
	})
	return out, err
}

func (a Acting) DeleteCustomerReport(ctx context.Context, id string) error {
	if err := a.allow(authz.Manage); err != nil {
		return err
	}
	return a.s.DB.Tx(ctx, func(tx *sql.Tx) error {
		d, err := customer.Get(ctx, tx, id)
		if err != nil {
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
func (s *Service) reportRoute(ctx context.Context, q store.Querier, channel string, recipients []string) error {
	provider, err := customer.GetProvider(ctx, q)
	if err != nil {
		return err
	}
	if provider.Name == "" {
		return fmt.Errorf("%w: enter your company name under Settings, Customer reports, before sending reports by email", ErrInvalid)
	}
	return s.Notifications.CheckReportRoute(ctx, q, channel, recipients)
}

// TestCustomerReport emails the last completed month or quarter to one address
// that the operator enters. The saved recipients never receive a test.
func (a Acting) TestCustomerReport(ctx context.Context, id, channel, recipient string, quarterly bool) (notify.Result, error) {
	if err := a.allow(authz.Manage); err != nil {
		return notify.Result{}, err
	}
	d, err := customer.Get(ctx, a.s.DB.SQL(), id)
	if err != nil {
		return notify.Result{}, err
	}
	recipient = strings.TrimSpace(recipient)
	if err := a.s.reportRoute(ctx, a.s.DB.SQL(), channel, []string{recipient}); err != nil {
		return notify.Result{}, err
	}
	period, err := d.Completed(a.s.Clock.Now(), quarterly)
	if err != nil {
		return notify.Result{}, err
	}
	return a.s.Notifications.TestReport(ctx, a.who.ID, channel, d.Customer, notify.ReportRef{ID: id, Period: period, To: recipient})
}

// SendCustomerReportAgain repeats the last scheduled email to the saved
// recipients. Nothing repeats an email with an unknown outcome on its own.
func (a Acting) SendCustomerReportAgain(ctx context.Context, id string) error {
	if err := a.allow(authz.Manage); err != nil {
		return err
	}
	return a.s.DB.Tx(ctx, func(tx *sql.Tx) error {
		d, err := customer.Get(ctx, tx, id)
		if err != nil {
			return err
		}
		if d.Delivery == nil {
			return conflictf("email is turned off for this customer report")
		}
		period, err := a.s.Notifications.SendReportAgain(ctx, tx, id, d.Delivery.ChannelID)
		if err != nil {
			return err
		}
		return a.s.Audit.AppendTx(ctx, tx, audit.Event{Actor: a.who.ID, Action: "customer_report.send_again", ObjectType: "customer_report", ObjectID: id,
			Detail: map[string]any{"customer": d.Customer, "period": period, "channel": d.Delivery.ChannelID, "recipients": len(d.Delivery.Recipients)}})
	})
}

// CustomerReportMail connects the saved reports to the notification outbox.
type CustomerReportMail struct {
	*Service
	Style string
}

func (s *Service) CustomerReportSource(now time.Time) customer.Source {
	return customer.Source{DB: s.DB.SQL(), Now: now, Registry: s.Adapters,
		Renewal: func(ctx context.Context, cert store.Certificate, version store.Version, at time.Time) (time.Time, string, error) {
			plan, err := s.RenewalPlanForReport(ctx, cert, version, at)
			return plan.OrderAt(), plan.Source, err
		}}
}

func (m CustomerReportMail) TakeDue(ctx context.Context, tx *sql.Tx, now time.Time) ([]notify.DueReport, error) {
	list, err := customer.TakeDue(ctx, tx, now)
	var out []notify.DueReport
	for _, d := range list {
		out = append(out, notify.DueReport{ReportRef: notify.ReportRef{ID: d.ID, Period: d.Period}, Customer: d.Customer, ChannelID: d.Delivery.ChannelID})
	}
	return out, err
}

func (m CustomerReportMail) StillSends(ctx context.Context, q store.Querier, id, channel string) (bool, error) {
	return customer.StillSends(ctx, q, id, channel)
}

func (m CustomerReportMail) ChannelUser(ctx context.Context, q store.Querier, channel string) (string, error) {
	return customer.ChannelUser(ctx, q, channel)
}

func (m CustomerReportMail) Mail(ctx context.Context, ref notify.ReportRef) (notify.ReportMail, error) {
	var out notify.ReportMail
	refused := func(err error) (notify.ReportMail, error) { return out, fmt.Errorf("%w: %w", notify.ErrReport, err) }
	d, err := customer.Get(ctx, m.DB.SQL(), ref.ID)
	if errors.Is(err, store.ErrNotFound) {
		return refused(errors.New("the customer report was deleted"))
	}
	if err != nil {
		return out, err
	}
	test := ref.To != ""
	switch {
	case test:
		out.To = []string{ref.To}
	case d.Delivery == nil:
		return refused(errors.New("email was turned off for this customer report"))
	default:
		out.To = d.Delivery.Recipients
	}
	now := m.Clock.Now()
	period, err := d.ParsePeriod(ref.Period, "", "", now)
	if err != nil {
		return out, err
	}
	report, err := customer.Build(ctx, m.CustomerReportSource(now), d, period)
	if errors.Is(err, customer.ErrTeamMissing) {
		return refused(err)
	}
	if err != nil {
		return out, err
	}
	var page, table bytes.Buffer
	if err := errors.Join(report.WriteHTML(&page, m.Style), report.WriteCSV(&table)); err != nil {
		return out, err
	}
	out.Subject, out.Text, out.ReplyTo = report.PageLine(), report.MailText(test), report.Provider.Email
	if test {
		out.Subject = "TEST: " + out.Subject
	}
	out.Files = []notify.ReportFile{{Name: report.Filename("html"), Type: "text/html; charset=utf-8", Data: page.Bytes()},
		{Name: report.Filename("csv"), Type: "text/csv; charset=utf-8", Data: table.Bytes()}}
	return out, nil
}
