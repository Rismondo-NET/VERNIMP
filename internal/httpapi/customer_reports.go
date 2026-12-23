package httpapi

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/lifecycle"
	"github.com/Rismondo-NET/VERNIMP/internal/notify"
	"github.com/Rismondo-NET/VERNIMP/internal/reports/customer"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/web"
)

// CustomerReportStyle is the file the console serves for the preview. The
// document carries it, so a saved report needs no other file.
var CustomerReportStyle = func() string {
	static, _ := web.ConsoleFiles()
	css, err := fs.ReadFile(static, "customer-report.css")
	if err != nil {
		panic(err)
	}
	return string(css)
}()

func customerReportAnswer(status int, v any, err error) (int, any, error) {
	switch {
	case err == nil:
		return status, v, nil
	case errors.Is(err, notify.ErrInvalid):
		return notificationAnswer(status, v, err)
	case errors.Is(err, customer.ErrInvalid):
		return failed(fmt.Errorf("%w: %w", lifecycle.ErrInvalid, err))
	case errors.Is(err, customer.ErrTeamMissing), errors.Is(err, notify.ErrNotRepeatable):
		return failed(fmt.Errorf("%w: %w", lifecycle.ErrConflict, err))
	case errors.Is(err, store.ErrConflict):
		return failed(fmt.Errorf("%w: someone else changed this in the meantime. Reload the page and try again", lifecycle.ErrConflict))
	default:
		return failed(err)
	}
}

type customerReportView struct {
	customer.Definition
	Certificates int `json:"certificates"`
	// Partial certificates carry names inside and outside the listed domains.
	Partial     int  `json:"partial"`
	TeamMissing bool `json:"teamMissing"`
	// LastEmail is the newest scheduled email. Tests are not included.
	LastEmail *notify.ReportSend `json:"lastEmail,omitempty"`
}

// A report selects certificates by its own filter, not by the reader's teams.
// These routes therefore stay out of team access.
func (s *Server) customerReports(c *call) (int, any, error) {
	ctx := c.r.Context()
	provider, err := customer.GetProvider(ctx, s.db())
	if err != nil {
		return failed(errReport)
	}
	list, err := customer.List(ctx, s.db())
	if err != nil {
		return failed(errReport)
	}
	counts, err := customer.Counts(ctx, s.db(), list)
	if err != nil {
		return failed(errReport)
	}
	teams, err := store.ListTeams(ctx, s.db())
	if err != nil {
		return failed(errReport)
	}
	known := map[string]bool{"": true}
	for _, t := range teams {
		known[t.ID] = true
	}
	sends, err := s.Service.Notifications.ReportSends(ctx)
	if err != nil {
		return failed(errReport)
	}
	views := make([]customerReportView, 0, len(list))
	for _, d := range list {
		view := customerReportView{d, counts[d.ID][0], counts[d.ID][1], !known[d.TeamID], nil}
		if last, ok := sends[d.ID]; ok {
			view.LastEmail = &last
		}
		views = append(views, view)
	}
	return ok(map[string]any{"provider": provider, "reports": views})
}

func (s *Server) saveReportProvider(c *call) (int, any, error) {
	var in struct {
		Revision int     `json:"revision"`
		Name     string  `json:"name"`
		Contact  string  `json:"contact"`
		Email    string  `json:"email"`
		Phone    string  `json:"phone"`
		Website  string  `json:"website"`
		Logo     *string `json:"logo"`
	}
	if err := decode(c, &in); err != nil {
		return failed(err)
	}
	v, err := s.as(c).SaveReportProvider(c.r.Context(), customer.Provider{Revision: in.Revision, Name: in.Name, Contact: in.Contact, Email: in.Email, Phone: in.Phone, Website: in.Website}, in.Logo)
	return customerReportAnswer(http.StatusOK, v, err)
}

type customerReportRequest struct {
	Revision int    `json:"revision"`
	Customer string `json:"customer"`
	customer.Spec
}

func (s *Server) createCustomerReport(c *call) (int, any, error) {
	return s.saveCustomerReport(c, "", http.StatusCreated)
}

func (s *Server) updateCustomerReport(c *call) (int, any, error) {
	return s.saveCustomerReport(c, c.id(), http.StatusOK)
}

func (s *Server) saveCustomerReport(c *call, id string, status int) (int, any, error) {
	var in customerReportRequest
	if err := decode(c, &in); err != nil {
		return failed(err)
	}
	v, err := s.as(c).SaveCustomerReport(c.r.Context(), customer.Definition{ID: id, Revision: in.Revision, Customer: in.Customer, Spec: in.Spec})
	return customerReportAnswer(status, v, err)
}

func (s *Server) deleteCustomerReport(c *call) (int, any, error) {
	return customerReportAnswer(http.StatusNoContent, nil, s.as(c).DeleteCustomerReport(c.r.Context(), c.id()))
}

func (s *Server) sendCustomerReportAgain(c *call) (int, any, error) {
	return customerReportAnswer(http.StatusNoContent, nil, s.as(c).SendCustomerReportAgain(c.r.Context(), c.id()))
}

func (s *Server) testCustomerReport(c *call) (int, any, error) {
	var in struct {
		ChannelID string `json:"channelId"`
		Recipient string `json:"recipient"`
		Frequency string `json:"frequency"`
	}
	if err := decode(c, &in); err != nil {
		return failed(err)
	}
	if in.Frequency != "monthly" && in.Frequency != "quarterly" {
		return failed(fmt.Errorf("%w: frequency must be monthly or quarterly", errBadRequest))
	}
	v, err := s.as(c).TestCustomerReport(c.r.Context(), c.id(), in.ChannelID, in.Recipient, in.Frequency == "quarterly")
	return customerReportAnswer(http.StatusOK, v, err)
}

func (s *Server) customerReportDocument(c *call) (int, any, error) {
	ctx, query := c.r.Context(), c.r.URL.Query()
	format := query.Get("format")
	if format != "html" && format != "csv" {
		return failed(fmt.Errorf("%w: format must be html or csv", errBadRequest))
	}
	now := s.Service.Clock.Now()
	d, err := customer.Get(ctx, s.db(), c.id())
	if err != nil {
		return customerReportAnswer(0, nil, err)
	}
	period, err := d.ParsePeriod(query.Get("period"), query.Get("from"), query.Get("to"), now)
	if err != nil {
		return customerReportAnswer(0, nil, err)
	}
	report, err := customer.Build(ctx, s.Service.CustomerReportSource(now), d, period)
	if errors.Is(err, customer.ErrTeamMissing) {
		return customerReportAnswer(0, nil, err)
	}
	if err != nil {
		return failed(errReport)
	}
	event := reportExport(c, "customer", format, nil)
	event.ObjectType, event.ObjectID = "customer_report", d.ID
	event.Detail["from"], event.Detail["to"] = period.From.Format(time.RFC3339), period.To.Format(time.RFC3339)
	if s.Audit.Append(ctx, event) != nil {
		return failed(errReport)
	}
	if format == "csv" {
		return s.download(c, report.Filename("csv"), "text/csv; charset=utf-8", report.WriteCSV)
	}
	return s.download(c, report.Filename("html"), "text/html; charset=utf-8", func(w io.Writer) error {
		return report.WriteHTML(w, CustomerReportStyle)
	})
}
