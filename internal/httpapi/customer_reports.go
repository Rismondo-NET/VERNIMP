package httpapi

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/lifecycle"
	"github.com/Rismondo-NET/VERNIMP/internal/notify"
	"github.com/Rismondo-NET/VERNIMP/internal/reports/customer"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/web"
)

// CustomerReportFiles is what the console serves for the preview. The document
// carries the stylesheet, so a saved report needs no other file.
var CustomerReportFiles = func() lifecycle.CustomerReportFiles {
	static, _ := web.ConsoleFiles()
	css, err := fs.ReadFile(static, "customer-report.css")
	if err != nil {
		panic(err)
	}
	return lifecycle.CustomerReportFiles{Style: string(css), Fonts: static}
}()

func customerReportAnswer(status int, v any, err error) (int, any, error) {
	switch {
	case err == nil:
		return status, v, nil
	case errors.Is(err, notify.ErrInvalid):
		return notificationAnswer(status, v, err)
	case errors.Is(err, customer.ErrInvalid):
		return failed(fmt.Errorf("%w: %w", lifecycle.ErrInvalid, err))
	case errors.Is(err, customer.ErrTeamMissing):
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
	// Sends has the state of each period, the newest first. Tests are not
	// included.
	Sends []customer.Send `json:"sends"`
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
	sends, err := customer.Sends(ctx, s.db(), "")
	if err != nil {
		return failed(errReport)
	}
	keep, err := customer.KeepDays(ctx, s.db())
	if err != nil {
		return failed(errReport)
	}
	from, err := customer.RecordsFrom(ctx, s.db())
	if err != nil {
		return failed(errReport)
	}
	views := make([]customerReportView, 0, len(list))
	for _, d := range list {
		view := customerReportView{d, counts[d.ID][0], counts[d.ID][1], !known[d.TeamID], sends[d.ID]}
		if view.Sends == nil {
			view.Sends = []customer.Send{}
		}
		views = append(views, view)
	}
	return ok(map[string]any{"provider": provider, "reports": views, "keepDays": keep, "recordsFrom": from})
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
	SeenRecipients []string `json:"seenRecipients"`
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
	v, err := s.as(c).SaveCustomerReport(c.r.Context(), customer.Definition{ID: id, Revision: in.Revision, Customer: in.Customer, Spec: in.Spec}, in.SeenRecipients)
	return customerReportAnswer(status, v, err)
}

func (s *Server) deleteCustomerReport(c *call) (int, any, error) {
	var in struct {
		Revision int `json:"revision"`
	}
	if err := decode(c, &in); err != nil {
		return failed(err)
	}
	return customerReportAnswer(http.StatusNoContent, nil, s.as(c).DeleteCustomerReport(c.r.Context(), c.id(), in.Revision))
}

func (s *Server) sendCustomerReport(c *call) (int, any, error) {
	var in struct {
		Revision   int                  `json:"revision"`
		Period     string               `json:"period"`
		ChannelID  string               `json:"channelId"`
		Recipients []string             `json:"recipients"`
		Subject    string               `json:"subject"`
		Keep       bool                 `json:"keep"`
		Test       bool                 `json:"test"`
		Fresh      bool                 `json:"fresh"`
		LastSend   *lifecycle.SendState `json:"lastSend"`
	}
	if err := decode(c, &in); err != nil {
		return failed(err)
	}
	v, err := s.as(c).SendCustomerReport(c.r.Context(), c.id(), lifecycle.ReportSending(in))
	return customerReportAnswer(http.StatusOK, v, err)
}

func (s *Server) saveCustomerReportNote(c *call) (int, any, error) {
	var in struct {
		Revision int               `json:"revision"`
		Period   string            `json:"period"`
		Cause    *string           `json:"cause"`
		Message  *string           `json:"message"`
		Covers   []string          `json:"covers"`
		Labels   map[string]string `json:"labels"`
	}
	if err := decode(c, &in); err != nil {
		return failed(err)
	}
	return customerReportAnswer(http.StatusNoContent, nil, s.as(c).SaveReportNote(c.r.Context(), c.id(), in.Period,
		lifecycle.ReportNote{Revision: in.Revision, Cause: in.Cause, Message: in.Message, Covers: in.Covers, Labels: in.Labels}))
}

func (s *Server) saveCustomerReportRetention(c *call) (int, any, error) {
	var in struct {
		Days *int `json:"days"`
	}
	if err := decode(c, &in); err != nil {
		return failed(err)
	}
	return customerReportAnswer(http.StatusOK, in, s.as(c).SetReportRetention(c.r.Context(), in.Days))
}

// interruptionView is what the console says about an interruption before
// somebody explains it.
type interruptionView struct {
	Key       string     `json:"key"`
	Name      string     `json:"name"`
	Label     string     `json:"label"`
	Labelled  bool       `json:"labelled"` // A readable name can be stored for it.
	Tried     *time.Time `json:"tried,omitempty"`
	Start     time.Time  `json:"start"`
	Expired   time.Time  `json:"expired"`
	Found     bool       `json:"found"` // A check saw it at Start. It can have begun earlier.
	End       *time.Time `json:"end,omitempty"`
	Until     *time.Time `json:"until,omitempty"` // Nobody knows how it went on after this.
	Left      bool       `json:"left"`            // It left this report then.
	Explained bool       `json:"explained"`
}

// customerReport is one report of one period: the document as it was sent, or
// as it would be written now, and what the console needs around it.
func (s *Server) customerReport(c *call) (int, any, error) {
	ctx, query := c.r.Context(), c.r.URL.Query()
	d, err := s.reportDefinition(c)
	if err != nil {
		return customerReportAnswer(0, nil, err)
	}
	period, err := d.ParsePeriod(query.Get("period"), "", "", s.Service.Clock.Now())
	if err != nil {
		return customerReportAnswer(0, nil, err)
	}
	out := struct {
		Period        string             `json:"period"`
		Subject       string             `json:"subject"`
		HTML          string             `json:"html"`
		Copy          bool               `json:"copy"`    // HTML is what left, not a new document.
		Partial       bool               `json:"partial"` // The period has not ended.
		Send          *customer.Send     `json:"send,omitempty"`
		Interruptions []interruptionView `json:"interruptions"`
		Cause         string             `json:"cause"`
		Message       string             `json:"message"`
	}{Period: period.Key(), Interruptions: []interruptionView{}}
	if out.Send, err = customer.LastSend(ctx, s.db(), d.ID, out.Period); err != nil {
		return failed(errReport)
	}
	if out.Send.Left() && out.Send.Copied && out.Send.MadeFor == d.MadeFor() {
		old, err := customer.ReadCopy(ctx, s.db(), out.Send.ID)
		if err != nil {
			return failed(errReport)
		}
		page, _ := old.File(customer.Page)
		out.Subject, out.HTML, out.Copy = old.Subject, string(page.Data), true
		return ok(out)
	}
	report, err := s.Service.CustomerReport(ctx, d, out.Period)
	if errors.Is(err, customer.ErrTeamMissing) {
		return customerReportAnswer(0, nil, err)
	}
	if err != nil {
		return failed(errReport)
	}
	mail, err := report.Mail(false)
	if err != nil {
		return failed(errReport)
	}
	var page strings.Builder
	if err := report.WriteHTML(&page, customer.Layout{Style: CustomerReportFiles.Style}); err != nil {
		return failed(errReport)
	}
	out.Subject, out.HTML, out.Partial, out.Cause, out.Message = mail.Subject, page.String(), report.Partial(), report.Note.Cause, report.Note.Message
	open := report.Unexplained()
	for _, i := range report.Down {
		v := interruptionView{Key: i.Key, Name: i.Name, Label: i.Label, Labelled: i.Certificate != nil, Start: i.Start, Expired: i.Expired, Found: i.Found, End: i.End, Until: i.Until, Left: i.Left, Explained: !slices.Contains(open, i)}
		for _, x := range report.Rows {
			if x.Down == i {
				v.Tried = x.Tried
			}
		}
		out.Interruptions = append(out.Interruptions, v)
	}
	return ok(out)
}

// reportDefinition reads the saved report. The one on the own certificates can
// be read before anybody saved it.
func (s *Server) reportDefinition(c *call) (customer.Definition, error) {
	if c.id() != "own" {
		return customer.Get(c.r.Context(), s.db(), c.id())
	}
	zone := c.r.URL.Query().Get("timeZone")
	if zone == "" {
		zone = "UTC"
	}
	return customer.Own(zone)
}

var customerReportTypes = map[string]string{"html": "text/html; charset=utf-8", customer.CSV: "text/csv; charset=utf-8", customer.PDF: "application/pdf"}

// customerReportDocument returns one file: of the copy that was sent, or
// written from the records of now.
func (s *Server) customerReportDocument(c *call) (int, any, error) {
	ctx, query := c.r.Context(), c.r.URL.Query()
	format := query.Get("format")
	kind := customerReportTypes[format]
	if kind == "" {
		return failed(fmt.Errorf("%w: format must be pdf, html or csv", errBadRequest))
	}
	d, err := s.reportDefinition(c)
	if err != nil {
		return customerReportAnswer(0, nil, err)
	}
	event := reportExport(c, "customer", format, nil)
	event.ObjectType, event.ObjectID = "customer_report", d.ID
	if id := query.Get("send"); id != "" {
		old, err := customer.ReadCopy(ctx, s.db(), id)
		if err == nil && old.ReportID != d.ID {
			err = store.ErrNotFound
		}
		if err != nil {
			return customerReportAnswer(0, nil, err)
		}
		if format == "html" {
			format = customer.Page
		}
		file, found := old.File(format)
		if !found {
			return customerReportAnswer(0, nil, store.ErrNotFound)
		}
		event.Detail["send"], event.Detail["period"] = id, old.Period
		if s.Audit.Append(ctx, event) != nil {
			return failed(errReport)
		}
		return s.download(c, file.Name, kind, func(w io.Writer) error { _, err := w.Write(file.Data); return err })
	}
	// A page can still show another customer.
	if read := query.Get("revision"); read != "" && read != strconv.Itoa(d.Revision) {
		return failed(fmt.Errorf("%w: the report was changed. Load the page again", lifecycle.ErrConflict))
	}
	now := s.Service.Clock.Now()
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
	write := func(w io.Writer) error {
		return report.WriteHTML(w, customer.Layout{Style: CustomerReportFiles.Style})
	}
	switch format {
	case customer.CSV:
		write = report.WriteCSV
	case customer.PDF:
		file, err := report.WritePDF(ctx, CustomerReportFiles.Style, CustomerReportFiles.Fonts)
		if err != nil {
			return failed(errReport)
		}
		write = func(w io.Writer) error { _, err := w.Write(file); return err }
	}
	event.Detail["from"], event.Detail["to"] = period.From.Format(time.RFC3339), period.To.Format(time.RFC3339)
	if s.Audit.Append(ctx, event) != nil {
		return failed(errReport)
	}
	return s.download(c, report.Filename(format), kind, write)
}
