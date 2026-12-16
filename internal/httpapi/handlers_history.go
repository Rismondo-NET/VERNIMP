package httpapi

import (
	_ "embed"
	"errors"
	"fmt"
	"html/template"
	"io"
	"net/url"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/reports"
)

//go:embed history.html
var historySource string

var historyPage = template.Must(template.New("history").Funcs(template.FuncMap{
	"instant": func(t time.Time) string { return t.UTC().Format("2006-01-02 15:04:05.999999999") },
	"span":    func(r reports.Range) string { return r.To.Sub(r.From).String() },
}).Parse(historySource))

func (s *Server) reportHistory(c *call, format string) (int, any, error) {
	query, err := url.ParseQuery(c.r.URL.RawQuery)
	if err != nil || len(query["view"]) != 1 || len(query["format"]) != 1 || len(query["from"]) > 1 || len(query["to"]) > 1 {
		return failed(fmt.Errorf("%w: use one value per history parameter", errBadRequest))
	}
	if format != "html" && format != "csv" {
		return failed(fmt.Errorf("%w: history format must be html or csv", errBadRequest))
	}
	now := s.Service.Clock.Now().UTC()
	bounds, err := reports.AuditRange(query.Get("from"), query.Get("to"), now)
	if err != nil {
		return failed(fmt.Errorf("%w: %s", errBadRequest, err))
	}
	// The last millisecond available on the server is inclusive. Never count
	// future time as missing evidence, even when the requested day is not over.
	end := now.Truncate(time.Millisecond).Add(time.Millisecond)
	if bounds.To.After(end) {
		bounds.To = end
	}
	if !bounds.From.Before(bounds.To) {
		return failed(fmt.Errorf("%w: choose a start in the past", errBadRequest))
	}
	ctx := c.r.Context()
	report, err := reports.History(ctx, s.db(), bounds, s.Service.Adapters)
	if errors.Is(err, reports.ErrHistorySize) {
		return failed(fmt.Errorf("%w: %s", errBadRequest, err))
	}
	if err != nil || s.Audit.Append(ctx, reportExport(c, "history", format, &bounds)) != nil {
		return failed(errReport)
	}
	if format == "csv" {
		return s.download(c, "vernimp-live-checks.csv", "text/csv; charset=utf-8", report.WriteCSV)
	}
	return ok(reportBody{contentType: "text/html; charset=utf-8", write: func(w io.Writer) error {
		return historyPage.Execute(w, report)
	}, logFailure: func() { s.Log.Error("live check history ended before completion") }})
}
