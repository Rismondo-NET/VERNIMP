package httpapi

import (
	_ "embed"
	"fmt"
	"html/template"
	"io"
	"strings"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/reports"
)

//go:embed compliance.html
var complianceSource string

var compliancePage = template.Must(template.New("compliance").Funcs(template.FuncMap{
	"date": func(t *time.Time) string {
		if t == nil {
			return "Unknown"
		}
		return t.UTC().Format("2006-01-02 15:04:05")
	},
	"label": func(s string) string { return strings.ReplaceAll(s, "_", " ") },
}).Parse(complianceSource))

func (s *Server) reportCompliance(c *call, format string) (int, any, error) {
	if format != "html" && format != "csv" {
		return failed(fmt.Errorf("%w: compliance format must be html or csv", errBadRequest))
	}
	ctx := c.r.Context()
	report, err := reports.Compliance(ctx, s.db(), s.Service.Clock.Now(), s.reportRenewal, s.Service.Adapters)
	if err != nil || s.Audit.Append(ctx, reportExport(c, "compliance", format, nil)) != nil {
		return failed(errReport)
	}
	if format == "csv" {
		return s.download(c, "vernimp-compliance.csv", "text/csv; charset=utf-8", report.WriteCSV)
	}
	return ok(reportBody{contentType: "text/html; charset=utf-8", write: func(w io.Writer) error {
		return compliancePage.Execute(w, report)
	}, logFailure: func() { s.Log.Error("compliance report ended before completion") }})
}
