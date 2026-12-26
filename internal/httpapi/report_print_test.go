package httpapi

import (
	"html/template"
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/reports"
)

func renderPrintReport(t *testing.T, page *template.Template, value any) string {
	t.Helper()
	var body strings.Builder
	if err := page.Execute(&body, value); err != nil {
		t.Fatal(err)
	}
	html := body.String()
	if !strings.Contains(html, `<script defer src="/report-print.js"></script>`) ||
		strings.LastIndex(html, `id="report-end"`) <= strings.LastIndex(html, "</table>") {
		t.Fatal("missing local print action or completion marker")
	}
	return html
}

func TestPrintComplianceCountsServedRows(t *testing.T) {
	now := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	report := reports.ComplianceReport{At: now, Certificates: 2}
	for _, status := range []string{"Latest", "Outdated", "Other", "Latest"} {
		report.Rows = append(report.Rows, reports.ComplianceRow{
			ID: "one", Binding: "binding", Configured: "Outdated", Served: status, Chain: "untrusted", Evidence: "Observed",
		})
	}
	report.Rows = append(report.Rows, reports.ComplianceRow{ID: "two", Served: "Unknown", Evidence: "No visible binding"})
	body := renderPrintReport(t, compliancePage, compliancePrint{ComplianceReport: report})
	for _, want := range []string{
		`id="report-print"`, "Visible certificates (2)", "Served version by row (5)",
		"Latest 2 · Outdated 1 · Other 1 · Unknown 1", "No visible binding", "End of report · Evidence rows (5)",
		`class="print-context"><th colspan="7">VERNIMP · Certificate compliance · 2026-01-01 12:00:00 UTC`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("missing %q", want)
		}
	}
}

func TestPrintHistorySeparatesUnknownAndAbsentChecks(t *testing.T) {
	start := time.Date(2026, 1, 1, 12, 0, 0, 123000000, time.UTC)
	bounds := reports.Range{From: start, To: start.Add(time.Hour)}
	service := reports.ServiceHistory{Gap: bounds, Unknown: 1, Checks: []reports.LiveCheck{{At: start, Result: "Unknown"}}}
	service.Source, service.ID, service.Protocol = "Delivery", "binding", "TLS"
	service.Host, service.Port, service.SNI = "edge.invalid", 443, "name.invalid"
	service.Certificate = "<untrusted>"
	empty := reports.ServiceHistory{Gap: bounds}
	empty.Host, empty.Port, empty.SNI = service.Host, service.Port, "other.invalid"
	report := reports.HistoryReport{Range: bounds, Services: []reports.ServiceHistory{service, empty}}
	body := renderPrintReport(t, historyPage, report)
	for _, want := range []string{
		`id="report-print"`, "Retained checks (1)", "Passed 0 · Failed 0 · Unknown 1 · Services without checks 1",
		`data-label="Pass rate">Unknown`, `data-label="Pass rate">No checks`, "1h0m0s", "End of report · Services (2)",
		"Delivery · binding · TLS · <bdi>edge.invalid:443</bdi> · TLS name <bdi>name.invalid</bdi> · <bdi>&lt;untrusted&gt;</bdi>",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("missing %q", want)
		}
	}
	if strings.Count(body, "From 2026-01-01 12:00:00.123 UTC · Before 2026-01-01 13:00:00.123 UTC") != 2 ||
		strings.Contains(body, "%") || strings.Contains(body, "<untrusted>") || strings.Contains(body, "Monitor") {
		t.Fatal("incorrect period, unsupported pass rate or unexpected content")
	}
}

func TestPrintEmptyReports(t *testing.T) {
	for _, body := range []string{
		renderPrintReport(t, compliancePage, compliancePrint{}),
		renderPrintReport(t, historyPage, reports.HistoryReport{}),
	} {
		if strings.Contains(body, `id="report-print"`) || strings.Contains(body, "<table") || !strings.Contains(body, "Check your team access") {
			t.Error("empty report needs access guidance without a print action or table")
		}
	}
}
