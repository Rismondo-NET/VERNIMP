package httpapi

import (
	"context"
	"encoding/csv"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/reports"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

func TestComplianceReportAccessAndFormats(t *testing.T) {
	s := certificateListServer(t, 8)
	s.Clock = s.Service.Clock
	s.Audit = audit.New(s.Service.DB, s.Clock)
	s.Log = slog.New(slog.NewTextHandler(io.Discard, nil))
	s.AllowedHosts = []string{"console.invalid"}
	db := s.Service.DB.SQL()
	ctx := t.Context()
	exec := func(stmt string, args ...any) {
		t.Helper()
		if _, err := db.ExecContext(ctx, stmt, args...); err != nil {
			t.Fatal(err)
		}
	}
	exec("UPDATE certificates SET name=? WHERE id='0'", " =<script>alert(1)</script>, test")
	exec("UPDATE consumers SET name='hidden consumer',owner_team_id='b' WHERE id='2'")
	exec("UPDATE certificates SET paused=1, archived=1 WHERE id='6'")
	exec("UPDATE certificates SET paused=1 WHERE id='4'")
	exec("UPDATE consumers SET name='@reader' WHERE id='0'")
	h := s.Handler()
	request := func(user store.User, query string, status int) *httptest.ResponseRecorder {
		t.Helper()
		c := ctx
		if user.ID != "" {
			c = context.WithValue(ctx, mcpCallerKey{}, user)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequestWithContext(c, http.MethodGet, "https://console.invalid/api/v1/reports/certificates?"+query, nil))
		if rec.Code != status || rec.Header().Get("Cache-Control") != "no-store" {
			t.Fatalf("%s: HTTP %d: %s", query, rec.Code, rec.Body.String())
		}
		return rec
	}
	scoped := store.User{ID: "reader", Role: string(authz.Scoped), TeamGrants: []store.TeamGrant{{TeamID: "a", Access: authz.TeamRead}}}
	viewer := store.User{ID: "global", Role: string(authz.Viewer)}
	const base = "view=compliance&format="
	request(store.User{}, base+"html", 401)
	request(store.User{ID: "none", Role: string(authz.Scoped)}, base+"csv", 403)
	request(store.User{ID: "restricted", Role: string(authz.Requester), TeamGrants: scoped.TeamGrants}, base+"html", 403)
	for _, q := range []string{base + "json", base, "view=typo&format=csv", "format=html"} {
		request(scoped, q, 400)
	}
	html := request(scoped, base+"html", 200)
	if !strings.Contains(html.Body.String(), "Served version by row (3)") || !strings.Contains(html.Body.String(), "Unknown 3") {
		t.Fatal("print summary does not match scoped evidence")
	}
	if html.Header().Get("Content-Type") != "text/html; charset=utf-8" || html.Header().Get("Content-Disposition") != "" ||
		!strings.Contains(html.Body.String(), "&lt;script&gt;") || !strings.Contains(html.Body.String(), "Visible certificates (3)") ||
		!strings.Contains(html.Body.String(), "No visible binding") || !strings.Contains(html.Body.String(), "Paused") ||
		!strings.Contains(html.Body.String(), "2026-01-01 12:00:00 UTC") || !strings.Contains(html.Body.String(), "2026-04-01 12:00:00") {
		t.Fatalf("print view: %s", html.Body.String())
	}
	export := request(scoped, base+"csv", 200)
	if export.Header().Get("Content-Disposition") != "attachment; filename=\"vernimp-compliance.csv\"" ||
		export.Header().Get("Content-Type") != "text/csv; charset=utf-8" {
		t.Fatal(export.Header())
	}
	for _, bad := range []string{"hidden consumer", "Cert 6", "Cert 1"} {
		if strings.Contains(html.Body.String(), bad) || strings.Contains(export.Body.String(), bad) {
			t.Fatalf("included %q", bad)
		}
	}
	rows, err := csv.NewReader(export.Body).ReadAll()
	if err != nil || len(rows) != 4 || rows[1][2] != "' =<script>alert(1)</script>, test" || rows[1][9] != "'@reader" ||
		rows[1][4] != "2026-04-01T12:00:00Z" || rows[1][7] != "manual" || rows[1][8] == "" || rows[1][17] != "No probe configured" {
		t.Fatalf("scoped CSV: %v %v", rows, err)
	}
	global := request(viewer, base+"html", 200)
	if !strings.Contains(global.Body.String(), "hidden consumer") || !strings.Contains(global.Body.String(), "Visible certificates (7)") {
		t.Fatal("global viewer did not see every active certificate")
	}
	if !strings.Contains(request(scoped, "format=json", 200).Body.String(), "\"bindings_total\"") {
		t.Fatal("default inventory changed")
	}
	var n int
	if err := db.QueryRowContext(ctx, `SELECT count(*) FROM audit_log WHERE action='report.export.requested' AND object_id='compliance'
		AND actor='reader' AND json_extract(detail,'$.format') IN ('csv','html')`).Scan(&n); err != nil || n != 2 {
		t.Fatalf("audit: %d %v", n, err)
	}
	exec(`CREATE TRIGGER reject_export BEFORE INSERT ON audit_log WHEN NEW.action='report.export.requested'
		BEGIN SELECT RAISE(ABORT,'synthetic audit failure'); END`)
	for _, format := range []string{"csv", "html"} {
		failed := request(scoped, base+format, 500)
		if failed.Header().Get("Content-Disposition") != "" || strings.Contains(failed.Body.String(), "script") ||
			strings.Contains(failed.Body.String(), "synthetic") {
			t.Fatal("audit failure leaked report")
		}
	}
}

func TestComplianceReportLatestEvidence(t *testing.T) {
	s := certificateListServer(t, 8)
	ctx, db, now := t.Context(), s.Service.DB.SQL(), s.Service.Clock.Now()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	eps := []store.Endpoint{{Host: "a.invalid", Port: 443}, {Host: "b.invalid", Port: 443}}
	must(store.SetDeploymentBindingEndpoints(ctx, db, "0", "0", eps, false))
	add := func(id, host, fp, chain, purpose, problem string) {
		t.Helper()
		must(store.CreateObservation(ctx, db, store.Observation{ID: id, DeploymentID: "0", BindingID: "0", Host: host, Port: 443, SNI: host,
			Checked: now, ServedLeafFP: fp, ServedNotAfter: now.Add(24 * time.Hour), ChainResult: chain, Purpose: purpose, Error: problem}))
	}
	check := func(endpoint, configured, served, chain, evidence string) {
		t.Helper()
		report, err := reports.Compliance(ctx, db, now, s.reportRenewal, s.Service.Adapters)
		must(err)
		for _, row := range report.Rows {
			if row.ID == "0" && row.Endpoint == endpoint {
				if row.Configured != configured || row.Served != served || row.Chain != chain || row.Evidence != evidence ||
					(row.ServedExpiry != nil) != (evidence == "Observed") {
					t.Fatalf("want %s, %s, %s, %s; got %+v", configured, served, chain, evidence, row)
				}
				return
			}
		}
		t.Fatalf("missing endpoint %s", endpoint)
	}
	must(store.SetDeploymentBindingConfigured(ctx, db, "0", "sample", "", now))
	check("1", "None selected", "Unknown", "Unknown", "No probe result")
	must(store.SetDeploymentBindingConfigured(ctx, db, "0", "sample", "0-0", now))
	add("1", "a.invalid", "0-0", "trusted", "deploy", "")
	check("1", "Outdated", "Outdated", "trusted", "Observed")
	check("2", "Outdated", "Unknown", "Unknown", "No probe result")
	add("2", "b.invalid", "0-1", "untrusted", "deploy", "")
	check("2", "Outdated", "Latest", "untrusted", "Observed")
	add("3", "a.invalid", "1-0", "incomplete", "deploy", "")
	check("1", "Outdated", "Other", "incomplete", "Observed")
	// The next probe is written after a backward adjustment to the clock.
	_, clockErr := db.ExecContext(ctx, "UPDATE observations SET checked_ms=checked_ms+1000 WHERE id='3'")
	must(clockErr)
	add("4", "a.invalid", "", "unreachable", "deploy", "synthetic diagnostic")
	history, historyErr := store.ListObservations(ctx, db, "0")
	must(historyErr)
	if len(history) == 0 || history[len(history)-1].ID != "4" {
		t.Error("a later recorded failure was hidden by a clock adjustment")
	}
	check("1", "Outdated", "Unknown", "Unknown", "Probe failed")
	must(store.SetDeploymentBindingConfigured(ctx, db, "0", "sample", "0-1", now.Add(time.Millisecond)))
	check("2", "Latest", "Unknown", "Unknown", "Before read-back")
	now = now.Add(time.Second)
	add("5", "b.invalid", "0-1", "trusted", "rollback", "")
	check("2", "Unknown", "Unknown", "Unknown", "Review rollback")
	_, err := db.ExecContext(ctx, "UPDATE deployment_bindings SET superseded_by='new' WHERE deployment_id='0'")
	must(err)
	check("1", "Unknown", "Unknown", "Unknown", "Superseded")
}

func TestComplianceRenewalAndInventoryChanges(t *testing.T) {
	s := certificateListServer(t, 0)
	ctx, db, now := t.Context(), s.Service.DB.SQL(), s.Service.Clock.Now()
	if err := store.CreateCertificate(ctx, db, store.Certificate{ID: "new", Name: "Draft", CAProfileID: "ca", Environment: "lab"}); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		days           int
		state, renewal string
	}{
		{59, "valid", "Scheduled"}, {60, "renewal_due", "Due"}, {90, "expired", "Due"},
	} {
		report, err := reports.Compliance(ctx, db, now.Add(time.Duration(tc.days)*24*time.Hour), s.reportRenewal, s.Service.Adapters)
		if err != nil || len(report.Rows) != 9 {
			t.Fatalf("report: %v %d", err, len(report.Rows))
		}
		for _, row := range report.Rows {
			if row.ID == "new" {
				if row.State != "not_issued" || row.Renewal != "Awaiting issue" || row.Expiry != nil || row.Evidence != "No visible binding" {
					t.Fatalf("draft: %+v", row)
				}
			} else if row.State != tc.state || row.Renewal != tc.renewal || row.Evidence != "No delivery plan" {
				t.Fatalf("day %d: %+v", tc.days, row)
			}
		}
	}
	held := func(context.Context, store.Certificate, store.Version, time.Time) (time.Time, string, error) {
		return time.Time{}, "held", nil
	}
	report, err := reports.Compliance(ctx, db, now, held, s.Service.Adapters)
	if err != nil || len(report.Rows) == 0 || report.Rows[0].Renewal != "On hold" || report.Rows[0].RenewalStart != nil {
		t.Fatalf("held renewal: %v %+v", err, report.Rows)
	}
	changed := false
	plan := func(ctx context.Context, c store.Certificate, v store.Version, at time.Time) (time.Time, string, error) {
		if !changed {
			changed = true
			if err := store.CreateVersion(ctx, db, store.Version{ID: "next", CertificateID: c.ID, OrderID: "next", Fingerprint: "next", Created: now}); err != nil {
				t.Fatal(err)
			}
		}
		return s.reportRenewal(ctx, c, v, at)
	}
	if report, err := reports.Compliance(ctx, db, now, plan, s.Service.Adapters); err == nil || len(report.Rows) > 0 {
		t.Fatal("mixed version snapshot exported")
	}
}
