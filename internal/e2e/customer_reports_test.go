package e2e_test

import (
	"encoding/json"
	"net/url"
	"strings"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

func TestCustomerReportsSelectOneCustomerAndAreAudited(t *testing.T) {
	w := newWorld(t)
	w.configure(options{noBinding: true})
	admin, viewer := w.admin(), w.user("viewer")
	own := m14AddCertificate(w, "INTERNAL-LABEL-1", "shop.customer.example.test")
	foreign := m14AddCertificate(w, "INTERNAL-LABEL-2", "shop.neighbour.example.test")
	now := w.clk.Now()
	for _, id := range []string{own, foreign} {
		m14Version(w, id, now.AddDate(0, 0, 60))
	}
	const list = "/api/v1/customer-reports"

	admin.must(200, "PUT", list+"/provider", map[string]any{"revision": 0, "name": "Example Services", "email": "service@provider.example.test",
		"logo": "PHN2ZyB4bWxucz0iaHR0cDovL3d3dy53My5vcmcvMjAwMC9zdmciIHZpZXdCb3g9IjAgMCAxMCAxMCI+PHBhdGggZD0iTTAgMGgxMHYxMEgweiIvPjwvc3ZnPg=="})
	// A script in the logo is refused and the stored sender stays as it was.
	refused := admin.must(400, "PUT", list+"/provider", map[string]any{"revision": 1, "name": "Changed",
		"logo": "PHN2ZyB4bWxucz0iaHR0cDovL3d3dy53My5vcmcvMjAwMC9zdmciIHZpZXdCb3g9IjAgMCAxMCAxMCI+PHNjcmlwdD5hbGVydCgxKTwvc2NyaXB0Pjwvc3ZnPg=="})
	if text, _ := json.Marshal(refused); strings.Contains(string(text), "alert(1)") {
		t.Fatalf("the refusal repeats the upload: %s", text)
	}
	admin.must(409, "PUT", list+"/provider", map[string]any{"revision": 0, "name": "Stale"})

	body := map[string]any{"customer": "Customer Ltd", "scope": "names", "domains": []string{"customer.example.test"}, "language": "de", "timeZone": "Europe/Vienna"}
	saved := admin.must(201, "POST", list, body)
	path := list + "/" + saved["id"].(string)
	for _, wrong := range []map[string]any{
		{"customer": "Customer Ltd", "scope": "names", "domains": []string{}, "language": "en", "timeZone": "UTC"},
		{"customer": "Customer Ltd", "scope": "", "language": "en", "timeZone": "UTC"},
		{"customer": "Customer Ltd", "scope": "all", "language": "fr", "timeZone": "UTC"},
		{"customer": "Customer Ltd", "scope": "team", "teamId": "team_missing", "language": "en", "timeZone": "UTC"},
	} {
		admin.must(400, "POST", list, wrong)
	}
	body["revision"], body["annex"] = 1, true
	admin.must(200, "PUT", path, body)
	admin.must(409, "PUT", path, body)
	viewer.must(403, "POST", list, body)
	viewer.must(403, "PUT", path, body)
	viewer.must(403, "DELETE", path, map[string]any{"revision": 2})
	viewer.must(403, "PUT", list+"/provider", map[string]any{"revision": 1, "name": "Viewer"})

	got := viewer.must(200, "GET", list, nil)
	rows := objects(got["reports"])
	if len(rows) != 1 || rows[0]["certificates"] != 1.0 || rows[0]["partial"] != 0.0 || got["provider"].(map[string]any)["name"] != "Example Services" {
		t.Fatalf("list %v", got)
	}

	month := url.QueryEscape(now.UTC().Format("2006-01"))
	document := path + "/document?period=" + month
	for _, format := range []string{"html", "csv"} {
		kind := map[string]string{"html": "text/html", "csv": "text/csv"}[format]
		text := string(m14Download(t, viewer, document+"&format="+format, kind))
		if !strings.Contains(text, "shop.customer.example.test") || !strings.Contains(text, "Customer Ltd") {
			t.Fatalf("%s misses the customer's data", format)
		}
		for _, leak := range []string{"neighbour", "INTERNAL-LABEL", own, "<script", "javascript:"} {
			if strings.Contains(text, leak) {
				t.Fatalf("%s contains %q", format, leak)
			}
		}
	}
	if pdf := m14Download(t, viewer, document+"&format=pdf", "application/pdf"); !strings.HasPrefix(string(pdf), "%PDF-") {
		t.Fatal("no PDF file")
	}
	// The console reads the same report without an export.
	page := viewer.must(200, "GET", path+"/report?period="+month, nil)
	if text := page["html"].(string); page["partial"] != true || page["send"] != nil || !strings.Contains(text, "shop.customer.example.test") || strings.Contains(text, "neighbour") {
		t.Fatalf("report %v", page)
	}
	viewer.must(400, "GET", path+"/report?period=2026-13", nil)
	viewer.must(200, "GET", list+"/own/report?timeZone=Europe%2FVienna&period="+month, nil)
	for _, r := range [][2]string{{"POST", path + "/note"}, {"POST", path + "/send"}, {"PUT", list + "/retention"}} {
		viewer.must(403, r[0], r[1], map[string]any{})
	}
	// One report on the own certificates, not two.
	own1 := admin.must(201, "POST", list, map[string]any{"scope": "all", "own": true, "language": "en", "timeZone": "UTC"})
	admin.must(409, "POST", list, map[string]any{"scope": "all", "own": true, "language": "en", "timeZone": "UTC"})
	admin.must(204, "DELETE", list+"/"+own1["id"].(string), map[string]any{"revision": 1})
	before := w.auditActions()["report.export.requested"]
	if before != 3 {
		t.Fatalf("%d audited exports", before)
	}
	for _, query := range []string{"?format=docx&period=" + month, "?period=" + month, "?format=html", "?format=html&period=2026-13", "?format=html&period=2026-Q5",
		"?format=html&from=2026-01-02&to=2026-01-01", "?format=html&period=" + now.AddDate(0, 3, 0).Format("2006-01")} {
		viewer.must(400, "GET", path+"/document"+query, nil)
	}
	viewer.must(404, "GET", list+"/crp_missing/document?format=html&period="+month, nil)
	w.user("requester").must(403, "GET", document+"&format=html", nil)

	// A team reader could otherwise learn about certificates outside the team.
	scoped := w.user("scoped")
	scoped.must(403, "GET", list, nil)
	scoped.must(403, "GET", document+"&format=html", nil)
	scoped.must(403, "GET", path+"/report?period="+month, nil)
	scoped.must(403, "GET", list+"/own/report?period="+month, nil)

	// Deleting the team must stop the report, never widen it.
	team := id(w, admin.must(201, "POST", "/api/v1/teams", map[string]any{"name": "Customer team"}))
	body["scope"], body["teamId"], body["revision"] = "team", team, 2
	delete(body, "domains")
	admin.must(200, "PUT", path, body)
	if _, err := w.app.DB.SQL().ExecContext(w.ctx, `DELETE FROM teams WHERE id=?`, team); err != nil {
		t.Fatal(err)
	}
	w.refusedDocument(viewer, document+"&format=html", 409, "team")
	if rows := objects(viewer.must(200, "GET", list, nil)["reports"]); rows[0]["teamMissing"] != true || rows[0]["certificates"] != 0.0 {
		t.Fatalf("missing team is not shown: %v", rows)
	}
	if w.auditActions()["report.export.requested"] != before {
		t.Fatal("a refused report was audited as an export")
	}
	admin.must(204, "DELETE", path, map[string]any{"revision": 3})
	admin.must(404, "DELETE", path, map[string]any{"revision": 3})
	for action, want := range map[string]int{"customer_report.provider.updated": 1, "customer_report.created": 2, "customer_report.updated": 2, "customer_report.deleted": 2} {
		if n := w.auditActions()[action]; n != want {
			t.Errorf("%s audited %d times, want %d", action, n, want)
		}
	}
	if _, err := store.GetCertificate(w.ctx, w.app.DB.SQL(), own); err != nil {
		t.Fatalf("deleting a report touched its certificate: %v", err)
	}
}

func (w *world) refusedDocument(c *client, path string, status int, contains string) {
	w.t.Helper()
	text, _ := json.Marshal(c.must(status, "GET", path, nil))
	if !strings.Contains(string(text), contains) {
		w.t.Fatalf("refusal %s does not mention %q", text, contains)
	}
}
