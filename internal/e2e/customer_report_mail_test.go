package e2e_test

import (
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"mime/multipart"
	"net/mail"
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/notify"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/notifydouble"
)

type reportMail struct {
	header mail.Header
	parts  []string
	names  []string
}

func readReportMail(t *testing.T, raw string) reportMail {
	t.Helper()
	m, err := mail.ReadMessage(strings.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	kind, params, err := mime.ParseMediaType(m.Header.Get("Content-Type"))
	if err != nil || kind != "multipart/mixed" {
		t.Fatalf("content type %q: %v", kind, err)
	}
	out := reportMail{header: m.Header}
	for r := multipart.NewReader(m.Body, params["boundary"]); ; {
		p, err := r.NextPart()
		if errors.Is(err, io.EOF) {
			return out
		}
		if err != nil {
			t.Fatal(err)
		}
		body, err := io.ReadAll(p)
		if err != nil {
			t.Fatal(err)
		}
		if p.Header.Get("Content-Transfer-Encoding") == "base64" {
			if body, err = base64.StdEncoding.DecodeString(strings.NewReplacer("\r", "", "\n", "").Replace(string(body))); err != nil {
				t.Fatal(err)
			}
		}
		out.parts, out.names = append(out.parts, string(body)), append(out.names, p.FileName())
	}
}

func TestCustomerReportsByEmail(t *testing.T) {
	w := newWorldWith(t, worldOptions{loopback: true})
	w.configure(options{noBinding: true})
	admin := w.admin()
	smtp := notifydouble.StartSMTP(t, w.clk.Now(), notifydouble.SMTPOptions{Mode: "starttls", DropFirst: false})
	messages := func() []string { _, _, m := smtp.Snapshot(); return m }
	channel := id(w, admin.must(201, "POST", channelPath, smtpInput("Mail", smtp, "starttls", "", "")))
	certificate := m14AddCertificate(w, "INTERNAL-LABEL-1", "shop.customer.example.test")
	m14Version(w, certificate, w.clk.Now().AddDate(0, 0, 60))

	const list = "/api/v1/customer-reports"
	body := map[string]any{"customer": "Kunde Süd", "scope": "names", "domains": []string{"customer.example.test"}, "language": "de", "timeZone": "Europe/Vienna"}
	report := admin.must(201, "POST", list, body)
	path := list + "/" + report["id"].(string)
	delivery := map[string]any{"frequency": "monthly", "day": 1, "channelId": channel, "recipients": []string{"kunde@customer.example.test", "it@customer.example.test"}}
	trial := map[string]any{"channelId": channel, "recipient": "me@provider.example.test", "frequency": "quarterly"}
	body["revision"], body["delivery"] = 1, delivery
	// Without a sender a customer could not tell who wrote the email.
	admin.must(400, "PUT", path, body)
	admin.must(400, "POST", path+"/test", trial)
	admin.must(200, "PUT", list+"/provider", map[string]any{"revision": 0, "name": "Example Services", "email": "service@provider.example.test"})
	webhook := notifydouble.StartWebhook(t, w.clk.Now(), nil)
	other := id(w, admin.must(201, "POST", channelPath, webhookInput("Hook", webhook, newNotificationSecret())))
	for _, wrong := range []map[string]any{
		{"frequency": "monthly", "day": 1, "channelId": other, "recipients": []string{"a@example.test"}},
		{"frequency": "monthly", "day": 1, "channelId": "nch_missing", "recipients": []string{"a@example.test"}},
		{"frequency": "monthly", "day": 0, "channelId": channel, "recipients": []string{"a@example.test"}},
		{"frequency": "monthly", "day": 1, "channelId": channel, "recipients": []string{"a@example.test\nBcc: b@example.test"}},
	} {
		body["delivery"] = wrong
		admin.must(400, "PUT", path, body)
	}
	w.user("viewer").must(403, "POST", path+"/test", trial)
	admin.must(404, "POST", list+"/crp_missing/test", trial)
	if n := len(messages()); n != 0 {
		t.Fatalf("%d emails left before anything was sent", n)
	}

	// A test goes to the entered address only and is not a scheduled email.
	if r := admin.must(200, "POST", path+"/test", trial); r["state"] != notify.Sent {
		t.Fatalf("test result %v", r)
	}
	m := readReportMail(t, messages()[0])
	subject, _ := new(mime.WordDecoder).DecodeHeader(m.header.Get("Subject"))
	if !strings.HasPrefix(subject, "TEST: Zertifikatsbericht für Kunde Süd") || m.header.Get("To") != "<me@provider.example.test>" || !strings.Contains(m.parts[0], "Dies ist ein Test") {
		t.Fatalf("test email %q to %q:\n%s", subject, m.header.Get("To"), m.parts[0])
	}
	if rows := objects(admin.must(200, "GET", list, nil)["reports"]); rows[0]["lastEmail"] != nil || rows[0]["nextAt"] != nil {
		t.Fatalf("a test changed the schedule: %v", rows)
	}

	body["delivery"] = delivery
	next, err := time.Parse(time.RFC3339, admin.must(200, "PUT", path, body)["nextAt"].(string))
	if err != nil {
		t.Fatal(err)
	}
	m14KeepImmediateRules(admin)
	w.clk.Set(next.Add(-time.Second))
	notifyTick(w)
	if n := len(messages()); n != 1 {
		t.Fatalf("%d emails before the send date", n)
	}
	w.clk.Set(next)
	notifyTick(w)
	notifyTick(w)
	if n := len(messages()); n != 2 {
		t.Fatalf("%d emails after the send date", n)
	}
	m = readReportMail(t, messages()[1])
	if m.header.Get("To") != "<kunde@customer.example.test>, <it@customer.example.test>" || m.header.Get("Reply-To") != "<service@provider.example.test>" {
		t.Fatalf("header %v", m.header)
	}
	if len(m.parts) != 3 || !strings.HasSuffix(m.names[1], ".html") || !strings.HasSuffix(m.names[2], ".csv") {
		t.Fatalf("attachments %q", m.names)
	}
	for i, part := range m.parts {
		if i > 0 && !strings.Contains(part, "shop.customer.example.test") || strings.Contains(part, "INTERNAL-LABEL") || strings.Contains(part, certificate) {
			t.Fatalf("part %d misses the customer's data or shows internal data", i)
		}
	}
	if !strings.HasSuffix(strings.TrimSpace(m.parts[1]), "</html>") {
		t.Fatal("the attached document is incomplete")
	}
	admin = w.admin() // the first session ended while the clock moved
	rows := objects(admin.must(200, "GET", list, nil)["reports"])
	last := rows[0]["lastEmail"].(map[string]any)
	if last["state"] != notify.Sent || last["period"] != next.AddDate(0, 0, -5).Format("2006-01") {
		t.Fatalf("last email %v", last)
	}

	// The channel cannot disappear under a customer.
	refusal, _ := json.Marshal(admin.must(409, "DELETE", channelPath+"/"+channel, nil))
	if !strings.Contains(string(refusal), "Kunde Süd") {
		t.Fatalf("refusal %s", refusal)
	}

	// A deleted team stops the email with a reason and an alert.
	team := id(w, admin.must(201, "POST", "/api/v1/teams", map[string]any{"name": "Customer team"}))
	body["revision"], body["scope"], body["teamId"] = 2, "team", team
	delete(body, "domains")
	saved := admin.must(200, "PUT", path, body)
	if _, err := w.app.DB.SQL().ExecContext(w.ctx, `DELETE FROM teams WHERE id=?`, team); err != nil {
		t.Fatal(err)
	}
	next, err = time.Parse(time.RFC3339, saved["nextAt"].(string))
	if err != nil {
		t.Fatal(err)
	}
	w.clk.Set(next)
	admin = w.admin()
	notifyTick(w)
	last = objects(admin.must(200, "GET", list, nil)["reports"])[0]["lastEmail"].(map[string]any)
	if last["state"] != notify.Parked || !strings.Contains(last["reason"].(string), "team") {
		t.Fatalf("last email %v", last)
	}
	for _, raw := range messages()[2:] {
		if strings.Contains(raw, "multipart/mixed") {
			t.Fatal("a report without its team was sent")
		}
	}

	// Turned off while an email waits: the queued one is cancelled.
	if _, err := w.app.DB.SQL().ExecContext(w.ctx, `UPDATE notification_outbox SET state='retrying',next_ms=1 WHERE event='customer_report' AND state='parked'`); err != nil {
		t.Fatal(err)
	}
	delete(body, "delivery")
	body["revision"], body["scope"] = 3, "all"
	admin.must(200, "PUT", path, body)
	notifyTick(w)
	last = objects(admin.must(200, "GET", list, nil)["reports"])[0]["lastEmail"].(map[string]any)
	if last["state"] != "cancelled" {
		t.Fatalf("queued email after turning it off: %v", last)
	}
	admin.must(204, "DELETE", channelPath+"/"+channel, nil)
}

// Each tenant keeps its own sender, reports, channel and schedule.
func TestCustomerReportsStayInTheirTenant(t *testing.T) {
	w, a, h := entryWorld(t)
	alpha := cellLogin(t, h)
	beta := cellLogin(t, h).enter(t, "/api/v1/session/switch", map[string]string{"tenantId": "beta"})
	if alpha.tab != "alpha" || beta.tab != "beta" {
		t.Fatalf("clients are in %s and %s", alpha.tab, beta.tab)
	}
	const list = "/api/v1/customer-reports"
	alpha.must(t, 200, "PUT", list+"/provider", map[string]any{"revision": 0, "name": "Alpha Services"})
	channel := alpha.must(t, 201, "POST", channelPath, map[string]any{"name": "Alpha mail", "kind": "smtp",
		"settings": map[string]any{"host": "127.0.0.1", "port": 1, "tls_mode": "starttls", "from": "reports@example.test", "to": []string{"ops@example.test"}}})["id"].(string)
	body := map[string]any{"customer": "Alpha Customer", "scope": "all", "language": "en", "timeZone": "UTC",
		"delivery": map[string]any{"frequency": "monthly", "day": 1, "channelId": channel, "recipients": []string{"it@example.test"}}}
	report := alpha.must(t, 201, "POST", list, body)
	path := list + "/" + report["id"].(string)
	period := "/document?format=html&period=" + w.clk.Now().UTC().Format("2006-01")
	if r := alpha.request(t, "GET", path+period, nil); r.Code != 200 || !strings.Contains(r.Body.String(), "Alpha Services") {
		t.Fatalf("own document: %d", r.Code)
	}
	if got := beta.must(t, 200, "GET", list, nil); len(got["reports"].([]any)) != 0 || got["provider"].(map[string]any)["name"] != "" {
		t.Fatalf("beta sees %v", got)
	}
	for _, r := range [][2]string{{"GET", path + period}, {"DELETE", path}} {
		if code := beta.request(t, r[0], r[1], nil).Code; code != 404 {
			t.Fatalf("beta %s %s: %d", r[0], r[1], code)
		}
	}
	// A channel of another tenant does not exist here.
	beta.must(t, 200, "PUT", list+"/provider", map[string]any{"revision": 0, "name": "Beta Services"})
	if code := beta.request(t, "POST", list, body).Code; code != 400 {
		t.Fatalf("beta used the channel of alpha: %d", code)
	}
	// Every change and download is in the journal of its own tenant.
	platform := a.Platform.DB.SQL()
	for action, want := range map[string]int{"customer_report.provider.updated": 1, "customer_report.created": 1, "report.export.requested": 1} {
		for name, q := range map[string]*sql.DB{"alpha": a.API.SessionCell(w.ctx, "alpha").Service.DB.SQL(), "the installation": platform} {
			var n int
			cellOK(t, q.QueryRowContext(w.ctx, `SELECT count(*) FROM audit_log WHERE action=?`, action).Scan(&n))
			if name == "alpha" && n != want || name != "alpha" && n != 0 {
				t.Errorf("%s: %d times in the journal of %s", action, n, name)
			}
		}
	}
	next, err := time.Parse(time.RFC3339, report["nextAt"].(string))
	cellOK(t, err)
	w.clk.Set(next)
	for tenant, want := range map[string]int{"alpha": 1, "beta": 0} {
		service := a.API.SessionCell(w.ctx, tenant).Service.Notifications
		cellOK(t, service.Tick(w.ctx))
		sends, err := service.ReportSends(w.ctx)
		cellOK(t, err)
		if len(sends) != want {
			t.Fatalf("%s: %d report emails, want %d", tenant, len(sends), want)
		}
	}
}
