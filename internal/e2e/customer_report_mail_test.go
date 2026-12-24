package e2e_test

import (
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"mime"
	"mime/multipart"
	"net/mail"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/notify"
	"github.com/Rismondo-NET/VERNIMP/internal/reports/customer"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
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
	var read func(io.Reader, string)
	read = func(body io.Reader, boundary string) {
		for r := multipart.NewReader(body, boundary); ; {
			p, err := r.NextPart()
			if errors.Is(err, io.EOF) {
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if kind, params, _ := mime.ParseMediaType(p.Header.Get("Content-Type")); kind == "multipart/alternative" {
				read(p, params["boundary"])
				continue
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
	read(m.Body, params["boundary"])
	return out
}

// reportMails is a world with a mail server, a saved sender and no alerts by
// mail.
type reportMails struct {
	*world
	smtp    *notifydouble.SMTP
	channel string
}

func newReportMails(t *testing.T, opts notifydouble.SMTPOptions) reportMails {
	t.Helper()
	w := newWorldWith(t, worldOptions{loopback: true})
	w.configure(options{noBinding: true})
	admin := w.admin()
	opts.Mode = "starttls"
	out := reportMails{world: w, smtp: notifydouble.StartSMTP(t, w.clk.Now(), opts)}
	out.channel = id(w, admin.must(201, "POST", channelPath, smtpInput("Mail", out.smtp, "starttls", "", "")))
	for _, rule := range objects(admin.must(200, "GET", rulePath, nil)["rules"]) {
		admin.must(204, "DELETE", rulePath+"/"+rule["id"].(string), nil)
	}
	admin.must(200, "PUT", reportList+"/provider", map[string]any{"revision": 0, "name": "Example Services", "email": "service@provider.example.test"})
	return out
}

func (w reportMails) sent() (out []reportMail) {
	w.t.Helper()
	_, _, all := w.smtp.Snapshot()
	for _, raw := range all {
		out = append(out, readReportMail(w.t, raw))
	}
	return out
}

func (w reportMails) at(next any) {
	w.t.Helper()
	at, err := time.Parse(time.RFC3339, next.(string))
	if err != nil {
		w.t.Fatal(err)
	}
	w.clk.Set(at)
}

// last is the newest state of the first report, and how many alerts are open.
func (w reportMails) last() (map[string]any, []string) {
	w.t.Helper()
	sends := objects(objects(w.admin().must(200, "GET", reportList, nil)["reports"])[0]["sends"])
	var open []string
	rows, err := w.app.DB.SQL().QueryContext(w.ctx, `SELECT condition FROM alerts WHERE object_type='customer_report' AND state='open' ORDER BY condition`)
	if err != nil {
		w.t.Fatal(err)
	}
	defer rows.Close()
	for rows.Next() {
		var c string
		if err := rows.Scan(&c); err != nil {
			w.t.Fatal(err)
		}
		open = append(open, c)
	}
	if err := rows.Err(); err != nil {
		w.t.Fatal(err)
	}
	if len(sends) == 0 {
		return nil, open
	}
	return sends[0], open
}

// seen is what a person decided with.
func seen(last map[string]any) map[string]any {
	if last == nil {
		return nil
	}
	return map[string]any{"id": last["id"], "state": last["state"]}
}

func TestCustomerReportsByEmail(t *testing.T) {
	w := newReportMails(t, notifydouble.SMTPOptions{})
	admin := w.admin()
	certificate := m14AddCertificate(w.world, "INTERNAL-LABEL-1", "shop.customer.example.test")
	m14Version(w.world, certificate, w.clk.Now().AddDate(0, 0, 60))
	m14Version(w.world, m14AddCertificate(w.world, "INTERNAL-LABEL-2", "shop.neighbour.example.test"), w.clk.Now().AddDate(0, 0, 60))

	body := map[string]any{"customer": "Kunde Süd", "scope": "names", "domains": []string{"customer.example.test"}, "language": "de", "timeZone": "Europe/Vienna"}
	report := admin.must(201, "POST", reportList, body)
	path := reportList + "/" + report["id"].(string)
	month := w.clk.Now().UTC().Format("2006-01")
	webhook := notifydouble.StartWebhook(t, w.clk.Now(), nil)
	other := id(w.world, admin.must(201, "POST", channelPath, webhookInput("Hook", webhook, newNotificationSecret())))
	delivery := map[string]any{"frequency": "monthly", "day": 1, "channelId": w.channel, "recipients": []string{"kunde@customer.example.test", "it@customer.example.test"}}
	body["revision"] = 1
	for _, wrong := range []map[string]any{
		{"frequency": "monthly", "day": 1, "channelId": other, "recipients": []string{"a@example.test"}},
		{"frequency": "monthly", "day": 1, "channelId": "nch_missing", "recipients": []string{"a@example.test"}},
		{"frequency": "monthly", "day": 0, "channelId": w.channel, "recipients": []string{"a@example.test"}},
		{"frequency": "monthly", "day": 1, "channelId": w.channel, "recipients": []string{"a@example.test\nBcc: b@example.test"}},
	} {
		body["delivery"] = wrong
		admin.must(400, "PUT", path, body)
	}
	trial := map[string]any{"revision": 1, "period": month, "channelId": w.channel, "recipients": []string{"me@provider.example.test"}, "test": true}
	w.user("viewer").must(403, "POST", path+"/send", trial)
	admin.must(404, "POST", reportList+"/crp_missing/send", trial)
	// A month that has not ended is no report yet.
	admin.must(409, "POST", path+"/send", map[string]any{"revision": 1, "period": month, "channelId": w.channel, "recipients": []string{"it@customer.example.test"}})
	admin.must(400, "POST", path+"/send", map[string]any{"revision": 1, "period": month, "channelId": w.channel, "recipients": []string{"it@customer.example.test"}, "subject": "a\nBcc: b@example.test", "test": true})
	if n := len(w.sent()); n != 0 {
		t.Fatalf("%d emails left before anything was sent", n)
	}

	// A test goes to the entered address only and leaves the report as it is.
	if r := admin.must(200, "POST", path+"/send", trial); r["state"] != notify.Sent {
		t.Fatalf("test result %v", r)
	}
	m := w.sent()[0]
	subject, _ := new(mime.WordDecoder).DecodeHeader(m.header.Get("Subject"))
	if !strings.HasPrefix(subject, "TEST: ") || m.header.Get("To") != "<me@provider.example.test>" {
		t.Fatalf("test email %q to %q:\n%s", subject, m.header.Get("To"), m.parts[0])
	}
	if last, open := w.last(); last != nil || open != nil {
		t.Fatalf("a test changed the state: %v, %v", last, open)
	}

	body["delivery"] = delivery
	saved := admin.must(200, "PUT", path, body)
	w.at(saved["nextAt"])
	w.clk.Advance(-time.Second)
	notifyTick(w.world)
	if n := len(w.sent()); n != 1 {
		t.Fatalf("%d emails before the send date", n)
	}
	w.clk.Advance(time.Second)
	notifyTick(w.world)
	notifyTick(w.world)
	if n := len(w.sent()); n != 2 {
		t.Fatalf("%d emails after the send date", n)
	}
	m = w.sent()[1]
	if m.header.Get("To") != "<kunde@customer.example.test>, <it@customer.example.test>" || m.header.Get("Reply-To") != "<service@provider.example.test>" {
		t.Fatalf("header %v", m.header)
	}
	if len(m.parts) != 4 || !strings.HasSuffix(m.names[2], ".pdf") || !strings.HasSuffix(m.names[3], ".csv") || !strings.HasPrefix(m.parts[2], "%PDF-") || !strings.Contains(m.parts[3], "shop.customer.example.test") {
		t.Fatalf("attachments %q", m.names)
	}
	for i, part := range m.parts {
		for _, leak := range []string{"INTERNAL-LABEL", certificate, "neighbour"} {
			if strings.Contains(part, leak) {
				t.Fatalf("part %d contains %q", i, leak)
			}
		}
	}
	last, open := w.last()
	if last["state"] != notify.Sent || last["period"] != month || last["copied"] != true || open != nil {
		t.Fatalf("last email %v, alerts %v", last, open)
	}
	// The console and the download show what was sent, whatever happens later.
	admin = w.admin()
	m14Version(w.world, m14AddCertificate(w.world, "INTERNAL-LABEL-3", "later.customer.example.test"), w.clk.Now().AddDate(0, 0, 60))
	page := admin.must(200, "GET", path+"/report?period="+month, nil)
	if strings.Contains(page["html"].(string), "zwei Zertifikate") || page["send"].(map[string]any)["id"] != last["id"] {
		t.Fatal("a sent report changed")
	}
	copyOf := func(format, kind string) string {
		return string(m14Download(t, admin, path+"/document?format="+format+"&send="+last["id"].(string), kind))
	}
	if copyOf("pdf", "application/pdf") != m.parts[2] || copyOf("csv", "text/csv") != m.parts[3] {
		t.Fatal("the download differs from what was sent")
	}
	stranger := admin.must(201, "POST", reportList, map[string]any{"customer": "Zweiter Kunde", "scope": "names", "domains": []string{"neighbour.example.test"}, "language": "de", "timeZone": "UTC"})
	admin.must(404, "GET", reportList+"/"+stranger["id"].(string)+"/document?format=pdf&send="+last["id"].(string), nil)
	admin.must(204, "DELETE", reportList+"/"+stranger["id"].(string), map[string]any{"revision": 1})

	// The mail server cannot disappear under a customer.
	refusal, _ := json.Marshal(admin.must(409, "DELETE", channelPath+"/"+w.channel, nil))
	if !strings.Contains(string(refusal), "Kunde Süd") {
		t.Fatalf("refusal %s", refusal)
	}

	// Copies go when their time is over. Without a limit they stay.
	admin.must(400, "PUT", reportList+"/retention", map[string]any{"days": 0})
	admin.must(200, "PUT", reportList+"/retention", map[string]any{"days": 20})
	w.clk.Advance(21 * 24 * time.Hour)
	admin = w.admin()
	admin.must(200, "PUT", reportList+"/retention", map[string]any{"days": nil})
	notifyTick(w.world)
	if last, _ := w.last(); last["copied"] != true {
		t.Fatal("a copy was deleted although copies stay without limit")
	}
	admin.must(200, "PUT", reportList+"/retention", map[string]any{"days": 20})
	notifyTick(w.world)
	// The receipt stays, so nothing sends the period again on its own, and a
	// person has to say what they saw.
	last, _ = w.last()
	if last["copied"] != false || last["state"] != notify.Sent || last["customer"] != "Kunde Süd" || len(last["recipients"].([]any)) != 0 {
		t.Fatalf("after its time: %v", last)
	}
	w.exec(`UPDATE customer_reports SET next_ms=?`, store.Ms(w.clk.Now()))
	sentBefore := len(w.sent())
	notifyTick(w.world)
	again := map[string]any{"revision": 2, "period": month, "channelId": w.channel, "recipients": []string{"it@customer.example.test"}}
	if page := admin.must(200, "GET", path+"/report?period="+month, nil); page["copy"] != false || page["send"] == nil {
		t.Fatalf("without its copy: copy %v, send %v", page["copy"], page["send"])
	}
	admin.must(409, "POST", path+"/send", again)
	if n := len(w.sent()); n != sentBefore {
		t.Fatal("a sent period left again after its copy was deleted")
	}
	again["lastSend"] = seen(last)
	admin.must(200, "POST", path+"/send", again)
	if n := len(w.sent()); n != sentBefore+1 {
		t.Fatal("a decision with the last state was not followed")
	}

	// A deleted team stops the report with a reason and one alert.
	team := id(w.world, admin.must(201, "POST", "/api/v1/teams", map[string]any{"name": "Customer team"}))
	body["revision"], body["scope"], body["teamId"], body["seenRecipients"] = 2, "team", team, delivery["recipients"]
	delete(body, "domains")
	saved = admin.must(200, "PUT", path, body)
	w.exec(`DELETE FROM teams WHERE id=?`, team)
	w.at(saved["nextAt"])
	before := len(w.sent())
	notifyTick(w.world)
	notifyTick(w.world)
	last, open = w.last()
	if last["state"] != "failed" || !strings.Contains(last["reason"].(string), "team") || len(open) != 1 || !strings.HasPrefix(open[0], "report_not_sent:") || len(w.sent()) != before {
		t.Fatalf("last email %v, alerts %v", last, open)
	}
	delete(body, "delivery")
	body["revision"], body["scope"] = 3, "all"
	w.admin().must(200, "PUT", path, body)
	w.admin().must(204, "DELETE", channelPath+"/"+w.channel, nil)
}

// expiredPortal lets a monitored service show an expired certificate for three
// hours in the middle of the running month.
func (w reportMails) expiredPortal() {
	w.t.Helper()
	now := w.clk.Now().UTC()
	middle := time.Date(now.Year(), now.Month(), 14, 6, 0, 0, 0, time.UTC)
	w.exec(`INSERT INTO monitored_endpoints(id,name,host,port,protocol,sni,interval_seconds,thresholds,paused,next_probe_ms) VALUES('mon_portal','internal','portal.customer.example.test',443,'tls','',21600,'[30]',1,0)`)
	for i, at := range []time.Time{middle.Add(-time.Hour), middle.Add(time.Hour), middle.Add(3 * time.Hour)} {
		job, expires := "job_portal_"+string(rune('a'+i)), middle
		if i == 2 {
			expires = middle.AddDate(1, 0, 0)
		}
		w.exec(`INSERT INTO jobs(id,kind,idempotency_key,subject_type,subject_id,state,next_run_ms,created_ms,updated_ms) VALUES(?,'monitor_probe',?,'monitored_endpoint','mon_portal','succeeded',0,0,0)`, job, job)
		w.exec(`INSERT INTO monitor_observations(endpoint_id,job_id,revision,checked_ms,status,fingerprint,facts) VALUES('mon_portal',?,1,?,'observed',?,?)`, job, store.Ms(at), expires.Format("2006"),
			store.JSONString(map[string]any{"names": []string{"portal.customer.example.test"}, "notAfter": expires, "nameMatches": true, "chainResult": "ok"}))
	}
}

// A report with an interruption waits with one alert until somebody explains
// it. Then it leaves once.
func TestCustomerReportWaitsForTheCause(t *testing.T) {
	w := newReportMails(t, notifydouble.SMTPOptions{})
	w.expiredPortal()
	delivery := map[string]any{"frequency": "monthly", "day": 1, "channelId": w.channel, "recipients": []string{"it@customer.example.test"}}
	report := w.admin().must(201, "POST", reportList, map[string]any{"customer": "Customer Ltd", "scope": "names", "domains": []string{"customer.example.test"}, "language": "en", "timeZone": "UTC", "delivery": delivery})
	path, month := reportList+"/"+report["id"].(string), w.clk.Now().UTC().Format("2006-01")
	w.at(report["nextAt"])
	for range 3 {
		notifyTick(w.world)
		w.clk.Advance(6 * time.Hour)
	}
	if last, open := w.last(); last["state"] != "held" || len(open) != 1 || open[0] != "report_held:"+month || len(w.sent()) != 0 {
		t.Fatalf("report %v, alerts %v, %d emails", last, open, len(w.sent()))
	}
	admin := w.admin()
	admin.must(409, "POST", path+"/send", map[string]any{"revision": 1, "period": month, "channelId": w.channel, "recipients": []string{"it@customer.example.test"}})
	page := admin.must(200, "GET", path+"/report?period="+month, nil)
	down := objects(page["interruptions"])
	if len(down) != 1 || down[0]["name"] != "portal.customer.example.test" || down[0]["explained"] != false {
		t.Fatalf("interruptions %v", down)
	}
	key := down[0]["key"].(string)
	// A cause for something else releases nothing.
	admin.must(204, "POST", path+"/note", map[string]any{"revision": 1, "period": month, "cause": "Something", "covers": []string{}})
	if last, _ := w.last(); last["state"] != "held" {
		t.Fatalf("released without its cause: %v", last)
	}
	const cause = "The agent had stopped. <img src=http://192.0.2.1/x> It runs again."
	admin.must(204, "POST", path+"/note", map[string]any{"revision": 1, "period": month, "cause": cause, "covers": []string{key}})
	for range 3 {
		notifyTick(w.world)
		w.clk.Advance(6 * time.Hour)
	}
	last, open := w.last()
	if last["state"] != "sent" || open != nil || len(w.sent()) != 1 {
		t.Fatalf("report %v, alerts %v, %d emails", last, open, len(w.sent()))
	}
	m := w.sent()[0]
	if !strings.Contains(m.parts[0], "The agent had stopped.") || strings.Contains(m.parts[1], "<img") {
		t.Fatalf("mail:\n%s\n%s", m.parts[0], m.parts[1])
	}
	if w.auditActions()["customer_report.explained"] != 2 || w.auditActions()["customer_report.send"] != 1 {
		t.Fatalf("audit %v", w.auditActions())
	}
}

// Nobody gets a report twice unless an operator decides so. Then the same
// bytes leave.
func TestCustomerReportIsNotRepeatedOnItsOwn(t *testing.T) {
	w := newReportMails(t, notifydouble.SMTPOptions{DropFirst: true})
	delivery := map[string]any{"frequency": "monthly", "day": 1, "channelId": w.channel, "recipients": []string{"it@customer.example.test"}}
	body := map[string]any{"customer": "Customer Ltd", "scope": "all", "language": "en", "timeZone": "UTC", "delivery": delivery}
	report := w.admin().must(201, "POST", reportList, body)
	path, month := reportList+"/"+report["id"].(string), w.clk.Now().UTC().Format("2006-01")
	later := func() {
		t.Helper()
		for range 4 {
			w.clk.Advance(6 * time.Hour)
			notifyTick(w.world)
		}
	}
	w.at(report["nextAt"])
	notifyTick(w.world)
	later()
	last, open := w.last()
	if last["state"] != "unknown" || last["nextAt"] != nil || len(open) != 1 || len(w.sent()) != 1 {
		t.Fatalf("report %v, alerts %v, %d emails", last, open, len(w.sent()))
	}
	// Other records now: the copy stays.
	m14Version(w.world, m14AddCertificate(w.world, "x", "later.customer.example.test"), w.clk.Now().AddDate(0, 0, 60))
	send := map[string]any{"revision": 1, "period": month, "channelId": w.channel, "recipients": []string{"it@customer.example.test"}, "lastSend": seen(last)}
	if r := w.admin().must(200, "POST", path+"/send", send); r["state"] != "sent" {
		t.Fatalf("result %v", r)
	}
	all := w.sent()
	if len(all) != 2 || !slices.Equal(all[0].parts, all[1].parts) {
		t.Fatalf("%d emails, or the repeat has other contents", len(all))
	}
	last, open = w.last()
	if last["state"] != "sent" || open != nil {
		t.Fatalf("report %v, alerts %v", last, open)
	}
	// A second tab still shows the uncertain one.
	w.admin().must(409, "POST", path+"/send", send)
	send["fresh"], send["lastSend"] = true, seen(last)
	w.admin().must(200, "POST", path+"/send", send)
	if all = w.sent(); len(all) != 3 || slices.Equal(all[1].parts, all[2].parts) {
		t.Fatal("a new report has the old contents")
	}

	// The service stopped while it was sending.
	w.exec(`UPDATE notification_outbox SET state='sending' WHERE event='customer_report'`)
	w.exec(`UPDATE customer_report_sends SET state='queued'`)
	w.restart()
	notifyTick(w.world)
	later()
	if last, _ := w.last(); last["state"] != "unknown" || len(w.sent()) != 3 {
		t.Fatalf("report %v, %d emails after a restart", last, len(w.sent()))
	}

	// Another day in the same month does not repeat the period.
	delivery["day"], body["revision"] = 15, 1
	saved := w.admin().must(200, "PUT", path, body)
	w.at(saved["nextAt"])
	notifyTick(w.world)
	if n := len(w.sent()); n != 3 {
		t.Fatalf("the period was sent again: %d emails", n)
	}
	w.clk.Set(w.clk.Now().AddDate(0, 1, 0))
	notifyTick(w.world)
	if n := len(w.sent()); n != 4 {
		t.Fatalf("%d emails after the following month", n)
	}
}

// An address that the mail server refuses is named, nobody receives the
// report, and one alert leads to it.
func TestCustomerReportWithARefusedAddress(t *testing.T) {
	w := newReportMails(t, notifydouble.SMTPOptions{Reject: true})
	delivery := map[string]any{"frequency": "monthly", "day": 1, "channelId": w.channel, "recipients": []string{"wrong@customer.example.test"}}
	report := w.admin().must(201, "POST", reportList, map[string]any{"customer": "Customer Ltd", "scope": "all", "language": "en", "timeZone": "UTC", "delivery": delivery})
	w.at(report["nextAt"])
	notifyTick(w.world)
	w.clk.Advance(time.Hour)
	notifyTick(w.world)
	last, open := w.last()
	if last["state"] != "failed" || last["reason"] == "" || len(open) != 1 || !strings.HasPrefix(open[0], "report_not_sent:") || len(w.sent()) != 0 {
		t.Fatalf("report %v, alerts %v, %d emails", last, open, len(w.sent()))
	}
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
	for _, r := range [][2]string{{"GET", path + period}, {"GET", path + "/report?period=" + w.clk.Now().UTC().Format("2006-01")}, {"DELETE", path}} {
		if code := beta.request(t, r[0], r[1], map[string]any{"revision": 1}).Code; code != 404 {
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
		sends, err := customer.Sends(w.ctx, a.API.SessionCell(w.ctx, tenant).Service.DB.SQL(), "")
		cellOK(t, err)
		if len(sends) != want {
			t.Fatalf("%s: %d report emails, want %d", tenant, len(sends), want)
		}
	}
}

// changeFonts runs once, in the middle of writing a PDF.
type changeFonts struct {
	fs.FS
	once func()
}

func (c *changeFonts) Open(name string) (fs.File, error) {
	if change := c.once; change != nil {
		c.once = nil
		change()
	}
	return c.FS.Open(name)
}

// What an operator corrects before the mail server has the report replaces what
// waits, and the old one never leaves.
func TestCustomerReportCorrectedBeforeItLeaves(t *testing.T) {
	w := newReportMails(t, notifydouble.SMTPOptions{})
	m14Version(w.world, m14AddCertificate(w.world, "x", "shop.customer.example.test"), w.clk.Now().AddDate(0, 0, 60))
	// Nothing listens there.
	dead := id(w.world, w.admin().must(201, "POST", channelPath, map[string]any{"name": "Dead", "kind": "smtp",
		"settings": map[string]any{"host": "127.0.0.1", "port": 1, "tls_mode": "starttls", "from": "reports@example.test", "to": []string{"ops@example.test"}}}))
	delivery := func(channel, to string) map[string]any {
		return map[string]any{"frequency": "monthly", "day": 1, "channelId": channel, "recipients": []string{to}}
	}
	body := map[string]any{"customer": "Customer Ltd", "scope": "all", "language": "en", "timeZone": "UTC", "delivery": delivery(dead, "old@customer.example.test")}
	report := w.admin().must(201, "POST", reportList, body)
	path, month := reportList+"/"+report["id"].(string), w.clk.Now().UTC().Format("2006-01")
	body["revision"] = report["revision"]
	change := func() {
		t.Helper()
		body["revision"] = w.admin().must(200, "PUT", path, body)["revision"]
	}
	wait := func() {
		t.Helper()
		for range 4 {
			w.clk.Advance(6 * time.Hour)
			notifyTick(w.world)
		}
	}
	only := func(n int, to string) {
		t.Helper()
		all := w.sent()
		if len(all) != n || all[n-1].header.Get("To") != "<"+to+">" {
			t.Fatalf("%d emails, want %d, the last to %s", len(all), n, to)
		}
	}
	w.at(report["nextAt"])
	notifyTick(w.world)
	if last, _ := w.last(); last["state"] != "queued" || last["reason"] == "" {
		t.Fatalf("the report does not wait: %v", last)
	}
	body["delivery"] = delivery(w.channel, "new@customer.example.test")
	change()
	wait()
	only(1, "new@customer.example.test")
	last, open := w.last()
	if last["state"] != "sent" || open != nil {
		t.Fatalf("report %v, alerts %v", last, open)
	}

	// Next month somebody corrects it while the PDF is written.
	fonts := w.app.Service.ReportFiles.Fonts
	month = w.clk.Now().UTC().Format("2006-01")
	w.clk.Set(w.clk.Now().AddDate(0, 1, 0))
	hook := &changeFonts{fonts, func() {
		body["delivery"] = delivery(w.channel, "newest@customer.example.test")
		change()
	}}
	w.app.Service.ReportFiles.Fonts = hook
	notifyTick(w.world)
	if n := len(w.sent()); hook.once != nil || n != 1 {
		t.Fatalf("%d emails after a correction during writing", n)
	}
	wait()
	only(2, "newest@customer.example.test")

	// The same by hand: the person decided with an older report.
	last, _ = w.last()
	send := map[string]any{"revision": body["revision"], "period": month, "channelId": w.channel, "recipients": []string{"hand@customer.example.test"}, "fresh": true, "lastSend": seen(last)}
	hook.once = func() {
		w.admin().must(204, "POST", path+"/note", map[string]any{"revision": body["revision"], "period": month, "message": "Hello"})
	}
	w.admin().must(409, "POST", path+"/send", send)
	w.admin().must(200, "POST", path+"/send", send)
	only(3, "hand@customer.example.test")

	// One that somebody sent by hand and that still waits ends with a reason.
	last, _ = w.last()
	send["lastSend"], send["channelId"] = seen(last), dead
	w.admin().must(200, "POST", path+"/send", send)
	if last, _ = w.last(); last["state"] != "queued" {
		t.Fatalf("report %v", last)
	}
	w.admin().must(204, "POST", path+"/note", map[string]any{"revision": body["revision"], "period": month, "message": "Hello again"})
	wait()
	if last, _ = w.last(); last["state"] != "failed" || !strings.Contains(last["reason"].(string), "changed") {
		t.Fatalf("report %v", last)
	}
	// And a new decision replaces one that waits.
	send["lastSend"] = seen(last)
	w.admin().must(200, "POST", path+"/send", send)
	last, _ = w.last()
	send["lastSend"], send["channelId"], send["recipients"] = seen(last), w.channel, []string{"right@customer.example.test"}
	w.admin().must(200, "POST", path+"/send", send)
	wait()
	only(4, "right@customer.example.test")

	// While the server takes it, nobody can say whether it left.
	w.exec(`UPDATE notification_outbox SET state='sending' WHERE event='customer_report' AND state='sent'`)
	w.exec(`UPDATE customer_report_sends SET state='queued' WHERE state='sent'`)
	if text, _ := json.Marshal(w.admin().must(409, "PUT", path, body)); !strings.Contains(string(text), "mail server right now") {
		t.Fatalf("refusal %s", text)
	}
}

// Addresses that a resending saves count at once for every period that still
// waits, not only for the one that was sent.
func TestCustomerReportKeptAddressesReachWhatWaits(t *testing.T) {
	w := newReportMails(t, notifydouble.SMTPOptions{})
	m14Version(w.world, m14AddCertificate(w.world, "x", "shop.customer.example.test"), w.clk.Now().AddDate(0, 0, 90))
	dead := id(w.world, w.admin().must(201, "POST", channelPath, map[string]any{"name": "Dead", "kind": "smtp",
		"settings": map[string]any{"host": "127.0.0.1", "port": 1, "tls_mode": "starttls", "from": "reports@example.test", "to": []string{"ops@example.test"}}}))
	report := w.admin().must(201, "POST", reportList, map[string]any{"customer": "Customer Ltd", "scope": "all", "language": "en", "timeZone": "UTC",
		"delivery": map[string]any{"frequency": "monthly", "day": 1, "channelId": dead, "recipients": []string{"former@customer.example.test"}}})
	path, first := reportList+"/"+report["id"].(string), w.clk.Now().UTC().Format("2006-01")
	w.at(report["nextAt"])
	second := w.clk.Now().UTC().Format("2006-01")
	notifyTick(w.world)
	earlier, _ := w.last()
	w.at(objects(w.admin().must(200, "GET", reportList, nil)["reports"])[0]["nextAt"])
	notifyTick(w.world)
	if last, _ := w.last(); last["period"] != second || last["state"] != "queued" {
		t.Fatalf("the second period does not wait: %v", last)
	}
	var state string
	if err := w.app.DB.SQL().QueryRowContext(w.ctx, `SELECT state FROM customer_report_sends WHERE id=?`, earlier["id"]).Scan(&state); err != nil {
		t.Fatal(err)
	}
	earlier["state"] = state
	w.admin().must(200, "POST", path+"/send", map[string]any{"revision": report["revision"], "period": first, "channelId": w.channel,
		"recipients": []string{"current@customer.example.test"}, "fresh": true, "keep": true, "lastSend": seen(earlier)})
	for range 4 {
		w.clk.Advance(6 * time.Hour)
		notifyTick(w.world)
	}
	all := w.sent()
	if len(all) != 2 {
		t.Fatalf("%d emails, want both periods", len(all))
	}
	for _, m := range all {
		if to := m.header.Get("To"); to != "<current@customer.example.test>" {
			t.Fatalf("a report went to %s", to)
		}
	}
	if last, open := w.last(); last["period"] != second || last["state"] != "sent" || open != nil {
		t.Fatalf("report %v, alerts %v", last, open)
	}
}

// Two people write into the same report at the same time, one the cause and one
// the message. Both texts stay, and the report leaves with them.
func TestCustomerReportKeepsBothTexts(t *testing.T) {
	// Letters outside ASCII make the server look into the fonts, after it has read the report.
	const cause, message = "The agent in Zürich had stopped.", "We moved the café."
	for _, late := range []string{"message", "cause"} {
		t.Run(late+" saved last", func(t *testing.T) {
			w := newReportMails(t, notifydouble.SMTPOptions{})
			w.expiredPortal()
			report := w.admin().must(201, "POST", reportList, map[string]any{"customer": "Customer Ltd", "scope": "names", "domains": []string{"customer.example.test"}, "language": "en", "timeZone": "UTC",
				"delivery": map[string]any{"frequency": "monthly", "day": 1, "channelId": w.channel, "recipients": []string{"it@customer.example.test"}}})
			path, month := reportList+"/"+report["id"].(string), w.clk.Now().UTC().Format("2006-01")
			w.at(report["nextAt"])
			notifyTick(w.world)
			key := objects(w.admin().must(200, "GET", path+"/report?period="+month, nil)["interruptions"])[0]["key"]
			write := map[string]map[string]any{
				"cause":   {"revision": 1, "period": month, "cause": cause, "covers": []any{key}},
				"message": {"revision": 1, "period": month, "message": message},
			}
			early := map[string]string{"message": "cause", "cause": "message"}[late]
			hook := &changeFonts{w.app.Service.ReportFiles.Fonts, func() { w.admin().must(204, "POST", path+"/note", write[early]) }}
			w.app.Service.ReportFiles.Fonts = hook
			w.admin().must(204, "POST", path+"/note", write[late])
			if hook.once != nil {
				t.Fatal("the other text was not saved in between")
			}
			notifyTick(w.world)
			if last, open := w.last(); last["state"] != "sent" || open != nil || len(w.sent()) != 1 {
				t.Fatalf("report %v, alerts %v, %d emails", last, open, len(w.sent()))
			}
			if text := w.sent()[0].parts[0]; !strings.Contains(text, cause) || !strings.Contains(text, message) {
				t.Fatalf("a text is lost:\n%s", text)
			}
		})
	}
}

// A report that is changed to another customer never sends what was made for the
// previous one, and forgets what was written for it.
func TestCustomerReportForAnotherCustomer(t *testing.T) {
	w := newReportMails(t, notifydouble.SMTPOptions{})
	m14Version(w.world, m14AddCertificate(w.world, "a", "shop.first.example.test"), w.clk.Now().AddDate(0, 0, 60))
	m14Version(w.world, m14AddCertificate(w.world, "b", "shop.second.example.test"), w.clk.Now().AddDate(0, 0, 60))
	body := map[string]any{"customer": "First Ltd", "scope": "names", "domains": []string{"first.example.test"}, "language": "en", "timeZone": "UTC",
		"delivery": map[string]any{"frequency": "monthly", "day": 1, "channelId": w.channel, "recipients": []string{"it@first.example.test"}}}
	report := w.admin().must(201, "POST", reportList, body)
	path, month := reportList+"/"+report["id"].(string), w.clk.Now().UTC().Format("2006-01")
	w.admin().must(204, "POST", path+"/note", map[string]any{"revision": 1, "period": month, "message": "Only for the first customer."})
	w.at(report["nextAt"])
	notifyTick(w.world)
	last, _ := w.last()
	if last["state"] != "sent" || last["customer"] != "First Ltd" {
		t.Fatalf("report %v", last)
	}
	body["customer"], body["domains"], body["revision"], body["seenRecipients"] = "Second Ltd", []string{"second.example.test"}, 1, []string{"it@first.example.test"}
	body["delivery"].(map[string]any)["recipients"] = []string{"it@second.example.test"}
	w.admin().must(200, "PUT", path, body)
	notifyTick(w.world)
	page := w.admin().must(200, "GET", path+"/report?period="+month, nil)
	if text := page["html"].(string); page["copy"] != false || page["message"] != "" || strings.Contains(text, "first") || !strings.Contains(text, "Second Ltd") || len(w.sent()) != 1 {
		t.Fatalf("the second customer's report has %v, %v, %d emails", page["copy"], page["message"], len(w.sent()))
	}
	send := map[string]any{"revision": 2, "period": month, "channelId": w.channel, "recipients": []string{"it@second.example.test"}, "lastSend": seen(last)}
	w.admin().must(200, "POST", path+"/send", send)
	all := w.sent()
	for i, part := range all[len(all)-1].parts {
		if len(all) != 2 || strings.Contains(part, "first") || strings.Contains(part, "First") {
			t.Fatalf("%d emails; part %d has the first customer", len(all), i)
		}
	}
	// A test is always written anew and marked, whatever its subject.
	send["test"], send["subject"] = true, "My subject"
	w.admin().must(200, "POST", path+"/send", send)
	all = w.sent()
	if m := all[len(all)-1]; m.header.Get("Subject") != "TEST: My subject" || !strings.Contains(m.parts[0], "This is a test.") {
		t.Fatalf("test %q:\n%s", m.header.Get("Subject"), m.parts[0])
	}
	// The font of the PDF has no such letters.
	body["revision"], body["customer"] = 2, "東京 Ltd"
	if text, _ := json.Marshal(w.admin().must(400, "PUT", path, body)); !strings.Contains(string(text), "東京") {
		t.Fatalf("refusal %s", text)
	}
}

// Whoever makes a report about somebody else has seen who gets it. The reports
// that already wait follow what that person confirmed.
func TestCustomerReportRecipientsAreConfirmed(t *testing.T) {
	w := newReportMails(t, notifydouble.SMTPOptions{})
	admin := w.admin()
	w.expiredPortal()
	m14Version(w.world, m14AddCertificate(w.world, "b", "shop.second.example.test"), w.clk.Now().AddDate(0, 0, 90))
	team := id(w.world, admin.must(201, "POST", "/api/v1/teams", map[string]any{"name": "Second team"}))
	first, second := []string{"it@first.example.test", "office@first.example.test"}, []string{"it@second.example.test"}
	schedule := func(to []string) map[string]any {
		return map[string]any{"frequency": "monthly", "day": 1, "channelId": w.channel, "recipients": to}
	}
	body := map[string]any{"customer": "First Ltd", "scope": "all", "language": "en", "timeZone": "UTC", "delivery": schedule(first)}
	report := admin.must(201, "POST", reportList, body)
	path := reportList + "/" + report["id"].(string)
	w.at(report["nextAt"])
	notifyTick(w.world)
	if last, _ := w.last(); last["state"] != "held" {
		t.Fatalf("the report does not wait: %v", last)
	}

	admin = w.admin()

	// The same customer needs nothing.
	body["revision"], body["annex"] = 1, true
	admin.must(200, "PUT", path, body)
	body["revision"] = 2
	for what, change := range map[string]map[string]any{
		"name":    {"customer": "Second Ltd"},
		"domains": {"scope": "names", "domains": []string{"second.example.test"}},
		"team":    {"scope": "team", "teamId": team},
	} {
		for how, seen := range map[string]any{"nothing": nil, "an old list": []string{"it@first.example.test"}, "the new list": second} {
			changed := maps.Clone(body)
			maps.Copy(changed, change)
			changed["delivery"] = schedule(second)
			if seen != nil {
				changed["seenRecipients"] = seen
			}
			if text, _ := json.Marshal(admin.must(409, "PUT", path, changed)); !strings.Contains(string(text), "confirm who gets it") {
				t.Errorf("%s with %s: %s", what, how, text)
			}
		}
	}
	if stored := objects(admin.must(200, "GET", reportList, nil)["reports"])[0]; stored["customer"] != "First Ltd" || stored["revision"] != 2.0 {
		t.Fatalf("a refused change was stored: %v", stored)
	}

	// A corrected name keeps them, and the report that waits is the new one.
	body["customer"], body["seenRecipients"] = "First Limited", first
	admin.must(200, "PUT", path, body)
	body["revision"], body["customer"], body["seenRecipients"], body["delivery"] = 3, "Second Ltd", first, schedule(second)
	body["scope"], body["domains"] = "names", []string{"second.example.test"}
	admin.must(200, "PUT", path, body)
	for range 3 {
		notifyTick(w.world)
	}
	all := w.sent()
	if len(all) != 1 || all[0].header.Get("To") != "<it@second.example.test>" {
		t.Fatalf("%d emails: %v", len(all), all)
	}
	for i, part := range all[0].parts {
		if strings.Contains(part, "First L") || strings.Contains(part, "first.example") || strings.Contains(part, "portal") {
			t.Errorf("part %d has the first customer", i)
		}
	}
}

// Without recipients, nothing that waits leaves any more.
func TestCustomerReportWithoutRecipientsStops(t *testing.T) {
	w := newReportMails(t, notifydouble.SMTPOptions{})
	w.expiredPortal()
	first := []string{"it@first.example.test"}
	body := map[string]any{"customer": "First Ltd", "scope": "all", "language": "en", "timeZone": "UTC",
		"delivery": map[string]any{"frequency": "monthly", "day": 1, "channelId": w.channel, "recipients": first}}
	report := w.admin().must(201, "POST", reportList, body)
	path := reportList + "/" + report["id"].(string)
	w.at(report["nextAt"])
	notifyTick(w.world)
	if last, open := w.last(); last["state"] != "held" || len(open) != 1 {
		t.Fatalf("the report does not wait: %v, %v", last, open)
	}
	body["revision"], body["customer"], body["seenRecipients"] = 1, "Second Ltd", first
	body["delivery"] = map[string]any{"frequency": "never", "day": 1, "channelId": w.channel, "recipients": []string{}}
	if saved := w.admin().must(200, "PUT", path, body); saved["nextAt"] != nil {
		t.Fatalf("still planned: %v", saved)
	}
	w.clk.Advance(40 * 24 * time.Hour)
	notifyTick(w.world)
	if last, open := w.last(); len(w.sent()) != 0 || open != nil || last != nil && last["state"] == "held" {
		t.Fatalf("%d emails, %v, %v", len(w.sent()), last, open)
	}
}

// A dialog that was open while somebody made the report about another customer
// does nothing: neither side sees what belongs to the other.
func TestCustomerReportActsOnlyAsItWasRead(t *testing.T) {
	for _, sent := range []bool{false, true} {
		t.Run(map[bool]string{false: "not sent", true: "sent"}[sent], func(t *testing.T) {
			w := newReportMails(t, notifydouble.SMTPOptions{})
			for _, name := range []string{"shop.first.example.test", "portal.second.example.test"} {
				m14Version(w.world, m14AddCertificate(w.world, name, name), w.clk.Now().AddDate(0, 0, 80))
			}
			first, second := []string{"it@first.example.test"}, []string{"it@second.example.test"}
			schedule := func(often string, to []string) map[string]any {
				return map[string]any{"frequency": often, "day": 1, "channelId": w.channel, "recipients": to}
			}
			month := w.clk.Now().UTC().Format("2006-01")
			body := map[string]any{"customer": "First Ltd", "scope": "names", "domains": []string{"first.example.test"}, "language": "en", "timeZone": "UTC", "delivery": schedule("never", first)}
			if sent {
				body["delivery"] = schedule("monthly", first)
			}
			report := w.admin().must(201, "POST", reportList, body)
			path := reportList + "/" + report["id"].(string)
			w.clk.Set(w.clk.Now().AddDate(0, 1, 0))
			notifyTick(w.world)
			last, _ := w.last()
			before := len(w.sent())
			if before != map[bool]int{true: 1}[sent] {
				t.Fatalf("%d emails", before)
			}
			// Somebody has the dialogs of the first customer open now.
			change := func(revision int, customer string, confirmed []string) {
				t.Helper()
				body["revision"], body["customer"], body["domains"], body["seenRecipients"], body["delivery"] = revision, customer, []string{"second.example.test"}, confirmed, schedule("never", second)
				w.admin().must(200, "PUT", path, body)
			}
			change(1, "Second Ltd", first)

			admin := w.admin()
			send := func(more map[string]any) map[string]any {
				out := map[string]any{"period": month, "channelId": w.channel, "recipients": first, "lastSend": seen(last)}
				maps.Copy(out, more)
				return out
			}
			// The fonts are asked only about letters like ü. The hook below needs that.
			stale := []struct {
				what, method, path string
				body               map[string]any
			}{
				{"send", "POST", path + "/send", send(map[string]any{"keep": true})},
				{"test", "POST", path + "/send", send(map[string]any{"test": true})},
				{"message", "POST", path + "/note", map[string]any{"period": month, "message": "Words für the first customer."}},
				{"cause", "POST", path + "/note", map[string]any{"period": month, "cause": "Words für the first customer.", "covers": []string{}}},
				{"delete", "DELETE", path, map[string]any{}},
			}
			for _, x := range stale {
				for _, revision := range []any{nil, 1} {
					if revision != nil {
						x.body["revision"] = revision
					}
					code, out := admin.do(x.method, x.path, x.body, nil)
					if text, _ := json.Marshal(out); code != 409 || strings.Contains(string(text), "example.test") || strings.Contains(string(text), "Second") {
						t.Errorf("%s with revision %v: %d %s", x.what, revision, code, text)
					}
				}
			}
			stored := objects(admin.must(200, "GET", reportList, nil)["reports"])
			if len(w.sent()) != before || len(stored) != 1 || stored[0]["revision"] != 2.0 {
				t.Fatalf("%d emails, stored %v", len(w.sent()), stored)
			}
			if page := admin.must(200, "GET", path+"/report?period="+month, nil); page["message"] != "" || page["cause"] != "" {
				t.Fatalf("stored for the second customer: %v, %v", page["message"], page["cause"])
			}

			// The change can also come while the answer is prepared.
			fonts := w.app.Service.ReportFiles.Fonts
			for n, x := range stale[1:4] {
				hook := &changeFonts{fonts, func() { change(2+n, fmt.Sprintf("Second Limited %d", n), second) }}
				w.app.Service.ReportFiles.Fonts = hook
				x.body["revision"] = 2 + n
				admin.must(409, x.method, x.path, x.body)
				if hook.once != nil {
					t.Fatalf("%s: nothing changed in between", x.what)
				}
			}
			if page := admin.must(200, "GET", path+"/report?period="+month, nil); page["message"] != "" || page["cause"] != "" {
				t.Fatalf("stored for the second customer: %v, %v", page["message"], page["cause"])
			}
			// The same goes for a file of a page that is out of date.
			document := path + "/document?format=csv&period=" + month
			if out := admin.must(409, "GET", document+"&revision=4", nil); !strings.Contains(fmt.Sprint(out), "Load the page again") {
				t.Errorf("%v", out)
			}
			if table := string(m14Download(t, admin, document+"&revision=5", "text/csv")); !strings.Contains(table, "Second Limited") || strings.Contains(table, "first.example.test") {
				t.Errorf("%s", table)
			}

			// Whoever read it as it is now can act, also after their own change.
			stale[2].body["revision"] = 5
			admin.must(204, "POST", path+"/note", stale[2].body)
			out := admin.must(200, "POST", path+"/send", send(map[string]any{"revision": 5, "recipients": []string{"new@second.example.test"}, "keep": true}))
			if out["state"] != notify.Sent || out["revision"] != 6.0 || len(w.sent()) != before+1 {
				t.Fatalf("%v, %d emails", out, len(w.sent()))
			}
			admin.must(204, "DELETE", path, map[string]any{"revision": out["revision"]})
		})
	}
}
