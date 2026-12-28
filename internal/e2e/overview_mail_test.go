package e2e_test

import (
	"io"
	"mime"
	"mime/multipart"
	"net/mail"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/testutil/notifydouble"
)

const overviewPath = "/api/v1/overview-mail"

// overviewParts are the subject, the text and the HTML of a mail without files.
func overviewParts(t *testing.T, raw string) (subject, text, page string) {
	t.Helper()
	m, err := mail.ReadMessage(strings.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	kind, params, err := mime.ParseMediaType(m.Header.Get("Content-Type"))
	if err != nil || kind != "multipart/related" {
		t.Fatalf("content type %q: %v", kind, err)
	}
	outer := multipart.NewReader(m.Body, params["boundary"])
	both, err := outer.NextPart()
	if err != nil {
		t.Fatal(err)
	}
	if kind, params, err = mime.ParseMediaType(both.Header.Get("Content-Type")); err != nil || kind != "multipart/alternative" {
		t.Fatalf("forms %q: %v", kind, err)
	}
	r := multipart.NewReader(both, params["boundary"])
	read := func(want string) string {
		p, err := r.NextPart() // it decodes quoted-printable
		if err != nil {
			t.Fatal(err)
		}
		if kind, _, _ := mime.ParseMediaType(p.Header.Get("Content-Type")); kind != want || p.FileName() != "" {
			t.Fatalf("part %q, file %q", kind, p.FileName())
		}
		body, err := io.ReadAll(p)
		if err != nil {
			t.Fatal(err)
		}
		return string(body)
	}
	text, page = read("text/plain"), read("text/html")
	if _, err := r.NextPart(); err != io.EOF {
		t.Fatalf("a third part: %v", err)
	}
	logo, err := outer.NextPart()
	if err != nil || logo.Header.Get("Content-Type") != "image/png" || !strings.HasPrefix(logo.Header.Get("Content-Disposition"), "inline") || !strings.Contains(page, `src="cid:`+strings.Trim(logo.Header.Get("Content-ID"), "<>")+`"`) {
		t.Fatalf("logo: %v", err)
	}
	if _, err := outer.NextPart(); err != io.EOF {
		t.Fatalf("more than the logo: %v", err)
	}
	if subject, err = new(mime.WordDecoder).DecodeHeader(m.Header.Get("Subject")); err != nil {
		t.Fatal(err)
	}
	return subject, text, page
}

func smtpMails(s *notifydouble.SMTP) (recipients [][]string, raw []string) {
	_, _, raw = s.Snapshot()
	return s.Recipients(), raw
}

func TestOverviewMailByEmail(t *testing.T) {
	w := newWorldWith(t, worldOptions{loopback: true})
	w.cfg.PublicURL = "https://console.example.test:8443" // a mail has links only with an address
	w.restart()
	w.configure(options{})
	smtp := notifydouble.StartSMTP(t, w.clk.Now(), notifydouble.SMTPOptions{Mode: "starttls"})
	admin := w.admin()
	channel := id(w, admin.must(201, "POST", channelPath, smtpInput("Mail", smtp, "starttls", "", "")))
	// The first channel comes with the weekly summary. Nobody has to make one.
	var weekly map[string]any
	for _, rule := range objects(admin.must(200, "GET", rulePath, nil)["rules"]) {
		if rule["delivery"] == "summary" {
			weekly = rule
		} else {
			admin.must(204, "DELETE", rulePath+"/"+rule["id"].(string), nil)
		}
	}
	w.exec(`INSERT INTO alerts(id,object_type,object_id,condition,state,message,opened_ms,updated_ms) VALUES('alt_mail','certificate','`+w.certID+`','needs_attention','open','quoted by a device',?,?)`, w.clk.Now().UnixMilli(), w.clk.Now().UnixMilli())

	// To me: only this address, and the schedule stays.
	send := map[string]any{"rule_id": weekly["id"], "channel_id": channel, "to": "me@example.test"}
	if got := admin.must(200, "POST", overviewPath+"/send", send); got["state"] != "sent" {
		t.Fatalf("send to me: %v", got)
	}
	if after := admin.must(200, "GET", rulePath+"/"+weekly["id"].(string), nil); after["next_at"] != weekly["next_at"] {
		t.Fatalf("the schedule moved from %v to %v", weekly["next_at"], after["next_at"])
	}
	if sends := objects(admin.must(200, "GET", overviewPath, nil)["sends"]); len(sends) != 0 {
		t.Fatalf("a mail to me counts as the weekly one: %v", sends)
	}
	for _, bad := range []map[string]any{{"channel_id": channel, "to": "nobody"}, {"channel_id": channel, "to": "a@example.test, b@example.test"}, {"channel_id": channel, "to": ""}} {
		admin.must(400, "POST", overviewPath+"/send", bad)
	}

	at, err := time.Parse(time.RFC3339, weekly["next_at"].(string))
	if err != nil {
		t.Fatal(err)
	}
	w.clk.Set(at)
	notifyTick(w)
	notifyTick(w)
	admin = w.admin()
	recipients, raw := smtpMails(smtp)
	if len(raw) != 2 || !slices.Equal(recipients[0], []string{"me@example.test"}) || !slices.Equal(recipients[1], []string{"first@example.test", "second@example.test"}) {
		t.Fatalf("%d mails to %v", len(raw), recipients)
	}
	incidents := admin.must(200, "GET", "/api/v1/incidents", nil)
	count := len(objects(incidents["incidents"]))
	if count == 0 {
		t.Fatal("the console shows nothing to do")
	}
	subject, text, page := overviewParts(t, raw[1])
	if want := map[bool]string{true: "1 thing needs you", false: "things need you"}[count == 1]; !strings.Contains(subject, want) || !strings.Contains(text, w.certID) {
		t.Fatalf("subject %q for %d, text:\n%s", subject, count, text)
	}
	for _, form := range []string{text, page} {
		if strings.Contains(form, "quoted by a device") || !strings.Contains(form, w.cfg.PublicURL+"/#certificates/"+w.certID) || !strings.Contains(form, w.cfg.PublicURL+"/#reports/weekly") {
			t.Fatalf("the mail:\n%s", form)
		}
	}
	if sends := objects(admin.must(200, "GET", overviewPath, nil)["sends"]); len(sends) != 1 || sends[0]["state"] != "sent" || sends[0]["sent_at"] == nil {
		t.Fatalf("states: %v", sends)
	}

	// A viewer reads the page and sends nothing. A member of a team does neither.
	viewer := w.user("viewer")
	viewer.must(200, "GET", overviewPath+"?rule="+weekly["id"].(string), nil)
	viewer.must(403, "POST", overviewPath+"/send", send)
	scoped := w.user("scoped")
	scoped.must(403, "GET", overviewPath, nil)
	scoped.must(403, "POST", overviewPath+"/send", send)
}

// A mail server that refuses for good costs one mail. It is seen, and it
// follows once the server takes mail again.
func TestMissedOverviewMailFollowsOnce(t *testing.T) {
	w := newWorldWith(t, worldOptions{loopback: true})
	w.configure(options{noBinding: true})
	broken := notifydouble.StartSMTP(t, w.clk.Now(), notifydouble.SMTPOptions{Mode: "starttls", Reject: true})
	admin := w.admin()
	created := smtpInput("Mail", broken, "starttls", "", "")
	channel := id(w, admin.must(201, "POST", channelPath, created))
	var next string
	for _, rule := range objects(admin.must(200, "GET", rulePath, nil)["rules"]) {
		if rule["delivery"] == "summary" {
			next = rule["next_at"].(string)
		} else {
			admin.must(204, "DELETE", rulePath+"/"+rule["id"].(string), nil)
		}
	}
	at, err := time.Parse(time.RFC3339, next)
	if err != nil {
		t.Fatal(err)
	}
	w.clk.Set(at)
	notifyTick(w)
	notifyTick(w)
	admin = w.admin()
	sends := objects(admin.must(200, "GET", overviewPath, nil)["sends"])
	if len(sends) != 1 || sends[0]["state"] != "parked" || sends[0]["cause"] == nil || sends[0]["again_at"] == nil {
		t.Fatalf("states: %v", sends)
	}

	working := notifydouble.StartSMTP(t, w.clk.Now(), notifydouble.SMTPOptions{Mode: "starttls"})
	admin.must(200, "PUT", channelPath+"/"+channel, smtpInput("Mail", working, "starttls", "", ""))
	notifyTick(w)
	if _, raw := smtpMails(working); len(raw) != 0 {
		t.Fatalf("%d mails before anybody knows that the server works", len(raw))
	}
	// The one that a person sends to themselves is the proof.
	admin.must(200, "POST", overviewPath+"/send", map[string]any{"channel_id": channel, "to": "me@example.test"})
	for range 5 {
		notifyTick(w)
		w.clk.Set(w.clk.Now().Add(time.Hour))
	}
	recipients, raw := smtpMails(working)
	if len(raw) != 2 || !slices.Equal(recipients[1], []string{"first@example.test", "second@example.test"}) {
		t.Fatalf("%d mails to %v", len(raw), recipients)
	}
	overviewParts(t, raw[1])
	if sends := objects(w.admin().must(200, "GET", overviewPath, nil)["sends"]); len(sends) != 1 || sends[0]["state"] != "sent" {
		t.Fatalf("states: %v", sends)
	}
}
