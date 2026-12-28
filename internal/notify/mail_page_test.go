package notify

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"mime/multipart"
	"mime/quotedprintable"
	"net/mail"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/mailframe"
	"github.com/Rismondo-NET/VERNIMP/internal/reports/customer"
)

const testConsole = "https://vernimp.example.test"

// mailPart is one part of a message as the standard library reads it.
type mailPart struct {
	kind, id, disposition string
	body                  []byte
	parts                 []mailPart
}

func readPart(t *testing.T, header func(string) string, body io.Reader) mailPart {
	t.Helper()
	kind, params, err := mime.ParseMediaType(header("Content-Type"))
	if err != nil {
		t.Fatal(err)
	}
	p := mailPart{kind: kind, id: header("Content-ID"), disposition: header("Content-Disposition")}
	if strings.HasPrefix(kind, "multipart/") {
		for r := multipart.NewReader(body, params["boundary"]); ; {
			next, err := r.NextRawPart()
			if errors.Is(err, io.EOF) {
				return p
			}
			if err != nil {
				t.Fatal(err)
			}
			p.parts = append(p.parts, readPart(t, next.Header.Get, next))
		}
	}
	switch header("Content-Transfer-Encoding") {
	case "base64":
		body = base64.NewDecoder(base64.StdEncoding, body)
	case "quoted-printable":
		body = quotedprintable.NewReader(body)
	default:
		t.Fatalf("%s has no safe encoding", kind)
	}
	if p.body, err = io.ReadAll(body); err != nil {
		t.Fatal(err)
	}
	return p
}

func writtenMail(t *testing.T, m Message) (*mail.Message, mailPart, []byte) {
	t.Helper()
	a := &mail.Address{Address: "ops@example.test"}
	raw, err := mailBytes(m, a, []*mail.Address{a}, time.Unix(0, 0))
	checkRouting(t, err)
	for _, line := range bytes.Split(raw, []byte("\r\n")) {
		if len(line) > 998 {
			t.Fatalf("a line has %d characters", len(line))
		}
	}
	msg, err := mail.ReadMessage(bytes.NewReader(raw))
	checkRouting(t, err)
	return msg, readPart(t, msg.Header.Get, msg.Body), raw
}

var contentID = regexp.MustCompile(`^logo\.nmsg_\w+@vernimp\.invalid$`)
var contentReference = regexp.MustCompile(`cid:logo\.nmsg_\w+@vernimp\.invalid`)

// forms checks the structure of a mail without files and returns its two forms.
func forms(t *testing.T, p mailPart) (text, html string) {
	t.Helper()
	if p.kind != "multipart/related" || len(p.parts) != 2 || p.parts[0].kind != "multipart/alternative" || len(p.parts[0].parts) != 2 {
		t.Fatalf("structure %s with %d parts", p.kind, len(p.parts))
	}
	both, picture := p.parts[0].parts, p.parts[1]
	if both[0].kind != "text/plain" || both[1].kind != "text/html" {
		t.Fatalf("forms %s and %s", both[0].kind, both[1].kind)
	}
	id := strings.Trim(picture.id, "<>")
	if picture.kind != "image/png" || !contentID.MatchString(id) || strings.Count(string(both[1].body), `src="cid:`+id+`"`) != 1 || !strings.HasPrefix(picture.disposition, "inline") || !bytes.HasPrefix(picture.body, []byte("\x89PNG")) {
		t.Fatalf("picture %s %s %s", picture.kind, picture.id, picture.disposition)
	}
	return string(both[0].body), string(both[1].body)
}

var reference = regexp.MustCompile(`(?:href|src|background|srcset|action)="([^"]*)"`)

// closed checks that opening the mail asks nobody.
func closed(t *testing.T, html string) {
	t.Helper()
	pictures := 0
	for _, m := range reference.FindAllStringSubmatch(html, -1) {
		switch {
		case contentID.MatchString(strings.TrimPrefix(m[1], "cid:")):
			pictures++
		case !strings.HasPrefix(m[0], "href=") || !strings.HasPrefix(m[1], testConsole+"/#"):
			t.Errorf("the mail refers to %s", m[0])
		}
	}
	if pictures != 1 || strings.Count(html, "<img") != 1 {
		t.Errorf("%d pictures", pictures)
	}
	for _, never := range []string{"url(", "<link", "@import", "<script", "<iframe", "<form", "ZgotmplZ", "gradient", "%!"} {
		if strings.Contains(html, never) {
			t.Errorf("the mail contains %s", never)
		}
	}
}

func sampleURL(route string) string { return testConsole + "/#" + route }

const (
	printA = "3F0C6A1B9D2E47585E0A7C31B4D6F8092A1C3E5F708192A3B4C5D6E7F8091A2B"
	printB = "91D4E7A2B5C80F1E2D3C4B5A69788796A5B4C3D2E1F00F1E2D3C4B5A69788796"
)

func sampleOverview(busy bool) *Overview {
	monday := int(time.Monday)
	from := time.Date(2026, 12, 21, 6, 0, 0, 0, time.UTC)
	o := &Overview{OverviewWindow: OverviewWindow{From: from, Through: from.AddDate(0, 0, 7), Next: from.AddDate(0, 0, 14)}, AuditHead: AuditHead{Seq: 48213, Hash: strings.ToLower(printA)},
		Schedule: Schedule{Frequency: "weekly", TimeZone: "Europe/Vienna", Weekday: &monday, Hour: 7}}
	next := o.Through.AddDate(0, 0, 3)
	o.Done = part(OverviewItem{Title: "app.example.test", Text: "was renewed and delivered to edge-01, seen live", URL: sampleURL("certificates/crt_app")})
	o.Coming = part(OverviewItem{Title: "vpn.example.test", Text: "renews by itself", At: &next, URL: sampleURL("certificates/crt_vpn")})
	if busy {
		end := o.Through.AddDate(0, 0, 4)
		o.FirstEnd = &end
		o.Needs = OverviewPart{Count: 14, Items: []OverviewItem{
			{Title: "shop.example.test could not be renewed", Text: "The DNS provider rejected its credential.", URL: sampleURL("certificates/crt_shop"), Page: "certificate"},
			{Title: "edge-02 does not answer", Text: "3 certificates depend on it.", URL: sampleURL("consumers/cns_edge"), Page: "system"},
			{Title: "a-very-long-internal-host-name-without-any-space.branch-office.services.example.test", Text: "The standing approval ends soon.", URL: sampleURL("approvals"), Page: "approvals"}}}
		o.Unplanned = part(OverviewItem{Title: "legacy.example.test", Text: "ends", At: &end, URL: sampleURL("certificates/crt_legacy")})
		o.Solved = part(OverviewItem{Title: "mail.example.test", Text: "is delivered again", At: &from, URL: sampleURL("alerts?state=closed")})
		o.Devices = &OverviewDevices{Total: 1240, InOrder: 1228, Ending: 12, Issued: 85, Renewed: 80, Text: "1,228 in order, 12 end soon"}
	}
	return o
}

// sampleMessages has every kind of message, with invented names.
func sampleMessages(t *testing.T) map[string]Message {
	at := time.Date(2026, 12, 28, 6, 30, 0, 0, time.UTC)
	message := func(event, subject, title, next, route string, o *Object, c *MessageCause) Message {
		return Message{Version: 1, ID: "nmsg_1", Event: event, EventID: "nevent_1", OccurredAt: at, Subject: subject, Title: title, Object: o, Cause: c, NextAction: next, URL: sampleURL(route)}
	}
	gateway := &Object{Type: "consumer", ID: "cns_vpn", Name: "VPN gateway"}
	shop := &Object{Type: "certificate", ID: "crt_shop", Name: "shop.example.test"}
	served := &MessageCause{Code: "served_other_certificate", Severity: "error", Summary: "A live check found a different certificate.",
		Evidence: map[string]string{"certificateName": "vpn.example.test", "endpoint": "vpn.example.test:443", "expectedFingerprint": printA, "servedFingerprint": printB}}
	expiring := &MessageCause{Code: "expiring", Severity: "warning", Summary: "The certificate expires soon and no renewal has succeeded.", Evidence: map[string]string{"expires_at": "2027-01-08T09:00:00Z"}}
	all := map[string]Message{
		"alert-error":   message(Failure, "Failure: VPN gateway", "Endpoint does not serve the certificate", "Open the system and choose Check live to see what the service serves.", "consumers/cns_vpn?binding=bnd_1", gateway, served),
		"alert-warning": message(Warning, "Warning: shop.example.test", "Certificate expires soon", "Open the certificate and check why it was not renewed.", "certificates/crt_shop", shop, expiring),
		"alert-approval": message(ApprovalDue, "Approval needed: shop.example.test", "Renewal needs approval", "Review the approval on the certificate.", "certificates/crt_shop", shop,
			&MessageCause{Code: ApprovalDue, Severity: "warning", Summary: "The renewal waits for an approval.", Evidence: map[string]string{"approvalKind": "standing_or_single_use", "due_at": "2027-01-02T10:00:00Z", "renewal_starts_at": "2027-01-02T10:00:00Z"}}),
		"alert-notice": message("", "Notice: shop.example.test", "Something to know", "No action is required.", "alerts", shop, &MessageCause{Code: "x", Severity: "info", Summary: "A fact."}),
		"alert-resolved": message(Resolved, "Resolved: VPN gateway", "Endpoint does not serve the certificate", "No action is required unless the condition returns.", "consumers/cns_vpn", gateway,
			&MessageCause{Code: served.Code, Severity: "info", Summary: "The alert is no longer open. It reported: " + served.Summary, Evidence: served.Evidence}),
		"reminder": message(Failure, "Still open: VPN gateway", "Endpoint does not serve the certificate", "Open the system and choose Check live to see what the service serves.", "consumers/cns_vpn", gateway, served),
		"renewed": message(Success, "Renewal complete: shop.example.test", "", "No action is required.", "certificates/crt_shop", shop,
			&MessageCause{Code: "renewal_verified", Severity: "info", Summary: "The certificate was renewed and every required delivery was verified.", Evidence: map[string]string{"expectedFingerprint": printA}}),
		"renewed-not-probed": message(Success, "Renewal complete: shop.example.test", "", "Check the services without a live check yourself, for example by connecting a client.", "certificates/crt_shop", shop,
			&MessageCause{Code: "renewal_bound_not_probed", Severity: "info", Summary: "The certificate was renewed. Bound, not probed (no endpoint): 1 of 2 required deliveries."}),
		"request": message(RequestSubmitted, "A certificate request is ready for review", "", "Open Requests in the console to see the status.", "requests", &Object{Type: "request", ID: "req_1", Name: "Certificate request"}, nil),
		"test":    message(Test, "VERNIMP TEST: Operations mail", "", "This is a test notification. No action is required.", "settings/notifications", &Object{Type: "notification_channel", ID: "nch_1", Name: "Operations mail"}, nil),
	}
	alerts := func(n int, name string) *AlertGroup {
		g := &AlertGroup{Count: n, Truncated: n > groupShown}
		for i := range min(n, groupShown) {
			g.Alerts = append(g.Alerts, DigestItem{Object: Object{Type: "worker_host", ID: fmt.Sprint(i), Name: fmt.Sprintf(name, i)}, At: at, URL: sampleURL(fmt.Sprintf("hosts/hst_%024d", i)),
				Detail: "The computer does not contact VERNIMP. Last contact: 27 December 2026, 22:14 UTC.", Cause: &MessageCause{Evidence: map[string]string{"host": fmt.Sprintf(name, i), "expires_at": "2027-01-08T09:00:00Z", "servedFingerprint": printB}}})
		}
		return g
	}
	silent := &MessageCause{Code: "host_silent", Severity: "error", Summary: "The computers do not contact VERNIMP. All are in 192.0.2.0/24."}
	group := message(Failure, "Failure: 5 computers do not contact VERNIMP", "Computer does not contact VERNIMP", "Check the network between these computers and the server.", "alerts", nil, silent)
	group.Group = alerts(5, "web-%03d.example.test")
	largest := group
	largest.Subject, largest.Group = "Failure: 500 computers do not contact VERNIMP", alerts(500, "a-long-host-name-%03d.branch-office.services.example.test")
	all["group"], all["group-largest"] = group, largest

	summary := message(Summary, "VERNIMP summary: Web team", "", "", "alerts", nil, nil)
	summary.Summary = &Digest{From: at.AddDate(0, 0, -7), Through: at, Next: at.AddDate(0, 0, 7), AuditHead: AuditHead{Seq: 48213, Hash: strings.ToLower(printA)}, Truncated: true,
		Renewals:   []DigestItem{{Object: *shop, Detail: "Renewal complete", At: at, URL: sampleURL("certificates/crt_shop")}},
		OpenAlerts: []DigestItem{{Object: *gateway, Detail: "Endpoint does not serve the certificate", At: at, URL: sampleURL("consumers/cns_vpn"), Cause: served}}}
	all["summary"] = summary
	window := message(ExpiryDigest, "VERNIMP expiry digest: Web team", "", "", "reports", nil, nil)
	window.ExpiryWindow = &ExpiryWindow{From: at, Through: at.AddDate(0, 0, 30), UpcomingExpiries: []DigestItem{{Object: *shop, Detail: "Newest certificate version expires", At: at.AddDate(0, 0, 11), URL: sampleURL("certificates/crt_shop")}}}
	all["expiry"] = window

	s := &Service{publicURL: testConsole}
	for name, busy := range map[string]bool{"weekly-quiet": false, "weekly-busy": true} {
		o := sampleOverview(busy)
		m := message(Summary, o.subject(), "", "", "overview", nil, nil)
		m.Overview = o
		checkRouting(t, s.addOverview(&profile{}, &m))
		all[name] = m
	}
	return all
}

// keepSamples keeps the mails for a person to look at: go test -artifacts.
func keepSamples(t *testing.T, name, html string, picture []byte) {
	t.Helper()
	html = contentReference.ReplaceAllLiteralString(html, "data:image/png;base64,"+base64.StdEncoding.EncodeToString(picture))
	checkRouting(t, os.WriteFile(filepath.Join(t.ArtifactDir(), name+".html"), []byte(html), 0o644))
}

func TestEveryMailHasTheFrame(t *testing.T) {
	tag := regexp.MustCompile(`<[^>]*>`)
	statuses := map[string]string{"alert-error": "error Error", "alert-warning": "warning Warning", "alert-approval": "warning Warning", "alert-notice": "info Notice", "alert-resolved": "success Resolved",
		"reminder": "error Error, still open", "renewed": "success Success", "renewed-not-probed": "info Notice", "request": "info Notice", "test": "info Test", "group": "error Error", "group-largest": "error Error",
		"summary": "", "expiry": "", "weekly-quiet": "", "weekly-busy": ""}
	buttons := map[string]string{"alert-error": "Open system", "alert-warning": "Open certificate", "alert-approval": "Open certificate", "alert-notice": "Open alerts", "alert-resolved": "Open system", "reminder": "Open system",
		"renewed": "Open certificate", "renewed-not-probed": "Open certificate", "request": "Open requests", "test": "Open notifications", "group": "Open alerts", "group-largest": "Open alerts", "summary": "Open alerts", "expiry": "Open reports",
		"weekly-quiet": "Open the overview", "weekly-busy": "Open the overview"}
	all := sampleMessages(t)
	if len(all) != len(statuses) || len(all) != len(buttons) {
		t.Fatal("a kind of message is not checked")
	}
	for name, m := range all {
		t.Run(name, func(t *testing.T) {
			msg, p, _ := writtenMail(t, m)
			text, html := forms(t, p)
			keepSamples(t, name, html, p.parts[1].body)
			subject, err := new(mime.WordDecoder).DecodeHeader(msg.Header.Get("Subject"))
			if err != nil || subject != m.Subject {
				t.Errorf("subject %q, %v", subject, err)
			}
			if want := strings.ReplaceAll(m.plainText(), "\r\n", "\n"); strings.ReplaceAll(text, "\r\n", "\n") != want {
				t.Errorf("the text changed:\n%s", text)
			}
			closed(t, html)
			if n := strings.Count(html, "<h1"); n != 1 || strings.Count(html, `bgcolor="#b9474f"`) != 1 || !strings.Contains(html, "<strong>"+buttons[name]+"</strong></a>") {
				t.Errorf("%d titles, or not the button %q", n, buttons[name])
			}
			if tone, word, _ := strings.Cut(statuses[name], " "); word != "" && (!strings.Contains(html, `<p class="`+tone+`"`) || !strings.Contains(html, "&nbsp;"+word+"</strong></p>") && !strings.Contains(html, "\u00a0"+word+"</strong></p>")) {
				t.Errorf("no status %s", statuses[name])
			} else if word == "" && strings.Contains(html, "●") {
				t.Error("a summary has a status")
			}
			// Everything that the text says is in the HTML too.
			seen := strings.Join(strings.Fields(unescape(tag.ReplaceAllString(html, " "))), " ")
			for _, line := range strings.Split(m.plainText(), "\n") {
				line = strings.TrimLeft(strings.TrimSpace(line), "-* ")
				if line == "" || strings.Contains(line, testConsole) {
					continue
				}
				if label, value, ok := strings.Cut(line, ": "); ok && !strings.Contains(seen, strings.Join(strings.Fields(line), " ")) && strings.Contains(seen, label) && strings.Contains(seen, value) {
					continue // a row of the table
				}
				if !strings.Contains(seen, strings.Join(strings.Fields(line), " ")) && !(m.Object != nil && m.Object.Type == "request") {
					t.Errorf("the HTML lacks %q", line)
				}
			}
			for _, hidden := range []string{"cns_vpn</", "nmsg_1", "nevent_1", "served_other_certificate", "host_silent"} {
				if strings.Contains(contentReference.ReplaceAllLiteralString(html, ""), hidden) {
					t.Errorf("the HTML has %s, the text does not", hidden)
				}
			}
			t.Logf("%d bytes", len(html))
			if len(html) > mailframe.Size {
				t.Errorf("%d bytes", len(html))
			}
		})
	}
}

func unescape(s string) string {
	return strings.NewReplacer("&#39;", "'", "&#34;", `"`, "&lt;", "<", "&gt;", ">", "&nbsp;", " ", "\u00a0", " ", "&#43;", "+", "&amp;", "&").Replace(s)
}

// The largest summaries that a rule can make.
func TestLargestMailsAreNotCut(t *testing.T) {
	name := strings.Repeat("a", 40) + ".branch-office.services.example.test"
	fill := func(n int) (out []DigestItem) {
		for i := range n {
			out = append(out, DigestItem{Object: Object{Type: "certificate", ID: "crt", Name: fmt.Sprint(i, "-", name)}, Detail: "Newest certificate version expires", At: time.Unix(0, 0), URL: sampleURL(fmt.Sprintf("certificates/crt_%024d", i))})
		}
		return out
	}
	full := fill(sectionLimit)
	alerts := fill(sectionLimit)
	for i := range alerts {
		alerts[i].Cause = &MessageCause{Summary: "A live check found a different certificate.", Evidence: map[string]string{"endpoint": name + ":443", "expectedFingerprint": printA, "servedFingerprint": printB}}
	}
	items := func(n int) (out []OverviewItem) {
		for i := range n {
			out = append(out, OverviewItem{Title: fmt.Sprint(i, "-", name), Text: strings.Repeat("long text ", 60), URL: sampleURL(fmt.Sprintf("certificates/crt_%024d", i)), Page: "certificate"})
		}
		return out
	}
	o := sampleOverview(true)
	o.Needs.Items = items(overviewNeeds)
	o.Devices.Profiles = OverviewPart{Count: 500, Items: items(overviewLines)}
	for _, p := range []*OverviewPart{&o.Done, &o.Solved, &o.Coming, &o.Unplanned, &o.Also} {
		*p = OverviewPart{Count: 500, Items: items(overviewLines)}
	}
	weekly := Message{ID: "nmsg_1", Overview: o}
	checkRouting(t, (&Service{publicURL: testConsole}).addOverview(&profile{}, &weekly))
	for kind, m := range map[string]Message{
		"summary":     {ID: "nmsg_1", Subject: "VERNIMP summary: All", URL: sampleURL("alerts"), Summary: &Digest{Renewals: full, Deliveries: full, OpenAlerts: alerts, UpcomingApprovals: full, UpcomingExpiries: full, CollectedEvents: alerts}},
		"expiry":      {ID: "nmsg_1", Subject: "VERNIMP expiry digest: All", URL: sampleURL("reports"), ExpiryWindow: &ExpiryWindow{Expired: full, UpcomingExpiries: full, RenewalAttention: full}},
		"summary cut": {ID: "nmsg_1", Subject: "VERNIMP summary: All", URL: sampleURL("alerts"), Summary: &Digest{Truncated: true, Renewals: full, Deliveries: full, OpenAlerts: alerts, UpcomingApprovals: full, UpcomingExpiries: full, CollectedEvents: alerts}},
		"expiry cut":  {ID: "nmsg_1", Subject: "VERNIMP expiry digest: All", URL: sampleURL("reports"), ExpiryWindow: &ExpiryWindow{Truncated: true, Expired: full, UpcomingExpiries: full, RenewalAttention: full}},
		"weekly":      weekly,
	} {
		_, p, _ := writtenMail(t, m)
		text, html := forms(t, p)
		t.Logf("%s: %d bytes of HTML, %d of text", kind, len(html), len(text))
		if len(html) > mailframe.Size {
			t.Errorf("%s has %d bytes", kind, len(html))
		}
		if kind == "weekly" {
			continue
		}
		// Every section shows some, and says how many it leaves out.
		// One that was cut before does not know the number.
		kind, _, cut := strings.Cut(kind, " ")
		sections, more := map[string]int{"summary": 6, "expiry": 3}[kind], "And %d more; see the console for the full list."
		if cut {
			more = "And at least %d more; see the console for the full list."
		}
		rows := strings.Count(html, `<td class="line ink" style="padding:11px 0`)
		if rows%sections != 0 || rows < 5*sections || strings.Count(html, fmt.Sprintf(more, sectionLimit-rows/sections)) != sections || strings.Count(text, name+": ") != sectionLimit*sections {
			t.Errorf("%s: %d rows in %d sections, %d in the text", kind, rows, sections, strings.Count(text, name+": "))
		}
	}
}

func TestMailKeepsHostileNamesAsText(t *testing.T) {
	const evil = `"><script>alert(1)</script><img src=https://evil.example.test/x> {{.}} ` + "\r\nBcc: x@example.test"
	for kind, m := range sampleMessages(t) {
		if m.Overview != nil {
			continue // TestOverviewMailKeepsNamesAsText
		}
		raw, err := json.Marshal(m)
		checkRouting(t, err)
		quoted, err := json.Marshal(evil)
		checkRouting(t, err)
		for _, name := range []string{"shop.example.test", "VPN gateway", "Operations mail", "Certificate request", "web-000.example.test", "a-long-host-name-000.branch-office.services.example.test"} {
			raw = bytes.ReplaceAll(raw, []byte(`"name":"`+name+`"`), []byte(`"name":`+string(quoted)))
		}
		var bad Message
		checkRouting(t, json.Unmarshal(raw, &bad))
		msg, p, _ := writtenMail(t, bad)
		_, html := forms(t, p)
		closed(t, html)
		if strings.Contains(html, "evil.example.test") != strings.Contains(html, "&lt;script&gt;") || !strings.Contains(html, "&lt;script&gt;") && kind != "request" || msg.Header.Get("Bcc") != "" {
			t.Errorf("%s:\n%s", kind, html)
		}
		bad.Subject = "Failure: " + evil
		a := &mail.Address{Address: "ops@example.test"}
		if _, err := mailBytes(bad, a, []*mail.Address{a}, time.Unix(0, 0)); err == nil {
			t.Errorf("%s: a line break in the subject was sent", kind)
		}
	}
}

func TestMailWithoutTheAddressOfTheServer(t *testing.T) {
	for name, m := range sampleMessages(t) {
		raw, err := json.Marshal(m)
		checkRouting(t, err)
		var bare Message
		checkRouting(t, json.Unmarshal(bytes.ReplaceAll(raw, []byte(testConsole), nil), &bare))
		if bare.Overview != nil {
			checkRouting(t, (&Service{}).addOverview(&profile{}, &bare))
		}
		_, p, _ := writtenMail(t, bare)
		text, html := forms(t, p)
		if strings.Contains(html, "href=") || strings.Count(html, "This mail has no links because the server has no address yet.") != 1 {
			t.Errorf("%s:\n%s", name, html)
		}
		if bare.Overview != nil && !strings.Contains(html, "Change or turn off this mail under Reports → Weekly mail.") {
			t.Errorf("%s does not say where to change it:\n%s", name, html)
		}
		if bare.Overview == nil && !strings.HasSuffix(strings.TrimSpace(text), bare.URL) {
			t.Errorf("%s: the text lost its address", name)
		}
	}
}

// A message in the outbox is JSON of the version that queued it.
func TestQueuedMessageOfAnOlderVersion(t *testing.T) {
	var m Message
	checkRouting(t, json.Unmarshal([]byte(`{"version":1,"id":"nmsg_old","event":"failure","event_id":"e","occurred_at":"2026-01-01T00:00:00Z","subject":"Failure: Alpha",
		"object":{"type":"certificate","id":"a","name":"Alpha"},"cause":{"code":"failed","severity":"error","summary":"It failed at 2026-01-01T00:00:00Z."},"url":"`+testConsole+`/#certificates/a"}`), &m))
	_, p, _ := writtenMail(t, m)
	_, html := forms(t, p)
	for _, want := range []string{">Failure</h1>", "Certificate: Alpha", "It failed at 1 January 2026, 00:00 UTC.", "Error</strong>"} {
		if !strings.Contains(html, want) {
			t.Errorf("no %q in\n%s", want, html)
		}
	}
	closed(t, html)
}

func TestCopyOfAReportKeepsItsForm(t *testing.T) {
	files := []customer.File{{Kind: customer.PDF, Name: "report.pdf", Data: []byte("%PDF-")}, {Kind: customer.CSV, Name: "report.csv", Data: []byte("a,b")}, {Kind: customer.Page, Name: "report.html", Data: []byte("page")}}
	logo, err := (mailframe.Page{Title: []string{"x"}}).HTML()
	checkRouting(t, err)
	for name, tc := range map[string]struct{ html, first string }{"written before the update": {"<p>Old</p>", "multipart/alternative"}, "with a logo": {logo, "multipart/related"}} {
		m := Message{ID: "nmsg_1", mail: &customer.Copy{Mail: customer.Mail{Subject: "Report", Text: "Text", HTML: tc.html}, Files: files}}
		_, p, _ := writtenMail(t, m)
		var kinds []string
		for _, part := range p.parts {
			kinds = append(kinds, part.kind)
		}
		if p.kind != "multipart/mixed" || !slices.Equal(kinds, []string{tc.first, "application/pdf", "text/csv"}) || !strings.HasPrefix(p.parts[1].disposition, "attachment") {
			t.Errorf("%s: %s with %v", name, p.kind, kinds)
		}
		if tc.first == "multipart/alternative" && string(p.parts[0].parts[1].body) != tc.html {
			t.Errorf("%s: %s", name, p.parts[0].parts[1].body)
		}
	}
}

func TestMailSaysWhereItIsChanged(t *testing.T) {
	m := sampleMessages(t)["alert-error"]
	for server, want := range map[bool]string{false: "under Settings → Notifications.", true: "under Settings → Installation alerts."} {
		m.server = server
		if html, err := m.html(); err != nil || !strings.Contains(html, want) {
			t.Errorf("no %q, %v", want, err)
		}
	}
}

// A mail program can keep pictures by their Content-ID, and two providers have
// two logos.
func TestEveryMailNamesItsOwnLogo(t *testing.T) {
	m := sampleMessages(t)["test"]
	for _, id := range []string{"nmsg_1", "nmsg_2"} {
		m.ID = id
		_, p, _ := writtenMail(t, m)
		if _, html := forms(t, p); p.parts[1].id != "<logo."+id+"@vernimp.invalid>" || !strings.Contains(html, `src="cid:logo.`+id+`@vernimp.invalid"`) {
			t.Errorf("%s has the logo %s", id, p.parts[1].id)
		}
	}
}
