package customer

import (
	"bytes"
	"compress/zlib"
	"encoding/base64"
	"encoding/csv"
	"fmt"
	"io"
	"io/fs"
	"net"
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"
)

func consoleFiles(t *testing.T) (string, fs.FS) {
	t.Helper()
	static := os.DirFS("../../../web/static")
	css, err := fs.ReadFile(static, "customer-report.css")
	if err != nil {
		t.Fatal(err)
	}
	return string(css), static
}

// sample is a month of an invented customer with n replacements.
func sample(t *testing.T, language, paper string, n int) *Report {
	t.Helper()
	loc, err := time.LoadLocation("Europe/Vienna")
	if err != nil {
		t.Fatal(err)
	}
	at := func(d, h int) time.Time { return time.Date(2026, 12, d, h, 0, 0, 0, loc) }
	r := &Report{Definition: Definition{ID: "x", Customer: "Nordhafen Logistics", Spec: Spec{Language: language, TimeZone: "Europe/Vienna", Paper: paper}}, loc: loc, At: at(32, 8),
		Period: Period{From: at(1, 0), To: at(32, 0), kind: "month"}, Provider: Provider{Name: "Alpenblick IT Services", Email: "service@alpenblick.example.test"}}
	r.Total, r.Seen, r.Checkable = max(n, 60), max(n, 60), max(n, 60)
	for i := range r.Total {
		c := &Certificate{Name: fmt.Sprintf("host-%d.services.example.test", i), id: fmt.Sprint(i), Issuer: "Example Issuing CA 1", NotAfter: new(at(90, 9)), RenewalStart: new(at(70, 9)), Next: "planned", LastLive: new(at(31, 6))}
		r.Certificates = append(r.Certificates, c)
		if i < n {
			done := at(1+i*30/n, 3)
			r.Rows = append(r.Rows, &Replacement{Certificate: c, Name: c.Name, At: &done, Old: new(done.AddDate(0, 0, 30)), Seen: true})
		}
	}
	return r
}

// broken adds an interruption with its cause, a failed attempt and a request.
func (r *Report) broken(name, cause string) *Report {
	at := func(d, h, m int) time.Time { return time.Date(2026, 12, d, h, m, 0, 0, r.loc) }
	x := r.Rows[len(r.Rows)/2]
	x.Name, x.At, x.Old, x.Tried = name, new(at(14, 9, 41)), new(at(14, 6, 45)), new(at(4, 3, 11))
	x.Down = &Interruption{Key: "k", Name: name, Label: "the customer portal", Certificate: x.Certificate, Start: at(14, 6, 45), End: x.At, Expired: at(14, 6, 45), Minutes: 176}
	r.Down = []*Interruption{x.Down}
	r.Note = Note{Cause: cause, Covers: []string{"k"}}
	r.Asks = []Ask{{new(at(39, 8, 0)), r.say().renew("scanner.example.test"), r.say().yours(at(42, 8, 0), r.At), "scanner.example.test", false}}
	return r
}

// also adds n more interruptions, one on each following day.
func (r *Report) also(name string, n int) *Report {
	r.broken("portal.example.test", "x")
	for i := 1; i <= n; i++ {
		d := *r.Down[0]
		d.Label, d.Name, d.Key = "", strings.Replace(name, ".", fmt.Sprintf("-%d.", i), 1), fmt.Sprint(i)
		d.Start, d.End = d.Start.AddDate(0, 0, i), new(d.End.AddDate(0, 0, i))
		r.Down, r.Note.Covers = append(r.Down, &d), append(r.Note.Covers, d.Key)
		r.Rows = append(r.Rows, &Replacement{Name: d.Name, At: d.End, Old: &d.Start, Seen: true, Down: &d})
	}
	return r
}

var pageCount = regexp.MustCompile(`/Type /Pages[^>]*/Count (\d+)`)

func TestPDFFitsOnePage(t *testing.T) {
	t.Parallel()
	style, fonts := consoleFiles(t)
	for _, language := range []string{"en", "de"} {
		for _, paper := range []string{"a4", "letter"} {
			for _, n := range []int{0, 1, 14, 100} {
				t.Run(fmt.Sprintf("%s %s %d", language, paper, n), func(t *testing.T) {
					t.Parallel()
					r := sample(t, language, paper, n)
					if n > 0 {
						r.broken("portal.services.example.test", strings.Repeat("The agent on the web server had stopped and could not install the new certificate. ", 4))
					}
					file, err := r.WritePDF(t.Context(), style, fonts)
					if err != nil {
						t.Fatal(err)
					}
					if count := pageCount.FindSubmatch(file); count == nil || string(count[1]) != "1" {
						t.Errorf("page count %q", count)
					}
					box := map[string]string{"a4": "595.28 841.89", "letter": "612.0 792.0"}[paper]
					if !bytes.Contains(file, []byte(box)) {
						t.Errorf("the sheet is not %s", paper)
					}
					if len(file) > 200_000 {
						t.Errorf("%d bytes", len(file))
					}
				})
			}
		}
	}
	r := sample(t, "en", "a4", 14)
	r.Annex = true
	file, err := r.WritePDF(t.Context(), style, fonts)
	if err != nil {
		t.Fatal(err)
	}
	if count := pageCount.FindSubmatch(file); count == nil || string(count[1]) == "1" {
		t.Errorf("the list of all certificates is missing: %q", count)
	}
	// Only fonts that are part of the file.
	if n := len(regexp.MustCompile(`/FontFile2`).FindAll(file, -1)); n == 0 || !bytes.Contains(file, []byte("Lato")) {
		t.Errorf("%d embedded fonts", n)
	}
}

// Without a width the PDF writer sets a column one letter wide.
func TestEveryColumnHasAWidth(t *testing.T) {
	t.Parallel()
	for _, logo := range []string{"", "image/svg+xml"} {
		r := sample(t, "en", "a4", 14).broken("portal.example.test", "x")
		r.Annex, r.Provider.LogoType = true, logo
		r.Provider.Logo = base64.StdEncoding.EncodeToString([]byte(`<svg viewBox="0 0 200 40"></svg>`))
		var page strings.Builder
		if err := r.WriteHTML(&page, Layout{}); err != nil {
			t.Fatal(err)
		}
		if all, wide := strings.Count(page.String(), "<col "), len(regexp.MustCompile(`<col width="[\d.]+%">`).FindAllString(page.String(), -1)); all == 0 || all != wide {
			t.Errorf("logo %q: %d of %d columns have a width", logo, wide, all)
		}
	}
}

var hostile = []string{
	`<img src=http://%s/a.png>`, `</style><style>body{background:url(http://%s/b)}</style>`, `<link rel=stylesheet href="http://%s/c">`, `"><script src="http://%s/d"></script>`,
	`<img src="file:///etc/passwd">`, `</style><style>@font-face{font-family:x;src:url(http://%s/e)}*{font-family:x}</style>`, `{page} {{.Title}}`, `=HYPERLINK("http://%s/f")`,
}

// Every free text is data: in the page, the file, the mail and the table.
func TestFreeTextIsData(t *testing.T) {
	t.Parallel()
	style, fonts := consoleFiles(t)
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	reached := make(chan string, 1)
	go func() {
		if c, err := listener.Accept(); err == nil {
			reached <- c.RemoteAddr().String()
			c.Close()
		}
	}()
	plain := sample(t, "en", "a4", 14).broken("portal.example.test", "x")
	plain.Annex, plain.Note.Message = true, "x"
	marks := func(r *Report) (string, []string) {
		var page strings.Builder
		if err := r.WriteHTML(&page, Layout{Style: style}); err != nil {
			t.Fatal(err)
		}
		m, err := r.Mail(false)
		if err != nil {
			t.Fatal(err)
		}
		// Only how often a long name is broken may depend on the text.
		all := page.String() + m.HTML
		return all, regexp.MustCompile(`<[a-z!/][^\s>]*`).FindAllString(strings.ReplaceAll(all, "<br>", ""), -1)
	}
	_, want := marks(plain)
	for _, text := range hostile {
		if strings.Contains(text, "%s") {
			text = fmt.Sprintf(text, listener.Addr())
		}
		r := sample(t, "en", "a4", 14).broken(text, text)
		r.Annex, r.Note.Message, r.Customer = true, text, text
		r.Provider = Provider{Name: text, Contact: text, Email: text, Phone: text, Website: text}
		r.Down[0].Label, r.Rows[0].Name, r.Certificates[0].Name, r.Certificates[1].Issuer = text, text, text, text
		r.Asks[0].What, r.Asks[0].Why, r.Open = text, text, []Point{{Subject: text, Text: text}}
		plain.Open = []Point{{Subject: "x", Text: "x"}}
		_, want = marks(plain)
		out, got := marks(r)
		if !slices.Equal(got, want) {
			t.Errorf("%q changed the markup", text)
		}
		if strings.Contains(text, "<") && strings.Contains(out, text) {
			t.Errorf("%q is not escaped", text)
		}
		if _, err := r.WritePDF(t.Context(), style, fonts); err != nil {
			t.Errorf("%q: %v", text, err)
		}
		m, err := r.Mail(false)
		if err != nil || strings.ContainsAny(m.Subject, "\r\n") {
			t.Errorf("subject %q, %v", m.Subject, err)
		}
		var table strings.Builder
		if err := r.WriteCSV(&table); err != nil {
			t.Fatal(err)
		}
		rows, err := csv.NewReader(strings.NewReader(strings.TrimPrefix(table.String(), "\ufeff"))).ReadAll()
		if err != nil {
			t.Fatal(err)
		}
		if cell := rows[1][slices.Index(rows[0], "Customer")]; strings.HasPrefix(cell, "=") {
			t.Errorf("a spreadsheet would run %q", cell)
		}
		if name := r.Filename("pdf"); !regexp.MustCompile(`^[a-z0-9-]+\.pdf$`).MatchString(name) {
			t.Errorf("file name %q", name)
		}
	}
	listener.Close()
	select {
	case from := <-reached:
		t.Errorf("something in a report was fetched by %s", from)
	default:
	}
}

// The reading order of the file is the one of the page.
func TestPDFTextOrder(t *testing.T) {
	t.Parallel()
	style, fonts := consoleFiles(t)
	r := sample(t, "en", "a4", 3).broken("portal.example.test", "The agent had stopped.")
	file, err := r.WritePDF(t.Context(), style, fonts)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(file, []byte("/StructTreeRoot")) || !bytes.Contains(file, []byte("/ToUnicode")) {
		t.Error("the text of the file cannot be read by a screen reader or a search")
	}
	streams := taggedPages(t, file)
	h1, h2 := bytes.Index(streams, []byte("/H1")), bytes.Index(streams, []byte("/H2"))
	if h1 < 0 || h2 < h1 {
		t.Errorf("headings at %d and %d", h1, h2)
	}
}

func taggedPages(t *testing.T, file []byte) []byte {
	t.Helper()
	var streams bytes.Buffer
	for _, m := range regexp.MustCompile(`(?s)stream\r?\n(.*?)endstream`).FindAllSubmatch(file, -1) {
		z, err := zlib.NewReader(bytes.NewReader(m[1]))
		if err != nil {
			continue
		}
		if raw, err := io.ReadAll(z); err == nil && bytes.Contains(raw, []byte("BDC")) {
			streams.Write(raw)
		}
	}
	if !bytes.Contains(streams.Bytes(), []byte("/H1")) {
		t.Fatal("no tagged PDF heading")
	}
	return streams.Bytes()
}

// Every sentence of page 1, in both languages. The texts are the product.
func TestSentences(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		change func(*Report)
		en, de []string
	}{
		"calm": {func(*Report) {},
			[]string{"Your certificates were in order in December.", "You don’t need to do anything.", "Three were due in December, and all three were replaced in time, each with 30 days left", "We then opened each service and saw the new certificate."},
			[]string{"in Ordnung", "Sie müssen nichts tun.", "drei", "Danach haben wir jeden Dienst geöffnet"}},
		"nothing due": {func(r *Report) { r.Rows = nil }, []string{"None was due for replacement."}, []string{"keines"}},
		"interruption": {func(r *Report) { r.broken("portal.example.test", "The agent had stopped.") },
			[]string{"The customer portal showed an expired certificate for three hours in December. It is repaired.", "We need one thing from you.", "from 06:45 to 09:41", "The agent had stopped."},
			[]string{"06:45", "The agent had stopped."}},
		"without a cause": {func(r *Report) { r.broken("portal.example.test", ""); r.Down[0].Label = "" },
			[]string{"portal.example.test showed an expired certificate", "We are still looking into the cause and will tell you separately."}, []string{"portal.example.test"}},
		"not repaired": {func(r *Report) { r.broken("portal.example.test", "x"); r.Down[0].End = nil; r.Rows[1].At = nil },
			[]string{"has shown an expired certificate since 14 December. This is not repaired yet.", "not yet"}, []string{"noch nicht"}},
		"two services": {func(r *Report) { r.also("shop.example.test", 1) },
			[]string{"It happened at portal.example.test on Monday, 14 December, from 06:45 to 09:41. It also happened at shop-1.example.test on Tuesday, 15 December, from 06:45 to 09:41. While an expired"},
			[]string{"Betroffen war portal.example.test am Montag, 14. Dezember, von 06:45 bis 09:41 Uhr. Betroffen war auch shop-1.example.test am Dienstag, 15. Dezember, von 06:45 bis 09:41 Uhr. Solange"}},
		"two services, one not repaired": {func(r *Report) { r.also("shop.example.test", 1); r.Down[1].End = nil },
			[]string{"At shop-1.example.test, the certificate expired on Tuesday, 15 December, at 06:45, and is still shown."},
			[]string{"Bei shop-1.example.test ist das Zertifikat am Dienstag, 15. Dezember um 06:45 Uhr abgelaufen und wird noch gezeigt."}},
		"four services": {func(r *Report) { r.also("shop.example.test", 3) },
			[]string{"This concerns four services. The chart below shows when and for how long. While"}, []string{"Es geht um vier Dienste. Die Grafik unten zeigt, wann und wie lange. Solange"}},
		"several times": {func(r *Report) {
			r.broken("portal.example.test", "x")
			d := *r.Down[0]
			d.Start, d.End = d.Start.AddDate(0, 0, 7), new(d.End.AddDate(0, 0, 7))
			r.Down = append(r.Down, &d)
		}, []string{"showed an expired certificate twice in December, for just under six hours in total. It is repaired."}, []string{"zweimal ein abgelaufenes Zertifikat, zusammen knapp sechs Stunden lang."}},
		"one not live":    {func(r *Report) { r.Rows[0].Seen = false }, []string{"except at host-0.services.example.test. Its use is not confirmed there."}, []string{"außer bei host-0.services.example.test"}},
		"few checks":      {func(r *Report) { r.Seen = 3 }, []string{"We know of no certificate in use that expired in December. We could check 3 of 60 live."}, []string{"3 von 60"}},
		"open point":      {func(r *Report) { r.Open = []Point{{Subject: "a.example.test", Text: "b"}} }, []string{"One point is still open."}, []string{"Was wir noch erledigen müssen"}},
		"records missing": {func(r *Report) { r.Incomplete = true }, []string{"As far as we recorded, your certificates were in order in December. Some records of this time are missing."}, []string{"Soweit"}},
		"open point, records missing": {func(r *Report) { r.Incomplete, r.Open = true, []Point{{Subject: "a.example.test", Text: "b"}} },
			[]string{"As far as we recorded, no certificate in use expired in December. Some records of this time are missing."}, []string{"Soweit aufgezeichnet, ist im Dezember"}},
		"lapsed": {func(r *Report) {
			r.Lapsed = []Lapse{{Name: "a.example.test", At: r.Period.From.AddDate(0, 0, 3), cert: &Certificate{}}}
		},
			[]string{"The certificate for a.example.test expired on 4 December. We have no record that it was replaced."}, []string{"a.example.test"}},
		"own":     {func(r *Report) { r.Own = true }, []string{"Our certificates were in order in December."}, []string{"Unsere"}},
		"running": {func(r *Report) { r.At = r.Period.From.AddDate(0, 0, 20); r.StillDue = 1 }, []string{"so far", "This period is not over yet. One more is due before it ends."}, []string{"Der Zeitraum ist noch nicht zu Ende."}},
		"empty":   {func(r *Report) { r.Total, r.Checkable, r.Rows, r.Certificates = 0, 0, nil, nil }, []string{"No certificate is assigned to this report."}, nil},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			for language, want := range map[string][]string{"en": tc.en, "de": tc.de} {
				r := sample(t, language, "a4", 3)
				tc.change(r)
				var out strings.Builder
				if err := r.WriteHTML(&out, Layout{}); err != nil {
					t.Fatal(err)
				}
				text := regexp.MustCompile(`\s+`).ReplaceAllString(regexp.MustCompile(`<br>`).ReplaceAllString(out.String(), " "), " ")
				text = regexp.MustCompile(`</?strong>`).ReplaceAllString(text, "")
				for _, w := range want {
					if !strings.Contains(text, w) {
						state, asked := r.Headline()
						t.Errorf("%s misses %q: %s %s %v", language, w, state, asked, r.lead())
					}
				}
				for _, never := range []string{"compliant", "availability", "Verfügbarkeit", "konform", "%!", "crt_", "crp_"} {
					if strings.Contains(text, never) {
						t.Errorf("%s contains %q", language, never)
					}
				}
			}
		})
	}
}

// The last section never says less than the requests above it.
func TestWhatComesNext(t *testing.T) {
	t.Parallel()
	at := time.Date(2027, 1, 8, 9, 0, 0, 0, time.UTC)
	mine, approval := Ask{By: &at, Name: "scanner.example.test"}, Ask{By: &at, Name: "www.example.test", Approve: true}
	for _, tc := range []struct {
		ours   int
		theirs int
		asks   []Ask
		en, de string
	}{
		{0, 0, nil, "None is due.", "Keines ist fällig."},
		{1, 0, nil, "One certificate is due. We replace it.", "Ein Zertifikat ist fällig. Wir ersetzen es."},
		{7, 0, nil, "Seven certificates are due. We replace all of them.", "Sieben Zertifikate sind fällig. Wir ersetzen alle."},
		{0, 0, []Ask{mine}, "One is yours to renew: scanner.example.test by 8 January.", "Eines erneuern Sie: scanner.example.test bis 8. Januar."},
		{0, 0, []Ask{approval}, "One waits for your approval: www.example.test by 8 January.", "Eines wartet auf Ihre Freigabe: www.example.test bis 8. Januar."},
		{1, 0, []Ask{mine, approval}, "We replace one. One is yours to renew: scanner.example.test by 8 January. One waits for your approval: www.example.test by 8 January.",
			"Eines ersetzen wir. Eines erneuern Sie: scanner.example.test bis 8. Januar. Eines wartet auf Ihre Freigabe: www.example.test bis 8. Januar."},
		{7, 0, []Ask{mine, {Name: "old.example.test"}}, "We replace seven. Two are yours to renew: scanner.example.test by 8 January and old.example.test now.",
			"Sieben ersetzen wir. Zwei erneuern Sie: scanner.example.test bis 8. Januar und old.example.test sofort."},
		{0, 1, nil, "One is renewed by your own system.", "Eines erneuert Ihr eigenes System."},
		{2, 3, nil, "We replace two. Three are renewed by your own systems.", "Zwei ersetzen wir. Drei erneuern Ihre eigenen Systeme."},
		{7, 0, []Ask{mine, mine, mine, mine}, "We replace seven. Four are yours to renew, see above.", "Sieben ersetzen wir. Vier erneuern Sie, siehe oben."},
	} {
		if got := (english{time.UTC}).due(tc.ours, tc.theirs, tc.asks); got != tc.en {
			t.Errorf("en: %s\nwant: %s", got, tc.en)
		}
		if got := (german{time.UTC}).due(tc.ours, tc.theirs, tc.asks); got != tc.de {
			t.Errorf("de: %s\nwant: %s", got, tc.de)
		}
	}
	r := sample(t, "de", "a4", 14).broken("portal.example.test", "x")
	var page strings.Builder
	if err := r.WriteHTML(&page, Layout{}); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(page.String(), "Keines ist fällig") || !strings.Contains(page.String(), "Eines erneuern Sie: scanner.example.test bis 8. Januar.") {
		t.Error("the page contradicts its own request")
	}
}

func TestLongNamesBreakAfterADot(t *testing.T) {
	t.Parallel()
	for name, want := range map[string]string{
		"portal.example.test": "portal.example.test", "remote.north.branch.example.test": "remote.north.branch.|example.test", "host-a.branch-office.services.example.test": "host-a.branch-office.services.|example.test",
		"a-label-that-is-longer-than-the-whole-column.example.test": "a-label-that-is-longer-than-the-whole-column.|example.test", "12 certificates, 3. Dez. bis 30. Dez.": "12 certificates, 3. Dez. bis 30. Dez.",
	} {
		if got := strings.Join(lines(name, nameShown), "|"); got != want {
			t.Errorf("%s = %s, want %s", name, got, want)
		}
	}
}

func TestMail(t *testing.T) {
	t.Parallel()
	r := sample(t, "en", "a4", 3).broken("portal.example.test", "The agent had stopped.")
	r.Note.Message = "First line\nSecond line"
	m, err := r.Mail(false)
	if err != nil {
		t.Fatal(err)
	}
	if m.Subject != "Certificate report December 2026: We need one thing from you" {
		t.Errorf("subject %q", m.Subject)
	}
	for _, want := range []string{"The customer portal showed an expired certificate", "The agent had stopped.", "Second line", "WHAT WE NEED FROM YOU", "By 8 January: Renew the certificate for scanner.example.test.", "attached as a PDF", "Alpenblick IT Services"} {
		if !strings.Contains(m.Text, want) {
			t.Errorf("the mail misses %q:\n%s", want, m.Text)
		}
	}
	if strings.Contains(m.Text, "<") || strings.Contains(m.Text, "This is a test") || !strings.Contains(m.HTML, "<p style=\"margin:0 0 10px\">Second line</p>") {
		t.Errorf("mail:\n%s\n%s", m.Text, m.HTML)
	}
	if m, err := r.Mail(true); err != nil || !strings.HasPrefix(m.Subject, "TEST: ") || !strings.HasPrefix(m.Text, "This is a test.") {
		t.Errorf("test mail %q, %v", m.Subject, err)
	}
}
