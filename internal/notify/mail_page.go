package notify

import (
	"fmt"
	"net/url"
	"strings"

	"github.com/Rismondo-NET/VERNIMP/internal/mailframe"
)

// html shows as many rows of a list as fit. The text has all of them.
func (m Message) html() (string, error) { return mailframe.Fit(sectionLimit, m.page) }

// page is the message in the look of the console. It says what plainText says,
// and why the reader gets it. Everything comes from the stored message, so one
// that an older version has queued looks the same.
func (m Message) page(rows int) mailframe.Page {
	p := mailframe.Page{Language: "en", Subject: m.Subject, Status: m.status(), Title: []string{m.heading()},
		Button: "Open " + pageButton(m.URL), URL: m.URL, Foot: []mailframe.Foot{{Text: m.why()}}}
	if m.Object != nil && m.Object.Type != "request" { // it has no name of its own
		p.About = objectWord(m.Object.Type) + ": " + m.Object.Name
	}
	say := func(lines ...string) {
		for _, line := range lines {
			if line != "" {
				p.Lead = append(p.Lead, readable(line))
			}
		}
	}
	if m.Cause != nil {
		say(m.Cause.Summary)
		p.Facts = readableFacts(m.Cause.facts(false))
	}
	say(m.NextAction)
	if g := m.Group; g != nil {
		// The subject counts them: "Failure: 60 computers do not contact VERNIMP".
		// About silent computers the title says the same.
		if _, p.About, _ = strings.Cut(m.Subject, ": "); p.About == m.heading() {
			p.About = ""
		}
		var s mailframe.Section
		shown := g.Alerts[:min(rows, len(g.Alerts))]
		for _, i := range shown {
			row := mailframe.Row{Title: i.Object.Name, URL: i.URL}
			if m.Cause == nil || i.Detail != m.Cause.Summary {
				row.Text = readable(i.Detail)
			}
			if i.Cause != nil {
				row.More = factLines(i.Cause.facts(true))
			}
			s.Rows = append(s.Rows, row)
		}
		if g.Truncated || len(shown) < len(g.Alerts) {
			s.Note = fmt.Sprintf("And %d more. Open the alerts in the console for the full list.", g.Count-len(shown))
		}
		p.Sections = append(p.Sections, s)
	}
	if d := m.Summary; d != nil {
		say(fmt.Sprintf("Activity since %s through %s. Next summary: %s.", date(d.From), date(d.Through), date(d.Next)))
		p.Sections = append(p.Sections, digestSections(d.sections(), rows, d.Truncated)...)
		if d.Truncated {
			p.Closing = append(p.Closing, "Some entries were omitted; see the console for the full list.")
		}
		p.Foot = append(p.Foot, mailframe.Foot{Text: fmt.Sprintf("Audit head: sequence %d, SHA-256 %s", d.AuditHead.Seq, d.AuditHead.Hash)})
	}
	if d := m.ExpiryWindow; d != nil {
		say(fmt.Sprintf("Certificate expiry and renewal attention through %s.", date(d.Through)))
		p.Sections = append(p.Sections, digestSections(d.sections(), rows, d.Truncated)...)
		if d.Truncated {
			p.Closing = append(p.Closing, "Additional entries are available in the console.")
		}
	}
	return p
}

// digestSections counts what it leaves out. The lists of a truncated digest are
// already cut, and nobody has counted the rest.
func digestSections(all []digestSection, rows int, truncated bool) (out []mailframe.Section) {
	for _, d := range all {
		s := mailframe.Section{Title: d.heading}
		if len(d.items) == 0 {
			s.Note = "None."
		}
		if n := len(d.items) - rows; n > 0 {
			least := ""
			if truncated {
				least = "at least "
			}
			s.Note = fmt.Sprintf("And %s%d more; see the console for the full list.", least, n)
			d.items = d.items[:rows]
		}
		for _, i := range d.items {
			row := mailframe.Row{Title: i.Object.Name, URL: i.URL, Text: fmt.Sprintf("%s (%s)", readable(i.Detail), date(i.At))}
			if i.Cause != nil {
				row.More = append([]string{readable(i.Cause.Summary)}, factLines(i.Cause.facts(false))...)
			}
			s.Rows = append(s.Rows, row)
		}
		out = append(out, s)
	}
	return out
}

func readableFacts(facts [][2]string) [][2]string {
	for i := range facts {
		facts[i][1] = readable(facts[i][1])
	}
	return facts
}

func factLines(facts [][2]string) (out []string) {
	for _, f := range readableFacts(facts) {
		out = append(out, f[0]+": "+f[1])
	}
	return out
}

// heading is the title that the console shows. A message without one, such as
// a finished renewal or one from an older version, has it in the subject.
func (m Message) heading() string {
	switch {
	case m.Title != "":
		return m.Title
	case m.Event == Test:
		return "Test notification"
	case m.Object != nil:
		title, _, _ := strings.Cut(m.Subject, ": ")
		return title
	}
	return sentenceCase(strings.TrimPrefix(m.Subject, "VERNIMP "))
}

// status uses the words of the console. Green is only for what was proved: a
// renewal that nobody saw live is a notice.
func (m Message) status() *mailframe.Status {
	severity := ""
	if m.Cause != nil {
		severity = m.Cause.Severity
	}
	s := mailframe.Status{Word: "Notice", Tone: mailframe.Info}
	switch {
	case m.Summary != nil || m.ExpiryWindow != nil:
		return nil
	case m.Event == Test:
		s.Word = "Test"
	case m.Event == Resolved:
		s = mailframe.Status{Word: "Resolved", Tone: mailframe.Success}
	case m.Event == Success && m.Cause != nil && m.Cause.Code == "renewal_verified":
		s = mailframe.Status{Word: "Success", Tone: mailframe.Success}
	case severity == "error":
		s = mailframe.Status{Word: "Error", Tone: mailframe.Error}
	case severity == "warning":
		s = mailframe.Status{Word: "Warning", Tone: mailframe.Warning}
	}
	if strings.HasPrefix(m.Subject, stillOpen) {
		s.Word += ", still open"
	}
	return &s
}

func (m Message) why() string {
	place := "Settings → Notifications"
	if m.server {
		place = "Settings → Installation alerts"
	}
	return "You get this mail because your address is a recipient of a mail channel in VERNIMP. An administrator can change that under " + place + "."
}

// pageButton names the page of a link as the console does. The message has only
// the address: the page can be another one than that of its object.
func pageButton(link string) string {
	_, route, _ := strings.Cut(link, "#")
	page, query, _ := strings.Cut(route, "?")
	values, _ := url.ParseQuery(query)
	for _, p := range []struct{ prefix, name string }{
		{"certificates/replace/", "replacement"}, {"certificates/", "certificate"}, {"consumers/connections/", "connection"}, {"consumers/", "system"},
		{"deployments/", "delivery"}, {"discovery/ct-watches/", "watched domain"}, {"discovery/monitored-endpoints/", "monitored endpoint"},
		{"discovery/ssh-hosts/", "SSH host"},
		{"discovery/sightings/", "certificate"}, {"hosts/", "agent"}, {"jobs/", "job"}, {"reports/", "report"}, {"reports", "reports"}, {"requests", "requests"},
		{"settings/scep/", "enrollment profile"}, {"settings/ca/reissue/", "replacement"}, {"settings/ca/", "Certificate authorities"}, {"settings/notifications/", "notifications"},
	} {
		if strings.HasPrefix(page, p.prefix) {
			return p.name
		}
	}
	if pageName(page, false) != "" {
		return buttonName(page, "", values.Has("linkHint"))
	}
	return "VERNIMP"
}
