package notify

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/mailframe"
	"github.com/Rismondo-NET/VERNIMP/internal/reports/customer"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// OverviewSource reads what the Overview of the console shows. A summary that
// is not limited to a team, an environment or certificates says that first, so
// the mail and the console count the same.
type OverviewSource interface {
	Overview(context.Context, OverviewWindow) Overview
}

// OverviewWindow is the time since the last mail and the time until the next.
type OverviewWindow struct {
	From    time.Time `json:"from"`
	Through time.Time `json:"through"`
	Next    time.Time `json:"next"`
	// Channel receives the mail. Whatever is wrong with it is over once the
	// mail can be read.
	Channel string `json:"-"`
	// Zone is the one of the schedule. Every date in the mail is in it.
	Zone *time.Location `json:"-"`
}

type Overview struct {
	OverviewWindow
	Schedule Schedule `json:"schedule"`
	// Needs has the number of the Overview, the most urgent first.
	Needs OverviewPart `json:"needs"`
	// FirstEnd is when the first certificate ends that Needs is about.
	FirstEnd *time.Time   `json:"first_end,omitempty"`
	Done     OverviewPart `json:"done"`
	Solved   OverviewPart `json:"solved"`
	Coming   OverviewPart `json:"coming"`
	// Unplanned certificates end and nothing renews them.
	Unplanned OverviewPart `json:"unplanned"`
	// Devices is missing as long as no client or device has a certificate.
	Devices *OverviewDevices `json:"devices,omitempty"`
	// Also has the requests that the rule collects.
	Also OverviewPart `json:"also"`
	// Truncated says that not even the counts have everything.
	Truncated bool      `json:"truncated,omitempty"`
	AuditHead AuditHead `json:"audit_head"`
}

// OverviewPart is unread when its source gave no answer. It is never shown as
// empty then.
type OverviewPart struct {
	Count  int            `json:"count"`
	Items  []OverviewItem `json:"items"`
	Unread bool           `json:"unread,omitempty"`
}

// OverviewDevices has the certificates of clients and devices as numbers.
type OverviewDevices struct {
	Total   int `json:"total"`
	InOrder int `json:"in_order"`
	Ending  int `json:"ending"`
	// Issued since the last mail. Renewed are those that had one before.
	Issued   int          `json:"issued"`
	Renewed  int          `json:"renewed"`
	Text     string       `json:"text"`
	Profiles OverviewPart `json:"profiles"`
}

type OverviewItem struct {
	Title string     `json:"title"`
	Text  string     `json:"text"`
	At    *time.Time `json:"at,omitempty"`
	URL   string     `json:"url"` // from the source: the page of the console
	Page  string     `json:"page_name,omitempty"`
	// Alert is the alert whose sentence comes before Text. The console may
	// quote a device or a CA there, a message never does.
	Alert *store.Alert `json:"-"`
	// Certificates identifies the audience of a settings link. A profile
	// with no known certificate has an empty list. Other rows leave it nil.
	Certificates []string `json:"-"`
}

const (
	overviewNeeds = 10 // items of a section, and what follows is only counted
	overviewLines = 5
	overviewCalm  = 3
)

func (p *OverviewPart) limit(n int) {
	if len(p.Items) > n {
		p.Items = p.Items[:n]
	}
}

func (o *Overview) unread() (out []string) {
	for _, part := range []struct {
		name string
		part OverviewPart
	}{{"what needs you", o.Needs}, {"what was renewed and delivered", o.Done}, {"what failed and was solved", o.Solved}, {"what comes next", o.Coming}, {"what ends without a planned renewal", o.Unplanned}, {"approvals that end and requests", o.Also}} {
		if part.part.Unread {
			out = append(out, part.name)
		}
	}
	return out
}

// Plain reports a summary rule that covers everything.
func (r Rule) Plain() bool {
	return r.Delivery == Collected && !r.scoped() && len(r.CertificateIDs) == 0 && !slices.Contains(r.Events, ExpiryDigest)
}

func (s *Service) readOverview(ctx context.Context, r Rule, w OverviewWindow) (*Overview, error) {
	var err error
	if w.Zone, err = r.Schedule.Location(); err != nil {
		return nil, err
	}
	o := s.Overview.Overview(ctx, w)
	return &o, s.finishOverview(ctx, r, &o)
}

// OverviewNow is the rule and the period of its mail on a channel, if it went
// out now. Without a rule that is the last week.
func (s *Service) OverviewNow(ctx context.Context, id, channel string) (r Rule, w OverviewWindow, err error) {
	now := s.clk.Now()
	w = OverviewWindow{From: now.AddDate(0, 0, -7), Through: now, Next: now.AddDate(0, 0, 7), Channel: channel}
	if id == "" {
		return r, w, nil
	}
	if r, err = s.Rule(ctx, id); err != nil {
		return r, w, err
	}
	if !r.Plain() || len(r.ChannelIDs) == 0 {
		return r, w, invalid("rule", "does not send the overview")
	}
	if w.Channel == "" {
		w.Channel = r.ChannelIDs[0]
	}
	if w.From, err = summaryStart(ctx, s.db.SQL(), id, w.Channel); err != nil {
		return r, w, err
	}
	if w.Next, err = r.after(now); err != nil {
		return r, w, err
	}
	w.Zone, err = r.Schedule.Location()
	return r, w, err
}

// finishOverview adds what the rule itself knows, and turns what the source
// knows into what may leave the server.
func (s *Service) finishOverview(ctx context.Context, r Rule, o *Overview) error {
	if r.Schedule != nil {
		o.Schedule = *r.Schedule
	}
	if d, err := s.digest(ctx, s.db.SQL(), r, o.From, o.Through, o.Next); err != nil {
		o.Also.Unread = true
	} else {
		o.addDigest(d)
	}
	all, err := rules(ctx, s.db.SQL(), ` ORDER BY r.id`)
	if err != nil {
		return err
	}
	parts := []*OverviewPart{&o.Needs, &o.Done, &o.Solved, &o.Coming, &o.Unplanned, &o.Also}
	if o.Devices != nil {
		parts = append(parts, &o.Devices.Profiles)
	}
	for _, part := range parts {
		n := overviewLines
		if part == &o.Needs {
			n = overviewNeeds
		}
		part.limit(n)
		for i := range part.Items {
			item := &part.Items[i]
			if item.Alert != nil {
				said, err := s.alertSentence(ctx, *item.Alert)
				if err != nil {
					return err
				}
				item.Text = strings.TrimSpace(said + " " + item.Text)
			}
			item.Title, item.Text, item.URL = display(item.Title, 200), display(item.Text, 600), s.consoleLink(item.URL)
			if item.Certificates == nil || o.Channel == "" || !strings.Contains(item.URL, "#settings/") {
				continue
			}
			team, err := teamReads(ctx, s.db.SQL(), all, o.Channel, item.Certificates)
			if err != nil {
				return err
			}
			if team {
				item.URL, item.Page = s.consoleLink("alerts"), "alerts"
				if len(item.Certificates) == 1 {
					item.URL, item.Page = s.consoleLink("certificates/"+url.PathEscape(item.Certificates[0])), "certificate"
				}
			}
		}
		if part.Items == nil {
			part.Items = []OverviewItem{}
		}
	}
	return nil
}

func (s *Service) alertSentence(ctx context.Context, a store.Alert) (string, error) {
	var payload string
	err := s.db.SQL().QueryRowContext(ctx, `SELECT payload FROM notification_alert_state WHERE object_type=? AND object_id=? AND condition=?`, a.ObjectType, a.ObjectID, a.Condition).Scan(&payload)
	var m Message
	switch {
	case errors.Is(err, sql.ErrNoRows):
		m, err = s.alert(ctx, s.db.SQL(), a.ObjectType, a.ObjectID, a.Condition, a.RenewalEvidence)
	case err == nil:
		m, err = s.storedAlert(ctx, s.db.SQL(), payload, a.Condition)
	}
	if err != nil || m.Cause == nil {
		return "", err
	}
	return m.Cause.Summary, nil
}

// addDigest takes what no other part of the mail has: approvals that end, and
// the requests for certificates that the rule collects.
func (o *Overview) addDigest(d Digest) {
	// The other parts of the digest are not in the mail. A thousand devices that
	// end would cut them every week.
	o.Truncated, o.AuditHead = d.Truncated && max(len(d.UpcomingApprovals), len(d.CollectedEvents)) >= sectionLimit, d.AuditHead
	for _, a := range d.UpcomingApprovals {
		at, title, text := a.At, a.Object.Name, "has a "+strings.Replace(strings.ToLower(a.Detail), " ends", " that ends", 1)
		if title == a.Object.ID {
			title, text = a.Detail[:len(a.Detail)-len(" ends")], "ends"
		}
		o.Coming.Items = append(o.Coming.Items, OverviewItem{Title: title, Text: text, At: &at, URL: "approvals"})
		o.Coming.Count++
	}
	slices.SortStableFunc(o.Coming.Items, func(a, b OverviewItem) int { return a.At.Compare(*b.At) })
	for _, e := range d.CollectedEvents {
		text := map[string]string{RequestSubmitted: "was submitted", RequestUpdated: "was updated"}[e.event]
		if text == "" {
			continue
		}
		at := e.At
		o.Also.Items = append(o.Also.Items, OverviewItem{Title: "A certificate request", Text: text, At: &at, URL: "requests"})
		o.Also.Count++
	}
}

type overviewLine struct {
	Title, Text, URL, Label string
	Lead                    bool // a row of its own, with a button
}

type overviewSection struct {
	Title string
	Lines []overviewLine
}

type overviewPage struct {
	Subject, Head string
	Lead          []string
	Needs         []overviewLine
	Sections      []overviewSection
	Quiet, Foot   string
	Change, Label string
	Audit         string
}

func plural(n int, one, many string) string {
	if n == 1 {
		return "1 " + one
	}
	return fmt.Sprintf("%d %s", n, many)
}

func upper(s string) string {
	if s == "" {
		return s
	}
	return strings.ToUpper(s[:1]) + s[1:]
}

func (o *Overview) zone() *time.Location {
	if loc, err := o.Schedule.Location(); err == nil {
		return loc
	}
	return time.UTC
}

func (o *Overview) endsLater() bool {
	return o.Needs.Count > 0 && o.FirstEnd != nil && o.FirstEnd.After(o.Through)
}

func (o *Overview) answer() string {
	switch {
	case o.Needs.Count > 0:
		return plural(o.Needs.Count, "thing needs you", "things need you")
	case o.Needs.Unread:
		return "what needs you could not be read"
	case len(o.unread()) > 0:
		return "not everything could be read"
	}
	return "nothing needs you"
}

func (o *Overview) subject() string {
	if o.endsLater() {
		return "VERNIMP: " + o.answer() + ", the first certificate ends on " + o.FirstEnd.In(o.zone()).Format("2 January")
	}
	return "VERNIMP: " + o.answer()
}

func (s *Service) overviewPage(o *Overview) overviewPage {
	loc := o.zone()
	day := func(t time.Time) string {
		format := "Monday, 2 January"
		if t.Sub(o.Through).Abs() > 180*24*time.Hour {
			format += " 2006"
		}
		return t.In(loc).Format(format)
	}
	p := overviewPage{Subject: o.subject(), Head: upper(o.answer()) + ".", Change: s.consoleLink("reports/weekly"), Label: "Turn on this mail"}
	if o.AuditHead.Hash != "" {
		p.Audit = fmt.Sprintf("Audit log: entry %d, SHA-256 %s", o.AuditHead.Seq, o.AuditHead.Hash)
	}
	if o.Schedule.Frequency != "" {
		p.Foot, p.Label = o.Schedule.words(), "Change or turn off this mail"
	}
	unread := o.unread()
	calm := o.Needs.Count == 0 && len(unread) == 0
	if o.endsLater() {
		p.Lead = append(p.Lead, "The first certificate ends on "+day(*o.FirstEnd)+".")
	}
	if len(unread) > 0 {
		if o.Needs.Count == 0 && !o.Needs.Unread {
			p.Lead = append(p.Lead, "What was read needs nobody.")
		}
		p.Lead = append(p.Lead, "Not read: "+strings.Join(unread, ", ")+". Open the console to see it.")
	}
	rest := func(part OverviewPart, shown int, page string) []overviewLine {
		if more := part.Count - shown; more > 0 {
			return []overviewLine{{Title: fmt.Sprintf("%d more", more), URL: s.consoleLink(page)}}
		}
		return nil
	}
	for _, i := range o.Needs.Items {
		p.Needs = append(p.Needs, overviewLine{Lead: true, Title: i.Title, Text: i.Text, URL: i.URL, Label: "Open " + i.Page})
	}
	p.Needs = append(p.Needs, rest(o.Needs, len(o.Needs.Items), "overview")...)
	section := func(title, page string, part OverviewPart, dated bool) {
		items := part.Items
		if calm {
			items = items[:min(len(items), overviewCalm)]
		}
		var lines []overviewLine
		for _, i := range items {
			line := overviewLine{Title: i.Title, Text: i.Text, URL: i.URL}
			if dated && i.At != nil {
				line.Text += " on " + day(*i.At)
			}
			line.Text = strings.TrimSuffix(line.Text, ".") + "."
			lines = append(lines, line)
		}
		if lines = append(lines, rest(part, len(items), page)...); len(lines) > 0 {
			p.Sections = append(p.Sections, overviewSection{title, lines})
		}
	}
	section("Ends without a planned renewal", "certificates", o.Unplanned, true)
	section("Solved since "+day(o.From), "alerts?state=closed", o.Solved, true)
	section("Done since "+day(o.From), "activity?show=jobs", o.Done, false)
	section("Comes until "+day(o.Next), "certificates", o.Coming, true)
	if d := o.Devices; d != nil {
		const page = "certificates?list=devices"
		lines := []overviewLine{{Title: plural(d.Total, "certificate:", "certificates:"), Text: d.Text + ".", URL: s.consoleLink(page)}}
		if d.Issued > 0 {
			text := "issued since " + day(o.From)
			if d.Renewed > 0 {
				text += fmt.Sprintf(", %d of them as a renewal", d.Renewed)
			}
			lines = append(lines, overviewLine{Title: plural(d.Issued, "certificate", "certificates"), Text: text + ". VERNIMP does not see whether a device installed it.", URL: s.consoleLink(page)})
		}
		if d.Profiles.Count > 1 && !(calm && d.InOrder == d.Total) {
			for _, i := range d.Profiles.Items {
				lines = append(lines, overviewLine{Title: i.Title, Text: i.Text + ".", URL: i.URL})
			}
			lines = append(lines, rest(d.Profiles, len(d.Profiles.Items), page)...)
		}
		p.Sections = append(p.Sections, overviewSection{"Clients and devices", lines})
	}
	section("Requests", "requests", o.Also, true)
	var quiet []string
	if !o.Done.Unread && o.Done.Count == 0 && (o.Devices == nil || o.Devices.Issued == 0) {
		quiet = append(quiet, "nothing was renewed or delivered since "+day(o.From))
	}
	if !o.Coming.Unread && o.Coming.Count == 0 && (o.Devices == nil || o.Devices.Ending == 0) {
		quiet = append(quiet, "nothing is due until "+day(o.Next))
	}
	if len(quiet) > 0 {
		p.Quiet = upper(strings.Join(quiet, ", and ")) + "."
	}
	if o.Truncated {
		p.Quiet = strings.TrimSpace(p.Quiet + " There was more than this mail counts. The console has the full list.")
	}
	return p
}

// words says when the mail leaves.
func (s Schedule) words() string {
	every := "day"
	if s.Frequency == "weekly" && s.Weekday != nil {
		every = time.Weekday(*s.Weekday).String()
	} else if s.Frequency == "monthly" && s.Day != nil {
		every = fmt.Sprintf("month on day %d", *s.Day)
	}
	return fmt.Sprintf("Sent every %s at %02d:00 (%s).", every, s.Hour, strings.ReplaceAll(s.TimeZone, "_", " "))
}

func (p overviewPage) text() string {
	var b strings.Builder
	line := func(l overviewLine) {
		switch {
		case l.Lead:
			fmt.Fprintf(&b, "* %s\n", l.Title)
			if l.Text != "" {
				fmt.Fprintf(&b, "  %s\n", l.Text)
			}
			fmt.Fprintf(&b, "  %s: %s\n", l.Label, l.URL)
		default:
			fmt.Fprintf(&b, "* %s\n  %s\n", strings.TrimSpace(l.Title+" "+l.Text), l.URL)
		}
	}
	fmt.Fprintln(&b, p.Head)
	for _, l := range p.Lead {
		fmt.Fprintln(&b, l)
	}
	if len(p.Needs) > 0 {
		fmt.Fprintln(&b)
	}
	for _, l := range p.Needs {
		line(l)
	}
	for _, s := range p.Sections {
		fmt.Fprintf(&b, "\n%s\n", s.Title)
		for _, l := range s.Lines {
			line(l)
		}
	}
	if p.Quiet != "" {
		fmt.Fprintf(&b, "\n%s\n", p.Quiet)
	}
	fmt.Fprintf(&b, "\n%s%s: %s\n", strings.TrimPrefix(p.Foot+"\n", "\n"), p.Label, p.Change)
	if p.Audit != "" {
		fmt.Fprintln(&b, p.Audit)
	}
	return b.String()
}

// OverviewMail writes the mail. Subject, text and HTML come from one page.
func (s *Service) OverviewMail(o *Overview) (customer.Mail, error) {
	p := s.overviewPage(o)
	page := p.frame()
	page.Button, page.URL = "Open the overview", s.consoleLink("overview")
	html, err := page.HTML()
	return customer.Mail{Subject: p.Subject, Text: p.text(), HTML: html}, err
}

// frame is the same page in the look of the console.
func (p overviewPage) frame() mailframe.Page {
	rows := func(lines []overviewLine) (out []mailframe.Row) {
		for _, l := range lines {
			out = append(out, mailframe.Row{Title: l.Title, Text: l.Text, URL: l.URL, Label: l.Label, Inline: !l.Lead})
		}
		return out
	}
	f := mailframe.Page{Language: "en", Subject: p.Subject, Title: []string{p.Head}, Lead: p.Lead}
	if len(p.Needs) > 0 {
		f.Sections = append(f.Sections, mailframe.Section{Rows: rows(p.Needs)})
	}
	for _, s := range p.Sections {
		f.Sections = append(f.Sections, mailframe.Section{Title: s.Title, Rows: rows(s.Lines)})
	}
	if p.Quiet != "" {
		f.Closing = []string{p.Quiet}
	}
	f.Foot = []mailframe.Foot{{Text: p.Foot, URL: p.Change, Label: p.Label}}
	if !strings.HasPrefix(p.Change, "https://") { // no address, no link
		f.Foot = []mailframe.Foot{{Text: strings.TrimSpace(p.Foot + " " + p.Label + " under Reports → Weekly mail.")}}
	}
	if p.Audit != "" {
		f.Foot = append(f.Foot, mailframe.Foot{Text: p.Audit})
	}
	return f
}

// PreviewOverview is the mail with the facts that the caller has read.
func (s *Service) PreviewOverview(ctx context.Context, r Rule, o Overview) (customer.Mail, error) {
	if err := s.finishOverview(ctx, r, &o); err != nil {
		return customer.Mail{}, err
	}
	return s.OverviewMail(&o)
}

// SendOverview sends the mail once to one address through a mail channel. It is
// a test like any other: nobody repeats it, and it moves no schedule.
func (s *Service) SendOverview(ctx context.Context, actor, channel, to string, r Rule, o Overview) (Result, error) {
	if err := s.CheckReportRoute(ctx, s.db.SQL(), channel, []string{to}); err != nil {
		return Result{}, err
	}
	if err := s.finishOverview(ctx, r, &o); err != nil {
		return Result{}, err
	}
	return s.test(ctx, actor, channel, func(context.Context, *sql.Tx, Channel) (Message, error) {
		return Message{Version: 1, Event: Test, EventID: store.NewID("ntest"), OccurredAt: s.clk.Now().UTC(), Subject: o.subject(),
			URL: s.consoleLink("overview"), Overview: &o, Recipient: to}, nil
	})
}

// addOverview writes the mail and, for a single one, sets its recipient.
func (s *Service) addOverview(p *profile, m *Message) error {
	written, err := s.OverviewMail(m.Overview)
	if err != nil {
		return err
	}
	m.mail = &customer.Copy{Mail: written}
	if m.Recipient == "" {
		return nil
	}
	to, err := json.Marshal([]string{m.Recipient})
	if err != nil {
		return err
	}
	settings := make(map[string]json.RawMessage, len(p.Settings))
	for k, raw := range p.Settings {
		settings[k] = raw
	}
	settings["to"] = to
	p.Settings = settings
	return nil
}

// SummaryState is what became of the last summary of a rule on one channel.
type SummaryState struct {
	RuleID    string `json:"rule_id"`
	ChannelID string `json:"channel_id"`
	// State is the one of the outbox. A mail that may have arrived stays
	// unknown, whatever a later attempt said.
	State   string     `json:"state"`
	At      time.Time  `json:"at"`
	SentAt  *time.Time `json:"sent_at,omitempty"`  // the last one that was accepted
	NextAt  *time.Time `json:"next_at,omitempty"`  // of the same message
	AgainAt *time.Time `json:"again_at,omitempty"` // when a new one replaces one that was given up
	Cause   string     `json:"cause,omitempty"`
}

func (s *Service) SummaryStates(ctx context.Context) ([]SummaryState, error) {
	rows, err := s.db.SQL().QueryContext(ctx, `SELECT rc.rule_id,rc.channel_id,CASE WHEN o.state='parked' AND o.unknown_repeats>0 THEN 'unknown' ELSE o.state END,o.updated_ms,o.next_ms,r.next_ms,o.created_ms>=r.since_ms,coalesce(json_extract(o.result,'$.cause.summary'),''),
  (SELECT max(t.updated_ms) FROM notification_outbox t WHERE t.channel_id=rc.channel_id AND t.event='summary' AND t.state='sent'
   AND t.event_id>='summary:'||rc.rule_id||':' AND t.event_id<'summary:'||rc.rule_id||';')
 FROM notification_rule_channels rc JOIN notification_rules r ON r.id=rc.rule_id JOIN notification_outbox o ON o.rowid=(`+newestSummary+`)
 ORDER BY rc.rule_id,rc.channel_id`)
	if err != nil {
		return nil, err
	}
	return listRows(rows, func(row rowScanner) (SummaryState, error) {
		var v SummaryState
		var at int64
		var next, slot, sent sql.NullInt64
		var current bool
		err := row.Scan(&v.RuleID, &v.ChannelID, &v.State, &at, &next, &slot, &current, &v.Cause, &sent)
		v.At = store.T(at)
		if sent.Valid {
			t := store.T(sent.Int64)
			v.SentAt = &t
		}
		if next.Valid {
			t := store.T(next.Int64)
			v.NextAt = &t
		}
		if again := v.At.Add(againAfter); v.State == Parked && current && slot.Valid {
			if regular := store.T(slot.Int64); regular.Before(again) {
				again = regular
			}
			v.AgainAt = &again
		}
		return v, err
	})
}
