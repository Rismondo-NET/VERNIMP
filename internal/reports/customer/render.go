package customer

import (
	_ "embed"
	"encoding/base64"
	"encoding/csv"
	"fmt"
	"html/template"
	"io"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/reports"
)

//go:embed report.html
var source string

var page = template.Must(template.New("report").Parse(source))

// WriteHTML writes one self-contained document. style is the stylesheet that
// the console also serves for the preview.
func (r *Report) WriteHTML(w io.Writer, style string) error {
	v := view{Report: r, Style: template.CSS(style)}
	switch r.Provider.LogoType {
	case "image/svg+xml":
		raw, err := base64.StdEncoding.DecodeString(r.Provider.Logo)
		if err != nil {
			return err
		}
		v.SVG = template.HTML(raw) // Rebuilt by cleanSVG from known elements.
	case "image/png":
		v.Image = template.URL("data:image/png;base64," + r.Provider.Logo)
	}
	return page.Execute(w, v)
}

// Filename names the document after the customer and period in ASCII.
func (r *Report) Filename(extension string) string {
	name := strings.Map(func(c rune) rune {
		if c >= 'a' && c <= 'z' || c >= '0' && c <= '9' {
			return c
		}
		return '-'
	}, strings.ToLower(r.Customer))
	name = strings.Join(strings.FieldsFunc(name, func(c rune) bool { return c == '-' }), "-")
	if len(name) > 60 {
		name = strings.TrimSuffix(name[:60], "-")
	}
	parts := []string{"certificate-report", name, r.Period.From.Format("2006-01-02"), r.Period.To.AddDate(0, 0, -1).Format("2006-01-02")}
	if name == "" {
		parts = slices.Delete(parts, 1, 2)
	}
	return strings.Join(parts, "-") + "." + extension
}

type view struct {
	*Report
	Style template.CSS
	SVG   template.HTML
	Image template.URL
}

// T returns a text in the report's language.
func (r *Report) T(key string, args ...any) string {
	text, ok := texts[r.Language][key]
	if !ok {
		panic("customer report: no text for " + key)
	}
	if len(args) == 0 {
		return text
	}
	return fmt.Sprintf(text, args...)
}

// N writes a count with its noun.
func (r *Report) N(n int, noun string) string {
	if n == 1 {
		return r.T("n." + noun + ".one")
	}
	return r.T("n."+noun, n)
}

func (r *Report) Date(t any) string {
	if at, ok := when(t); ok {
		return at.In(r.loc).Format(map[string]string{"en": "2 Jan 2006", "de": "02.01.2006"}[r.Language])
	}
	return r.T("unknown")
}

func (r *Report) Time(t any) string {
	if at, ok := when(t); ok {
		return r.Date(at) + at.In(r.loc).Format(" 15:04")
	}
	return r.T("unknown")
}

func when(t any) (time.Time, bool) {
	switch t := t.(type) {
	case time.Time:
		return t, !t.IsZero()
	case *time.Time:
		if t != nil {
			return *t, true
		}
	}
	return time.Time{}, false
}

var germanMonths = strings.Fields("Januar Februar März April Mai Juni Juli August September Oktober November Dezember")

func (r *Report) month(t time.Time) string {
	if r.Language == "de" {
		return germanMonths[t.Month()-1]
	}
	return t.Month().String()
}

func (r *Report) PeriodLabel() string {
	switch r.Period.kind {
	case "month":
		return r.month(r.Period.From) + r.Period.From.Format(" 2006")
	case "quarter":
		return r.T("quarter", (int(r.Period.From.Month())+2)/3, r.Period.From.Year())
	}
	return r.PeriodDays()
}

func (r *Report) PeriodDays() string {
	return r.T("to", r.Date(r.Period.From), r.Date(r.Period.To.AddDate(0, 0, -1)))
}

func (r *Report) PageLine() string { return r.T("page", r.Customer, r.PeriodLabel()) }
func (r *Report) Partial() bool    { return r.At.Before(r.Period.To) }
func (r *Report) CustomPeriod() bool {
	return r.Period.kind == "custom"
}

func (r *Report) Title(c *Certificate) string {
	if c == nil || c.Name == "" {
		return r.T("unnamed")
	}
	return c.Name
}

const namesShown = 12

func (r *Report) OtherNames(c *Certificate) string {
	if len(c.Others) <= namesShown {
		return strings.Join(c.Others, ", ")
	}
	return strings.Join(c.Others[:namesShown], ", ") + " " + r.T("names.more", len(c.Others)-namesShown)
}

func (r *Report) Remaining(t *time.Time) string {
	date := func(t time.Time) time.Time {
		year, month, day := t.In(r.loc).Date()
		return time.Date(year, month, day, 0, 0, 0, 0, time.UTC)
	}
	days := int(date(*t).Sub(date(r.At)).Hours() / 24)
	switch {
	case days == 0:
		return r.T("today")
	case days < 0:
		return r.N(-days, "past")
	}
	return r.N(days, "left")
}

func (r *Report) NextStep(c *Certificate) string {
	if c.Next == "planned" {
		return r.T("next.planned", r.Date(c.RenewalStart))
	}
	return r.T("next." + c.Next)
}

func (r *Report) Use(c *Certificate) string {
	if c.Places == 0 {
		return r.T("live.none")
	}
	return r.T("live.of", c.Live, c.Places)
}

func (r *Report) Where(d Delivery) string {
	if len(d.Places) == 0 {
		return r.T("internal")
	}
	return strings.Join(d.Places, ", ")
}

func (r *Report) ServiceName(s Service) string {
	if s.Name == "" {
		return r.T("internal")
	}
	return s.Name
}

func (r *Report) Subject(i Incident) string {
	if i.Subject == "" {
		return r.T("internal")
	}
	return i.Subject
}

func (r *Report) Start(i Incident) string {
	if i.Before {
		return r.T("before", r.Date(i.Opened))
	}
	return r.Time(i.Opened)
}

func (r *Report) Resolution(i Incident) string {
	if i.Closed == nil {
		return r.T("resolved.open")
	}
	return r.T("resolved." + i.Resolution)
}

// Mark carries the meaning of a result without colour.
func (r *Report) Mark(result string) string {
	switch result {
	case "live", "valid", "expected", "observed", "good":
		return "good"
	case "nocheck", "progress", "stopped", "unknown", "before", "joined", "none":
		return "neutral"
	case "failed", "checkfailed", "expired", "different", "action":
		return "bad"
	default:
		return "warn"
	}
}

func (r *Report) Upcoming() []*Certificate {
	var out []*Certificate
	for _, c := range r.Certificates {
		if c.NotAfter != nil && c.NotAfter.After(r.At) && c.NotAfter.Sub(r.At) <= upcoming && c.State != reports.StateRevoked {
			out = append(out, c)
		}
	}
	slices.SortStableFunc(out, func(x, y *Certificate) int { return x.NotAfter.Compare(*y.NotAfter) })
	return out
}

type Point struct{ Subject, Text string }

// ForCustomer lists what only the customer can do.
func (r *Report) ForCustomer() (out []Point) {
	for _, c := range r.Certificates {
		if !c.Client || r.Status(c) == "valid" {
			continue
		}
		key := "do.client.soon"
		switch {
		case c.State == reports.StateRevoked:
			out = append(out, Point{r.Title(c), r.T("do.revoked")})
			continue
		case c.NotAfter == nil:
			continue
		case !r.At.Before(*c.NotAfter):
			key = "do.client.expired"
		}
		out = append(out, Point{r.Title(c), r.T(key, r.Date(c.NotAfter))})
	}
	return out
}

// ForProvider lists what the provider follows up.
func (r *Report) ForProvider() (out []Point) {
	add := func(c *Certificate, key string, args ...any) { out = append(out, Point{r.Title(c), r.T(key, args...)}) }
	for _, c := range r.Certificates {
		status := r.Status(c)
		switch {
		case status == "missing":
			add(c, "do.missing")
		case c.Client || status == "valid":
		case c.State == reports.StateRevoked:
			add(c, "do.revoked")
		case status == "expired":
			add(c, "do.expired", r.Date(c.NotAfter))
		default:
			add(c, "do."+c.Next, r.Date(c.NotAfter))
		}
		if c.Failed > 0 {
			add(c, "do.failed", r.N(c.Failed, "place"))
		}
		if c.Unconfirmed > 0 {
			add(c, "do.unconfirmed", r.N(c.Unconfirmed, "place"))
		}
	}
	open := map[[2]string]bool{}
	for _, i := range r.Incidents {
		if i.Closed != nil {
			continue
		}
		open[[2]string{i.service, i.Kind}] = true
		key := "do.incident"
		if i.Before {
			key = "do.incident.before"
		}
		out = append(out, Point{r.Subject(i), r.T(key, r.T("incident."+i.Kind), r.Date(i.Opened))})
	}
	// The last check of a service can show a problem without an open incident.
	kinds := map[string]string{"expired": "expired", "different": "serving", "name": "name", "unreachable": "unreachable", "chain": "chain", "expectedchain": "chain"}
	for _, s := range r.Services {
		if kind := kinds[s.Result]; kind != "" && !open[[2]string{s.id, kind}] {
			out = append(out, Point{r.ServiceName(s), r.T("do.service", r.T("service."+s.Result), r.Date(s.Checked))})
		}
	}
	return out
}

// Overall is the worst state at the data cut-off.
func (r *Report) Overall() string {
	if len(r.Certificates) == 0 && len(r.Services) == 0 {
		return "none"
	}
	for _, c := range r.Certificates {
		if r.Status(c) == "expired" || c.Failed > 0 {
			return "action"
		}
	}
	for _, s := range r.Services {
		if s.Result == "expired" || s.Result == "different" {
			return "action"
		}
	}
	if len(r.ForCustomer()) > 0 || len(r.ForProvider()) > 0 {
		return "attention"
	}
	return "good"
}

type Tally struct {
	Renewed, First, Added                         int
	Live, NoCheck, OtherResults                   int
	Resolved, Open, Moved                         int
	Upcoming, UpcomingPlanned                     int
	Places, PlacesLive, PlacesChecked, NoCheckNow int
}

func (r *Report) Tally() Tally {
	var t Tally
	for _, i := range r.Issues {
		switch i.Kind {
		case "renewed":
			t.Renewed++
		case "first":
			t.First++
		default:
			t.Added++
		}
	}
	for _, d := range r.Deliveries {
		switch d.Result {
		case "live":
			t.Live++
		case "nocheck":
			t.NoCheck++
		default:
			t.OtherResults++
		}
	}
	for _, i := range r.Incidents {
		switch {
		case i.Closed == nil:
			t.Open++
		case i.Resolution == "moved":
			t.Moved++
		default:
			t.Resolved++
		}
	}
	for _, c := range r.Upcoming() {
		t.Upcoming++
		if c.Next == "planned" || c.Next == "due" {
			t.UpcomingPlanned++
		}
	}
	for _, c := range r.Certificates {
		t.Places += c.Places
		t.PlacesLive += c.Live
		t.NoCheckNow += c.NoCheck
	}
	t.PlacesChecked = t.Places - t.NoCheckNow
	return t
}

// Sentences are the executive summary.
func (r *Report) Sentences() []string {
	t := r.Tally()
	out := []string{r.NoIssues()}
	if t.Renewed+t.First > 0 {
		out[0] = r.T("say.renewed", r.N(t.Renewed, "was"), r.N(t.First, "cert"))
	}
	if n := len(r.Deliveries); n > 0 {
		out = append(out, r.T("say.deliveries", r.N(n, "place"), t.Live, t.NoCheck, t.OtherResults))
	}
	if r.Incomplete && len(r.Issues)+len(r.Deliveries) > 0 {
		out = append(out, r.T("say.trimmed"))
	}
	if len(r.Incidents) == 0 {
		out = append(out, r.T("say.incidents.none"))
	} else {
		out = append(out, r.T("say.incidents", r.N(len(r.Incidents), "incident"), t.Resolved, t.Open))
	}
	if t.Moved > 0 {
		out = append(out, r.T("say.incidents.moved", t.Moved))
	}
	if r.Partial() {
		out = append(out, r.T("say.partial"))
	}
	return out
}

// NoIssues and NoDeliveries do not claim that nothing happened when retention
// deleted records that could show it.
func (r *Report) NoIssues() string {
	if r.Trimmed > 0 {
		return r.T("issues.none.trimmed")
	}
	return r.T("issues.none")
}

func (r *Report) NoDeliveries() string {
	if r.Trimmed > 0 {
		return r.T("deliveries.none.trimmed")
	}
	return r.T("deliveries.none")
}

// About states what the report does not know.
func (r *Report) About() []string {
	zone := r.TimeZone
	out := []string{r.T("about.cutoff", r.Time(r.At), zone)}
	if r.RecordsFrom.After(r.Period.From) {
		out = append(out, r.T("about.records", r.Date(r.RecordsFrom)))
	}
	for _, x := range []struct {
		n    int
		noun string
	}{{r.Joined, "joined"}, {r.Left, "moved"}, {r.Unproven, "unproven"}, {r.Trimmed, "trimmed"}} {
		if x.n > 0 {
			out = append(out, r.N(x.n, x.noun))
		}
	}
	if r.Archived > 0 {
		out = append(out, r.T("about.archived", r.N(r.Archived, "is")))
	} else {
		out = append(out, r.T("about.deleted"))
	}
	if n := r.Tally().NoCheckNow; n > 0 {
		out = append(out, r.N(n, "nocheck"))
	}
	if r.PausedServices > 0 {
		out = append(out, r.N(r.PausedServices, "paused"))
	}
	return append(out, r.T("about.incidents"), r.T("about.hidden"))
}

// Paragraphs keeps the line breaks of the provider's message.
func (r *Report) Paragraphs() []string {
	return strings.FieldsFunc(r.Remarks, func(c rune) bool { return c == '\n' })
}

// ---- charts ----

// A chart uses one dark colour with the value beside every mark, so it reads
// the same on a black and white printer.
type Chart struct {
	Title, Note, Summary string
	Width, Height        int
	Columns              bool
	Marks                []Mark
}

type Mark struct {
	Label, Sub            string
	Value                 int
	X, Y, W, H            float64
	TextX, LabelY, ValueY float64
}

func bars(title string, labels []string, values []int) Chart {
	const width, row, label = 340, 20, 158
	c := Chart{Title: title, Width: width, Height: len(labels) * row}
	most := slices.Max(append([]int{1}, values...))
	for i, v := range values {
		m := Mark{Label: labels[i], Value: v, X: label, Y: float64(i*row + 3), H: 12, W: float64(v) * 150 / float64(most)}
		if v > 0 {
			m.W = max(m.W, 2)
		}
		m.ValueY, m.TextX = m.Y+10, label+m.W+6
		c.Marks = append(c.Marks, m)
	}
	c.summarize()
	return c
}

func columns(title string, marks []Mark) Chart {
	const width, top, height = 340, 14, 66
	c := Chart{Title: title, Width: width, Height: top + height + 28, Columns: true, Marks: marks}
	most := 1
	for _, m := range marks {
		most = max(most, m.Value)
	}
	step := float64(width) / float64(len(marks))
	for i := range c.Marks {
		m := &c.Marks[i]
		m.W = min(step-4, 28)
		m.H = float64(m.Value) * height / float64(most)
		m.X, m.Y = float64(i)*step+(step-m.W)/2, top+height-m.H
		m.TextX, m.ValueY, m.LabelY = float64(i)*step+step/2, m.Y-3, top+height+12
	}
	c.summarize()
	return c
}

func (c *Chart) summarize() {
	var parts []string
	for _, m := range c.Marks {
		parts = append(parts, strings.TrimSpace(m.Label+" "+m.Sub)+": "+strconv.Itoa(m.Value))
	}
	c.Summary = c.Title + ". " + strings.Join(parts, ", ")
}

func (r *Report) Charts() []Chart {
	count := map[string]int{}
	for _, c := range r.Certificates {
		count["cert."+r.Status(c)]++
		count["place.live"] += c.Live
		count["place.nocheck"] += c.NoCheck
		count["place.failed"] += c.Failed
		count["place.unconfirmed"] += c.Unconfirmed
		count["place.pending"] += c.Pending
	}
	grouped := func(title string, keys ...string) Chart {
		var labels []string
		var values []int
		for _, k := range keys {
			labels, values = append(labels, r.T(k)), append(values, count[k])
		}
		return bars(r.T(title), labels, values)
	}
	out := []Chart{grouped("chart.status", "cert.valid", "cert.attention", "cert.expired", "cert.missing")}
	if r.Tally().Places > 0 {
		out = append(out, grouped("chart.places", "place.live", "place.nocheck", "place.failed", "place.unconfirmed", "place.pending"))
	}
	now := r.At.In(r.loc)
	start := time.Date(now.Year(), now.Month(), 1, 0, 0, 0, 0, r.loc)
	var months []Mark
	for i := range 12 {
		from, to := start.AddDate(0, i, 0), start.AddDate(0, i+1, 0)
		m := r.monthMark(from, i == 0)
		for _, c := range r.Certificates {
			if c.NotAfter != nil && c.NotAfter.After(r.At) && !c.NotAfter.Before(from) && c.NotAfter.Before(to) {
				m.Value++
			}
		}
		months = append(months, m)
	}
	expiry := columns(r.T("chart.expiry"), months)
	expiry.Note = r.T("chart.expiry.note")
	return append(out, expiry, r.issuedChart())
}

func (r *Report) monthMark(t time.Time, first bool) Mark {
	m := Mark{Label: string([]rune(r.month(t))[:3])}
	if first || t.Month() == time.January {
		m.Sub = t.Format("2006")
	}
	return m
}

func (r *Report) issuedChart() Chart {
	title, note := "chart.issued.month", ""
	at := time.Date(r.Period.From.Year(), r.Period.From.Month(), 1, 0, 0, 0, 0, r.loc)
	next := func(t time.Time) time.Time { return t.AddDate(0, 1, 0) }
	weekly := !r.Period.From.AddDate(0, 0, 63).Before(r.Period.To)
	if weekly {
		title, note = "chart.issued.week", r.T("chart.week.note")
		at = r.Period.From.AddDate(0, 0, -(int(r.Period.From.Weekday())+6)%7)
		next = func(t time.Time) time.Time { return t.AddDate(0, 0, 7) }
	}
	var marks []Mark
	for ; at.Before(r.Period.To); at = next(at) {
		m := r.monthMark(at, len(marks) == 0)
		if weekly {
			m = Mark{Label: at.Format(map[string]string{"en": "2 Jan", "de": "02.01."}[r.Language])}
		}
		for _, i := range r.Issues {
			if i.Kind != "added" && !i.At.Before(at) && i.At.Before(next(at)) {
				m.Value++
			}
		}
		marks = append(marks, m)
	}
	c := columns(r.T(title), marks)
	c.Note = note
	return c
}

// ---- CSV ----

// WriteCSV writes the facts of all tables as one flat list. Excel opens it
// correctly in both languages: German lists are separated by semicolons.
func (r *Report) WriteCSV(w io.Writer) error {
	if _, err := io.WriteString(w, "\ufeff"); err != nil {
		return err
	}
	out := csv.NewWriter(w)
	out.UseCRLF = true
	if r.Language == "de" {
		out.Comma = ';'
	}
	stamp := func(t any) string {
		if at, ok := when(t); ok {
			return at.In(r.loc).Format("2006-01-02 15:04:05")
		}
		return ""
	}
	columns := []string{"csv.record", "col.certificate", "col.names", "col.event", "col.result", "col.date", "col.end", "col.resolution", "col.place", "col.checked",
		"col.previous", "col.expiry", "col.next", "col.live", "col.issuer", "col.serial", "csv.fingerprint", "csv.customer", "csv.from", "csv.to", "csv.asof", "csv.zone"}
	head := make([]string, len(columns))
	for i, key := range columns {
		head[i] = r.T(key)
	}
	if err := out.Write(head); err != nil {
		return err
	}
	write := func(kind string, values map[string]string) error {
		values["csv.record"], values["csv.customer"], values["csv.asof"], values["csv.zone"] = r.T("csv.kind."+kind), r.Customer, stamp(r.At), r.TimeZone
		values["csv.from"], values["csv.to"] = r.Period.From.Format(time.DateOnly), r.Period.To.AddDate(0, 0, -1).Format(time.DateOnly)
		row := make([]string, len(columns))
		for i, key := range columns {
			row[i] = reports.SafeCell(values[key])
		}
		return out.Write(row)
	}
	names := func(c *Certificate) string { return strings.Join(c.names, " ") }
	for _, c := range r.Certificates {
		if err := write("certificate", map[string]string{"col.certificate": r.Title(c), "col.names": names(c), "col.result": r.T("cert." + r.Status(c)),
			"col.expiry": stamp(c.NotAfter), "col.next": r.NextStep(c), "col.live": r.Use(c), "col.checked": stamp(c.LastLive), "col.issuer": strings.TrimSuffix(c.Issuer+", "+c.Authority, ", "), "col.serial": c.Serial}); err != nil {
			return err
		}
	}
	for _, i := range r.Issues {
		if err := write("issue", map[string]string{"col.certificate": r.Title(i.Certificate), "col.names": names(i.Certificate), "col.event": r.T("issue." + i.Kind), "col.date": stamp(i.At),
			"col.previous": stamp(i.Previous), "col.expiry": stamp(i.NotAfter), "col.serial": i.Serial, "csv.fingerprint": i.Fingerprint}); err != nil {
			return err
		}
	}
	for _, d := range r.Deliveries {
		place := r.Where(d)
		if d.Target != "" {
			place += " · " + d.Target
		}
		if err := write("delivery", map[string]string{"col.certificate": r.Title(d.Certificate), "col.names": names(d.Certificate), "col.result": r.T("delivery." + d.Result), "col.date": stamp(d.At),
			"col.place": place, "col.checked": stamp(d.Checked), "col.serial": d.Serial}); err != nil {
			return err
		}
	}
	for _, s := range r.Services {
		values := map[string]string{"col.result": r.T("service." + s.Result), "col.place": r.ServiceName(s) + ":" + strconv.Itoa(s.Port), "col.checked": stamp(s.Checked), "col.expiry": stamp(s.NotAfter)}
		if s.cert != nil {
			values["col.certificate"], values["col.names"] = r.Title(s.cert), names(s.cert)
		}
		if err := write("service", values); err != nil {
			return err
		}
	}
	for _, i := range r.Incidents {
		start := stamp(i.Opened)
		if i.Before {
			start = r.Start(i)
		}
		if err := write("incident", map[string]string{"col.certificate": r.Subject(i), "col.event": r.T("incident." + i.Kind), "col.date": start, "col.end": stamp(i.Closed), "col.resolution": r.Resolution(i)}); err != nil {
			return err
		}
	}
	out.Flush()
	return out.Error()
}
