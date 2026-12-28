package customer

import (
	"bytes"
	"cmp"
	"context"
	_ "embed"
	"encoding/base64"
	"fmt"
	"html/template"
	"image"
	"io"
	"io/fs"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/reports"
	"github.com/Rismondo-NET/VERNIMP/internal/reports/document"
)

//go:embed report.html
var source string

var page = template.Must(template.New("report").Parse(source))

// Layout is what the paper decides. The browser ignores it.
type Layout struct {
	Style string // The stylesheet, which the console also serves.
	// Tight sets a full month closer, in three steps, so that it stays on one
	// page. The last step also groups the lines of the graphic by week.
	Tight int
	// WithoutAnnex leaves out the list of all certificates.
	WithoutAnnex bool
}

// WriteHTML writes the document. The browser preview and the PDF come from
// the same page.
func (r *Report) WriteHTML(w io.Writer, l Layout) error {
	v, err := r.view(l)
	if err != nil {
		return err
	}
	return page.Execute(w, v)
}

// WritePDF returns the document as a file. fonts holds what the stylesheet
// names. A month that does not fit is set closer before it takes a second page.
func (r *Report) WritePDF(ctx context.Context, style string, fonts fs.FS) ([]byte, error) {
	ctx, cancel := clock.WithTimeout(ctx, document.Timeout)
	defer cancel()
	style += document.Style(r.Paper)
	sheet := document.Page{Paper: r.Paper, Title: r.DocumentTitle(), Created: r.At}
	sheet.Left, sheet.Page, sheet.Of = r.Foot()
	write := func(l Layout) ([]byte, int, error) {
		var b strings.Builder
		if err := r.WriteHTML(&b, l); err != nil {
			return nil, 0, err
		}
		return document.Write(ctx, b.String(), fonts, sheet)
	}
	var file []byte
	tight := 0
	for ; ; tight++ {
		var pages int
		var err error
		if file, pages, err = write(Layout{Style: style, Tight: tight, WithoutAnnex: true}); err != nil {
			return nil, err
		}
		if pages == 1 || tight == tightest {
			break
		}
	}
	if r.Annex {
		var err error
		file, _, err = write(Layout{Style: style, Tight: tight})
		return file, err
	}
	return file, nil
}

const tightest = 3

type view struct {
	Language, Title, Heading, Customer, Sender, Class string
	Style                                             template.CSS
	Logo                                              template.HTML
	Image                                             template.URL
	LogoWidth, LogoHeight                             int
	LogoShare, SenderShare                            string
	Head                                              []string
	Lead                                              [][]words
	Message                                           []string
	Asks                                              []askView
	AsksTitle, OpenTitle, OpenMore                    string
	Open                                              []Point
	Graph                                             *graph
	Devices                                           *devicesView
	NextTitle, Next                                   string
	Annex                                             *annex
	Cutoff, Contact                                   string
}

type words struct {
	Text   string
	Strong bool
}

type askView struct{ By, What, Why string }

type graph struct {
	Class   string
	Title   string
	Columns [3]string
	Axis    []axisMark
	Rows    []graphRow
	Keys    []keyMark
}

type axisMark struct{ Label, Width string }

type graphRow struct {
	Name        []string // In lines that fit the column.
	Date, Spare string
	Drawing     template.HTML
	// Flag is set beside or before the mark, whichever side has the room.
	Flag, Before, After string
	Left                bool
}

type keyMark struct {
	Drawing template.HTML
	Text    string
}

type annex struct {
	Title   string
	Columns [4]string
	Rows    []annexRow
}

type annexRow struct {
	Name                    []string
	Issuer, Expires, Living string
}

// nameShown is how many characters of a name fit in the first column.
const nameShown = 31

// lines breaks a long DNS name after a dot, where a reader expects it.
func lines(name string, most int) []string {
	out := []string{""}
	if len(name) <= most || strings.Contains(name, " ") {
		return []string{name}
	}
	for _, label := range strings.SplitAfter(name, ".") {
		if last := len(out) - 1; out[last] == "" || len(out[last])+len(label) <= most {
			out[last] += label
		} else {
			out = append(out, label)
		}
	}
	// A last line such as "test" alone gets company from the line before.
	if last := len(out) - 1; last > 0 && len(out[last]) < 12 {
		before := strings.TrimSuffix(out[last-1], ".")
		if at := strings.LastIndex(before, ".") + 1; at > 0 && len(before)-at+1+len(out[last]) <= most {
			out[last-1], out[last] = before[:at], before[at:]+"."+out[last]
		}
	}
	return out
}

// recordsStart is set if the records begin within the period.
func (r *Report) recordsStart() time.Time {
	if r.RecordsFrom.After(r.Period.From) && r.RecordsFrom.Before(r.Period.To) && !sameDay(r.RecordsFrom.In(r.loc), r.Period.From.In(r.loc)) {
		return r.RecordsFrom
	}
	return time.Time{}
}

// Partial says that the period has not ended.
func (r *Report) Partial() bool { return r.At.Before(r.Period.To) }

// Headline is the first sentence and what the reader has to do.
func (r *Report) Headline() (state, asked string) {
	list, asked := r.head()
	return strings.Join(list, " "), asked
}

// nothing says that there is no certificate of this period to report on.
func (r *Report) nothing() bool {
	return r.Total == 0 && r.Checkable == 0 && len(r.Rows)+len(r.Lapsed)+len(r.Unknown)+len(r.Marks)+len(r.Open) == 0
}

// noOthers says that the headline has no certificate to speak of besides those
// with current details only.
func (r *Report) noOthers() bool {
	return r.Total == 0 && r.Checkable == 0 && len(r.Down)+len(r.Rows)+len(r.Lapsed)+len(r.Unknown)+len(r.Marks) == 0
}

func (r *Report) head() (state []string, asked string) {
	say := r.say()
	// Without its history nobody can say that such a certificate asks nothing of the reader.
	if !r.limited || len(r.Asks) > 0 {
		asked = say.asked(len(r.Asks))
	}
	switch {
	case r.onlyDevices():
		state = []string{say.onlyDevices()}
		if n := len(r.Open); n > 0 {
			state = append(state, say.stillOpen(n))
		}
		return state, asked
	case r.limited && r.noOthers():
		if n := len(r.Open); n > 0 {
			state = append(state, say.stillOpen(n))
		}
		return append(state, r.T("domains.history")), asked
	case r.limited || !r.nothing():
		state = say.headline(headline{period: r.Period, own: r.Own, partial: r.Partial(), down: r.Down, lapsed: r.Lapsed, unknown: len(r.Unknown), from: r.recordsStart(),
			gaps: r.Incomplete || r.Unproven > 0, marks: len(r.Marks), others: r.limited, servers: r.Devices.Total > 0,
			seen: r.Seen, checkable: r.Checkable, open: len(r.Open), due: r.due()})
		if r.limited {
			state = append(state, r.T("domains.history"))
		}
		return state, asked
	case r.Later > 0:
		return []string{say.early(r.Period)}, asked
	case r.Former > 0:
		return []string{say.gone()}, ""
	}
	return []string{say.empty(r.Own)}, ""
}

// due counts what was due: replaced, issued again, or expired.
func (r *Report) due() int {
	n := len(r.Rows) + len(r.Lapsed) + len(r.Unknown)
	for _, c := range r.Certificates {
		if c.NotAfter != nil && c.NotAfter.Before(r.Period.To) {
			n++
		}
	}
	for _, i := range r.Issues {
		if i.Kind == "renewed" && !i.Certificate.device {
			n++
		}
	}
	return n
}

// lead are the paragraphs under the headline.
func (r *Report) lead() [][]words {
	say := r.say()
	if r.nothing() || r.onlyDevices() && len(r.Marks) == 0 {
		return nil
	}
	var first, second []string
	var names []string
	if n := len(r.Down); n > 0 {
		if n > 3 {
			first = append(first, say.many(len(services(r.Down))))
		} else {
			for i, d := range r.Down {
				names = append(names, d.Name)
				first = append(first, say.happened(d, i, n))
			}
		}
		first = append(first, say.warning())
		if len(r.Unexplained()) > 0 {
			first = append(first, say.waiting())
		} else {
			first = append(first, strings.Join(strings.Fields(r.Note.Cause), " "))
		}
	} else if r.Total > 0 {
		second = append(second, say.care(r.services(), r.Customer, r.Own, r.Devices.Total > 0))
	}
	if r.Seen < r.Checkable && len(r.Down) == 0 && (len(r.Lapsed) > 0 || len(r.Open) > 0 || r.Incomplete || r.Unproven > 0 || !r.recordsStart().IsZero()) {
		second = append(second, say.checked(r.Seen, r.Checkable)) // Otherwise the headline says it.
	}
	// The headline names a single one, and says of several that we cannot see
	// whether they were in use.
	if n := len(r.Lapsed); len(r.Down) > 0 || n > 1 {
		if n > 3 && len(r.Down) > 0 {
			second = append(second, say.lapses(r.Lapsed))
		} else if n <= 3 {
			for _, l := range r.Lapsed {
				second = append(second, say.lapse(l))
			}
		}
		if n > 0 && len(r.Down) > 0 {
			second = append(second, say.unseen(certificates(r.Lapsed)))
		}
	}
	for _, m := range r.Marks[:min(3, len(r.Marks))] {
		second = append(second, say.mark(m))
	}
	// A certificate counts once. It was replaced in time if each of its
	// replacements was, and seen live if each was. Without a delivery there is
	// only the day of issue.
	bad, busy := map[*Certificate]bool{}, map[*Certificate]bool{}
	for _, x := range r.Rows {
		busy[x.Certificate] = true
		bad[x.Certificate] = bad[x.Certificate] || x.Late || x.Down != nil
	}
	for _, l := range r.Lapsed {
		bad[l.cert] = true
	}
	unknown := map[*Certificate]bool{}
	for _, l := range r.Unknown {
		busy[l.cert], unknown[l.cert] = true, true
	}
	for _, i := range r.Issues {
		busy[i.Certificate] = true
	}
	replaced, issued := map[*Certificate]int{}, map[*Certificate]int{} // The fewest days left.
	for _, x := range r.Rows {
		if x.Certificate != nil && !bad[x.Certificate] && x.At == nil {
			issued[x.Certificate] = -1
		}
	}
	retried := map[*Certificate]bool{}
	var missing []string
	confirmed := map[string]bool{}
	for _, x := range r.Rows {
		c := x.Certificate
		if c == nil || bad[c] || unknown[c] && x.At != nil {
			continue // Of an unknown one, at least one place was not replaced in time as far as we know.
		}
		least := replaced
		if _, ok := issued[c]; ok {
			least = issued
		}
		days := -1
		if at := cmp.Or(x.At, x.Issued); x.Old != nil && !x.Old.Before(*at) {
			days = int(x.Old.Sub(*at).Hours() / 24)
		}
		if old, known := least[c]; !known || days >= 0 && (old < 0 || days < old) {
			least[c] = days
		}
		if x.Tried != nil {
			retried[c] = true
		}
		place := func(name string) string {
			if c.unnamedFormer() {
				return r.T("former.at")
			}
			return name
		}
		for _, name := range x.SeenAt {
			confirmed[place(name)] = true
		}
		names := x.Missing
		if !x.Seen && len(names) == 0 {
			names = []string{x.Name}
		} else if x.Seen {
			confirmed[place(x.Name)] = true
		}
		for _, name := range names {
			name = place(name)
			if !slices.Contains(missing, name) {
				missing = append(missing, name)
			}
		}
	}
	fewest := func(least map[*Certificate]int) (fewest int, same bool) {
		fewest, same = -1, true
		for _, days := range least {
			if days >= 0 {
				same = same && (fewest < 0 || days == fewest)
				if fewest < 0 || days < fewest {
					fewest = days
				}
			}
		}
		return fewest, same
	}
	// The same name can stand for two places or two replacements.
	for i, name := range missing {
		if confirmed[name] {
			missing[i] = say.partly(name)
		}
	}
	if n := len(replaced); n > 0 {
		spare, same := fewest(replaced)
		second = append(second, say.replaced(n, r.Period, len(r.Down)+len(r.Lapsed) > 0, spare, same))
	}
	if n := len(issued); n > 0 {
		spare, same := fewest(issued)
		second = append(second, say.issued(n, r.Period, len(replaced)+len(r.Down)+len(r.Lapsed) > 0, spare, same))
	}
	if len(retried) > 0 {
		second = append(second, say.retried(len(retried)))
	}
	if n := len(replaced) + len(issued); n > 0 {
		second = append(second, say.seen(n, missing, len(confirmed) > 0))
	} else if r.due() == 0 && r.Total > 0 && !r.limited {
		second = append(second, say.none(r.Period))
	}
	if len(r.Unknown) > 0 {
		second = append(second, say.unknown(r.Unknown, r.Period))
	}
	if r.New > 0 {
		second = append(second, say.fresh(r.New))
	}
	// Only certificates that were valid all the time.
	from := r.Period.From
	rest := 0
	for _, c := range r.Certificates {
		end := r.Period.To
		if r.At.Before(end) {
			end = r.At
		}
		if c.NotAfter != nil && !busy[c] && !bad[c] && c.State != reports.StateRevoked && !c.NotAfter.Before(end) && c.since.Before(from) {
			rest++
		}
	}
	if rest > 0 && !r.Partial() && !r.limited {
		second = append(second, say.rest(rest, rest == r.Total, r.Period, r.recordsStart()))
	}
	if r.Partial() {
		second = append(second, say.soFar(r.StillDue))
		if len(r.current) > 0 {
			second = append(second, r.T("domains.due"))
		}
	}
	out := [][]words{}
	if len(first) > 0 {
		out = append(out, strong(strings.Join(first, " "), names...))
	}
	if len(second) > 0 {
		out = append(out, strong(strings.Join(second, " ")))
	}
	return out
}

// strong marks each name where it first appears, in this order.
func strong(text string, names ...string) (out []words) {
	for _, name := range names {
		if before, after, ok := strings.Cut(text, name); ok && name != "" {
			out = append(out, words{Text: before}, words{Text: name, Strong: true})
			text = after
		}
	}
	return append(out, words{Text: text})
}

const openShown = 4

func (r *Report) view(l Layout) (*view, error) {
	say := r.say()
	v := &view{Language: r.Language, Heading: say.document() + ", " + say.label(r.Period), Customer: r.Customer, Sender: r.sender(), Style: template.CSS(l.Style),
		Class: r.Paper, Cutoff: say.cutoff(r.At), Contact: r.contact(), AsksTitle: say.asksTitle(), OpenTitle: say.openTitle(r.Own)}
	v.Title = r.DocumentTitle()
	if r.Own {
		// The sender is the organisation itself.
		v.Customer = ""
	}
	for i := range l.Tight {
		v.Class += " tight-" + strconv.Itoa(i+1)
	}
	if err := v.logo(r.Provider); err != nil {
		return nil, err
	}
	state, asked := r.Headline()
	if v.Head = []string{state}; asked != "" {
		v.Head = append(v.Head, asked)
	}
	v.Lead = r.lead()
	v.Message = strings.FieldsFunc(r.Note.Message, func(c rune) bool { return c == '\n' })
	for _, a := range r.Asks {
		v.Asks = append(v.Asks, askView{say.by(a.By), a.What, a.Why})
	}
	v.Open = r.Open
	if n := len(r.Open); n > openShown {
		v.Open, v.OpenMore = r.Open[:openShown], say.more(n-openShown)
	}
	if len(r.Rows) > 0 {
		v.Graph = r.graph(l.Tight)
	}
	v.Devices = r.deviceView()
	// The request about the devices names none and has said it.
	asks := slices.DeleteFunc(slices.Clone(r.Asks), func(a Ask) bool { return a.Name == "" })
	said := len(asks) < len(r.Asks) && r.Due+r.Theirs+len(asks) == 0
	// Written after the next period, there is nothing to announce.
	if next := r.Period.next(); !said && r.Total+r.Devices.Total+r.Later > 0 && next.To.After(r.At) && (!r.limited || r.Due+r.Theirs+len(r.Asks) > 0) {
		v.NextTitle, v.Next = say.nextTitle(next), say.due(r.Due, r.Theirs, asks)
		if len(r.current) > 0 {
			v.Next += " " + r.T("domains.due")
		}
	}
	if r.Annex && !l.WithoutAnnex && len(r.Certificates)+len(r.current) > 0 {
		all := r.inventory()
		v.Annex = &annex{Title: say.annexTitle(len(all), r.Devices.Total > 0), Columns: say.annexColumns()}
		for _, c := range all {
			row := annexRow{lines(r.Title(c), nameShown+6), c.Issuer, r.T("unknown"), say.notSeen()}
			if at := cmp.Or(c.Served, c.NotAfter); at != nil {
				row.Expires = say.date(*at)
			}
			if r.currentOnly[c.id] {
				row.Living = r.currentState(c)
			} else if c.LastLive != nil {
				row.Living = say.date(*c.LastLive)
			} else if c.seenAt > 0 {
				row.Living = say.places(c.seenAt, c.seenOf)
			}
			v.Annex.Rows = append(v.Annex.Rows, row)
		}
	}
	return v, nil
}

func (r *Report) contact() string {
	return strings.Join(slices.DeleteFunc([]string{r.Provider.Email, r.Provider.Phone}, func(s string) bool { return s == "" }), ", ")
}

// Foot is the line at the bottom of every sheet. A contact that has no room
// there is still in the email.
func (r *Report) Foot() (left, page, of string) {
	page, of = r.say().pages()
	left = r.say().cutoff(r.At)
	for _, contact := range []string{r.contact(), r.Provider.Email} {
		if contact != "" && len(contact) <= 60 {
			return left + "\u2003\u2003" + contact, page, of
		}
	}
	return left, page, of
}

func (r *Report) DocumentTitle() string {
	return r.say().document() + ", " + r.say().label(r.Period) + ", " + pick(r.Own, r.sender(), r.Customer)
}

var viewBox = regexp.MustCompile(`viewBox="([^"]*)"`)

// logo gives the picture a size that fits its corner.
func (v *view) logo(p Provider) error {
	// The PDF writer needs a width for every column.
	v.SenderShare = "54%"
	if p.LogoType == "" {
		return nil
	}
	raw, err := base64.StdEncoding.DecodeString(p.Logo)
	if err != nil {
		return err
	}
	w, h := 0.0, 0.0
	switch p.LogoType {
	case "image/svg+xml":
		if m := viewBox.FindSubmatch(raw); m != nil {
			if box := strings.FieldsFunc(string(m[1]), func(c rune) bool { return c == ' ' || c == ',' }); len(box) == 4 {
				w, _ = strconv.ParseFloat(box[2], 64)
				h, _ = strconv.ParseFloat(box[3], 64)
			}
		}
	case "image/png":
		c, _, err := image.DecodeConfig(bytes.NewReader(raw))
		if err != nil {
			return err
		}
		w, h = float64(c.Width), float64(c.Height)
	}
	v.LogoWidth, v.LogoHeight = logoSize(w, h)
	share := float64(v.LogoWidth+12) / 666 * 100
	v.LogoShare, v.SenderShare = percent(share), percent(54-share)
	if p.LogoType == "image/png" {
		v.Image = template.URL("data:image/png;base64," + p.Logo)
		return nil
	}
	// Rebuilt by cleanSVG from known elements.
	v.Logo = template.HTML(strings.Replace(string(raw), "<svg ", fmt.Sprintf(`<svg width="%d" height="%d" `, v.LogoWidth, v.LogoHeight), 1))
	return nil
}

// logoSize fits a logo into its corner of the report and of the mail.
func logoSize(w, h float64) (int, int) {
	const width, height = 150, 34
	if w <= 0 || h <= 0 {
		w, h = height, height
	}
	scale := min(width/w, height/h)
	return max(1, int(w*scale)), max(1, int(h*scale))
}

// ---- the graphic ----

const (
	graphWidth = 292.0
	// From this many lines on, ordinary replacements are grouped by week.
	linesShown = 18
)

type axis struct {
	from, end, to time.Time
	mondays       []float64
}

func (a axis) x(t time.Time) float64 {
	return graphWidth * min(1, max(0, float64(t.Sub(a.from))/float64(a.to.Sub(a.from))))
}

type drawing struct {
	strings.Builder
	height, y float64
}

func (a axis) start(height, y float64) *drawing {
	d := &drawing{height: height, y: y}
	fmt.Fprintf(d, `<svg width="%g" height="%g" viewBox="0 0 %g %g">`, graphWidth, height, graphWidth, height)
	for _, x := range a.mondays {
		d.line("#e9edf1", 1, x, x, 0, height)
	}
	d.line("#9aa6b1", 1, a.x(a.end), a.x(a.end), 0, height)
	return d
}

func (d *drawing) line(colour string, width, x1, x2, y1, y2 float64) {
	fmt.Fprintf(d, `<line x1="%.1f" x2="%.1f" y1="%.1f" y2="%.1f" stroke="%s" stroke-width="%g"/>`, x1, x2, y1, y2, colour, width)
}

func (d *drawing) done() template.HTML { return template.HTML(d.String() + `</svg>`) }

func (d *drawing) old(to float64) { d.line("#8996a2", 1.5, 0, to, d.y, d.y) }

func (d *drawing) left(from, to float64) {
	d.line("#a8c6da", 6, from, to, d.y, d.y)
	if to < graphWidth {
		d.line("#1f5f8b", 2, to, to, d.y-5, d.y+5)
	}
}

func (d *drawing) dot(x float64, seen bool) {
	x = min(graphWidth-6, max(6, x))
	if seen {
		fmt.Fprintf(d, `<circle cx="%.1f" cy="%g" r="6.5" fill="#ffffff"/><circle cx="%.1f" cy="%g" r="5" fill="#1f5f8b"/>`, x, d.y, x, d.y)
		return
	}
	fmt.Fprintf(d, `<circle cx="%.1f" cy="%g" r="4.5" fill="#ffffff" stroke="#1f5f8b" stroke-width="2"/>`, x, d.y)
}

func (d *drawing) cross(x, y float64) {
	x = min(graphWidth-3, max(3, x))
	fmt.Fprintf(d, `<path d="M%.1f %.1f L%.1f %.1f M%.1f %.1f L%.1f %.1f" stroke="#17222c" stroke-width="1.6" fill="none"/>`, x-3, y-3, x+3, y+3, x+3, y-3, x-3, y+3)
}

func (d *drawing) flag(x, y float64) {
	fmt.Fprintf(d, `<path d="M%.1f %.1f L%.1f %.1f" stroke="#b42336" stroke-width="1.75" fill="none"/><path d="M%.1f %.1f L%.1f %.1f L%.1f %.1f Z" fill="#b42336"/>`,
		x, y, x, y-14, x, y-14.5, x+10, y-10.5, x, y-6.5)
}

func (r *Report) graph(tight int) *graph {
	say := r.say()
	g := &graph{Title: say.graphTitle(), Columns: say.columns()}
	// The axis runs a month further, because the old certificate usually
	// expires there.
	a := axis{from: r.Period.From, end: r.Period.To, to: r.Period.To.AddDate(0, 0, 31)}
	for at := a.from; at.Before(a.to); at = at.AddDate(0, 0, 1) {
		if at.Weekday() == time.Monday && at.After(a.from) {
			a.mondays = append(a.mondays, a.x(at))
		}
	}
	for at := a.from; at.Before(a.to); {
		next := time.Date(at.Year(), at.Month()+1, 1, 0, 0, 0, 0, r.loc)
		if width := (a.x(next) - a.x(at)) / graphWidth * 100; width > 12 {
			g.Axis = append(g.Axis, axisMark{say.axis(at), percent(width)})
		} else {
			g.Axis = append(g.Axis, axisMark{"", percent(width)})
		}
		at = next
	}
	height := 21.0
	switch {
	case len(r.Rows) <= 10 && tight == 0:
		height, g.Class = 27, "roomy"
	case tight >= 2:
		height, g.Class = 18, "close"
	}
	middle := height/2 + 0.5

	odd, weeks, order := r.Rows, map[string][]*Replacement{}, []string{}
	if len(r.Rows) > linesShown || tight >= 3 {
		odd = nil
		for _, x := range r.Rows {
			if _, known := x.Spare(); x.Late || x.Down != nil || x.Tried != nil || !x.Seen || !known {
				odd = append(odd, x)
				continue
			}
			year, week := x.day().In(r.loc).ISOWeek()
			key := fmt.Sprintf("%d-%d", year, week)
			if weeks[key] == nil {
				order = append(order, key)
			}
			weeks[key] = append(weeks[key], x)
		}
		// Many that no check can see would fill the page. Only those with
		// something to explain keep a line of their own.
		if len(odd) > linesShown {
			odd, weeks, order = nil, map[string][]*Replacement{}, nil
			for _, x := range r.Rows {
				if x.Late || x.Down != nil || x.Tried != nil || x.day() == nil {
					odd = append(odd, x)
					continue
				}
				year, week := x.day().In(r.loc).ISOWeek()
				key := fmt.Sprintf("%d-%d-%t", year, week, x.Seen)
				if weeks[key] == nil {
					order = append(order, key)
				}
				weeks[key] = append(weeks[key], x)
			}
		}
	}
	for _, x := range odd {
		g.Rows = append(g.Rows, r.row(a, x, height, middle))
	}
	for _, key := range order {
		list := weeks[key]
		first, last := *list[0].day(), *list[len(list)-1].day()
		least, end := 1<<30, time.Time{}
		for _, x := range list {
			if days, ok := x.Spare(); ok {
				least = min(least, days)
				if end.IsZero() || x.Old.Before(end) {
					end = *x.Old
				}
			}
		}
		d := a.start(height, middle)
		d.old(a.x(first))
		row := graphRow{Name: []string{say.grouped(len(list), first, last)}}
		if !end.IsZero() {
			d.left(a.x(last), max(a.x(end), a.x(last)))
			row.Spare = say.atLeast(least)
		}
		if a.x(last)-a.x(first) > 1 {
			d.line("#1f5f8b", 9, a.x(first), a.x(last), middle, middle)
		}
		d.dot(a.x(first), list[0].Seen)
		d.dot(a.x(last), list[0].Seen)
		row.Drawing = d.done()
		g.Rows = append(g.Rows, row)
	}

	has, partly := [5]bool{}, false
	for _, x := range r.Rows {
		_, spare := x.Spare()
		has[0] = has[0] || x.day() != nil && x.Seen
		has[1] = has[1] || x.day() != nil && !x.Seen
		partly = partly || x.day() != nil && !x.Seen && len(x.SeenAt) > 0
		has[2] = has[2] || spare && x.Down == nil
		has[3] = has[3] || x.Tried != nil
		has[4] = has[4] || x.Down != nil
	}
	for i, text := range say.key(partly) {
		if !has[i] {
			continue
		}
		d := &drawing{height: 14, y: 8}
		d.WriteString(`<svg width="18" height="14" viewBox="0 0 18 14">`)
		switch i {
		case 0, 1:
			d.dot(9, i == 0)
		case 2:
			d.line("#a8c6da", 6, 0, 16, 8, 8)
			d.line("#1f5f8b", 2, 16, 16, 3, 13)
		case 3:
			d.cross(9, 8)
		default:
			d.flag(5, 14)
		}
		g.Keys = append(g.Keys, keyMark{d.done(), text})
	}
	return g
}

func (r *Report) row(a axis, x *Replacement, height, middle float64) graphRow {
	say := r.say()
	out := graphRow{Name: lines(x.Name, nameShown), Date: say.notYet()}
	if x.At != nil {
		out.Date = say.brief(*x.At)
	} else if x.Since != nil {
		out.Date = say.replacedBy(*x.Since)
	} else if x.Issued != nil || x.Down != nil && x.Down.Until != nil {
		out.Date = say.notKnown()
	}
	if x.Down == nil {
		d := a.start(height, middle)
		at := a.x(*x.day())
		d.old(at)
		if days, ok := x.Spare(); ok {
			if out.Spare = say.days(days); x.At == nil {
				out.Spare = say.atLeast(days)
			}
			d.left(at, max(at, a.x(*x.Old)))
		} else if x.Late {
			out.Spare = say.noTime()
		}
		if x.Tried != nil {
			d.cross(a.x(*x.Tried), middle-8)
		}
		d.dot(at, x.Seen)
		out.Drawing = d.done()
		return out
	}
	out.Spare, out.Flag = say.noTime(), say.flag(x.Down)
	// The line lies as far above the next row as in the other rows.
	d := a.start(14+height-middle, 14)
	start, end := a.x(x.Down.Start), min(a.x(a.end), a.x(x.Down.over(r.At)))
	d.old(start)
	if end-start > 4 {
		for at := start; at < end; at += 5 {
			d.line("#b42336", 7, at, min(at+3, end), 14, 14)
		}
	}
	if x.Tried != nil {
		d.cross(a.x(*x.Tried), 5)
	}
	if at := x.day(); at != nil && at.Before(a.to) {
		d.dot(a.x(*at), x.Seen)
	}
	d.flag(start, 14)
	out.Drawing = d.done()
	share := start / graphWidth * 100
	out.Left = share > 60
	if out.Left {
		share -= 1
	} else {
		share += 4.2
	}
	out.Before, out.After = percent(share), percent(100-share)
	return out
}

func percent(v float64) string { return strconv.FormatFloat(v, 'f', 1, 64) + "%" }
