package customer

import (
	"cmp"
	"slices"
	"strconv"
	"strings"
	"time"
)

// speaker holds the sentences of page 1. Fixed rules choose them from the
// facts. The compiler keeps both languages complete.
type speaker interface {
	document() string
	date(time.Time) string  // 3 Dec 2026
	brief(time.Time) string // 3 Dec
	in(Period) string       // in December
	label(Period) string    // December 2026
	axis(time.Time) string  // December, above the graphic

	headline(headline) []string
	asked(n int) string
	care(n int, customer string, own, servers bool) string
	happened(d *Interruption, i, n int) string // The one at i of n.
	many(services int) string
	warning() string
	waiting() string
	lapse(l Lapse) string
	lapses(list []Lapse) string // More than fit, after an interruption.
	unknown(list []Lapse, p Period) string
	unseen(n int) string
	mark(m Mark) string
	checked(seen, of int) string
	gone() string
	early(p Period) string
	replaced(n int, p Period, others bool, spare int, same bool) string
	retried(n int) string
	issued(n int, p Period, others bool, spare int, same bool) string
	seen(n int, except []string, some bool) string
	partly(name string) string // Seen there once, but not each time or everywhere.
	none(p Period) string
	rest(n int, all bool, p Period, from time.Time) string
	fresh(n int) string
	soFar(due int) string

	asksTitle() string
	by(*time.Time) string
	renew(name string) string
	yours(expires, now time.Time) string
	revokedYours() string
	approve(name string) string
	reply(expires, now time.Time) string
	openTitle(own bool) string
	more(n int) string

	graphTitle() string
	columns() [3]string
	replacedBy(time.Time) string // by 3 Dec, as a check saw it.
	key(partly bool) [5]string
	days(n int) string
	atLeast(days int) string
	noTime() string
	notYet() string
	notKnown() string
	flag(d *Interruption) string
	grouped(n int, from, to time.Time) string

	nextTitle(p Period) string
	due(ours, theirs int, asks []Ask) string
	stillOpen(n int) string
	cutoff(time.Time) string
	pages() (page, of string)
	annexTitle(n int, servers bool) string
	annexColumns() [4]string
	notSeen() string
	places(seen, of int) string
	empty(own bool) string

	number(n int) string
	devicesTitle() string
	devices(n int) string
	devicesOf(n, services int) string // How many, and with the others in total.
	deviceState(state string) (words, meaning string)
	devicesIssued(n, renewed int, p Period) string
	devicesReported(sent, pending, failed int) string
	devicesUnseen() string
	devicesListed() string
	onlyDevices() string
	devicesWait() string
	devicesLeaked() string
	checkDevices(ended, ending int) (what, why string)
}

// headline is what the first sentence depends on.
type headline struct {
	period          Period
	own, partial    bool
	down            []*Interruption
	lapsed          []Lapse
	unknown         int
	from            time.Time // Records begin here, within the period.
	gaps            bool      // Other records of this time are missing.
	servers         bool      // Clients and devices have a section of their own.
	others          bool      // Speaks of the others: some certificates show only current details.
	seen, checkable int
	open            int
	marks           int
	due             int
}

func (r *Report) say() speaker {
	if r.Language == "de" {
		return german{r.loc}
	}
	return english{r.loc}
}

func count(words, n, thousands string, i int) string {
	list := strings.Fields(words)
	if i > 0 && i <= len(list) {
		return list[i-1]
	}
	if i == 0 {
		return n
	}
	return grouping(i, thousands)
}

func grouping(i int, separator string) string {
	s := strconv.Itoa(i)
	for at := len(s) - 3; at > 0; at -= 3 {
		s = s[:at] + separator + s[at:]
	}
	return s
}

func up(s string) string {
	r := []rune(s)
	if len(r) == 0 {
		return s
	}
	return strings.ToUpper(string(r[:1])) + string(r[1:])
}

func pick[T any](yes bool, a, b T) T {
	if yes {
		return a
	}
	return b
}

func sameDay(a, b time.Time) bool {
	return a.Year() == b.Year() && a.YearDay() == b.YearDay()
}

func (d *Interruption) who() string {
	return cmp.Or(d.Label, d.unnamed, d.Name)
}

// first writes the name at the start of a sentence. An address keeps its case.
func (d *Interruption) first() string {
	if d.Label != "" || d.unnamed != "" {
		return up(d.who())
	}
	return d.Name
}

// outage is one service with all its interruptions in the period.
type outage []*Interruption

// services groups interruptions by the name the reader knows.
func services(list []*Interruption) (out []outage) {
	for _, d := range list {
		n := slices.IndexFunc(out, func(o outage) bool {
			return o[0].Name == d.Name && (d.unnamed == "" || d.Certificate == o[0].Certificate)
		})
		if n < 0 {
			out, n = append(out, nil), len(out)
		}
		out[n] = append(out[n], d)
	}
	return out
}

func (o outage) minutes() (n int) {
	for _, d := range o {
		n += d.Minutes
	}
	return n
}

// exact says that both ends of every interruption are known.
func (o outage) exact() bool {
	return !slices.ContainsFunc(o, func(d *Interruption) bool { return d.Found || d.Until != nil })
}

// open returns the interruption that is not repaired, lost the one whose end
// nobody knows.
func (o outage) open() *Interruption {
	return o.first(func(d *Interruption) bool { return d.open() })
}

func (o outage) lost() *Interruption {
	return o.first(func(d *Interruption) bool { return d.Until != nil })
}

func (o outage) first(is func(*Interruption) bool) *Interruption {
	if n := slices.IndexFunc(o, is); n >= 0 {
		return o[n]
	}
	return nil
}

func longest(list []outage) outage {
	return slices.MaxFunc(list, func(x, y outage) int { return x.minutes() - y.minutes() })
}

// settled says of all of them that nothing replaced them in time.
func settled(list []Lapse) bool {
	return !slices.ContainsFunc(list, func(l Lapse) bool { return l.End == nil })
}

// unclear says that the clock went back between a and b, so that the hours
// alone would mislead.
func unclear(a, b time.Time) bool {
	_, x := a.Zone()
	_, y := b.Zone()
	return sameDay(a, b) && x != y
}

// some joins names. more says how many are left out.
func some(list []string, and string, more func(int) string) string {
	const shown = 3
	if len(list) > shown {
		return strings.Join(list[:shown], ", ") + " " + more(len(list)-shown)
	}
	if len(list) > 1 {
		return strings.Join(list[:len(list)-1], ", ") + " " + and + " " + list[len(list)-1]
	}
	return strings.Join(list, "")
}

// duration splits minutes into the whole hours somebody would say and how far
// off that is.
func hours(m int) (h, off int) {
	h = (m + 30) / 60
	return h, m - h*60
}

// deadlines names what the reader has to do until when, or nothing if that is
// too long for a sentence.
func deadlines(list []Ask, by func(*time.Time) string, and string) string {
	if len(list) > 3 {
		return ""
	}
	out := ""
	for i, a := range list {
		if i > 0 {
			out += pick(i == len(list)-1, " "+and+" ", ", ")
		}
		out += a.Name + " " + by(a.By)
	}
	return ": " + out
}

// sides separates what the reader renews from what waits for an approval.
func sides(asks []Ask) (renew, approve []Ask) {
	for _, a := range asks {
		if a.Approve {
			approve = append(approve, a)
		} else {
			renew = append(renew, a)
		}
	}
	return renew, approve
}
