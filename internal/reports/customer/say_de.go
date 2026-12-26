package customer

import (
	"cmp"
	"fmt"
	"strings"
	"time"
)

type german struct{ loc *time.Location }

var germanMonths = strings.Fields("Januar Februar März April Mai Juni Juli August September Oktober November Dezember")
var germanDays = strings.Fields("Sonntag Montag Dienstag Mittwoch Donnerstag Freitag Samstag")

func (german) num(n int) string {
	return count("eins zwei drei vier fünf sechs sieben acht neun zehn elf zwölf", "kein", ".", n)
}
func (g german) f(t time.Time, layout string) string { return t.In(g.loc).Format(layout) }
func (g german) axis(t time.Time) string             { return germanMonths[t.In(g.loc).Month()-1] }
func (g german) day(t time.Time) string              { return g.f(t, "2. ") + g.axis(t) }
func (g german) year(t time.Time) string             { return g.day(t) + g.f(t, " 2006") }
func (g german) date(t time.Time) string             { return g.f(t, "2.1.2006") }
func (g german) brief(t time.Time) string            { return g.f(t, "2.1.") }
func (g german) long(t time.Time) string {
	return germanDays[t.In(g.loc).Weekday()] + ", " + g.day(t)
}
func (g german) clock(t time.Time) string { return g.f(t, "15:04") }
func (g german) moment(t time.Time) string {
	return g.long(t) + " um " + g.clock(t) + " Uhr"
}
func (german) document() string { return "Zertifikatsbericht" }

func (g german) in(p Period) string {
	switch p.kind {
	case "month":
		return "im " + g.axis(p.From)
	case "quarter":
		return "im " + []string{"ersten", "zweiten", "dritten", "vierten"}[(p.From.Month()-1)/3] + " Quartal"
	}
	return "vom " + g.day(p.From) + " bis " + g.day(p.To.Add(-time.Hour))
}

func (g german) label(p Period) string {
	switch p.kind {
	case "month":
		return g.axis(p.From) + g.f(p.From, " 2006")
	case "quarter":
		return fmt.Sprintf("%d. Quartal %d", (int(p.From.Month())+2)/3, p.From.Year())
	}
	return g.date(p.From) + " bis " + g.date(p.To.Add(-time.Hour))
}

func (g german) whole(p Period) string {
	switch p.kind {
	case "month":
		return "den ganzen Monat"
	case "quarter":
		return "das ganze Quartal"
	}
	return "die ganze Zeit"
}

func (g german) dur(m int) string {
	h, off := hours(m)
	say := pick(h == 1, "eine Stunde", g.num(h)+" Stunden")
	switch {
	case m == 1:
		return "eine Minute"
	case m < 55:
		return fmt.Sprintf("%d Minuten", m)
	case m >= 2880:
		return g.num((m+720)/1440) + " Tage"
	case off >= -5 && off <= 5:
		return say
	case off >= -15 && off <= 15:
		return pick(off < 0, "knapp ", "gut ") + say
	}
	return strings.TrimSuffix(fmt.Sprintf("%d Std. %d Min.", m/60, m%60), " 0 Min.")
}

func (g german) lasted(o outage) string {
	return pick(o.exact(), "", "mindestens ") + g.dur(o.minutes())
}

// clocks writes two times of one day.
func (g german) clocks(a, b time.Time) (string, string) {
	if a, b := a.In(g.loc), b.In(g.loc); unclear(a, b) {
		zone := strings.NewReplacer("CEST", "MESZ", "CET", "MEZ")
		return zone.Replace(a.Format("15:04 MST")), zone.Replace(b.Format("15:04 MST"))
	}
	return g.clock(a), g.clock(b) + " Uhr"
}

func (g german) flag(d *Interruption) string {
	m, about := d.Minutes, pick(d.Found, "mind. ", "")
	switch {
	case d.End == nil:
		return "abgelaufen"
	case m < 60:
		return fmt.Sprintf("%s%d Min. abgelaufen", about, m)
	case m >= 2880:
		return fmt.Sprintf("%s%d Tage abgelaufen", about, m/1440)
	}
	return strings.Replace(fmt.Sprintf("%s%d Std. %d Min. abgelaufen", about, m/60, m%60), " 0 Min.", "", 1)
}

func (g german) headline(x headline) []string {
	in := g.in(x.period)
	k := services(x.down)
	switch len(k) {
	case 0:
		return g.calm(x, in)
	case 1:
		o, d := k[0], k[0][0]
		times := pick(len(o) == 2, "zweimal", g.num(len(o))+"mal")
		if len(o) > 12 {
			times = fmt.Sprintf("%d-mal", len(o))
		}
		var state string
		switch open, lost := o.open(), o.lost(); {
		case open != nil && len(o) == 1:
			state = fmt.Sprintf("%s zeigt %s %s ein abgelaufenes Zertifikat.", d.first(), pick(d.Found, "mindestens seit", "seit"), g.day(d.Start))
		case open != nil:
			state = fmt.Sprintf("%s zeigte %s %s ein abgelaufenes Zertifikat.", d.first(), in, times)
		case len(o) > 1:
			state = fmt.Sprintf("%s zeigte %s %s ein abgelaufenes Zertifikat, zusammen %s lang.", d.first(), in, times, g.lasted(o))
		case lost != nil:
			state = fmt.Sprintf("%s zeigte %s ein abgelaufenes Zertifikat.", d.first(), in)
		default:
			state = fmt.Sprintf("%s zeigte %s %s lang ein abgelaufenes Zertifikat.", d.first(), in, g.lasted(o))
		}
		return []string{state, g.now(o)}
	}
	open, lost := 0, 0
	who := ""
	for _, o := range k {
		if o.open() != nil {
			open++
			who = o[0].first()
		} else if o.lost() != nil {
			lost++
		}
	}
	all := up(g.num(len(k))) + " Dienste"
	if len(k) == 2 && (k[0][0].unnamed == "" || k[1][0].unnamed == "") {
		all = k[0][0].first() + " und " + k[1][0].who()
	}
	state := fmt.Sprintf("%s zeigten %s ein abgelaufenes Zertifikat.", all, in)
	switch rest := len(k) - open; {
	case open == len(k):
		return []string{state, "Das ist noch nicht behoben."}
	case open > 0:
		who = pick(open == 1, who+" zeigt es noch immer", "Bei "+g.dative(open)+" davon ist es noch nicht behoben")
		return []string{state, who + pick(lost > 0, "", pick(rest == 1, ", beim anderen ist es behoben", ", bei den anderen "+g.num(rest)+" ist es behoben")) + "."}
	case lost > 0:
		return []string{state, "Nicht bei allen wissen wir, ob es behoben ist."}
	case len(k) == 2 && g.lasted(k[0]) == g.lasted(k[1]):
		return []string{fmt.Sprintf("%s zeigten %s jeweils %s lang ein abgelaufenes Zertifikat.", all, in, g.lasted(k[0])), "Beides ist behoben."}
	case len(k) == 2:
		return []string{fmt.Sprintf("%s zeigten %s abgelaufene Zertifikate, der erste Dienst %s lang, der zweite %s.", all, in, g.lasted(k[0]), g.lasted(k[1])), "Beides ist behoben."}
	}
	return []string{fmt.Sprintf("%s zeigten %s ein abgelaufenes Zertifikat, einer davon %s lang.", all, in, g.lasted(longest(k))), "Alles ist behoben."}
}

// now is how it stands with one service.
func (g german) now(o outage) string {
	switch d := o.lost(); {
	case o.open() != nil:
		return "Das ist noch nicht behoben."
	case d == nil:
		return "Das ist behoben."
	case d.Left:
		return "Der Dienst gehört seit " + g.day(*d.Until) + " nicht mehr zu diesem Bericht."
	default:
		return "Zuletzt gesehen haben wir das am " + g.day(*d.Until) + "."
	}
}

func (german) expiredCertificate(l Lapse) string {
	return pick(l.cert.unnamedFormer(), "Ein früheres Zertifikat", "Das Zertifikat für "+l.Name)
}

func (german) validSince(l Lapse, since string) string {
	return " Ein gültiges sehen wir" + pick(l.cert.unnamedFormer(), "", " dort") + " seit " + since + "."
}

func (g german) lapse(l Lapse) string {
	s := g.expiredCertificate(l) + " ist am " + g.day(l.At)
	switch {
	case l.Left != nil:
		return s + " abgelaufen und gehört seit " + g.day(*l.Left) + " nicht mehr zu diesem Bericht."
	case l.Since != nil:
		if sameDay(l.At.In(g.loc), l.Since.In(g.loc)) {
			from, to := g.clocks(l.At, *l.Since)
			if !strings.Contains(from, " ") {
				from += " Uhr"
			}
			return s + " um " + from + " abgelaufen." + g.validSince(l, to)
		}
		return s + " abgelaufen." + g.validSince(l, g.day(*l.Since))
	case l.End == nil && l.Issued != nil:
		return s + " abgelaufen. Das neue wurde am " + g.day(*l.Issued) + " ausgestellt, wann es eingesetzt wurde, ist nicht aufgezeichnet."
	case l.End == nil:
		return s + " abgelaufen. Dass es ersetzt wurde, ist nicht aufgezeichnet."
	case sameDay(l.At.In(g.loc), l.End.In(g.loc)):
		from, to := g.clocks(l.At, *l.End)
		if !strings.Contains(from, " ") {
			from += " Uhr"
		}
		return s + " um " + from + " abgelaufen und wurde um " + to + " ersetzt."
	}
	return s + " abgelaufen und wurde am " + g.day(*l.End) + " ersetzt."
}

// late says that they were not replaced in time, if that is known of all.
func (german) late(list []Lapse) string {
	return pick(settled(list), " und wurden nicht rechtzeitig ersetzt.", ". Nicht von allen wissen wir, wann sie ersetzt wurden.")
}

func (g german) lapses(list []Lapse) string {
	n := certificates(list)
	return pick(n == 1, "Ein weiteres Zertifikat ist mehrmals abgelaufen.", up(g.num(n))+" weitere Zertifikate sind abgelaufen"+g.late(list))
}

func (g german) unknown(list []Lapse, p Period) string {
	n := certificates(list)
	if l := list[0]; len(list) == 1 {
		s := g.expiredCertificate(l) + " ist am " + g.day(l.At) + " abgelaufen. "
		if l.Issued != nil {
			s += "Das neue wurde am " + g.day(*l.Issued) + " ausgestellt. "
		}
		s += "Wann es ersetzt wurde, wissen wir nicht."
		return s + pick(l.Since == nil, "", g.validSince(l, g.day(*cmp.Or(l.Since, &l.At))))
	}
	return pick(n == 1, g.expiredCertificate(list[0])+" ist ", up(g.num(n))+" Zertifikate sind ") + g.in(p) + pick(n == 1, " mehrmals", "") +
		" abgelaufen, nachdem ein neues ausgestellt war. Wann die neuen eingesetzt wurden, wissen wir nicht."
}
func (german) unseen(n int) string {
	return pick(n == 1, "Ob es noch verwendet wurde, können wir nicht sehen.", "Ob sie noch verwendet wurden, können wir nicht sehen.")
}

func (g german) mark(m Mark) string {
	on := ""
	if !m.At.IsZero() {
		on = "am " + g.day(m.At) + " "
	}
	if m.Kind == "leaked" {
		return pick(m.Name == "", "Ein privater Schlüssel", "Der private Schlüssel des Zertifikats für "+m.Name) + " wurde " + on + "als bekannt geworden gemeldet." + pick(m.Moved, "", " Kein Zertifikat mit diesem Schlüssel ist mehr gültig.")
	}
	return pick(m.Name == "", "Es", "Bei "+m.Name) + " war " + on + "noch ein widerrufenes Zertifikat in Verwendung." + pick(m.Moved, "", " Das ist vorbei.")
}

func (german) checked(seen, of int) string {
	return fmt.Sprintf("Live prüfen konnten wir %d von %d.", seen, of)
}
func (german) gone() string { return "Zu diesem Bericht gehören keine Zertifikate mehr." }
func (g german) early(p Period) string {
	return up(g.in(p)) + " gehörten zu diesem Bericht keine Zertifikate."
}

func (g german) dative(n int) string {
	switch n {
	case 1:
		return "einem"
	case 2:
		return "zweien"
	case 3:
		return "dreien"
	}
	return g.num(n)
}

func (g german) calm(x headline, in string) []string {
	noun := pick(x.servers, "Serverzertifikat", "Zertifikat")
	if n := certificates(x.lapsed); len(x.lapsed) == 1 {
		return []string{g.lapse(x.lapsed[0]), g.unseen(1)}
	} else if n == 1 {
		times := pick(len(x.lapsed) == 2, "zweimal", fmt.Sprintf("%d-mal", len(x.lapsed)))
		return []string{fmt.Sprintf("%s ist %s abgelaufen, zuletzt am %s.", g.expiredCertificate(x.lapsed[0]), times, g.day(x.lapsed[len(x.lapsed)-1].At)), g.unseen(1)}
	} else if n > 1 {
		return []string{up(g.num(n)) + " " + noun + "e sind abgelaufen" + g.late(x.lapsed), g.unseen(n)}
	}
	clean := x.open == 0 && x.marks == 0 && x.unknown == 0 && x.checkable > 0 && x.seen == x.checkable
	other := pick(x.others, "anderes ", "")
	none := fmt.Sprintf("%s ist kein %sverwendetes %s abgelaufen.", up(in), other, noun)
	if x.unknown > 0 || x.seen < x.checkable {
		none = fmt.Sprintf("Uns ist kein %sverwendetes %s bekannt, das %s abgelaufen ist.", other, noun, in)
	}
	if x.gaps || !x.from.IsZero() {
		known := fmt.Sprintf("Soweit aufgezeichnet, waren %s %se %s in Ordnung.", pick(x.others, "die übrigen", pick(x.own, "unsere", "Ihre")), noun, in)
		if !clean {
			known = fmt.Sprintf("Soweit aufgezeichnet, ist %s kein %sverwendetes %s abgelaufen.", in, other, noun)
		}
		if !x.from.IsZero() {
			return []string{known, fmt.Sprintf("Unsere Aufzeichnungen beginnen am %s.", g.day(x.from))}
		}
		return []string{known, "Einige Aufzeichnungen aus dieser Zeit fehlen."}
	}
	if x.open > 0 {
		return []string{none, g.stillOpen(x.open)}
	}
	if x.seen < x.checkable {
		return []string{none, g.checked(x.seen, x.checkable)}
	}
	if !clean {
		return []string{none}
	}
	own := pick(x.others, "Die übrigen", pick(x.own, "Unsere", "Ihre"))
	if x.partial {
		return []string{fmt.Sprintf("%s %se waren %s bisher in Ordnung.", own, noun, in)}
	}
	out := []string{fmt.Sprintf("%s %se waren %s in Ordnung.", own, noun, in)}
	if x.due == 0 {
		out = append(out, "Keines musste ersetzt werden.")
	}
	return out
}

func (g german) stillOpen(n int) string {
	return pick(n == 1, "Ein Punkt ist noch offen.", up(g.num(n))+" Punkte sind noch offen.")
}

func (g german) asked(n int) string {
	switch n {
	case 0:
		return "Sie müssen nichts tun."
	case 1:
		return "Wir brauchen eine Sache von Ihnen."
	}
	return "Wir brauchen " + g.num(n) + " Dinge von Ihnen."
}

func (g german) care(n int, customer string, own, servers bool) string {
	noun := pick(servers, "Serverzertifikat", "Zertifikat")
	what := pick(n == 1, "ein "+noun, grouping(n, ".")+" "+noun+"e")
	if own {
		return "Wir betreiben " + what + "."
	}
	return "Wir betreuen " + what + " für " + strings.TrimSuffix(customer, ".") + "."
}

func (g german) happened(d *Interruption, i, n int) string {
	at := pick(i == 0, "Betroffen war ", "Betroffen war auch ") + cmp.Or(d.unnamed, d.Name)
	where := pick(d.unnamed != "", "einem Dienst", d.Name)
	var s string
	switch {
	case d.End != nil && d.Found:
		s = fmt.Sprintf("%s. Zuerst gesehen haben wir es am %s. Es endete am %s.", at, g.moment(d.Start), g.moment(*d.End))
	case d.End != nil && sameDay(d.Start.In(g.loc), d.End.In(g.loc)):
		from, to := g.clocks(d.Start, *d.End)
		s = fmt.Sprintf("%s am %s, von %s bis %s.", at, g.long(d.Start), from, to)
	case d.End != nil:
		s = fmt.Sprintf("%s von %s, %s Uhr, bis %s, %s Uhr.", at, g.long(d.Start), g.clock(d.Start), g.long(*d.End), g.clock(*d.End))
	case d.Found && d.open():
		s = fmt.Sprintf("Bei %s sehen wir seit %s ein abgelaufenes Zertifikat.", d.Name, g.moment(d.Start))
	case d.Found:
		s = fmt.Sprintf("Bei %s haben wir am %s zuerst ein abgelaufenes Zertifikat gesehen.", where, g.moment(d.Start))
	case d.open() && n == 1:
		s = fmt.Sprintf("Betroffen ist %s. Das Zertifikat ist am %s abgelaufen.", d.Name, g.moment(d.Start))
	case d.open():
		s = fmt.Sprintf("Bei %s ist das Zertifikat am %s abgelaufen und wird noch gezeigt.", d.Name, g.moment(d.Start))
	default:
		s = fmt.Sprintf("Bei %s ist das Zertifikat am %s abgelaufen.", where, g.moment(d.Start))
	}
	if d.Left {
		s += " Der Dienst gehört seit " + g.moment(*d.Until) + " nicht mehr zu diesem Bericht."
	} else if d.Until != nil {
		s += " Zuletzt haben wir es dort am " + g.moment(*d.Until) + " gesehen."
	}
	if d.Found {
		s += " Abgelaufen war das Zertifikat schon am " + g.day(d.Expired) + ", es kann also früher begonnen haben."
	}
	return s
}

func (g german) many(n int) string {
	const s = "Die Grafik unten zeigt, wann und wie lange."
	return pick(n == 1, s, "Es geht um "+g.num(n)+" Dienste. "+s)
}
func (german) warning() string {
	return "Solange ein abgelaufenes Zertifikat gezeigt wird, warnen Browser alle, die die Seite öffnen."
}
func (german) waiting() string {
	return "Die Ursache untersuchen wir noch und teilen sie Ihnen gesondert mit."
}

func (g german) replaced(n int, p Period, others bool, spare int, same bool) string {
	in := g.in(p)
	due := pick(p.kind == "custom", "in dieser Zeit", in)
	var s string
	switch {
	case others && n == 1:
		s = fmt.Sprintf("Das andere %s fällige Zertifikat wurde rechtzeitig ersetzt", due)
	case others:
		s = fmt.Sprintf("Die anderen %s %s fälligen Zertifikate wurden rechtzeitig ersetzt", g.num(n), due)
	case n == 1:
		s = up(in) + " war eines fällig und wurde rechtzeitig ersetzt"
	default:
		s = fmt.Sprintf("%s waren %s fällig, %s wurden rechtzeitig ersetzt", up(in), g.num(n), pick(n == 2, "beide", "alle"))
	}
	left := pick(spare == 0, "weniger als einen Tag", g.days(spare)) + pick(n == 1, " vor Ablauf des alten", " vor Ablauf des jeweils alten")
	switch {
	case spare < 0:
	case n > 1 && spare == 0:
		s += ", eines davon " + left
	case n == 1 || same:
		s += ", " + left
	default:
		s += ", mindestens " + left
	}
	return s + "."
}

func (g german) retried(n int) string {
	return "Bei " + g.dative(n) + " war ein zweiter Versuch nötig."
}

func (g german) issued(n int, p Period, others bool, spare int, same bool) string {
	left := pick(spare == 0, "weniger als einen Tag", g.days(spare)) + pick(n == 1, " vor Ablauf des alten", " vor Ablauf der alten")
	if n == 1 {
		return up(g.in(p)) + " war " + pick(others, "noch eines", "eines") + " fällig. Das neue Zertifikat wurde " + pick(spare < 0, "", left+" ") + "ausgestellt."
	}
	return up(g.in(p)) + " waren " + pick(others, "noch ", "") + g.num(n) + " fällig. Die neuen Zertifikate wurden " + pick(spare < 0, "", pick(same, "", "mindestens ")+left+" ") + "ausgestellt."
}

func (german) partly(name string) string { return name + " in einzelnen Fällen" }

func (g german) seen(n int, except []string, any bool) string {
	switch {
	case len(except) > 0 && !any:
		return "Bei " + some(except, "und", func(n int) string { return "und " + g.dative(n) + " weiteren" }) + " konnten wir das neue Zertifikat nicht live sehen, seine Verwendung ist dort nicht bestätigt."
	case len(except) > 0:
		return "Danach haben wir jeden Dienst geöffnet und das neue Zertifikat gesehen, außer bei " + some(except, "und", func(n int) string { return "und " + g.dative(n) + " weiteren" }) + ". Dort ist seine Verwendung nicht bestätigt."
	case n == 1:
		return "Danach haben wir den Dienst geöffnet und das neue Zertifikat gesehen."
	}
	return "Danach haben wir jeden Dienst geöffnet und das neue Zertifikat gesehen."
}

func (g german) none(p Period) string { return up(g.in(p)) + " war keines fällig." }

func (g german) rest(n int, all bool, p Period, from time.Time) string {
	stayed := pick(from.IsZero(), g.whole(p), "ab "+g.day(from)) + " gültig."
	switch {
	case all && n == 1:
		return "Es war " + stayed
	case all:
		return "Alle waren " + stayed
	case n == 1:
		return "Das übrige war nicht fällig und " + stayed
	}
	return "Die übrigen " + grouping(n, ".") + " waren nicht fällig und " + stayed
}

func (g german) fresh(n int) string {
	return pick(n == 1, "Eines wurde erstmals ausgestellt.", up(g.num(n))+" wurden erstmals ausgestellt.")
}

func (g german) soFar(due int) string {
	const s = "Der Zeitraum ist noch nicht zu Ende."
	switch due {
	case 0:
		return s
	case 1:
		return s + " Bis dahin ist noch eines fällig."
	}
	return s + " Bis dahin sind noch " + g.num(due) + " fällig."
}

func (german) asksTitle() string { return "Was wir von Ihnen brauchen" }
func (g german) by(t *time.Time) string {
	if t == nil {
		return "sofort"
	}
	return "bis " + g.day(*t)
}
func (german) renew(name string) string { return "Erneuern Sie das Zertifikat für " + name + "." }
func (g german) yours(expires, now time.Time) string {
	return "Dieses System erneuern Sie selbst. Sein Zertifikat " + g.expiry(expires, now) + "."
}
func (g german) expiry(expires, now time.Time) string {
	if expires.After(now) {
		return "läuft am " + g.year(expires) + " ab"
	}
	return "ist am " + g.year(expires) + " abgelaufen"
}
func (german) revokedYours() string {
	return "Dieses System erneuern Sie selbst. Sein Zertifikat wurde widerrufen."
}
func (german) approve(name string) string {
	return "Geben Sie das neue Zertifikat für " + name + " frei."
}
func (g german) reply(expires, now time.Time) string {
	return "Eine kurze Antwort auf diesen Bericht genügt. Das heutige Zertifikat " + g.expiry(expires, now) + "."
}
func (german) openTitle(own bool) string { return "Was wir noch erledigen müssen" }
func (g german) more(n int) string {
	return pick(n == 1, "und ein weiterer Punkt", "und "+g.num(n)+" weitere")
}

func (german) graphTitle() string {
	return "Wann jedes Zertifikat ersetzt wurde und wie viel Zeit noch war"
}
func (german) columns() [3]string              { return [3]string{"Zertifikat", "Ersetzt", "Restzeit"} }
func (g german) replacedBy(t time.Time) string { return "bis " + g.brief(t) }
func (german) key(partly bool) [5]string {
	return [5]string{"ersetzt und live gesehen", "neu, nicht " + pick(partly, "überall ", "") + "live gesehen", "Restzeit", "Fehlversuch", "abgelaufenes gezeigt"}
}
func (german) days(n int) string {
	return pick(n == 0, "unter 1 Tag", pick(n == 1, "1 Tag", fmt.Sprintf("%d Tage", n)))
}
func (g german) atLeast(n int) string {
	if n == 0 {
		return g.days(n)
	}
	return "ab " + pick(n == 1, "1 Tag", fmt.Sprintf("%d Tagen", n))
}
func (german) noTime() string   { return "keine" }
func (german) notYet() string   { return "noch nicht" }
func (german) notKnown() string { return "unbekannt" }
func (g german) grouped(n int, from, to time.Time) string {
	a, b := g.brief(from), g.brief(to)
	return pick(n == 1, "1 Zertifikat, ", fmt.Sprintf("%d Zertifikate, ", n)) + pick(a == b, a, a+" bis "+b)
}

func (g german) nextTitle(p Period) string {
	if p.kind == "custom" {
		return "Was danach kommt"
	}
	return "Was " + g.in(p) + " kommt"
}

func (g german) due(ours, theirs int, asks []Ask) string {
	renew, approve := sides(asks)
	count := func(n int) string { return pick(n == 1, "Eines", up(g.num(n))) }
	own := count(theirs) + pick(theirs == 1, " erneuert Ihr eigenes System.", " erneuern Ihre eigenen Systeme.")
	var out []string
	switch {
	case ours == 0 && len(asks) == 0:
		return pick(theirs > 0, own, "Keines ist fällig.")
	case len(asks) == 0 && theirs == 0:
		return pick(ours == 1, "Ein Zertifikat ist fällig. Wir ersetzen es.", up(g.num(ours))+" Zertifikate sind fällig. Wir ersetzen alle.")
	case ours > 0:
		out = append(out, count(ours)+" ersetzen wir.")
	}
	if theirs > 0 {
		out = append(out, own)
	}
	if n := len(renew); n > 0 {
		out = append(out, count(n)+" erneuern Sie"+cmp.Or(deadlines(renew, g.by, "und"), ", siehe oben")+".")
	}
	if n := len(approve); n > 0 {
		out = append(out, count(n)+pick(n == 1, " wartet", " warten")+" auf Ihre Freigabe"+cmp.Or(deadlines(approve, g.by, "und"), ", siehe oben")+".")
	}
	return strings.Join(out, " ")
}

func (g german) cutoff(t time.Time) string {
	return "Datenstand " + g.year(t) + ", " + g.clock(t) + " Uhr"
}
func (german) pages() (string, string) { return "Seite ", " von " }
func (german) annexTitle(n int, servers bool) string {
	noun := pick(servers, "Serverzertifikat", "Zertifikat")
	return pick(n == 1, "Das "+noun, "Alle "+grouping(n, ".")+" "+noun+"e")
}
func (german) annexColumns() [4]string {
	return [4]string{"Zertifikat", "Ausgestellt von", "Läuft ab", "Zuletzt live gesehen"}
}
func (german) notSeen() string { return "nicht live gesehen" }
func (german) places(seen, of int) string {
	return fmt.Sprintf("an %d von %d Stellen", seen, of)
}
func (german) empty(own bool) string {
	return pick(own, "Es gibt noch keine Zertifikate.", "Diesem Bericht ist kein Zertifikat zugeordnet.")
}
