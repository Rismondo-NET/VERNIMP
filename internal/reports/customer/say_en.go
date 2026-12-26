package customer

import (
	"cmp"
	"fmt"
	"strings"
	"time"
)

type english struct{ loc *time.Location }

func (english) num(n int) string {
	return count("one two three four five six seven eight nine ten eleven twelve", "no", ",", n)
}
func (e english) f(t time.Time, layout string) string { return t.In(e.loc).Format(layout) }
func (e english) day(t time.Time) string              { return e.f(t, "2 January") }
func (e english) year(t time.Time) string             { return e.f(t, "2 January 2006") }
func (e english) date(t time.Time) string             { return e.f(t, "2 Jan 2006") }
func (e english) brief(t time.Time) string            { return e.f(t, "2 Jan") }
func (e english) long(t time.Time) string             { return e.f(t, "Monday, 2 January") }
func (e english) clock(t time.Time) string            { return e.f(t, "15:04") }
func (e english) moment(t time.Time) string           { return e.long(t) + ", at " + e.clock(t) }
func (e english) axis(t time.Time) string             { return e.f(t, "January") }
func (english) document() string                      { return "Certificate report" }

func (e english) quarter(p Period) string {
	return []string{"first", "second", "third", "fourth"}[(p.From.Month()-1)/3] + " quarter"
}

func (e english) in(p Period) string {
	switch p.kind {
	case "month":
		return "in " + e.axis(p.From)
	case "quarter":
		return "in the " + e.quarter(p)
	}
	return "from " + e.day(p.From) + " to " + e.day(p.To.Add(-time.Hour))
}

func (e english) label(p Period) string {
	switch p.kind {
	case "month":
		return e.f(p.From, "January 2006")
	case "quarter":
		return up(e.quarter(p)) + e.f(p.From, " 2006")
	}
	return e.date(p.From) + " to " + e.date(p.To.Add(-time.Hour))
}

func (e english) whole(p Period) string {
	switch p.kind {
	case "month", "quarter":
		return "the whole " + p.kind
	}
	return "the whole time"
}

func (e english) dur(m int) string {
	h, off := hours(m)
	say := pick(h == 1, "one hour", e.num(h)+" hours")
	switch {
	case m == 1:
		return "one minute"
	case m < 55:
		return fmt.Sprintf("%d minutes", m)
	case m >= 2880:
		return e.num((m+720)/1440) + " days"
	case off >= -5 && off <= 5:
		return say
	case off >= -15 && off <= 15:
		return "just " + pick(off < 0, "under ", "over ") + say
	}
	return strings.TrimSuffix(fmt.Sprintf("%d h %d min", m/60, m%60), " 0 min")
}

func (e english) lasted(o outage) string {
	return pick(o.exact(), "", "at least ") + e.dur(o.minutes())
}

// clocks writes two times of one day.
func (e english) clocks(a, b time.Time) (string, string) {
	if a, b := a.In(e.loc), b.In(e.loc); unclear(a, b) {
		return a.Format("15:04 MST"), b.Format("15:04 MST")
	}
	return e.clock(a), e.clock(b)
}

func (e english) flag(d *Interruption) string {
	m := d.Minutes
	about := "expired for " + pick(d.Found, "at least ", "")
	switch {
	case d.End == nil:
		return "expired"
	case m < 60:
		return fmt.Sprintf("%s%d min", about, m)
	case m >= 2880:
		return fmt.Sprintf("%s%d days", about, m/1440)
	}
	return strings.TrimSuffix(fmt.Sprintf("%s%d h %d min", about, m/60, m%60), " 0 min")
}

func (e english) headline(x headline) []string {
	in, own := e.in(x.period), pick(x.others, "The other", pick(x.own, "Our", "Your"))
	k := services(x.down)
	switch len(k) {
	case 0:
		return e.calm(x, in, own)
	case 1:
		o, d := k[0], k[0][0]
		times := pick(len(o) == 2, "twice", e.num(len(o))+" times")
		var state string
		switch open, lost := o.open(), o.lost(); {
		case open != nil && len(o) == 1:
			state = fmt.Sprintf("%s has shown an expired certificate %s %s.", d.first(), pick(d.Found, "at least since", "since"), e.day(d.Start))
		case open != nil:
			state = fmt.Sprintf("%s showed an expired certificate %s %s.", d.first(), times, in)
		case len(o) > 1:
			state = fmt.Sprintf("%s showed an expired certificate %s %s, for %s in total.", d.first(), times, in, e.lasted(o))
		case lost != nil:
			state = fmt.Sprintf("%s showed an expired certificate %s.", d.first(), in)
		default:
			state = fmt.Sprintf("%s showed an expired certificate for %s %s.", d.first(), e.lasted(o), in)
		}
		return []string{state, e.now(o)}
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
	all := up(e.num(len(k))) + " services"
	if len(k) == 2 && (k[0][0].unnamed == "" || k[1][0].unnamed == "") {
		all = k[0][0].first() + " and " + k[1][0].who()
	}
	state := fmt.Sprintf("%s showed an expired certificate %s.", all, in)
	switch rest := len(k) - open; {
	case open == len(k):
		return []string{state, pick(len(k) == 2, "Neither is repaired yet.", "None of them is repaired yet.")}
	case open > 0:
		who = pick(open == 1, who+" still does", up(e.num(open))+" of them still do")
		return []string{state, who + pick(lost > 0, "", pick(rest == 1, ", the other one is repaired", ", the other "+e.num(rest)+" are repaired")) + "."}
	case lost > 0:
		return []string{state, "We do not know of all of them whether they are repaired."}
	case len(k) == 2 && e.lasted(k[0]) == e.lasted(k[1]):
		return []string{fmt.Sprintf("%s each showed an expired certificate for %s %s.", all, e.lasted(k[0]), in), "Both are repaired."}
	case len(k) == 2:
		return []string{fmt.Sprintf("%s showed expired certificates %s, the first for %s, the second for %s.", all, in, e.lasted(k[0]), e.lasted(k[1])), "Both are repaired."}
	}
	return []string{fmt.Sprintf("%s showed an expired certificate %s, one of them for %s.", all, in, e.lasted(longest(k))), "All are repaired."}
}

// now is how it stands with one service.
func (e english) now(o outage) string {
	switch d := o.lost(); {
	case o.open() != nil:
		return "This is not repaired yet."
	case d == nil:
		return "It is repaired."
	case d.Left:
		return "It has not been part of this report since " + e.day(*d.Until) + "."
	default:
		return "We last saw it on " + e.day(*d.Until) + "."
	}
}

func (english) expiredCertificate(l Lapse) string {
	return pick(l.cert.unnamedFormer(), "A former certificate", "The certificate for "+l.Name)
}

func (english) validSince(l Lapse, since string) string {
	return " We have seen a valid one" + pick(l.cert.unnamedFormer(), "", " there") + " since " + since + "."
}

func (e english) lapse(l Lapse) string {
	s := e.expiredCertificate(l) + " expired on " + e.day(l.At)
	switch {
	case l.Left != nil:
		return s + " and has not been part of this report since " + e.day(*l.Left) + "."
	case l.Since != nil:
		if sameDay(l.At.In(e.loc), l.Since.In(e.loc)) {
			from, to := e.clocks(l.At, *l.Since)
			return s + ", at " + from + "." + e.validSince(l, to)
		}
		return s + "." + e.validSince(l, e.day(*l.Since))
	case l.End == nil && l.Issued != nil:
		return s + ". The new one was issued on " + e.day(*l.Issued) + ", but we have no record of when it was put in place."
	case l.End == nil:
		return s + ". We have no record that it was replaced."
	case sameDay(l.At.In(e.loc), l.End.In(e.loc)):
		from, to := e.clocks(l.At, *l.End)
		return s + ", at " + from + ", and was replaced at " + to + "."
	}
	return s + " and was replaced on " + e.day(*l.End) + "."
}

// late says that they were not replaced in time, if that is known of all.
func (english) late(list []Lapse) string {
	return pick(settled(list), " and were not replaced in time.", ", and we do not know of all of them when they were replaced.")
}

func (e english) lapses(list []Lapse) string {
	n := certificates(list)
	return pick(n == 1, "One more certificate expired several times.", up(e.num(n))+" more certificates expired"+e.late(list))
}

func (e english) unknown(list []Lapse, p Period) string {
	n := certificates(list)
	if l := list[0]; len(list) == 1 {
		s := e.expiredCertificate(l) + " expired on " + e.day(l.At) + ". "
		if l.Issued != nil {
			s += "The new one was issued on " + e.day(*l.Issued) + ". "
		}
		s += "We do not know when it was replaced."
		return s + pick(l.Since == nil, "", e.validSince(l, e.day(*cmp.Or(l.Since, &l.At))))
	}
	return pick(n == 1, e.expiredCertificate(list[0]), up(e.num(n))+" certificates") + " expired " + e.in(p) + pick(n == 1, " several times", "") +
		" after a new one had been issued. We do not know when the new ones were put in place."
}
func (english) unseen(n int) string {
	return pick(n == 1, "We cannot see whether it was still in use.", "We cannot see whether they were still in use.")
}

func (e english) mark(m Mark) string {
	on := ""
	if !m.At.IsZero() {
		on = " on " + e.day(m.At)
	}
	if m.Kind == "leaked" {
		return pick(m.Name == "", "A private key", "The private key of the certificate for "+m.Name) + " was reported as leaked" + on + "." + pick(m.Moved, "", " No certificate with this key is valid any more.")
	}
	return pick(m.Name == "", "We", "For "+m.Name+", we") + " noticed a revoked certificate still in use" + on + "." + pick(m.Moved, "", " This is over.")
}

func (english) checked(seen, of int) string {
	return fmt.Sprintf("We could check %d of %d live.", seen, of)
}
func (english) gone() string            { return "This report has no certificates any more." }
func (e english) early(p Period) string { return "This report had no certificates " + e.in(p) + "." }

func (e english) calm(x headline, in, own string) []string {
	noun := pick(x.servers, "server certificate", "certificate")
	if n := certificates(x.lapsed); len(x.lapsed) == 1 {
		return []string{e.lapse(x.lapsed[0]), e.unseen(1)}
	} else if n == 1 {
		times := pick(len(x.lapsed) == 2, "twice", e.num(len(x.lapsed))+" times")
		return []string{fmt.Sprintf("%s expired %s, most recently on %s.", e.expiredCertificate(x.lapsed[0]), times, e.day(x.lapsed[len(x.lapsed)-1].At)), e.unseen(1)}
	} else if n > 1 {
		return []string{up(e.num(n)) + " " + noun + "s expired" + e.late(x.lapsed), e.unseen(n)}
	}
	clean := x.open == 0 && x.marks == 0 && x.unknown == 0 && x.checkable > 0 && x.seen == x.checkable
	none := fmt.Sprintf(pick(x.unknown == 0 && x.seen == x.checkable, "No "+noun+" in use expired %s.", "We know of no "+noun+" in use that expired %s."), in)
	if x.others {
		none = fmt.Sprintf(pick(x.unknown == 0 && x.seen == x.checkable, "No other "+noun+" in use expired %s.", "We know of no other "+noun+" in use that expired %s."), in)
	}
	if x.gaps || !x.from.IsZero() {
		known := fmt.Sprintf("As far as we recorded, %s %ss were in order %s.", strings.ToLower(own), noun, in)
		if !clean {
			known = fmt.Sprintf("As far as we recorded, no "+pick(x.others, "other ", "")+noun+" in use expired %s.", in)
		}
		if !x.from.IsZero() {
			return []string{known, fmt.Sprintf("Our records begin on %s.", e.day(x.from))}
		}
		return []string{known, "Some records of this time are missing."}
	}
	if x.open > 0 {
		return []string{none, e.stillOpen(x.open)}
	}
	if x.seen < x.checkable {
		return []string{none, e.checked(x.seen, x.checkable)}
	}
	if !clean {
		return []string{none}
	}
	if x.partial {
		return []string{fmt.Sprintf("%s %ss have been in order %s so far.", own, noun, in)}
	}
	out := []string{fmt.Sprintf("%s %ss were in order %s.", own, noun, in)}
	if x.due == 0 {
		out = append(out, "None was due for replacement.")
	}
	return out
}

func (e english) stillOpen(n int) string {
	return pick(n == 1, "One point is still open.", up(e.num(n))+" points are still open.")
}

func (e english) asked(n int) string {
	switch n {
	case 0:
		return "You don’t need to do anything."
	case 1:
		return "We need one thing from you."
	}
	return "We need " + e.num(n) + " things from you."
}

func (e english) care(n int, customer string, own, servers bool) string {
	noun := pick(servers, "server certificate", "certificate")
	what := pick(n == 1, "one "+noun, grouping(n, ",")+" "+noun+"s")
	if own {
		return "We run " + what + "."
	}
	return "We look after " + what + " for " + strings.TrimSuffix(customer, ".") + "."
}

func (e english) happened(d *Interruption, i, n int) string {
	at := pick(i == 0, "It happened at ", "It also happened at ") + cmp.Or(d.unnamed, d.Name)
	var s string
	switch {
	case d.End != nil && d.Found:
		s = fmt.Sprintf("%s. We first saw it on %s. It ended on %s.", at, e.moment(d.Start), e.moment(*d.End))
	case d.End != nil && sameDay(d.Start.In(e.loc), d.End.In(e.loc)):
		from, to := e.clocks(d.Start, *d.End)
		s = fmt.Sprintf("%s on %s, from %s to %s.", at, e.long(d.Start), from, to)
	case d.End != nil:
		s = fmt.Sprintf("%s from %s, %s, to %s, %s.", at, e.long(d.Start), e.clock(d.Start), e.long(*d.End), e.clock(*d.End))
	case d.Found && d.open():
		s = fmt.Sprintf("At %s, we have seen an expired certificate since %s.", d.Name, e.moment(d.Start))
	case d.Found:
		s = fmt.Sprintf("At %s, we first saw an expired certificate on %s.", cmp.Or(d.unnamed, d.Name), e.moment(d.Start))
	case d.open() && n == 1:
		s = fmt.Sprintf("This is %s. Its certificate expired on %s.", d.Name, e.moment(d.Start))
	case d.open():
		s = fmt.Sprintf("At %s, the certificate expired on %s, and is still shown.", d.Name, e.moment(d.Start))
	default:
		s = fmt.Sprintf("At %s, the certificate expired on %s.", cmp.Or(d.unnamed, d.Name), e.moment(d.Start))
	}
	if d.Left {
		s += " It has not been part of this report since " + e.moment(*d.Until) + "."
	} else if d.Until != nil {
		s += " We last saw it there on " + e.moment(*d.Until) + "."
	}
	if d.Found {
		s += " The certificate had already expired on " + e.day(d.Expired) + ", so this may have started earlier."
	}
	return s
}

func (e english) many(n int) string {
	const s = "The chart below shows when and for how long."
	return pick(n == 1, s, "This concerns "+e.num(n)+" services. "+s)
}
func (english) warning() string {
	return "While an expired certificate is shown, browsers warn everyone who opens the page."
}
func (english) waiting() string {
	return "We are still looking into the cause and will tell you separately."
}

func (e english) replaced(n int, p Period, others bool, spare int, same bool) string {
	in := e.in(p)
	var s string
	switch {
	case others && n == 1:
		s = fmt.Sprintf("The other one due %s was replaced in time", in)
	case others:
		s = fmt.Sprintf("The other %s due %s were replaced in time", e.num(n), in)
	case n == 1:
		s = fmt.Sprintf("One was due %s and was replaced in time", in)
	default:
		s = fmt.Sprintf("%s were due %s, and %s were replaced in time", up(e.num(n)), in, pick(n == 2, "both", "all "+e.num(n)))
	}
	left := pick(spare == 0, "less than a day", e.days(spare)) + " left on the old certificate"
	switch {
	case spare < 0:
	case n == 1:
		s += ", with " + left
	case same && spare > 0:
		s += ", each with " + left
	case spare == 0:
		s += ", one of them with " + left
	default:
		s += ", with at least " + left
	}
	return s + "."
}

func (e english) retried(n int) string {
	return pick(n == 1, "One", up(e.num(n))) + " of them needed a second attempt."
}

func (e english) issued(n int, p Period, others bool, spare int, same bool) string {
	in := e.in(p)
	left := pick(spare == 0, "less than a day", e.days(spare)) + " left on the old "
	if n == 1 {
		return pick(others, "One more", "One") + " was due " + in + ". Its new certificate was issued" + pick(spare < 0, "", " with "+left+"one") + "."
	}
	return up(e.num(n)) + pick(others, " more", "") + " were due " + in + ". Their new certificates were issued" +
		pick(spare < 0, "", pick(same, " with ", " with at least ")+left+"ones") + "."
}

func (english) partly(name string) string { return name + " in some cases" }

func (e english) seen(n int, except []string, any bool) string {
	switch {
	case len(except) > 0 && !any:
		return "We could not see the new certificate live at " + some(except, "and", e.more) + ", so its use is not confirmed."
	case len(except) > 0:
		return "We then opened each service and saw the new certificate, except at " + some(except, "and", e.more) + ". Its use is not confirmed there."
	case n == 1:
		return "We then opened the service and saw the new certificate."
	}
	return "We then opened each service and saw the new certificate."
}

func (e english) none(p Period) string { return "None was due " + e.in(p) + "." }

func (e english) rest(n int, all bool, p Period, from time.Time) string {
	stayed := pick(from.IsZero(), e.whole(p), "from "+e.day(from)+" on")
	switch {
	case all && n == 1:
		return "It stayed valid " + stayed + "."
	case all:
		return "All of them stayed valid " + stayed + "."
	case n == 1:
		return "The other one was not due and stayed valid " + stayed + "."
	}
	return "The other " + grouping(n, ",") + " were not due and stayed valid " + stayed + "."
}

func (e english) fresh(n int) string {
	return pick(n == 1, "One was issued for the first time.", up(e.num(n))+" were issued for the first time.")
}

func (e english) soFar(due int) string {
	const s = "This period is not over yet."
	switch due {
	case 0:
		return s
	case 1:
		return s + " One more is due before it ends."
	}
	return s + " " + up(e.num(due)) + " more are due before it ends."
}

func (english) asksTitle() string { return "What we need from you" }
func (e english) by(t *time.Time) string {
	if t == nil {
		return "now"
	}
	return "by " + e.day(*t)
}
func (english) renew(name string) string { return "Renew the certificate for " + name + "." }
func (e english) yours(expires, now time.Time) string {
	return "This system is yours to renew. Its certificate " + e.expiry(expires, now) + "."
}
func (e english) expiry(expires, now time.Time) string {
	return pick(expires.After(now), "expires on ", "expired on ") + e.year(expires)
}
func (english) revokedYours() string {
	return "This system is yours to renew. Its certificate was revoked."
}
func (english) approve(name string) string {
	return "Approve the new certificate for " + name + "."
}
func (e english) reply(expires, now time.Time) string {
	return "A short reply to this report is enough. Today’s certificate " + e.expiry(expires, now) + "."
}
func (english) openTitle(own bool) string { return "What we still have to finish" }
func (e english) more(n int) string       { return fmt.Sprintf("and %s more", e.num(n)) }

func (english) graphTitle() string {
	return "When each certificate was replaced, and how much time was left"
}
func (english) columns() [3]string              { return [3]string{"Certificate", "Replaced", "Time left"} }
func (e english) replacedBy(t time.Time) string { return "by " + e.brief(t) }
func (english) key(partly bool) [5]string {
	return [5]string{"replaced and seen live", "new, not seen live" + pick(partly, " everywhere", ""), "time left", "failed attempt", "expired certificate shown"}
}
func (english) days(n int) string {
	return pick(n == 0, "under 1 day", pick(n == 1, "1 day", fmt.Sprintf("%d days", n)))
}
func (e english) atLeast(n int) string { return pick(n == 0, "", "from ") + e.days(n) }
func (english) noTime() string         { return "none" }
func (english) notYet() string         { return "not yet" }
func (english) notKnown() string       { return "not known" }
func (e english) grouped(n int, from, to time.Time) string {
	a, b := e.brief(from), e.brief(to)
	return pick(n == 1, "1 certificate, ", fmt.Sprintf("%d certificates, ", n)) + pick(a == b, a, a+" to "+b)
}

func (e english) nextTitle(p Period) string {
	if p.kind == "custom" {
		return "What comes next"
	}
	return "What comes " + e.in(p)
}

func (e english) due(ours, theirs int, asks []Ask) string {
	renew, approve := sides(asks)
	own := up(e.num(theirs)) + pick(theirs == 1, " is renewed by your own system.", " are renewed by your own systems.")
	var out []string
	switch {
	case ours == 0 && len(asks) == 0:
		return pick(theirs > 0, own, "None is due.")
	case len(asks) == 0 && theirs == 0:
		return pick(ours == 1, "One certificate is due. We replace it.", up(e.num(ours))+" certificates are due. We replace all of them.")
	case ours > 0:
		out = append(out, "We replace "+e.num(ours)+".")
	}
	if theirs > 0 {
		out = append(out, own)
	}
	if n := len(renew); n > 0 {
		out = append(out, up(e.num(n))+pick(n == 1, " is", " are")+" yours to renew"+cmp.Or(deadlines(renew, e.by, "and"), ", see above")+".")
	}
	if n := len(approve); n > 0 {
		out = append(out, up(e.num(n))+pick(n == 1, " waits", " wait")+" for your approval"+cmp.Or(deadlines(approve, e.by, "and"), ", see above")+".")
	}
	return strings.Join(out, " ")
}

func (e english) cutoff(t time.Time) string { return "Data as of " + e.year(t) + ", " + e.clock(t) }
func (english) pages() (string, string)     { return "Page ", " of " }
func (english) annexTitle(n int, servers bool) string {
	noun := pick(servers, "server certificate", "certificate")
	return pick(n == 1, "The "+noun, "All "+grouping(n, ",")+" "+noun+"s")
}
func (english) annexColumns() [4]string {
	return [4]string{"Certificate", "Issued by", "Expires", "Last seen live"}
}
func (english) notSeen() string { return "not seen live" }
func (english) places(seen, of int) string {
	return fmt.Sprintf("at %d of %d places", seen, of)
}
func (english) empty(own bool) string {
	return pick(own, "There are no certificates yet.", "No certificate is assigned to this report.")
}
