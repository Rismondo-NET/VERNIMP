package customer

import (
	"cmp"
	"database/sql"
	"fmt"
	"maps"
	"math"
	"math/rand/v2"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// spot is one address of a certificate, or a binding without one. The test
// keeps its own events of each spot and never asks the code under test.
type spot struct {
	cert, name string // The name that a reader knows.
	host       string // What is opened there. Deliveries go to the first of the two hosts.
	binding    string
	monitor    bool
	born, gone time.Time // Zero: always, and still.
	events     []event   // In order of time.
}

// event is a check that saw a certificate, or a finished delivery.
type event struct {
	at        time.Time
	leaf      string // A version, or "" for another certificate.
	expires   time.Time
	delivered bool
	failed    bool // Nobody answered.
}

func (e event) valid() bool   { return !e.failed && e.at.Before(e.expires) }
func (e event) expired() bool { return !e.failed && !e.at.Before(e.expires) }

type issued struct {
	cert, id    string
	at, expires time.Time
}

type attempt struct { // A delivery that failed.
	binding, version string
	at               time.Time
}

type past struct {
	certs    map[string][]string // The names of each certificate.
	versions []issued
	spots    []*spot
	attempts []attempt
	moved    map[string]time.Time
	removed  map[string]time.Time // Bindings.
}

func (s *spot) blind() bool { return s.name == "" }

// exists says whether the certificate was meant for this place at some time
// from a until b.
func (s *spot) exists(a, b time.Time) bool {
	return s.born.Before(b) && (s.gone.IsZero() || s.gone.After(a))
}

// before is the last thing known about this place before t.
func (s *spot) before(t time.Time) (out event, ok bool) {
	for _, e := range s.events {
		if !e.failed && e.at.Before(t) {
			out, ok = e, true
		}
	}
	return out, ok
}

func (s *spot) any(is func(event) bool) bool { return slices.ContainsFunc(s.events, is) }

// hosts are two servers with the same names.
var hosts = [2]string{"192.0.2.1", "192.0.2.2"}

// random writes a history of up to three certificates with several names,
// systems and monitors. Deliveries reach only some of them, and some monitors
// never saw anything. What a check sees has no pattern.
func random(rnd *rand.Rand) past {
	h := past{certs: map[string][]string{}, moved: map[string]time.Time{}, removed: map[string]time.Time{}}
	// Now and then something happens exactly at an edge of November.
	minute := func(from, to time.Time) time.Time {
		at := from.Add(time.Duration(rnd.Int64N(int64(to.Sub(from)/time.Minute))) * time.Minute)
		if edge := pick(rnd.IntN(2) == 0, day(10, 31, 23), day(11, 30, 23)); rnd.IntN(12) == 0 && edge.After(from) && edge.Before(to) {
			at = edge
		}
		return at
	}
	start, end := day(10, 1, 0), day(12, 1, 6)
	quiet := rnd.IntN(3) > 0 // Renewed early, and checks see what is new.
	for c := range 1 + rnd.IntN(3) {
		id := fmt.Sprintf("c%d", c)
		var names []string
		for _, n := range []string{"app", "api", "vpn", "www"}[:1+rnd.IntN(4)] {
			names = append(names, n+"."+id+".example.test")
		}
		h.certs[id] = names
		var list []issued
		at := day(9, 10, 0)
		for n := range 1 + rnd.IntN(4) {
			at = minute(at, at.AddDate(0, 0, 40))
			if at.After(end) {
				break
			}
			list = append(list, issued{cert: id, id: fmt.Sprintf("%s.%d", id, n), at: at, expires: minute(at.AddDate(0, 0, pick(quiet, 60, 5)), at.AddDate(0, 0, 70))})
		}
		h.versions = append(h.versions, list...)
		other := minute(day(11, 1, 0), day(12, 30, 0))
		if rnd.IntN(5) == 0 {
			h.moved[id] = minute(day(11, 2, 0), day(11, 29, 0))
		}
		look := func(at time.Time) event {
			e := event{at: at, expires: other}
			n := -1
			for i, v := range list {
				if !v.at.After(at) {
					n = i
				}
			}
			switch x := rnd.IntN(10); {
			case (x < 6 || quiet) && n >= 0:
				e.leaf, e.expires = list[n].id, list[n].expires
			case x < 8 && n > 0:
				e.leaf, e.expires = list[n-1].id, list[n-1].expires
			case x == 9:
				e.failed = true
			}
			return e
		}
		var mine []*spot
		free := slices.Clone(names)
		for b := range rnd.IntN(4) {
			binding := fmt.Sprintf("%s.b%d", id, b)
			var at []*spot
			for range min(rnd.IntN(3), len(free)) {
				at = append(at, &spot{cert: id, name: free[0], host: hosts[0], binding: binding})
				free = free[1:]
			}
			if len(at) == 0 {
				at = append(at, &spot{cert: id, binding: binding})
			}
			var last time.Time
			for _, v := range list {
				if rnd.IntN(4) == 0 {
					continue
				}
				done := minute(v.at.Add(10*time.Minute), v.at.AddDate(0, 0, 12))
				if !done.Before(end) || !last.IsZero() && done.Sub(last) < 10*time.Minute {
					continue
				}
				if last = done; at[0].born.IsZero() {
					for _, s := range at {
						s.born = done.Add(-5 * time.Minute)
					}
				}
				if rnd.IntN(8) == 0 {
					h.attempts = append(h.attempts, attempt{binding, v.id, done.Add(-5 * time.Minute)})
					continue
				}
				for _, s := range at {
					s.events = append(s.events, event{at: done, leaf: v.id, expires: v.expires, delivered: true})
				}
			}
			if last.IsZero() {
				continue // Nothing was ever sent there.
			}
			gone := end
			if rnd.IntN(6) == 0 {
				gone = minute(last.Add(10*time.Minute), end.Add(time.Hour))
				h.removed[binding] = gone
			}
			for _, s := range at {
				for range pick(s.blind(), 0, rnd.IntN(6)) {
					// The check belongs to a delivery that has ended, and never to one that failed.
					if t := minute(start, end); t.Before(gone) && s.any(func(e event) bool { return e.delivered && e.at.Before(t) }) {
						if e := look(t); !e.failed && e.leaf != "" {
							s.events = append(s.events, e)
						}
					}
				}
				s.gone = h.removed[binding]
			}
			mine = append(mine, at...)
		}
		opened := map[string]bool{}
		for range rnd.IntN(5) {
			// The same name at another host is another place.
			name, host := names[rnd.IntN(len(names))], hosts[pick(rnd.IntN(3) == 0, 1, 0)]
			if opened[name+host] {
				continue
			}
			opened[name+host] = true
			born := time.Time{}
			if rnd.IntN(6) == 0 {
				born = minute(start, end.Add(-2*time.Hour))
			}
			var s *spot
			if n := slices.IndexFunc(mine, func(x *spot) bool { return x.name == name && x.host == host }); n >= 0 {
				if s = mine[n]; born.Before(s.born) {
					s.born = born
				}
				s.gone = time.Time{}
			} else {
				s = &spot{cert: id, name: name, host: host, born: born}
				mine = append(mine, s)
			}
			s.monitor = true
			var times []time.Time
			switch rnd.IntN(6) {
			case 0: // It never saw anything.
			case 1: // Not in November.
				times = []time.Time{minute(start, day(10, 31, 0)), end.Add(-time.Hour)}
			default:
				for range rnd.IntN(12) {
					times = append(times, minute(start, end))
				}
				times = append(times, minute(day(11, 20, 0), day(11, 30, 0)))
			}
			for _, t := range times {
				if !t.Before(born) {
					e := look(t)
					e.leaf = pick(e.failed, "", e.leaf)
					s.events = append(s.events, e)
				}
			}
		}
		for _, s := range mine {
			slices.SortStableFunc(s.events, func(x, y event) int { return x.at.Compare(y.at) })
			// One thing at a time, so that each delivery has one time.
			var kept []event
			for i, e := range s.events {
				if !e.delivered && slices.ContainsFunc(s.events, func(d event) bool { return d.delivered && !e.at.Before(d.at.Add(-6*time.Minute)) && !e.at.After(d.at) }) ||
					i > 0 && !e.delivered && s.events[i-1].at.Equal(e.at) {
					continue
				}
				kept = append(kept, e)
			}
			s.events = kept
		}
		h.spots = append(h.spots, mine...)
	}
	return h
}

// write records it. The order in which places are found depends on order.
func (h past) write(f facts, order *rand.Rand) {
	f.consumer("dev", "")
	f.did("test", "x", day(9, 1, 8), nil)
	real := map[string]string{"": ""}
	for _, id := range slices.Sorted(maps.Keys(h.certs)) {
		f.cert(id, "team_a")
		f.certs[id] = h.certs[id][0]
		f.exec(`UPDATE certificates SET names=? WHERE id=?`, store.JSONString(h.certs[id]), id)
	}
	for _, v := range h.versions {
		// The simulated leaf covers every name used by this certificate's services.
		real[v.id] = f.version(v.cert, "ord_", v.at, v.expires, h.certs[v.cert]...)
	}
	// The audit log is written in order of time.
	type record struct {
		at    time.Time
		event audit.Event
	}
	var log []record
	note := func(at time.Time, action, kind, id string, detail map[string]any) {
		log = append(log, record{at, audit.Event{Actor: "test", Action: action, ObjectType: kind, ObjectID: id, Detail: detail}})
	}
	for _, v := range h.versions {
		note(v.at, "version.issued", "certificate", v.cert, map[string]any{"version": real[v.id]})
	}
	spots := slices.Clone(h.spots)
	order.Shuffle(len(spots), func(i, j int) { spots[i], spots[j] = spots[j], spots[i] })
	// Every monitor has its own readings, in order of time.
	for i, s := range spots {
		if !s.monitor {
			continue
		}
		id := fmt.Sprintf("m%02d", i)
		f.watchAt(id, s.cert, s.host, s.name)
		if !s.born.IsZero() && s.binding == "" {
			note(s.born, "monitor.endpoint.created", "monitored_endpoint", id, map[string]any{"connectionChanged": false})
		}
		for _, e := range s.events {
			if !e.delivered {
				f.look(id, pick(e.failed, "unreachable", real[e.leaf]), e.expires, e.at)
				note(e.at, "job.succeeded", "job", fmt.Sprintf("job_%d", f.n), map[string]any{"kind": "monitor_probe"})
			}
		}
	}
	at := map[string][]*spot{}
	var bindings []string
	for _, s := range spots {
		if s.binding != "" {
			if at[s.binding] == nil {
				bindings = append(bindings, s.binding)
			}
			at[s.binding] = append(at[s.binding], s)
		}
	}
	for i, b := range bindings {
		var names []string
		for _, s := range at[b] {
			if !s.blind() {
				names = append(names, s.name)
			}
		}
		place, cert := fmt.Sprintf("b%02d", i), at[b][0].cert
		type put struct {
			at      time.Time
			version string
			failed  bool
		}
		var puts []put
		for _, e := range at[b][0].events {
			if e.delivered {
				puts = append(puts, put{e.at, e.leaf, false})
			}
		}
		for _, a := range h.attempts {
			if a.binding == b {
				puts = append(puts, put{a.at.Add(5 * time.Minute), a.version, true})
			}
		}
		slices.SortFunc(puts, func(x, y put) int { return x.at.Compare(y.at) })
		var sent []delivery
		for _, p := range puts {
			if !p.failed {
				d := f.put(place, cert, real[p.version], p.at, names...)
				sent = append(sent, d)
				note(p.at, "deployment.state", "deployment", d.id, map[string]any{"to": "succeeded", "stage": "bound"})
				continue
			}
			d := delivery{id: "dep_" + place + "_" + p.version, version: real[p.version], consumer: "dev", certificate: cert, binding: place, at: p.at.Add(-5 * time.Minute), state: "failed", place: store.BindPlanned}
			for _, name := range names {
				d.endpoints = append(d.endpoints, endpoint(hosts[0], name)...)
			}
			if len(sent) == 0 {
				f.exec(`DELETE FROM bindings WHERE id=?`, place)
				f.binding(place, "dev", cert, d.endpoints...)
			}
			f.deliver(d)
			note(p.at, "deployment.state", "deployment", d.id, map[string]any{"to": "failed", "stage": "planned"})
		}
		for _, s := range at[b] {
			for _, e := range s.events {
				if e.delivered || e.failed || s.monitor {
					continue
				}
				var by delivery
				for _, d := range sent {
					if d.at.Before(e.at) {
						by = d
					}
				}
				by.endpoints = endpoint(hosts[0], s.name)
				f.saw(by, real[e.leaf], e.at)
				note(e.at, "binding.probed", "binding", by.binding, f.probeDetail(by, real[e.leaf]))
			}
		}
		if gone, ok := h.removed[b]; ok {
			f.exec(`DELETE FROM bindings WHERE id=?`, place)
			note(gone, "binding.removed", "binding", place, map[string]any{})
		}
	}
	for id, at := range h.moved {
		f.exec(`UPDATE certificates SET owner_team_id='team_b' WHERE id=?`, id)
		note(at, "certificate.owner_team_changed", "certificate", id, map[string]any{"from": "team_a", "to": "team_b"})
	}
	slices.SortStableFunc(log, func(x, y record) int { return x.at.Compare(y.at) })
	for _, e := range log {
		f.clk.Set(e.at)
		f.tx(func(tx *sql.Tx) error { return f.audit.AppendTx(f.t.Context(), tx, e.event) })
	}
}

// ours leaves only what happened while the certificates were in the report.
func (h past) ours() past {
	h.spots = slices.Clone(h.spots)
	for i, s := range h.spots {
		s = new(*s)
		h.spots[i], s.events = s, slices.Clone(s.events)
		if at, ok := h.moved[s.cert]; ok {
			s.events = slices.DeleteFunc(s.events, func(e event) bool { return !e.at.Before(at) })
			if s.gone.IsZero() || s.gone.After(at) {
				s.gone = at
			}
		}
	}
	return h
}

// TestStatementsHaveReadings generates histories and holds each statement
// against the raw events of the places. The order of the places in the
// database must not change a word.
func TestStatementsHaveReadings(t *testing.T) {
	calm, down, lapsed, dated, since := 0, 0, 0, 0, 0
	t.Run("histories", func(t *testing.T) {
		for seed := range uint64(60) {
			t.Run(fmt.Sprint(seed), func(t *testing.T) {
				h := random(rand.New(rand.NewPCG(seed, 11)))
				var first string
				for n := range uint64(2) {
					f := facts{newFixture(t), map[string]string{}}
					h.write(f, rand.New(rand.NewPCG(seed, 12+n)))
					f.clk.Set(day(12, 1, 7))
					r := f.build(f.definition(ScopeTeam), "2026-11")
					head, page, _ := plain(t, r)
					if n > 0 {
						if page != first {
							t.Errorf("another order of places says\n%s\ninstead of\n%s", page, first)
						}
						continue
					}
					first = page
					h.ours().check(t, r, head, page)
					if strings.Contains(head, "in order") {
						calm++
					}
					down, lapsed = down+len(r.Down), lapsed+len(r.Lapsed)+len(r.Unknown)
					for _, l := range slices.Concat(r.Lapsed, r.Unknown) {
						if l.Since != nil {
							since++
						}
					}
					for _, x := range r.Rows {
						if x.At != nil {
							dated++
						}
					}
				}
			})
		}
	})
	// The histories have to reach every kind of statement.
	if calm == 0 || down == 0 || lapsed == 0 || dated == 0 || since == 0 {
		t.Errorf("in order %d, interruptions %d, expired %d, seen since %d, replaced %d", calm, down, lapsed, since, dated)
	}
}

// said is what the report says about the start and the end of an interruption.
func said(r *Report, d *Interruption) (start, over time.Time) {
	if at := cmp.Or(d.End, d.Until); at != nil {
		return d.Start, *at
	}
	return d.Start, r.At
}

// tells says whether an interruption tells what happened at a place after a
// certificate expired there at t.
func tells(r *Report, d *Interruption, s *spot, t time.Time) bool {
	next := r.At
	for _, e := range s.events {
		if e.valid() && e.at.After(t) {
			next = e.at
			break
		}
	}
	start, over := said(r, d)
	return d.Expired.Equal(t) || start.Before(next) && over.After(t)
}

func (h past) check(t *testing.T, r *Report, head, page string) {
	t.Helper()
	defer func() {
		if t.Failed() {
			h.log(t, r, head+"\n"+page)
		}
	}()
	from, to := r.Period.From, r.Period.To
	in := func(at time.Time) bool { return !at.Before(from) && at.Before(to) }
	of := func(cert string) (out []*spot) {
		for _, s := range h.spots {
			if s.cert == cert {
				out = append(out, s)
			}
		}
		return out
	}
	called := func(name string) (out []*spot) {
		for _, s := range h.spots {
			// A place without an address has the name of its certificate.
			if cmp.Or(s.name, h.certs[s.cert][0]) == name {
				out = append(out, s)
			}
		}
		return out
	}
	// A binding without an address cannot be checked. If it is the only one, the
	// monitors stand for it.
	checkable := func(list []*spot) []*spot {
		bound, watched := 0, 0
		for _, s := range list {
			if s.binding != "" {
				bound++
			} else {
				watched++
			}
		}
		return slices.DeleteFunc(slices.Clone(list), func(s *spot) bool { return s.blind() && bound == 1 && watched > 0 })
	}

	// ---- interruptions
	for _, d := range r.Down {
		_, over := said(r, d)
		began, ended, lost, still := d.Found, false, false, false
		for _, s := range called(d.Name) {
			last := time.Time{}
			for _, e := range s.events {
				// Only a check sees what a place shows.
				if e.expired() && !e.delivered && !e.at.Before(d.Start) && !e.at.After(over) {
					last = e.at
				}
				began = began || !e.delivered && e.at.Before(d.Expired) && e.expires.Equal(d.Expired)
				ended = ended || e.valid() && e.at.Equal(over)
			}
			if last.IsZero() {
				continue
			}
			lost = lost || last.Equal(over)
			repaired := s.any(func(e event) bool { return e.valid() && e.at.After(last) && !e.at.After(over) })
			still = still || !repaired
			if d.End != nil && !repaired {
				t.Errorf("%s is said to be repaired, but nothing at %s%s says so", d.Name, s.name, s.host)
			}
		}
		switch {
		case !began:
			t.Errorf("no check saw %s before it expired, but it is said to begin then", d.Name)
		case d.End != nil && !ended:
			t.Errorf("nothing at %s happened at the end %s", d.Name, over)
		case d.Until != nil && !d.Left && !lost:
			t.Errorf("no check saw %s at %s", d.Name, over)
		case d.End == nil && d.Until == nil && !still:
			t.Errorf("%s is said to go on, but it does not", d.Name)
		}
	}
	for _, s := range h.spots {
		for i, e := range s.events {
			if !e.expired() || !in(e.at) || e.delivered {
				continue
			}
			if !slices.ContainsFunc(r.Down, func(d *Interruption) bool {
				start, over := said(r, d)
				return d.Name == s.name && !e.at.Before(start) && !e.at.After(over)
			}) {
				t.Errorf("the report leaves out that %s was expired at %s", s.name, e.at)
			}
			if regexp.MustCompile(`(It is|Both are|All are) repaired\.`).MatchString(head) && !slices.ContainsFunc(s.events[i+1:], event.valid) {
				t.Errorf("repaired, but nobody saw that at %s%s", s.name, s.host)
			}
		}
	}

	for _, d := range r.Down {
		start, over := said(r, d)
		if start.Before(from) {
			start = from
		}
		if over.After(to) {
			over = to
		}
		if over.Before(start) || !start.Before(to) {
			t.Errorf("%s from %s to %s is not in this period", d.Name, d.Start, over)
		}
		if (d.Minutes == 0) != over.Equal(start) || math.Abs(float64(d.Minutes)-over.Sub(start).Minutes()) > 1 {
			t.Errorf("%s lasted %s, but it says %d minutes", d.Name, over.Sub(start), d.Minutes)
		}
	}
	// The line of an interruption has the date of that place.
	for _, x := range r.Rows {
		if at := cmp.Or(x.At, x.Since, x.Issued); x.Down != nil && (at == nil) != (x.Down.End == nil) || x.Down != nil && at != nil && !at.Equal(*x.Down.End) {
			t.Errorf("%s was repaired at %s, but its line says %s", x.Down.Name, x.Down.End, at)
		}
	}
	// What expired at a place is said, as an interruption of that name or as an expiry.
	for _, c := range r.Certificates {
		for _, s := range of(c.id) {
			for _, e := range s.events {
				last, _ := s.before(e.expires)
				if !e.valid() || !in(e.expires) || !last.expires.Equal(e.expires) || !s.exists(e.expires, e.expires.Add(1)) {
					continue
				}
				if s.any(func(x event) bool { return x.valid() && x.at.Equal(e.expires) }) {
					continue // Replaced in that minute.
				}
				name := cmp.Or(s.name, h.certs[s.cert][0])
				if !slices.ContainsFunc(r.Down, func(d *Interruption) bool { return d.Name == name && tells(r, d, s, e.expires) }) &&
					!slices.ContainsFunc(slices.Concat(r.Lapsed, r.Unknown), func(l Lapse) bool {
						return l.cert == c && l.At.Equal(e.expires) && (strings.Contains(l.Name, name) || !slices.ContainsFunc(r.Down, func(d *Interruption) bool { return d.Certificate == c }))
					}) {
					t.Errorf("the report leaves out that the certificate at %s %s expired at %s", name, s.host, e.expires)
				}
			}
		}
	}

	// ---- the all-clear, and how many were checked
	checked := 0
	for _, c := range r.Certificates {
		list := checkable(slices.DeleteFunc(of(c.id), func(s *spot) bool { return !s.exists(from, to) }))
		ok := len(list) > 0
		for _, s := range list {
			e, known := s.before(to)
			ok = ok && known && !e.delivered && in(e.at) && e.leaf != ""
		}
		if ok {
			checked++
		} else if strings.Contains(head, "in order") {
			t.Errorf("in order, but not every place of %s was checked", c.id)
		}
	}
	if r.Seen != checked || r.Checkable != len(r.Certificates) {
		t.Errorf("%d of %d checked, but it was %d of %d", r.Seen, r.Checkable, checked, len(r.Certificates))
	}
	if strings.Contains(head, "in order") || strings.Contains(head, "No certificate in use expired") || strings.Contains(head, "We know of no certificate") && len(r.Unknown) == 0 {
		for _, s := range h.spots {
			for _, e := range s.events {
				if last, _ := s.before(e.expires); in(e.expires) && s.exists(e.expires, e.expires.Add(1)) && e.valid() && last.expires.Equal(e.expires) {
					t.Errorf("none expired, but the last one known at %s%s did at %s", s.name, s.host, e.expires)
				}
			}
		}
	}

	// ---- expired: from when on another one is known at every place
	for _, l := range slices.Concat(r.Lapsed, r.Unknown) {
		if !slices.ContainsFunc(h.versions, func(v issued) bool { return v.cert == l.cert.id && v.expires.Equal(l.At) }) &&
			!slices.ContainsFunc(of(l.cert.id), func(s *spot) bool { return s.any(func(e event) bool { return e.expires.Equal(l.At) }) }) {
			t.Errorf("nothing expired at %s", l.At)
		}
		on := cmp.Or(l.End, l.Since)
		if on == nil {
			continue
		}
		dated := false
		for _, s := range of(l.cert.id) {
			dated = dated || s.any(func(e event) bool { return e.valid() && e.at.Equal(*on) && e.delivered == (l.End != nil) })
			// If one place showed it, the others are named.
			if slices.ContainsFunc(r.Down, func(d *Interruption) bool { return d.Certificate == l.cert }) && !strings.Contains(l.Name, cmp.Or(s.name, h.certs[s.cert][0])) {
				continue
			}
			held, known := s.before(l.At)
			if !s.exists(l.At, l.At.Add(1)) || s.binding != "" && !known {
				continue // The certificate was not there yet.
			}
			if !(known && held.expires.After(l.At)) && !s.any(func(e event) bool { return e.valid() && !e.at.Before(l.At) && !e.at.After(*on) }) {
				t.Errorf("a valid one everywhere since %s, but not at %s%s%s", on, s.name, s.host, s.binding)
			}
		}
		if !dated {
			t.Errorf("nothing happened at %s", on)
		}
	}

	// ---- replaced
	for _, x := range r.Rows {
		if x.At == nil || x.Down != nil {
			continue
		}
		supported := false
		for _, v := range h.versions {
			if v.cert != x.Certificate.id {
				continue
			}
			all, last, seen, late := true, time.Time{}, true, false
			next := r.At
			for _, w := range h.versions {
				if w.cert == v.cert && w.at.After(v.at) && w.at.Before(next) {
					next = w.at
				}
			}
			var there []*spot
			for _, s := range of(v.cert) {
				n := slices.IndexFunc(s.events, func(e event) bool { return e.delivered && e.leaf == v.id })
				if n >= 0 {
					if at := s.events[n].at; at.After(last) {
						last = at
					}
					if held, ok := s.before(s.events[n].at); ok && held.leaf != v.id && held.expires.Before(s.events[n].at) {
						late = true
					}
				} else if s.binding != "" && s.exists(next, next.Add(1)) {
					all = false
				}
			}
			if !last.Equal(*x.At) {
				continue
			}
			until := r.At
			for _, s := range of(v.cert) {
				if s.exists(last, until) {
					there = append(there, s)
				}
			}
			for _, s := range checkable(there) {
				if s.monitor && s.binding == "" && !s.exists(last, next) {
					continue
				}
				seen = seen && (s.any(func(e event) bool { return !e.delivered && e.leaf == v.id }) || !s.exists(last, next.Add(1)))
			}
			if all && (!x.Seen || seen) && (x.Late || !late) {
				supported = true
			}
		}
		if !supported {
			t.Errorf("replaced at %s (seen %v, late %v), but the deliveries do not say so", x.At, x.Seen, x.Late)
		}
	}
	for _, x := range r.Rows {
		if x.Issued == nil {
			continue
		}
		for _, v := range h.versions {
			if v.cert != x.Certificate.id || !v.at.Equal(*x.Issued) {
				continue
			}
			sees := func(e event) bool { return !e.delivered && e.leaf == v.id }
			for _, name := range x.SeenAt {
				if !slices.ContainsFunc(called(name), func(s *spot) bool { return s.any(sees) }) {
					t.Errorf("%s was never seen at %s", v.id, name)
				}
			}
			for _, name := range x.Missing {
				if list := called(name); len(list) > 0 && !slices.ContainsFunc(list, func(s *spot) bool { return !s.any(sees) }) {
					t.Errorf("%s was seen at %s", v.id, name)
				}
			}
			if x.Since != nil {
				for _, s := range checkable(slices.DeleteFunc(of(v.cert), func(s *spot) bool { return !s.exists(v.at, r.At) })) {
					if !s.any(func(e event) bool { return sees(e) && !e.at.After(*x.Since) }) && s.gone.IsZero() && s.born.Before(*x.Since) {
						t.Errorf("%s seen everywhere since %s, but not at %s%s", v.id, x.Since, s.name, s.host)
					}
				}
			}
		}
	}

	// ---- nothing to do, and valid all the time
	quiet := 0
	for id := range h.certs {
		if _, gone := h.moved[id]; gone {
			continue
		}
		if !slices.ContainsFunc(h.versions, func(v issued) bool { return v.cert == id && in(v.at) }) &&
			slices.ContainsFunc(h.versions, func(v issued) bool { return v.cert == id && v.at.Before(from) && !v.expires.Before(to) }) &&
			!slices.ContainsFunc(of(id), func(s *spot) bool { return s.any(func(e event) bool { return in(e.at) && e.expired() }) }) {
			quiet++
		}
	}
	for text, enough := range map[string]func(n int) bool{
		`(?i)\b(\w+) (?:one )?(?:was|were) not due and stayed valid`: func(n int) bool { return n <= quiet },
		`(All of them|It) stayed valid`:                              func(int) bool { return quiet >= r.Total },
		`(None) was due (?:for|in November)`:                         func(int) bool { return quiet >= r.Total },
	} {
		for _, m := range regexp.MustCompile(text).FindAllStringSubmatch(head+" "+page, -1) {
			n := 1
			for i := 2; i <= 12; i++ {
				if strings.EqualFold(m[1], (english{}).num(i)) {
					n = i
				}
			}
			if !enough(n) {
				t.Errorf("%q, but only %d were quiet", m[0], quiet)
			}
		}
	}

	// ---- certificates are counted as certificates
	for _, m := range regexp.MustCompile(`(?i)\b(\w+)( of \w+)? certificates\b`).FindAllStringSubmatch(head+" "+page, -1) {
		for n := len(h.certs) + 1; n <= 20; n++ {
			if strings.EqualFold(m[1], (english{}).num(n)) {
				t.Errorf("%q, but there are %d", m[0], len(h.certs))
			}
		}
	}
}

func (h past) log(t *testing.T, r *Report, text string) {
	stamp := func(at time.Time) string {
		return pick(at.IsZero(), "-", at.In(r.loc).Format("02 Jan 15:04"))
	}
	t.Log(text)
	for _, v := range h.versions {
		t.Logf("%s %s issued, until %s", stamp(v.at), v.id, stamp(v.expires))
	}
	for _, s := range h.spots {
		t.Logf("%s %s %s from %s until %s, monitor %v", s.cert, cmp.Or(s.host, s.name), s.binding, stamp(s.born), stamp(s.gone), s.monitor)
		for _, e := range s.events {
			t.Logf("    %s %s until %s%s", stamp(e.at), pick(e.failed, "no answer", cmp.Or(e.leaf, "another")), stamp(e.expires), pick(e.delivered, ", delivered", ""))
		}
	}
	for _, a := range h.attempts {
		t.Logf("%s %s to %s failed", stamp(a.at), a.version, a.binding)
	}
	for id, at := range h.moved {
		t.Logf("%s %s left", stamp(at), id)
	}
}

// Dropping repeated readings changes nothing that is said.
func TestRepeatedReadingsSayNothingNew(t *testing.T) {
	rnd := rand.New(rand.NewPCG(1, 12))
	cuts := []time.Time{day(11, 1, 0), day(11, 6, 0), day(11, 15, 0), day(12, 1, 0)}
	expires := map[string]time.Time{"a": day(11, 9, 0), "b": day(11, 20, 0), "c": day(12, 20, 0), "": {}}
	dropped := 0
	for range 2000 {
		full := &place{name: "app.example.test"}
		leaf, now := "a", day(10, 20, 0)
		for range rnd.IntN(60) {
			now = now.Add(time.Duration(1+rnd.IntN(30)) * time.Hour)
			if rnd.IntN(8) == 0 {
				leaf = []string{"a", "b", "c", ""}[rnd.IntN(4)]
			}
			full.readings = append(full.readings, reading{now, leaf, expires[leaf], leaf != "" && rnd.IntN(12) == 0})
		}
		thin := &place{name: full.name, readings: slices.Clone(full.readings)}
		thin.thin(cuts)
		dropped += len(full.readings) - len(thin.readings)
		b := &builder{Report: &Report{At: cmp.Or(now, cuts[3])}}
		say := func(p *place) (out []any) {
			for _, d := range b.stretches(p, span{}) {
				out = append(out, d.Start, d.over(b.At), d.Found, d.Delivered, d.Seen)
			}
			for _, t := range slices.Concat(cuts, []time.Time{expires["a"], expires["b"]}) {
				r, ok := p.known(t)
				out = append(out, r.leaf, r.at.Before(cuts[0]), ok)
				if !ok || r.expires.Equal(t) {
					out = append(out, p.replaced(t)) // Only an expiry at this place asks for it.
				}
			}
			for l := range expires {
				if l != "" {
					first, last, ok := p.saw(l)
					out = append(out, fmt.Sprint(l, first, last, ok))
				}
			}
			slices.SortFunc(out[len(out)-3:], func(x, y any) int { return strings.Compare(x.(string), y.(string)) })
			return out
		}
		if x, y := say(full), say(thin); !reflect.DeepEqual(x, y) {
			t.Fatalf("full %v\nthin %v", x, y)
		}
	}
	if dropped == 0 {
		t.Error("nothing was dropped")
	}
}
