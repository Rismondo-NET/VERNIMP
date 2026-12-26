package customer

import (
	"cmp"
	"context"
	"database/sql"
	"maps"
	"math"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/reports"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// Facts are what page 1 says. They come only from recorded versions, alerts
// and the readings of each place.
//
// Three kinds are kept apart. A replacement is a new version that reached its
// places. A lapse is an old version that expired before that. An interruption
// is a stretch in which a check saw an expired certificate. A lapse alone never
// becomes an interruption.
type Facts struct {
	Rows   []*Replacement
	Down   []*Interruption
	Lapsed []Lapse
	// Unknown are versions that expired after a new one was issued, without a
	// record of when the new one was put in place.
	Unknown []Lapse
	Marks   []Mark
	Asks    []Ask
	Open    []Point // What the provider still has to finish.
	Total   int     // Certificates of servers and services in this report.
	Devices DeviceCounts
	New     int // Issued for the first time in the period.
	// Seen of Checkable were seen live at all their places in the period.
	Seen, Checkable int
	// Due is what the provider replaces in the next period, and Theirs what the
	// reader's own systems renew. What the reader has to do is under Asks.
	Due, Theirs int
	// Left of this period, if it has not ended.
	StillDue int
	// Former certificates left this report, Later ones came after the period.
	Former, Later int
}

// Replacement is one certificate replaced in the period.
type Replacement struct {
	Certificate *Certificate
	Name        string
	// Only a delivery says when a certificate was put in place. Without one,
	// Issued is set, and Since from when on checks have seen it at every place.
	At, Since, Issued *time.Time
	Old               *time.Time // Until when the replaced certificate was valid.
	Seen              bool       // A live check saw the new certificate at every place.
	SeenAt, Missing   []string   // The places where one did, and did not.
	Late              bool       // It was delivered after the old one expired, at one place at least.
	Tried             *time.Time // The first attempt that failed.
	Down              *Interruption
}

// day is where the graphic shows it.
func (x *Replacement) day() *time.Time { return cmp.Or(x.At, x.Since, x.Issued) }

// Spare is how many days were left on the old certificate, or at least left if
// only checks say that the new one was there.
func (x *Replacement) Spare() (int, bool) {
	at := cmp.Or(x.At, x.Since)
	if at == nil || x.Old == nil || x.Late || x.Old.Before(*at) {
		return 0, false
	}
	days := int(x.Old.Sub(*at).Hours() / 24)
	return days, x.At != nil || days > 0
}

// Interruption is one stretch in which a service showed an expired certificate,
// as checks saw it. Minutes counts only this period.
type Interruption struct {
	Key         string // The same stretch has the same key in every report.
	Name        string
	Label       string // What the reader calls it, if somebody entered that.
	unnamed     string // How to refer in prose to a service with no retained name.
	Certificate *Certificate
	// Start is the expiry if a check saw the certificate before it, too. With
	// Found it is the first check that saw it.
	Start, Expired time.Time
	Found          bool
	End            *time.Time // Nil: not repaired, or not known.
	Delivered      bool       // End is a delivery. Otherwise it is the next check.
	Seen           bool       // A check saw a valid certificate afterwards.
	// Until is set if nobody knows how it went on: the certificate left this
	// report then, or it is the last check that saw it.
	Until   *time.Time
	Left    bool
	Minutes int
	last    time.Time // The last check that saw it.
}

// Lapse is a certificate that expired before it was replaced, without a check
// that saw it in use.
type Lapse struct {
	Name string
	At   time.Time
	// End is when a delivery replaced it. Without one, Since is when a check
	// first saw a valid one, and Issued when the next version was issued.
	End, Since, Issued *time.Time
	Left               *time.Time // The certificate left this report before it was replaced.
	cert               *Certificate
}

// certificates counts each one once, however often it expired.
func certificates(list []Lapse) int {
	seen := map[any]bool{}
	for _, l := range list {
		if l.cert != nil {
			seen[l.cert] = true
		} else {
			seen[l.Name] = true
		}
	}
	return len(seen)
}

// Mark is a leaked key or a revoked certificate in use that is over.
type Mark struct {
	Kind, Name string
	At         time.Time
	Moved      bool
}

// Ask is something only the reader can do.
type Ask struct {
	By        *time.Time // Nil: now.
	What, Why string
	Name      string // Empty for the one about all devices that did not renew.
	// Approve: the provider replaces it after the reader agreed. Otherwise the
	// reader renews it.
	Approve bool
}

// reading is one thing that is known about a place: a check saw a certificate
// there, or a delivery put one there. Without a leaf the check failed.
type reading struct {
	at        time.Time
	leaf      string
	expires   time.Time
	delivered bool
}

func (r reading) expired() bool {
	return r.leaf != "" && !r.expires.IsZero() && !r.at.Before(r.expires)
}
func (r reading) valid() bool { return r.leaf != "" && !r.expired() }

// place is one address of a certificate, or a place without an address that a
// check can open. Its readings are in order of time, and everything the report
// says about it comes from them.
type place struct {
	name     string
	bound    bool // Deliveries go there. Otherwise somebody watches it.
	blind    bool // It has no address.
	life     span // When the certificate was meant for it, as far as known.
	readings []reading
	arrivals []arrival
}

// arrival is a delivery until its time is known: the first check that saw the
// certificate while the delivery was running, or else its end.
type arrival struct {
	version
	begun, done time.Time
}

// known is the last thing that is known before t.
func (p *place) known(t time.Time) (out reading, ok bool) {
	for _, r := range p.readings {
		if !r.at.Before(t) {
			break
		}
		if r.leaf != "" {
			out, ok = r, true
		}
	}
	return out, ok
}

// replaced is the first valid certificate that is known from t on.
func (p *place) replaced(t time.Time) reading {
	for _, r := range p.readings {
		if !r.at.Before(t) && r.valid() {
			return r
		}
	}
	return reading{}
}

// saw is when checks saw a certificate for the first and the last time.
func (p *place) saw(leaf string) (first, last time.Time, ok bool) {
	for _, r := range p.readings {
		if r.leaf == leaf && !r.delivered {
			if !ok {
				first = r.at
			}
			last, ok = r.at, true
		}
	}
	return first, last, ok
}

func (p *place) sort() {
	slices.SortStableFunc(p.readings, func(x, y reading) int {
		if n := x.at.Compare(y.at); n != 0 || x.delivered == y.delivered {
			return n
		}
		return pick(x.delivered, -1, 1)
	})
}

// settle adds the deliveries.
func (p *place) settle() {
	p.sort()
	for _, a := range p.arrivals {
		at := a.done
		for _, r := range p.readings {
			if r.leaf == a.fingerprint && !r.delivered && !r.at.Before(a.begun) && r.at.Before(at) {
				at = r.at
				break
			}
		}
		p.readings = append(p.readings, reading{at, a.fingerprint, a.expires, true})
	}
	p.arrivals = nil
	p.sort()
}

// thin drops readings that repeat both neighbours. None is dropped at an expiry
// or at a cut, so nothing that is said changes.
func (p *place) thin(cuts []time.Time) {
	same := func(x, y reading) bool {
		return !x.delivered && !y.delivered && x.leaf == y.leaf && x.expires.Equal(y.expires) && x.expired() == y.expired()
	}
	kept := p.readings[:0]
	for _, r := range p.readings {
		n := len(kept)
		if n > 1 && same(kept[n-2], kept[n-1]) && same(kept[n-1], r) &&
			!slices.ContainsFunc(cuts, func(t time.Time) bool { return kept[n-2].at.Before(t) && !r.at.Before(t) }) {
			kept[n-1] = r
			continue
		}
		kept = append(kept, r)
	}
	p.readings = slices.Clip(kept)
}

// checkable are the places that have to be seen in a time: all that existed in
// it, whether or not anybody looked. A watched address stands for the only place
// of deliveries if that has no address.
func checkable(list []*place, from, to time.Time) (out []*place) {
	bound, blind := 0, 0
	for _, p := range list {
		if p.life.overlaps(Period{From: from, To: to}) {
			out, bound = append(out, p), bound+pick(p.bound, 1, 0)
			blind += pick(p.blind, 1, 0)
		}
	}
	if bound == 1 && blind == 1 && len(out) > 1 {
		out = slices.DeleteFunc(out, func(p *place) bool { return p.blind })
	}
	return out
}

func (b *builder) facts(ctx context.Context) error {
	places, err := b.places(ctx)
	if err != nil {
		return err
	}
	for _, id := range keys(b.byID) {
		c := b.byID[id]
		// A device has no place, and what it did not renew is counted. One that had
		// a place in the period keeps what was seen there.
		if !c.device || len(places[id]) > 0 {
			b.history(c, places[id])
		}
		if c.former {
			b.Former++
			continue
		}
		if c.device {
			continue
		}
		b.Checkable++
		if b.checked(c, places[id]) {
			b.Seen++
		}
	}
	b.Total, b.Later = len(b.Certificates), len(b.later)
	for _, id := range keys(b.monitors) {
		s := b.monitors[id]
		if s.cert != nil {
			continue
		}
		list := places["service:"+s.id]
		if len(checkable(list, b.Period.From, b.Period.To)) > 0 {
			b.Checkable++
		}
		if b.checked(nil, list) {
			b.Seen++
		}
		down := b.interruptions(nil, "service:"+s.id, list)
		for _, d := range down {
			x := &Replacement{Name: d.Name, Seen: d.Seen, Down: d}
			x.At, x.Since = d.repaired()
			b.Rows = append(b.Rows, x)
		}
		b.expiries(nil, list, down)
	}
	when := func(x *Replacement) time.Time {
		if at := x.day(); at != nil {
			return *at
		}
		return x.Down.Start
	}
	slices.SortStableFunc(b.Rows, func(x, y *Replacement) int {
		if n := when(x).Compare(when(y)); n != 0 {
			return n
		}
		return strings.Compare(x.Name, y.Name)
	})
	slices.SortStableFunc(b.Down, func(x, y *Interruption) int { return x.Start.Compare(y.Start) })
	for _, list := range [][]Lapse{b.Lapsed, b.Unknown} {
		slices.SortStableFunc(list, func(x, y Lapse) int { return x.At.Compare(y.At) })
	}
	if err := b.countDevices(ctx); err != nil {
		return err
	}
	b.marks()
	b.asks()
	b.openPoints()
	b.ahead()
	return nil
}

// checked says whether the last thing known about each place in this period is
// a check that saw a version of the certificate. The time decides whether a
// place passes, never whether it is one.
func (b *builder) checked(c *Certificate, list []*place) bool {
	all := checkable(list, b.Period.From, b.Period.To)
	return len(all) > 0 && !slices.ContainsFunc(all, func(p *place) bool {
		r, ok := p.known(b.Period.To)
		return !ok || r.delivered || r.at.Before(b.Period.From) ||
			c != nil && !slices.ContainsFunc(b.versions[c.id], func(v version) bool { return v.fingerprint == r.leaf })
	})
}

// places returns the readings of every place of every certificate, and of every
// watched service without one. A report has only readings of its own time.
func (b *builder) places(ctx context.Context) (map[string][]*place, error) {
	out := map[string][]*place{}
	type address struct {
		certificate, host, name string
		port                    int
	}
	known := map[address]*place{}
	at := func(certificate, host, name string, port int) address {
		host, name = strings.ToLower(host), strings.ToLower(name)
		return address{certificate, host, cmp.Or(name, host), port}
	}
	addresses := func(certificate string, p placedAt) (list []address) {
		for _, e := range p.endpoints {
			list = append(list, at(certificate, e.Host, e.SNI, e.Port))
		}
		if len(list) == 0 {
			list = []address{{certificate: certificate, host: "binding:" + p.binding}}
		}
		return list
	}
	expires := map[string]time.Time{}
	newest := map[[2]string]placedAt{}
	for _, id := range keys(b.versions) {
		for _, v := range b.versions[id] {
			expires[v.fingerprint] = v.expires
		}
		for _, v := range b.versions[id] {
			for _, p := range b.placed[v.id] {
				if old, ok := newest[[2]string{id, p.binding}]; !ok || !p.at.Before(old.at) {
					newest[[2]string{id, p.binding}] = p
				}
				done := p.updated
				if p.live != nil && p.live.Before(done) {
					done = *p.live
				}
				for _, a := range addresses(id, p) {
					x := known[a]
					if x == nil {
						x = &place{bound: true, blind: len(p.endpoints) == 0, life: span{from: p.at, to: p.at}}
						if !x.blind {
							x.name = shown(b.byID[id].names, a.name)
						}
						known[a], out[id] = x, append(out[id], x)
					}
					// It begins with the first delivery, also with one that failed.
					if p.at.Before(x.life.from) {
						x.life.from = p.at
					}
					if p.bound || p.result == "live" {
						x.arrivals = append(x.arrivals, arrival{v, p.at, done})
					}
				}
				for _, ep := range p.endpoints {
					for _, check := range p.probes {
						if check.matches(ep) && check.Error == "" && !expires[check.Served].IsZero() {
							x := known[at(id, ep.Host, ep.SNI, ep.Port)]
							x.readings = append(x.readings, reading{at: check.at, leaf: check.Served, expires: expires[check.Served]})
						}
					}
				}
			}
		}
	}
	// It ends when the binding was removed, or when its next delivery went to
	// other addresses.
	for _, id := range keys(b.versions) {
		for _, v := range b.versions[id] {
			for _, p := range b.placed[v.id] {
				last := newest[[2]string{id, p.binding}]
				for _, a := range addresses(id, p) {
					end := last.at
					if slices.Contains(addresses(id, last), a) {
						if end = b.At; b.bindings[p.binding] == id {
							end = time.Time{}
						} else if at, ok := b.ended[p.binding]; ok {
							end = at
						}
					}
					known[a].life = known[a].life.join(span{known[a].life.from, end})
				}
			}
		}
	}
	if err := b.watched(ctx, func(s *Service) *place {
		p := &place{name: s.Name, life: s.life}
		if s.cert == nil {
			out["service:"+s.id] = []*place{p}
			return p
		}
		// Only the whole address says that it is the place of a delivery. The
		// same name can lead to several servers.
		if same := known[at(s.cert.id, s.host, s.sni, s.Port)]; same != nil {
			same.name, same.life = cmp.Or(same.name, s.Name), same.life.join(s.life)
			return same
		}
		out[s.cert.id] = append(out[s.cert.id], p)
		return p
	}); err != nil {
		return nil, err
	}
	settled := map[string]bool{}
	settle := func(id string) {
		if id == "" || settled[id] {
			return
		}
		settled[id] = true
		cuts := []time.Time{b.Period.From, b.Period.To}
		for _, s := range b.spans(b.byID[id]) {
			cuts = append(cuts, s.from, s.to)
		}
		// What counts for a version is what was seen while it was the newest.
		for _, v := range b.versions[id] {
			cuts = append(cuts, v.at)
		}
		for _, p := range out[id] {
			p.settle()
			for _, r := range p.readings {
				if r.delivered {
					cuts = append(cuts, r.at)
				}
			}
		}
		for _, p := range out[id] {
			p.thin(cuts)
		}
	}
	// There can be a check for every six hours of more than a year. The
	// certificates come one after the other, so only one is in memory in full.
	last := ""
	if err := b.rows(ctx, func(rows *sql.Rows) error {
		var id, host, name, problem string
		var port int
		var checked int64
		var until sql.NullInt64
		var r reading
		if err := rows.Scan(&id, &host, &port, &name, &checked, &r.leaf, &until, &problem); err != nil {
			return err
		}
		if id != last {
			settle(last)
			last = id
		}
		p := known[at(id, host, name, port)]
		r.at = store.T(checked)
		if _, ok := b.during(b.byID[id], r.at); p == nil || !ok || b.byID[id].leftTeam() {
			return nil // Former team members use the collected checks above.
		}
		if problem != "" {
			r.leaf = ""
		}
		if r.expires = expires[r.leaf]; until.Valid {
			r.expires = store.T(until.Int64)
		}
		p.readings = append(p.readings, r)
		return nil
	}, `SELECT d.certificate_id,o.host,o.port,o.sni,o.checked_ms,o.served_leaf_fp,o.served_not_after_ms,o.error
		FROM json_each(?) wanted CROSS JOIN deployments d ON d.certificate_id=wanted.value CROSS JOIN observations o ON o.deployment_id=d.id
		WHERE o.checked_ms<=?`, b.ids, store.Ms(b.At)); err != nil {
		return nil, err
	}
	for _, id := range keys(out) {
		settle(id)
	}
	return out, nil
}

// arrival is the first delivery of a certificate, or -1.
func (p *place) arrival(leaf string) int {
	return slices.IndexFunc(p.readings, func(r reading) bool { return r.delivered && r.leaf == leaf })
}

// watched adds what the monitors saw to the place that of names for each. One
// that never saw anything has a place as well.
func (b *builder) watched(ctx context.Context, of func(*Service) *place) error {
	seen := map[string][]reading{}
	err := b.rows(ctx, func(rows *sql.Rows) error {
		var id, expires, job string
		var checked int64
		var r reading
		if err := rows.Scan(&id, &checked, &r.leaf, &expires, &job); err != nil {
			return err
		}
		r.at = store.T(checked)
		if !b.monitors[id].cert.proves(b.proof.jobs[job], r.at) {
			return nil
		}
		if expires != "" {
			var err error
			if r.expires, err = time.Parse(time.RFC3339Nano, expires); err != nil {
				return err
			}
		}
		if _, ok := b.during(b.monitors[id].cert, r.at); ok {
			seen[id] = append(seen[id], r)
		}
		return nil
	}, `SELECT o.endpoint_id,o.checked_ms,CASE WHEN o.status='observed' THEN o.fingerprint ELSE '' END,COALESCE(json_extract(o.facts,'$.notAfter'),''),o.job_id FROM monitored_endpoints e
		JOIN monitor_observations o ON o.endpoint_id=e.id AND o.revision=e.revision
		WHERE e.id IN (SELECT value FROM json_each(?)) AND `+store.MonitorStatus+`<>? AND o.checked_ms<=? ORDER BY o.endpoint_id,o.observation_id`,
		store.JSONString(keys(b.monitors)), store.MonitorNotChecked, store.Ms(b.At))
	if err != nil {
		return err
	}
	for _, id := range keys(b.monitors) {
		if b.monitors[id].cert.leftTeam() && len(seen[id]) == 0 {
			continue
		}
		// Not every reading is kept. The alert is then the record that a check
		// saw the expired certificate.
		for _, i := range b.Incidents {
			if i.service != id || i.Kind != "expired" || i.Before {
				continue
			}
			last := reading{}
			for _, r := range seen[id] {
				if r.at.Before(i.Opened) && r.leaf != "" {
					last = r
				}
			}
			if last.at = i.Opened; last.expired() {
				seen[id] = append(seen[id], last)
				slices.SortStableFunc(seen[id], func(x, y reading) int { return x.at.Compare(y.at) })
			}
		}
		p := of(b.monitors[id])
		p.readings = append(p.readings, seen[id]...)
	}
	return nil
}

// spans is when the report covers a certificate.
func (b *builder) spans(c *Certificate) []span {
	if c == nil || c.owned == nil && b.Scope != ScopeTeam {
		return []span{{}}
	}
	return c.owned
}

// stale is how old the newest check can be and still say how things are now.
const stale = 72 * time.Hour

// stretches finds the times in which checks of one place saw an expired
// certificate, within one span.
func (b *builder) stretches(p *place, in span) (out []*Interruption) {
	var open *Interruption
	var before, last reading // The last check with a certificate, and the last one at all.
	var put reading          // A delivery since the last check.
	for _, r := range p.readings {
		switch {
		case !in.has(r.at):
			continue
		case r.delivered:
			if put.leaf == "" && r.valid() {
				put = r
			}
			continue
		case r.expired():
			if open == nil {
				open = &Interruption{Name: p.name, Start: r.expires, Expired: r.expires}
				if before.leaf != r.leaf || put.leaf != "" && put.leaf != r.leaf {
					open.Start, open.Found = r.at, true
				}
				out = append(out, open)
			}
			open.last, put = r.at, reading{}
		case r.valid():
			if open != nil {
				if open.End, open.Seen = &r.at, true; put.leaf != "" {
					open.End, open.Delivered = new(put.at), true
				}
				open = nil
			}
			put = reading{}
		}
		if last = r; r.leaf != "" {
			before = r
		}
	}
	switch {
	case open == nil:
	case put.leaf != "":
		open.End, open.Delivered = new(put.at), true
	case !in.to.IsZero():
		open.Until, open.Left = &in.to, true
	case !p.life.to.IsZero() || last.leaf == "" || b.At.Sub(last.at) > stale:
		open.Until = &before.at
	}
	return out
}

// called is the name a reader knows a place by.
func (b *builder) called(c *Certificate, p *place) string {
	if p.name != "" && !strings.HasPrefix(p.name, "*.") {
		return p.name
	}
	if c != nil {
		return b.Title(c)
	}
	return b.T("internal")
}

// interruptions joins the stretches of the places that a reader knows by the
// same name, and keeps those within the period.
func (b *builder) interruptions(c *Certificate, key string, places []*place) (out []*Interruption) {
	byName := map[string][]*Interruption{}
	for _, in := range b.spans(c) {
		for _, p := range places {
			for _, d := range b.stretches(p, in) {
				d.Name, d.Certificate, d.Key = b.called(c, p), c, key
				if c.unnamedFormer() {
					d.unnamed = b.T("former.service")
				}
				if c != nil {
					d.Key += "/" + d.Name
				}
				byName[d.Name] = append(byName[d.Name], d)
			}
		}
	}
	for _, name := range keys(byName) {
		list := byName[name]
		slices.SortStableFunc(list, func(x, y *Interruption) int { return x.Start.Compare(y.Start) })
		var merged []*Interruption
		for _, d := range list {
			if n := len(merged); n > 0 {
				if m := merged[n-1]; !d.Start.After(m.over(b.At)) {
					m.join(d, b.At)
					continue
				}
			}
			merged = append(merged, d)
		}
		for _, d := range merged {
			// The time of its end does not belong to it, the last check that saw it does.
			from, to := d.Start, d.over(b.At)
			if !from.Before(b.Period.To) || !to.After(b.Period.From) && d.last.Before(b.Period.From) {
				continue
			}
			if from.Before(b.Period.From) {
				from = b.Period.From
			}
			if to.After(b.Period.To) {
				to = b.Period.To
			}
			// Seen once is not a duration.
			if d.Minutes = 0; to.After(from) {
				d.Minutes = max(1, int(math.Round(to.Sub(from).Minutes())))
			}
			d.Key += "@" + strconv.FormatInt(d.Start.Unix(), 10)
			out = append(out, d)
		}
	}
	b.Down = append(b.Down, out...)
	return out
}

// join adds what happened at another place with the same name. It is over when
// it is over at each of them.
func (d *Interruption) join(x *Interruption, now time.Time) {
	end := d
	if x.over(now).After(d.over(now)) {
		end = x
	}
	last := d.last
	if x.last.After(last) {
		last = x.last
	}
	switch {
	case d.open() || x.open():
		d.End, d.Until, d.Left = nil, nil, false
	case d.Left || x.Left:
		d.End, d.Until, d.Left = nil, cmp.Or(pick(d.Left, d.Until, nil), x.Until), true
	case d.Until != nil || x.Until != nil:
		d.End, d.Until = nil, &last
	default:
		d.End, d.Delivered = end.End, end.Delivered
	}
	d.Seen, d.last = d.Seen && x.Seen, last
}

// repaired is when it ended: by a delivery, or as the next check saw it.
func (d *Interruption) repaired() (at, since *time.Time) {
	if d.Delivered {
		return d.End, nil
	}
	return nil, d.End
}

// over is when it ended, or how long it is known to have lasted.
func (d *Interruption) over(now time.Time) time.Time {
	switch {
	case d.End != nil:
		return *d.End
	case d.Until != nil:
		return *d.Until
	}
	return now
}

// open says that the newest check still saw the expired certificate.
func (d *Interruption) open() bool { return d.End == nil && d.Until == nil }

// history follows one certificate from version to version.
func (b *builder) history(c *Certificate, places []*place) {
	list := b.versions[c.id]
	if c.since = b.At; len(list) > 0 {
		c.since = list[0].at
		if list[0].deleted > 0 {
			c.since = time.Time{}
		}
		// Nothing is said about a time in which it was not in this report.
		if in, ok := b.during(c, b.Period.From); !ok || !in.to.IsZero() && in.to.Before(b.Period.To) {
			c.since = b.At
		}
	}
	in := func(t time.Time) bool { _, ok := b.during(c, t); return ok }
	type use struct {
		v         version
		at        time.Time // Delivered at its last place, or else issued.
		delivered bool
		row       *Replacement
	}
	var uses []*use
	for n, v := range list {
		next := b.At
		if n+1 < len(list) {
			next = list[n+1].at
		}
		var tried *time.Time
		whole := true
		for _, p := range b.placed[v.id] {
			switch p.result {
			case "failed", "checkfailed", "restored":
				if tried == nil {
					tried = new(p.at)
				}
				fallthrough
			case "progress", "unconfirmed":
				// This or another delivery of the same version can have finished it.
				if !slices.ContainsFunc(b.placed[v.id], func(q placedAt) bool {
					return q.binding == p.binding && (q.bound || q.result == "live")
				}) {
					whole = false
				}
			}
		}
		u := &use{v: v, at: v.at}
		var old []time.Time // Until when the certificates before it were valid.
		late := false
		for _, p := range places {
			i := p.arrival(v.fingerprint)
			if i < 0 {
				whole = whole && !(p.bound && p.life.has(next))
				continue
			}
			at := p.readings[i].at
			if !u.delivered || at.After(u.at) {
				u.at, u.delivered = at, true
			}
			for i--; i >= 0; i-- {
				r := p.readings[i]
				if r.leaf == v.fingerprint {
					at = r.at // It was there before this delivery.
				} else if r.leaf != "" {
					if !r.expires.IsZero() {
						old, late = append(old, r.expires), late || at.After(r.expires)
					}
					break
				}
			}
		}
		if !u.delivered && (len(b.placed[v.id]) > 0 || slices.ContainsFunc(places, func(p *place) bool { return p.bound })) &&
			!slices.ContainsFunc(places, func(p *place) bool { _, _, ok := p.saw(v.fingerprint); return ok }) {
			continue // Not there yet, or it never got anywhere.
		}
		if u.delivered && !whole {
			continue // Not everywhere, at least not before the next one.
		}
		if len(old) == 0 {
			// Nobody recorded where the one before was.
			before := -1
			if len(uses) == 0 && u.delivered {
				before = n - 1
			} else if len(uses) > 0 && (!u.delivered || !uses[len(uses)-1].delivered) {
				before = slices.IndexFunc(list, func(x version) bool { return x.id == uses[len(uses)-1].v.id })
			}
			if before >= 0 && b.sameStay(c, list[before], v.id, v.at) {
				old, late = []time.Time{list[before].expires}, u.delivered && u.at.After(list[before].expires)
			}
		}
		uses = append(uses, u)
		if len(old) == 0 {
			if len(uses) > 1 {
				continue // The same certificate again, or at one more place.
			}
			if v.deleted == 0 {
				if !v.added && in(v.at) && b.inPeriod(v.at) {
					b.New++
				}
				continue
			}
		}
		if !in(u.at) {
			continue
		}
		u.row = &Replacement{Certificate: c, Name: b.Title(c), Late: late, Tried: tried}
		if u.delivered {
			u.row.At = &u.at
		} else {
			u.row.Issued = &u.at
		}
		for _, t := range old {
			if u.row.Old == nil || t.Before(*u.row.Old) {
				u.row.Old = &t
			}
		}
		for _, i := range b.Incidents {
			if i.about == c && i.service == "" && i.Kind == "issuance" && !i.Before && n > 0 && i.Opened.After(list[n-1].at) && i.Opened.Before(v.at) && (u.row.Tried == nil || i.Opened.Before(*u.row.Tried)) {
				u.row.Tried = new(i.Opened)
			}
		}
	}
	for n, u := range uses {
		until := b.At
		if n+1 < len(uses) {
			until = uses[n+1].at
		}
		its := checkable(places, u.at, until)
		var since, live time.Time
		var seenAt, missing []string
		for _, p := range its {
			first, last, ok := p.saw(u.v.fingerprint)
			if !ok {
				missing = append(missing, b.called(c, p))
				continue
			}
			if seenAt = append(seenAt, b.called(c, p)); first.After(since) {
				since = first
			}
			if live.IsZero() || last.Before(live) {
				live = last
			}
		}
		if len(its) == 0 {
			missing = []string{b.Title(c)}
		}
		slices.Sort(seenAt)
		slices.Sort(missing)
		if u.row != nil {
			u.row.Seen, u.row.SeenAt, u.row.Missing = len(missing) == 0, seenAt, missing
			if u.row.Seen && u.row.At == nil {
				u.row.Since = &since
			}
		}
		if n == len(uses)-1 {
			if c.Served, c.seenAt, c.seenOf = &u.v.expires, len(seenAt), len(its); len(missing) == 0 {
				c.LastLive = &live
			}
		}
	}

	down := b.interruptions(c, c.id, places)
	b.expiries(c, places, down)
	var rows []*Replacement
	for _, u := range uses {
		if u.row != nil && b.inPeriod(u.at) {
			rows = append(rows, u.row)
		}
	}
	for _, d := range down {
		// The line of the replacement, unless that ended later at another place.
		n := slices.IndexFunc(rows, func(x *Replacement) bool {
			return x.Down == nil && x.Old != nil && x.Old.Equal(d.Expired) && d.End != nil && !x.day().After(*d.End)
		})
		if n < 0 {
			rows, n = append(rows, &Replacement{Certificate: c, Seen: d.Seen, Tried: b.failed(c, d)}), len(rows)
		}
		rows[n].At, rows[n].Since = d.repaired()
		rows[n].Issued, rows[n].Down, rows[n].Name = nil, d, d.Name
	}
	b.Rows = append(b.Rows, rows...)
}

// failed is the first recorded failure shortly before a certificate expired.
func (b *builder) failed(c *Certificate, d *Interruption) *time.Time {
	for _, i := range b.Incidents {
		if i.about == c && !i.Before && (i.Kind == "issuance" || i.Kind == "delivery") && i.Opened.Before(d.over(b.At)) && d.Expired.Sub(i.Opened) < soon {
			return new(i.Opened)
		}
	}
	return nil
}

// expiries finds what expired without a check that saw it in use. What was last
// known at each place before the expiry decides.
func (b *builder) expiries(c *Certificate, places []*place, down []*Interruption) {
	var list []version
	if c != nil {
		list = b.versions[c.id]
	}
	ends := map[time.Time]bool{}
	for _, v := range list {
		// One that never arrived anywhere expired in nobody's use.
		if len(b.placed[v.id]) == 0 || slices.ContainsFunc(places, func(p *place) bool { _, _, ok := p.saw(v.fingerprint); return ok || p.arrival(v.fingerprint) >= 0 }) {
			ends[v.expires.UTC()] = true
		}
	}
	for _, p := range places {
		for _, r := range p.readings {
			if r.valid() && !r.expires.IsZero() {
				ends[r.expires.UTC()] = true
			}
		}
	}
	for _, at := range slices.SortedFunc(maps.Keys(ends), time.Time.Compare) {
		if at.After(b.At) {
			break
		}
		held, other := false, false // It was at one place, and another one was.
		var open, silent, later []*place
		for _, p := range places {
			r, ok := p.known(at)
			switch {
			case !ok && p.bound && (p.life.to.IsZero() || p.life.to.After(at)):
				later = append(later, p) // The first delivery came afterwards.
			case !p.life.has(at):
			case !ok:
				silent = append(silent, p)
			case r.expires.IsZero() || r.expires.After(at):
				other = true
			default:
				open, held = append(open, p), held || r.expires.Equal(at)
			}
		}
		newer := slices.ContainsFunc(list, func(v version) bool { return v.expires.After(at) && v.at.Before(at) })
		switch {
		case held:
		case !slices.ContainsFunc(list, func(v version) bool { return v.expires.Equal(at) }):
			continue
		case len(silent) > 0:
		case other || len(open) > 0:
			continue // Something else was there.
		default:
			silent = later
		}
		// Where an interruption says what happened, nothing is added. Next to
		// one, the other places at which it expired are named.
		all, name := slices.Concat(open, silent), ""
		if c != nil {
			name = b.Title(c)
		} else {
			name = b.called(nil, places[0]) // Known only because it was seen there.
		}
		told := func(p *place) bool {
			end := b.At
			if r := p.replaced(at); r.leaf != "" {
				end = r.at
			}
			return slices.ContainsFunc(down, func(d *Interruption) bool {
				return d.Name == b.called(c, p) && (d.Expired.Equal(at) || d.Start.Before(end) && d.over(b.At).After(at))
			})
		}
		if len(down) > 0 && c != nil || slices.ContainsFunc(all, told) {
			var names []string
			for _, p := range open {
				if r, _ := p.known(at); r.expires.Equal(at) && !told(p) {
					names = append(names, b.called(c, p))
				}
			}
			all = slices.DeleteFunc(all, func(p *place) bool { return !slices.Contains(names, b.called(c, p)) })
			slices.Sort(names)
			if len(names) == 0 {
				continue
			}
			name = strings.Join(slices.Compact(names), ", ")
		}
		var after reading
		for i, p := range all {
			if r := p.replaced(at); i == 0 || after.leaf != "" && (r.leaf == "" || r.at.After(after.at)) {
				after = r
			}
		}
		b.lapse(c, name, at, after, !held && (newer || other) && !after.delivered)
	}
}

// lapse records one expiry, if it belongs to this report. Unknown: a new
// certificate can have been there in time.
func (b *builder) lapse(c *Certificate, name string, at time.Time, after reading, unknown bool) {
	x := Lapse{Name: name, At: at, cert: c}
	if c != nil {
		if n := slices.IndexFunc(b.versions[c.id], func(v version) bool { return v.expires.Equal(at) }); n >= 0 && n+1 < len(b.versions[c.id]) {
			x.Issued = &b.versions[c.id][n+1].at
		}
	}
	end := b.At
	if after.leaf != "" {
		if end = after.at; after.delivered {
			x.End = &end
		} else {
			x.Since = &end
		}
	}
	// Only the time that belongs to this report and to this period counts.
	spans := b.spans(c)
	n := slices.IndexFunc(spans, func(s span) bool {
		return s.overlaps(Period{From: at, To: end}) && s.overlaps(b.Period) && !at.After(end) && at.Before(b.Period.To) && end.After(b.Period.From)
	})
	if n < 0 {
		return
	}
	if c.leftTeam() && !c.stays[n].has(at) {
		// The expired version must still have been in force on arrival.
		if n != 0 || !at.Before(spans[n].from) || !slices.ContainsFunc(b.versions[c.id], func(v version) bool { return v.id == b.proof.inherited[c.id] && v.expires.Equal(at) }) {
			return
		}
	}
	if to := spans[n].to; !to.IsZero() && to.Before(end) {
		x.Left, x.End, x.Since, x.Issued = &to, nil, nil, nil
	}
	// What nobody can settle any more is said once, and an open end not in a
	// report about the distant past.
	ended := x.End != nil || x.Since != nil || x.Left != nil
	if at.Before(b.Period.From) && (unknown || !ended && (c == nil || x.Issued != nil || b.Period.To.Before(b.At.AddDate(0, 0, -62)))) {
		return
	}
	if unknown {
		b.Unknown = append(b.Unknown, x)
	} else {
		b.Lapsed = append(b.Lapsed, x)
	}
}

// marks lists what is over but keeps the month from being in order.
func (b *builder) marks() {
	var devices []Mark // Last, because only the first ones have a sentence.
	for _, i := range b.Incidents {
		if i.about != nil && i.Closed != nil && (i.Kind == "leaked" || i.Kind == "revoked") {
			m := Mark{Kind: i.Kind, Name: b.Title(i.about), At: i.Opened, Moved: i.Resolution == "moved"}
			if i.about.unnamedFormer() {
				m.Name = ""
			}
			if i.Before {
				m.At = time.Time{}
			}
			if i.about.device {
				devices = append(devices, m)
			} else {
				b.Marks = append(b.Marks, m)
			}
		}
	}
	b.Marks = append(b.Marks, devices...)
}

// Who has to act next on a certificate.
type task int

const (
	nobody  task = iota
	ours         // The provider replaces it.
	agree        // The reader approves, then the provider replaces it.
	reader       // The reader renews it, and it is time.
	systems      // The reader's own systems renew it.
)

// task decides this once, for the requests and for the outlook.
func (b *builder) task(c *Certificate, before time.Time) task {
	switch {
	case c.NotAfter == nil:
		return nobody
	case c.Client && (c.State == reports.StateRevoked || b.Status(c) != "valid"):
		return reader
	case c.State == reports.StateRevoked:
		return nobody // An open point says it.
	case b.approvals[c.id] && c.NotAfter.Sub(b.At) <= soon:
		return agree
	}
	at := c.RenewalStart
	if at == nil || c.Client {
		at = c.NotAfter
	}
	switch {
	case !at.Before(before):
		return nobody
	case c.Client:
		return systems
	}
	return ours
}

// asks lists what only the reader can do.
func (b *builder) asks() {
	say := b.say()
	for _, c := range slices.Concat(b.Certificates, b.later) {
		if c.device {
			continue
		}
		var by *time.Time
		what := b.task(c, time.Time{})
		if what != reader && what != agree {
			continue
		}
		if at := c.NotAfter.AddDate(0, 0, -3); at.After(b.At) {
			by = &at
		} else if c.NotAfter.After(b.At) {
			by = c.NotAfter
		}
		switch {
		case what == agree:
			b.Asks = append(b.Asks, Ask{by, say.approve(b.Title(c)), say.reply(*c.NotAfter, b.At), b.Title(c), true})
		case c.State == reports.StateRevoked:
			b.Asks = append(b.Asks, Ask{nil, say.renew(b.Title(c)), say.revokedYours(), b.Title(c), false})
		default:
			b.Asks = append(b.Asks, Ask{by, say.renew(b.Title(c)), say.yours(*c.NotAfter, b.At), b.Title(c), false})
		}
	}
	b.askDevices()
	slices.SortStableFunc(b.Asks, func(x, y Ask) int {
		switch {
		case x.By == nil && y.By == nil:
			return 0
		case x.By == nil:
			return -1
		case y.By == nil:
			return 1
		}
		return x.By.Compare(*y.By)
	})
}

// openPoints keeps what the headline and the requests do not say already, one
// line for each name.
func (b *builder) openPoints() {
	said := map[string]bool{}
	for _, d := range b.Down {
		if d.open() {
			said[d.Name] = true
			if d.Certificate != nil {
				said[b.Title(d.Certificate)] = true
			}
		}
	}
	for _, l := range b.Lapsed {
		if l.End == nil && l.Since == nil {
			said[l.Name] = true
		}
	}
	for _, c := range b.Certificates {
		if b.approvals[c.id] {
			said[b.Title(c)] = true
		}
	}
	for _, p := range b.ForProvider() {
		if !said[p.Subject] || p.always {
			said[p.Subject] = true
			b.Open = append(b.Open, p)
		}
	}
}

// ahead counts what is due and still open at the time of writing, in the next
// period and in the rest of this one.
func (b *builder) ahead() {
	next := b.Period.next()
	for _, c := range slices.Concat(b.Certificates, b.devices, b.later) {
		if b.currentOnly[c.id] {
			continue
		}
		switch b.task(c, next.To) {
		case ours:
			if b.Partial() && b.task(c, b.Period.To) == ours {
				b.StillDue++
			} else {
				b.Due++
			}
		case systems:
			b.Theirs++
		}
	}
}

// next is the period after p: the next month or quarter, or 31 days.
func (p Period) next() Period {
	switch p.kind {
	case "month":
		return Period{From: p.To, To: p.To.AddDate(0, 1, 0), kind: p.kind}
	case "quarter":
		return Period{From: p.To, To: p.To.AddDate(0, 3, 0), kind: p.kind}
	}
	return Period{From: p.To, To: p.To.AddDate(0, 0, 31), kind: "custom"}
}

// Note is what somebody wrote for one report and period.
type Note struct {
	Cause   string `json:"cause"`
	Message string `json:"message"`
	// Covers holds the keys of the interruptions that the cause explains.
	Covers []string `json:"-"`
}

// Unexplained lists interruptions without a written cause. One that began
// after the cause was written needs a new one.
func (r *Report) Unexplained() (out []*Interruption) {
	for _, d := range r.Down {
		if r.Note.Cause == "" || !slices.Contains(r.Note.Covers, d.Key) {
			out = append(out, d)
		}
	}
	return out
}

func (b *builder) texts(ctx context.Context) error {
	var err error
	if b.Note, err = ReadNote(ctx, b.db, b.Definition, b.Period.Key()); err != nil {
		return err
	}
	// A single explanation can cover several interruptions. Keep it only
	// when none belongs to a certificate omitted from the period.
	for _, key := range b.Note.Covers {
		if id, _, _ := strings.Cut(key, "/"); b.currentOnly[id] {
			b.Note.Cause, b.Note.Covers = "", nil
			break
		}
	}
	labels := map[string]string{}
	if err := b.rows(ctx, func(rows *sql.Rows) error {
		var id, service, label string
		err := rows.Scan(&id, &service, &label)
		labels[id+"/"+service] = label
		return err
	}, `SELECT certificate_id,service,label FROM customer_report_labels WHERE report_id=? AND language=? AND certificate_id IN (SELECT value FROM json_each(?))`, b.ID, b.Language, b.ids); err != nil {
		return err
	}
	for _, d := range b.Down {
		if d.Certificate != nil {
			d.Label = labels[d.Certificate.id+"/"+d.Name]
		}
	}
	return nil
}
