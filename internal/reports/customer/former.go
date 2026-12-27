package customer

import (
	"cmp"
	"context"
	"database/sql"
	"encoding/json"
	"net"
	"strconv"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// A stay has two boundaries in the audit log and a conservative time range.
// Use the original handover (owned) in the document, never a later actor's time.
type stay struct {
	span
	joined, left int64
}

// An archive alone does not change the owner.
func (c *Certificate) leftTeam() bool { return c != nil && len(c.stays) > 0 }

func (c *Certificate) departure() int64 { return c.stays[len(c.stays)-1].left }

// For a former team member, both the receipt and the date must belong to
// the same stay. A missing receipt (sequence zero) never proves that.
func (c *Certificate) proves(seq int64, at time.Time) bool {
	return !c.leftTeam() || c.visit(seq, at) >= 0
}

func (c *Certificate) visit(seq int64, at time.Time) int {
	for i, s := range c.stays {
		if s.joined < seq && seq < s.left && s.has(at) {
			return i
		}
	}
	return -1
}

// Even if both receipts are ours, a handover in between means that the
// previous expiry cannot be attributed to this renewal.
func (b *builder) sameStay(c *Certificate, old version, next string, at time.Time) bool {
	if !c.leftTeam() {
		return true
	}
	n := c.visit(b.proof.versions[next], at)
	return n >= 0 && (c.visit(b.proof.versions[old.id], old.at) == n || n == 0 && b.proof.inherited[c.id] == old.id)
}

type historyProof struct {
	versions, jobs map[string]int64
	inherited      map[string]string // Certificate to the leaf in force at first assignment.
	deliveries     map[string]deliveryRecord
	probes         map[[2]string][]probe // deployment and binding
	// replanned has, for each binding, the changes of its addresses in order:
	// when, and what they were before. A change rewrites the plan of the
	// deliveries that may still act there, also of a former team's.
	replanned map[string][]replan
}

type replan struct {
	seq    int64
	before []store.Endpoint
	// lost: the plan before the change was not recorded. When the server named
	// an address itself, the place's addresses before say nothing about the
	// delivery's.
	lost bool
}

// formerPlan is what the delivery of a former team was to check at a place at
// the handover, if the addresses changed since. The team's own corrections
// before the handover count. lost: the addresses at the handover are unknown.
func (b *builder) formerPlan(c *Certificate, dep, binding string) (plan []store.Endpoint, changed, lost bool) {
	d, ok := b.proof.deliveries[dep]
	if !ok {
		return nil, false, false
	}
	left := c.stays[d.visit].left
	for _, r := range b.proof.replanned[binding] {
		if r.seq > left {
			return r.before, true, r.lost
		}
	}
	return nil, false, false
}

type deliveryRecord struct {
	seq                 int64
	visit               int
	at, stateAt         time.Time
	To, Stage           string
	superseded, retired bool
	places              map[string]bool
}

type probe struct {
	at                           time.Time
	Endpoint, SNI, Served, Error string
	Match                        bool `json:"fingerprint_match"`
	purpose                      string
	visit                        int
}

func endpointAddr(e store.Endpoint) (string, string) {
	return net.JoinHostPort(e.Host, strconv.Itoa(e.Port)), cmp.Or(e.SNI, e.Host)
}

func (p probe) matches(e store.Endpoint) bool {
	addr, sni := endpointAddr(e)
	return p.Endpoint == addr && p.SNI == sni
}

type deliveryChecks map[[4]string][2]time.Time // [deployment, binding, host:port, sni] -> [tried, first live]

func (m deliveryChecks) add(dep, binding string, p probe) {
	k := [4]string{dep, binding, p.Endpoint, p.SNI}
	t := m[k]
	if t[0].IsZero() || p.at.Before(t[0]) {
		t[0] = p.at
	}
	if p.purpose == "deploy" && p.Match && p.Error == "" && (t[1].IsZero() || p.at.Before(t[1])) {
		t[1] = p.at
	}
	m[k] = t
}

// confirmedLive decides once for current and former certificates whether every
// endpoint was seen live inside during, when that completed, and whether any
// check ran in during.
func (m deliveryChecks) confirmedLive(dep, binding string, endpoints []store.Endpoint, during span) (bool, time.Time, bool) {
	confirmed := 0
	var first, tried time.Time
	for _, ep := range endpoints {
		addr, sni := endpointAddr(ep)
		t, ok := m[[4]string{dep, binding, addr, sni}]
		if !ok {
			continue
		}
		if tried.IsZero() || t[0].Before(tried) {
			tried = t[0]
		}
		if !t[1].IsZero() {
			confirmed++
			if first.IsZero() || t[1].After(first) {
				first = t[1]
			}
		}
	}
	if len(endpoints) > 0 && confirmed == len(endpoints) && during.has(first) {
		return true, first, true
	}
	return false, time.Time{}, !tried.IsZero() && during.has(tried)
}

// collectChecks gathers the checks that count for every delivery: all recorded
// observations up to the cut-off for current certificates, and for former ones
// audited probes plus the delivery's own checks.
//
// A delivery's own checks have no audit entry. If its state entry says
// "verified" during the stay, every place had been seen live before that entry.
// So in recording order everything up to a place's first success is its own.
// Later rows can belong to the next owner, whatever their time says. Retention
// keeps the first success. Without "verified" there is no such proof.
func (b *builder) collectChecks(ctx context.Context) (deliveryChecks, error) {
	out := deliveryChecks{}
	for key, list := range b.proof.probes {
		if d, ok := b.proof.deliveries[key[0]]; ok {
			for _, p := range list {
				if p.visit == d.visit {
					out.add(key[0], key[1], p)
				}
			}
		}
	}
	current, former := []string{}, []string{}
	for id, c := range b.byID {
		if c.leftTeam() {
			former = append(former, id)
		} else {
			current = append(current, id)
		}
	}
	seen := map[[4]string]bool{}
	scan := func(rows *sql.Rows) error {
		var cert, dep, binding, host, sni, purpose, served, problem string
		var port int
		var checked, created int64
		var match bool
		if err := rows.Scan(&cert, &dep, &binding, &host, &port, &sni, &checked, &purpose, &served, &match, &problem, &created); err != nil {
			return err
		}
		p := probe{at: store.T(checked), Endpoint: net.JoinHostPort(host, strconv.Itoa(port)), SNI: cmp.Or(sni, host), Served: served, Error: problem, Match: match, purpose: purpose}
		if owner := b.byID[cert]; !owner.leftTeam() {
			out.add(dep, binding, p)
		} else if d, place := b.proof.deliveries[dep], [4]string{dep, binding, p.Endpoint, p.SNI}; d.Stage == "verified" && purpose == "deploy" && !seen[place] {
			seen[place] = match
			if !p.at.Before(store.T(created)) && !p.at.After(d.stateAt) && owner.stays[d.visit].has(p.at) {
				p.visit = d.visit
				b.proof.probes[[2]string{dep, binding}] = append(b.proof.probes[[2]string{dep, binding}], p)
				out.add(dep, binding, p)
			}
		}
		return nil
	}
	const query = `SELECT d.certificate_id,o.deployment_id,o.binding_id,o.host,o.port,o.sni,o.checked_ms,o.purpose,o.served_leaf_fp,o.fingerprint_match,o.error,d.created_ms
		FROM json_each(?1) wanted CROSS JOIN deployments d ON d.certificate_id=wanted.value JOIN observations o ON o.deployment_id=d.id
		WHERE d.mode=?2 AND d.created_ms<=?3`
	if err := b.rows(ctx, scan, query+` AND o.checked_ms<=?3`, store.JSONString(current), "deploy", store.Ms(b.At)); err != nil {
		return nil, err
	}
	// A first success dated after the cut-off by a wrong clock still ends the search.
	return out, b.rows(ctx, scan, query+` ORDER BY o.rowid`, store.JSONString(former), "deploy", store.Ms(b.At))
}

// Read the suffix once for all departures. When the clock was put back,
// the earliest subsequent timestamp ends the unambiguous part of a stay.
func (b *builder) formerHistory(ctx context.Context, departed []string) error {
	bySeq := map[int64]*stay{}
	var first, last, latest int64
	for _, id := range departed {
		for i, s := range b.byID[id].stays {
			bySeq[s.left] = &b.byID[id].stays[i]
			if first == 0 || s.left < first {
				first = s.left
			}
			last = max(last, s.left)
			latest = max(latest, store.Ms(s.to))
		}
	}
	if err := b.rows(ctx, func(rows *sql.Rows) error {
		var seq, at int64
		if err := rows.Scan(&seq, &at); err != nil {
			return err
		}
		latest = min(latest, at)
		if s := bySeq[seq]; s != nil {
			s.to = store.T(latest)
		}
		return nil
	}, `SELECT seq,ts_ms FROM audit_log WHERE seq>=? AND ts_ms<=? ORDER BY seq DESC`, first, latest); err != nil {
		return err
	}

	b.proof.jobs = map[string]int64{}
	b.proof.deliveries = map[string]deliveryRecord{}
	b.proof.probes = map[[2]string][]probe{}
	b.proof.replanned = map[string][]replan{}
	// Every change counts, whenever it was and whatever its time says. A removed
	// place keeps its deliveries, so they still find its changes.
	if err := b.rows(ctx, func(rows *sql.Rows) error {
		var seq int64
		var binding, before string
		var lost bool
		if err := rows.Scan(&seq, &binding, &before, &lost); err != nil {
			return err
		}
		r := replan{seq: seq, lost: lost}
		if err := json.Unmarshal([]byte(before), &r.before); err != nil {
			return err
		}
		b.proof.replanned[binding] = append(b.proof.replanned[binding], r)
		return nil
	}, `SELECT a.seq,a.object_id,COALESCE(a.detail->>'plan',a.detail->>'before','[]'),a.actor='system' AND a.detail->>'plan' IS NULL FROM audit_log a
    WHERE a.object_type='binding' AND a.action='binding.endpoints_changed' AND a.outcome='ok'
       AND a.object_id IN (SELECT p.binding_id FROM deployment_bindings p JOIN deployments d ON d.id=p.deployment_id
           WHERE d.certificate_id IN (SELECT value FROM json_each(?))) ORDER BY a.seq`, store.JSONString(departed)); err != nil {
		return err
	}
	return b.rows(ctx, func(rows *sql.Rows) error {
		var seq, ms int64
		var action, id, detail, cert string
		if err := rows.Scan(&seq, &ms, &action, &id, &detail, &cert); err != nil {
			return err
		}
		at := store.T(ms)
		visit := b.byID[cert].visit(seq, at)
		if visit < 0 {
			return nil
		}
		switch action {
		case "job.succeeded":
			b.proof.jobs[id] = seq
		case "deployment.state", "deployment.superseded", "deployment.place_superseded", "deployment.retired":
			d := b.proof.deliveries[id]
			if d.seq != 0 && d.visit != visit {
				return nil
			}
			var p struct{ To, Stage, Binding string }
			if action == "deployment.state" || action == "deployment.place_superseded" {
				if err := json.Unmarshal([]byte(detail), &p); err != nil {
					return err
				}
			}
			switch action {
			case "deployment.state":
				d.seq, d.visit, d.at, d.stateAt, d.To, d.Stage = seq, visit, at, at, p.To, p.Stage
			case "deployment.superseded":
				d.superseded = true
			case "deployment.place_superseded":
				if d.places == nil {
					d.places = map[string]bool{}
				}
				d.places[p.Binding] = true
			case "deployment.retired":
				d.retired = true
			}
			if d.seq == 0 {
				d.seq, d.visit, d.at = seq, visit, at
			}
			b.proof.deliveries[id] = d
		case "binding.probed":
			var d struct {
				Deployment string
				Endpoints  []probe
			}
			if err := json.Unmarshal([]byte(detail), &d); err != nil {
				return err
			}
			key := [2]string{d.Deployment, id}
			for _, p := range d.Endpoints {
				host, _, err := net.SplitHostPort(p.Endpoint)
				if err != nil {
					continue
				}
				p.at, p.SNI, p.purpose, p.visit = at, cmp.Or(p.SNI, host), "deploy", visit
				b.proof.probes[key] = append(b.proof.probes[key], p)
			}
		}
		return nil
	}, `WITH former AS (SELECT value FROM json_each(?)),
    jobs AS MATERIALIZED (SELECT o.job_id,e.certificate_id FROM monitored_endpoints e JOIN monitor_observations o ON o.endpoint_id=e.id
        WHERE e.certificate_id IN former),
    sent AS MATERIALIZED (SELECT id,certificate_id FROM deployments WHERE certificate_id IN former)
    SELECT a.seq,a.ts_ms,a.action,a.object_id,a.detail,COALESCE(j.certificate_id,d.certificate_id)
    FROM audit_log a
    LEFT JOIN jobs j ON a.action='job.succeeded' AND a.object_type='job' AND j.job_id=a.object_id
    LEFT JOIN sent d ON d.id=CASE WHEN a.action IN ('deployment.state','deployment.superseded','deployment.place_superseded','deployment.retired') AND a.object_type='deployment' THEN a.object_id
        WHEN a.action='binding.probed' AND a.object_type='binding' THEN a.detail->>'deployment' END
    WHERE a.seq<? AND a.ts_ms<=? AND a.action IN ('job.succeeded','binding.probed','deployment.state','deployment.superseded','deployment.place_superseded','deployment.retired') AND a.outcome='ok'
       AND (j.certificate_id IS NOT NULL OR d.certificate_id IS NOT NULL) ORDER BY a.seq`, store.JSONString(departed), last, store.Ms(b.At))
}
