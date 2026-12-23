package customer

import (
	"cmp"
	"context"
	"database/sql"
	"encoding/json"
	"net"
	"slices"
	"strings"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters"
	"github.com/Rismondo-NET/VERNIMP/internal/adapters/tlsprobe"
	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/deploy"
	"github.com/Rismondo-NET/VERNIMP/internal/pki"
	"github.com/Rismondo-NET/VERNIMP/internal/reports"
	"github.com/Rismondo-NET/VERNIMP/internal/retention"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

const (
	soon = 30 * 24 * time.Hour
	// A customer's own client usually renews in the last third of a lifetime.
	// For a short lifetime the limit is a quarter of it.
	clientSoon  = 14 * 24 * time.Hour
	upcoming    = 90 * 24 * time.Hour
	renewalLate = 3 * 24 * time.Hour
)

type Report struct {
	Definition
	Provider Provider
	Period   Period
	// At is the data cut-off: nothing recorded later is in the report.
	At           time.Time
	loc          *time.Location
	Certificates []*Certificate
	Issues       []Issue
	Deliveries   []Delivery
	Superseded   int
	Services     []Service
	Incidents    []Incident
	// Archived certificates of this customer are counted. Those that were in use
	// in the period keep their history.
	Archived       int
	PausedServices int
	RecordsFrom    time.Time
	// Certificates that joined or left the team of the report since the period
	// began, and those whose team the audit log does not prove for all of it.
	Joined, Left, Unproven int
	// Trimmed certificates lost the records of expired versions to retention.
	Trimmed int
	// Incomplete: a deleted version can have been issued within the period.
	Incomplete bool
	Facts
	Note Note
}

type Certificate struct {
	Name                                                string
	Others                                              []string
	Issuer                                              string
	Authority                                           string // The organisation behind Issuer.
	Serial                                              string
	NotAfter                                            *time.Time
	RenewalStart                                        *time.Time
	State                                               string
	Next                                                string // key of the "next.*" text
	Test                                                bool
	Client                                              bool
	Places, Live, NoCheck, Failed, Pending, Unconfirmed int
	// Served is when the version in use expires. It is not the newest one while
	// that is still on its way. LastLive is when a check last saw it.
	Served, LastLive *time.Time
	seenAt, seenOf   int // Checks saw it at so many of its places.

	id       string
	names    []string
	lifetime time.Duration
	created  time.Time
	since    time.Time // When the first known version was issued.
	// owned is when the certificate belonged to the team of the report.
	owned []span
	// former certificates left the report, for another team or the archive. Only
	// their history is reported.
	former bool
}

// Issue is a certificate that arrived in the period.
type Issue struct {
	Certificate *Certificate
	Kind        string // renewed, first or added
	At          time.Time
	Previous    *time.Time
	NotAfter    time.Time
	Serial      string
	Fingerprint string
}

type Delivery struct {
	Certificate *Certificate
	At          time.Time
	Places      []string // Names the certificate covers; empty when not shown.
	Target      string
	Result      string // key of the "delivery.*" text
	Checked     *time.Time
	Serial      string
}

// Service is a monitored address and its newest check.
type Service struct {
	Name     string // Empty when the address must not be shown.
	Port     int
	Result   string // key of the "service.*" text
	Checked  *time.Time
	NotAfter *time.Time
	id, sni  string
	host     string
	cert     *Certificate
	since    time.Time // Since when it has its present address.
	life     span      // When it was checked, as far as known.
}

type Incident struct {
	Subject    string
	Kind       string // key of the "incident.*" text
	Opened     time.Time
	Before     bool // It began before the period and its start is not known here.
	Closed     *time.Time
	Resolution string // key of the "resolved.*" text
	service    string // ID of the monitored service it is about, if any
	about      *Certificate
}

type Source struct {
	DB       store.Querier
	Now      time.Time
	Renewal  reports.RenewalPlanner
	Registry *adapters.Registry
}

// Build collects the facts of one customer and period.
func Build(ctx context.Context, src Source, d Definition, p Period) (*Report, error) {
	loc, err := location(d.TimeZone)
	if err != nil {
		return nil, err
	}
	if d.Scope == ScopeTeam {
		if err := teamExists(ctx, src.DB, d.TeamID); err != nil {
			return nil, err
		}
	}
	r := &Report{Definition: d, Period: p, At: src.Now.Truncate(time.Millisecond), loc: loc}
	if r.Provider, err = GetProvider(ctx, src.DB); err != nil {
		return nil, err
	}
	if r.RecordsFrom, err = RecordsFrom(ctx, src.DB); err != nil {
		return nil, err
	}
	b := builder{Report: r, src: src, byID: map[string]*Certificate{}}
	for _, step := range []func(context.Context) error{b.certificates, b.issues, b.deliveries, b.services, b.incidents, b.facts, b.texts} {
		if err := step(ctx); err != nil {
			return nil, err
		}
	}
	return r, nil
}

type builder struct {
	*Report
	src  Source
	byID map[string]*Certificate
	ids  string
	// Facts that explain how an incident ended: issued by certificate, the
	// others by system and certificate.
	issued, live, delivered, restored map[string][]time.Time
	monitors                          map[string]*Service
	bindings                          map[string]string    // binding to certificate
	ended                             map[string]time.Time // When a binding was removed.
	versions                          map[string][]version
	placed                            map[string][]placedAt // by version
	approvals                         map[string]bool       // certificates that wait for a decision
	later                             []*Certificate        // They came after the period.
	leaked                            map[string]bool       // Certificates with a leaked key, and whether it is still valid.
}

// version is one issued certificate, in the order of issue.
type version struct {
	id, fingerprint string
	expires, at     time.Time
	deleted         int  // Versions that retention deleted before this one.
	added           bool // Taken over, not issued here.
}

// placedAt is what the records say about one version at one place.
type placedAt struct {
	binding, result string
	at, updated     time.Time
	live            *time.Time // The check that completed all its addresses.
	endpoints       []store.Endpoint
	bound           bool // It arrived there, whether or not a check saw it.
}

// Counts returns how many certificates a definition selects and how many it
// leaves out because only some of their names belong to the customer.
func Counts(ctx context.Context, q store.Querier, list []Definition) (map[string][2]int, error) {
	out := map[string][2]int{}
	err := eachCertificate(ctx, q, func(c row) {
		if c.archived {
			return
		}
		for _, d := range list {
			n := out[d.ID]
			match, partial := d.match(c.names, c.team)
			if match {
				n[0]++
			}
			if partial {
				n[1]++
			}
			out[d.ID] = n
		}
	})
	return out, err
}

type row struct {
	id, team, environment, leaf string
	names                       []string
	archived                    bool
	created                     time.Time
}

func eachCertificate(ctx context.Context, q store.Querier, visit func(row)) error {
	rows, err := q.QueryContext(ctx, `SELECT c.id,c.names,COALESCE(c.owner_team_id,''),c.environment,c.archived,c.created_ms,COALESCE(v.leaf_pem,'')
		FROM certificates c LEFT JOIN versions v ON v.id=(SELECT id FROM versions WHERE certificate_id=c.id ORDER BY created_ms DESC,rowid DESC LIMIT 1)
		ORDER BY c.id`)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var c row
		var raw string
		var created int64
		if err := rows.Scan(&c.id, &raw, &c.team, &c.environment, &c.archived, &created, &c.leaf); err != nil {
			return err
		}
		if err := json.Unmarshal([]byte(raw), &c.names); err != nil {
			return err
		}
		c.created = store.T(created)
		visit(c)
	}
	return rows.Err()
}

// span is a half-open time range. A zero from has no known start, a zero to
// has not ended.
type span struct{ from, to time.Time }

func (s span) has(t time.Time) bool {
	return !t.Before(s.from) && (s.to.IsZero() || t.Before(s.to))
}

func (s span) overlaps(p Period) bool {
	return s.from.Before(p.To) && (s.to.IsZero() || s.to.After(p.From))
}

// join is the time from the start of the first to the end of the last.
func (s span) join(x span) span {
	if x.from.Before(s.from) {
		s.from = x.from
	}
	if x.to.IsZero() || !s.to.IsZero() && x.to.After(s.to) {
		s.to = x.to
	}
	return s
}

// until cuts the ranges at the time a certificate was archived.
func until(list []span, at time.Time) (out []span) {
	for _, s := range list {
		if !s.from.Before(at) {
			continue
		}
		if s.to.IsZero() || s.to.After(at) {
			s.to = at
		}
		out = append(out, s)
	}
	return out
}

type move struct {
	at       time.Time
	from, to string
}

func (b *builder) moves(ctx context.Context) (map[string][]move, error) {
	out := map[string][]move{}
	if b.Scope != ScopeTeam {
		return out, nil
	}
	err := b.rows(ctx, func(rows *sql.Rows) error {
		var id string
		var at int64
		var m move
		err := rows.Scan(&id, &at, &m.from, &m.to)
		m.at = store.T(at)
		out[id] = append(out[id], m)
		return err
	}, `SELECT object_id,ts_ms,COALESCE(detail->>'from',''),COALESCE(detail->>'to','') FROM audit_log
		WHERE action='certificate.owner_team_changed' AND object_type='certificate' AND ts_ms<=? ORDER BY seq`, store.Ms(b.At))
	return out, err
}

// ownership says when a certificate provably belonged to the team of the
// report. Both ends of a range have to name the same team. The other ranges
// that name it at one end are gaps.
func (b *builder) ownership(c row, moves []move) (owned, gaps []span) {
	var from time.Time
	if c.created.Before(b.RecordsFrom) {
		from = b.RecordsFrom
		first := c.team
		if len(moves) > 0 {
			first = moves[0].from
		}
		if first == b.TeamID {
			gaps = append(gaps, span{to: from})
		}
	}
	for i := range len(moves) + 1 {
		end, s := c.team, span{from: from}
		if i < len(moves) {
			end, s.to = moves[i].from, moves[i].at
			from = s.to
		}
		start := end
		if i > 0 {
			start = moves[i-1].to
		}
		switch {
		case start == end && end == b.TeamID:
			owned = append(owned, s)
		case start != end && (start == b.TeamID || end == b.TeamID):
			gaps = append(gaps, s)
		}
	}
	return owned, gaps
}

// during returns the time in which the report covers a certificate and that
// contains t.
func (b *builder) during(c *Certificate, t time.Time) (span, bool) {
	list := b.spans(c)
	if i := slices.IndexFunc(list, func(s span) bool { return s.has(t) }); i >= 0 {
		return list[i], true
	}
	return span{}, false
}

func (b *builder) certificates(ctx context.Context) error {
	// Read before the certificates: a move in between then leaves a gap.
	moves, err := b.moves(ctx)
	if err != nil {
		return err
	}
	archived, err := retention.ArchivedSince(ctx, b.src.DB)
	if err != nil {
		return err
	}
	leaked, err := store.LeakedVersions(ctx, b.src.DB, "", b.At)
	if err != nil {
		return err
	}
	b.leaked = map[string]bool{}
	for _, v := range leaked {
		b.leaked[v.CertificateID] = b.leaked[v.CertificateID] || v.Open
	}
	only, all, later := map[string]bool{}, map[string]bool{}, map[string]*Certificate{}
	err = eachCertificate(ctx, b.src.DB, func(in row) {
		match, _ := b.match(in.names, in.team)
		inPeriod := func(s span) bool { return s.overlaps(b.Period) }
		var owned, gaps []span
		if b.Scope == ScopeTeam {
			owned, gaps = b.ownership(in, moves[in.id])
			if !in.archived && slices.ContainsFunc(gaps, inPeriod) {
				b.Unproven++
			}
		}
		former := !match && slices.ContainsFunc(owned, inPeriod)
		if !match && !former {
			return
		}
		if in.archived {
			b.Archived++
			at := archived[in.id]
			// A leaked key that is still valid stays the provider's work.
			if former = former || at.After(b.Period.From) || b.leaked[in.id]; !former {
				return
			}
			if b.Scope != ScopeTeam {
				owned = []span{{}}
			}
			if !b.leaked[in.id] && !at.IsZero() {
				owned = until(owned, at)
			}
		}
		c := &Certificate{id: in.id, names: in.names, Test: in.environment != store.EnvProduction, created: in.created, owned: owned, former: former}
		if parsed, err := pki.ParseCertificatesPEM([]byte(in.leaf)); err == nil && len(parsed) > 0 {
			parsed := parsed[0]
			c.Serial, c.Issuer = serial(parsed.SerialNumber.Text(16)), parsed.Issuer.CommonName
			c.lifetime = parsed.NotAfter.Sub(parsed.NotBefore)
			if org := parsed.Issuer.Organization; len(org) > 0 {
				c.Authority = org[0]
			}
			if c.Issuer == "" {
				c.Issuer, c.Authority = c.Authority, ""
			}
			if len(in.names) == 0 {
				c.Name = parsed.Subject.CommonName
			}
		}
		if len(in.names) > 0 {
			c.Name, c.Others = in.names[0], in.names[1:]
		}
		came := !in.created.Before(b.Period.To)
		if b.Scope == ScopeTeam && !came {
			came = len(owned) > 0 && !slices.ContainsFunc(append(owned, gaps...), inPeriod)
		}
		if came && !former {
			only[in.id], later[in.id] = true, c
			return
		}
		all[in.id], b.byID[in.id] = true, c
		if former {
			if !in.archived {
				b.Left++
			}
			return
		}
		only[in.id] = true
		if list := moves[in.id]; len(list) > 0 && list[len(list)-1].at.After(b.Period.From) {
			b.Joined++
		}
	})
	if err != nil {
		return err
	}
	b.ids = store.JSONString(keys(all))
	inventory, err := reports.InventoryOf(ctx, b.src.DB, b.At, b.src.Renewal, b.src.Registry, only)
	if err != nil {
		return err
	}
	for _, in := range inventory {
		c := cmp.Or(b.byID[in.ID], later[in.ID])
		c.NotAfter, c.RenewalStart, c.State, c.Client = in.NotAfter, in.RenewalStart, in.State, in.Source != ""
		c.Places, c.Live, c.NoCheck, c.Failed = in.TotalBindings, in.VerifiedBindings, in.UnprobedBindings, in.FailedBindings
		c.Pending, c.Unconfirmed = in.InProgressBindings, in.NotVerifiedBindings
		c.Next = b.next(in)
		if later[in.ID] != nil {
			b.later = append(b.later, c)
			continue
		}
		b.Certificates = append(b.Certificates, c)
	}
	slices.SortStableFunc(b.Certificates, func(x, y *Certificate) int { return strings.Compare(x.Name, y.Name) })
	return nil
}

func keys[V any](set map[string]V) []string {
	out := make([]string, 0, len(set))
	for id := range set {
		out = append(out, id)
	}
	slices.Sort(out)
	return out
}

func serial(hex string) string { return strings.ToUpper(hex) }

func (b *builder) next(c reports.Certificate) string {
	switch {
	case c.State == reports.StateRevoked:
		return "revoked"
	case c.Source != "":
		return "client"
	case c.State == reports.StatePaused:
		return "paused"
	case c.RenewalSource == store.CASourceManual:
		return "manual"
	case c.RenewalSource == "held":
		return "held"
	case c.NotAfter == nil:
		return "issue"
	case c.RenewalStart == nil:
		return "unplanned"
	case b.At.Before(*c.RenewalStart):
		return "planned"
	case b.At.Sub(*c.RenewalStart) > renewalLate:
		return "late"
	default:
		return "due"
	}
}

// ID names the certificate for the server. It is not part of the document.
func (c *Certificate) ID() string { return c.id }

// Status groups a certificate for the reader: valid, attention, expired or
// missing. A short-lived certificate with a planned renewal is valid.
func (r *Report) Status(c *Certificate) string {
	switch {
	case c.State == reports.StateExpired || c.State == reports.StateRevoked:
		return "expired"
	case c.NotAfter == nil:
		return "missing"
	case c.Client && c.NotAfter.Sub(r.At) > c.clientSoon():
		return "valid"
	case c.Next == "late" || c.NotAfter.Sub(r.At) <= soon && c.Next != "planned" && c.Next != "due":
		return "attention"
	default:
		return "valid"
	}
}

func (c *Certificate) clientSoon() time.Duration {
	if c.lifetime > 0 {
		return min(clientSoon, c.lifetime/4)
	}
	return clientSoon
}

func (b *builder) rows(ctx context.Context, scan func(*sql.Rows) error, query string, args ...any) error {
	rows, err := b.src.DB.QueryContext(ctx, query, args...)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		if err := scan(rows); err != nil {
			return err
		}
	}
	return rows.Err()
}

func (b *builder) inPeriod(t time.Time) bool {
	return !t.Before(b.Period.From) && t.Before(b.Period.To)
}

func (b *builder) issues(ctx context.Context) error {
	b.issued = map[string][]time.Time{}
	b.versions = map[string][]version{}
	previous := map[string]version{}
	err := b.rows(ctx, func(rows *sql.Rows) error {
		var id, key, order, number, fingerprint string
		var expires, at int64
		var deleted int
		if err := rows.Scan(&id, &key, &order, &expires, &number, &fingerprint, &at, &deleted); err != nil {
			return err
		}
		i := Issue{Certificate: b.byID[id], Kind: "first", At: store.T(at), NotAfter: store.T(expires), Serial: serial(number), Fingerprint: strings.ToUpper(fingerprint)}
		// Retention can have deleted the version before this one. It was still
		// a renewal, but the expiry it replaced is not known any more.
		old, ok := previous[id]
		if ok || deleted > 0 {
			i.Kind = "renewed"
		}
		if ok && deleted == old.deleted {
			i.Previous = &old.expires
		}
		// The deleted versions lie between the one before and this one.
		if deleted > old.deleted && i.At.After(b.Period.From) && (!ok || old.at.Before(b.Period.To)) {
			b.Incomplete = true
		}
		if strings.HasPrefix(order, "import:") {
			i.Kind = "added"
		} else {
			b.issued[id] = append(b.issued[id], i.At)
		}
		previous[id] = version{key, fingerprint, i.NotAfter, i.At, deleted, i.Kind == "added"}
		b.versions[id] = append(b.versions[id], previous[id])
		if _, ok := b.during(i.Certificate, i.At); ok && b.inPeriod(i.At) {
			b.Issues = append(b.Issues, i)
		}
		return nil
	}, `SELECT v.certificate_id,v.id,v.order_id,v.not_after_ms,v.serial,v.fingerprint,COALESCE(v.received_ms,v.created_ms),v.deleted_before
		FROM json_each(?) wanted CROSS JOIN versions v ON v.certificate_id=wanted.value
		WHERE COALESCE(v.received_ms,v.created_ms)<=? ORDER BY v.certificate_id,v.created_ms,v.rowid`, b.ids, store.Ms(b.At))
	for _, v := range previous {
		if v.deleted > 0 {
			b.Trimmed++
		}
	}
	slices.SortStableFunc(b.Issues, func(x, y Issue) int { return x.At.Compare(y.At) })
	return err
}

// deliveries judges each place of a delivery by that delivery's own live
// checks. A later check of the same delivery cannot undo a confirmation; it
// belongs to the incidents.
func (b *builder) deliveries(ctx context.Context) error {
	b.placed = map[string][]placedAt{}
	b.live, b.delivered, b.restored = map[string][]time.Time{}, map[string][]time.Time{}, map[string][]time.Time{}
	return b.rows(ctx, func(rows *sql.Rows) error {
		var id, key, binding, consumer, state, place, endpoints, target, team, number string
		var created, updated, changed int64
		var superseded, retired bool
		var needed, confirmed, checked int
		var first, tried sql.NullInt64
		if err := rows.Scan(&id, &key, &binding, &consumer, &state, &place, &endpoints, &target, &team, &number, &created, &updated, &changed, &superseded, &retired,
			&needed, &confirmed, &checked, &first, &tried); err != nil {
			return err
		}
		c, system := b.byID[id], consumer+"/"+id
		out := Delivery{Certificate: c, At: store.T(created), Serial: serial(number)}
		during, ok := b.during(c, out.At)
		if !ok {
			return nil
		}
		// The system can belong to another team than the certificate.
		if b.ShowTargets && (b.Scope != ScopeTeam || team == b.TeamID) {
			out.Target = target
		}
		live := needed > 0 && confirmed == needed && during.has(store.T(first.Int64))
		bound := place == store.BindBound || place == store.BindVerified
		switch {
		case !during.has(store.T(changed)) && !live:
			// The result was recorded after the certificate left the team.
			out.Result = "unconfirmed"
		case during.has(store.T(changed)) && (state == deploy.StateRolledBack || place == store.BindRestored):
			out.Result = "restored"
			b.restored[system] = append(b.restored[system], store.T(updated))
		case retired && !live:
			out.Result = "stopped"
		case live:
			at := store.T(first.Int64)
			out.Result, out.Checked = "live", &at
			b.live[system] = append(b.live[system], at)
		case superseded:
			out.Result = "superseded"
		case state == deploy.StatePending || state == deploy.StateRunning || state == deploy.StateRollingBack:
			out.Result = "progress"
		case !bound && (state == deploy.StateFailed || state == deploy.StateNeedsAttention):
			out.Result = "failed"
		case needed == 0 && bound && state == deploy.StateSucceeded:
			out.Result = "nocheck"
			b.delivered[system] = append(b.delivered[system], store.T(updated))
		case checked > 0 && during.has(store.T(tried.Int64)):
			out.Result = "checkfailed"
		default:
			out.Result = "unconfirmed"
		}
		var list []store.Endpoint
		if err := json.Unmarshal([]byte(endpoints), &list); err != nil {
			return err
		}
		for _, e := range list {
			name := e.SNI
			if name == "" {
				name = e.Host
			}
			if name = shown(c.names, name); name != "" && !slices.Contains(out.Places, name) {
				out.Places = append(out.Places, name)
			}
		}
		b.placed[key] = append(b.placed[key], placedAt{binding, out.Result, out.At, store.T(updated), out.Checked, slices.DeleteFunc(list, func(store.Endpoint) bool { return needed == 0 }),
			bound && slices.Contains([]string{"live", "nocheck", "checkfailed", "unconfirmed"}, out.Result) && during.has(store.T(changed))})
		switch {
		case !b.inPeriod(out.At):
		case out.Result == "superseded":
			b.Superseded++
		default:
			b.Deliveries = append(b.Deliveries, out)
		}
		return nil
	}, `SELECT d.certificate_id,d.version_id,p.binding_id,d.consumer_id,d.state,p.state,p.endpoints,COALESCE(u.removed_name,u.name),COALESCE(u.owner_team_id,''),v.serial,d.created_ms,d.updated_ms,
		MAX(d.updated_ms,COALESCE((SELECT created_ms FROM deployments WHERE id=COALESCE(NULLIF(p.superseded_by,''),d.superseded_by)),0),
			COALESCE((SELECT ts_ms FROM audit_log WHERE object_type='deployment' AND action='deployment.retired' AND outcome='ok' AND object_id=d.id LIMIT 1),0)),
		p.superseded_by<>'' OR d.superseded_by<>'' OR d.state='superseded',
		EXISTS(SELECT 1 FROM retired_deliveries r WHERE r.id=d.id),
		COUNT(ep.key),COUNT(o.first),COUNT(o.checked),MAX(o.first),MIN(o.tried)
		FROM json_each(?1) wanted CROSS JOIN deployments d ON d.certificate_id=wanted.value
		JOIN deployment_bindings p ON p.deployment_id=d.id
		JOIN consumers u ON u.id=d.consumer_id
		JOIN versions v ON v.id=d.version_id
		LEFT JOIN json_each(CASE WHEN json_array(u.adapter,p.kind) IN (SELECT value FROM json_each(?4)) OR json_type(p.endpoints)<>'array' THEN '[]' ELSE p.endpoints END) ep
		LEFT JOIN (SELECT deployment_id,binding_id,host,port,sni,MAX(checked_ms) AS checked,MIN(checked_ms) AS tried,
				MIN(CASE WHEN purpose='deploy' AND fingerprint_match=1 AND error='' THEN checked_ms END) AS first
			FROM observations WHERE checked_ms<=?2 AND deployment_id IN (SELECT id FROM deployments WHERE certificate_id IN (SELECT value FROM json_each(?1)))
			GROUP BY deployment_id,binding_id,host,port,CASE WHEN sni='' THEN host ELSE sni END) o
			ON o.deployment_id=d.id AND o.binding_id=p.binding_id AND o.host=ep.value->>'host' AND o.port=ep.value->>'port'
			AND CASE WHEN o.sni='' THEN o.host ELSE o.sni END=COALESCE(NULLIF(ep.value->>'sni',''),ep.value->>'host')
		WHERE d.mode=?3 AND d.created_ms<=?2
		GROUP BY d.id,p.rowid ORDER BY d.created_ms,d.rowid,p.rowid`, b.ids, store.Ms(b.At), "deploy", b.src.Registry.ReadBackOnlyKinds())
}

// shown returns what the report may print for host: the name itself if the
// certificate lists it, or the wildcard that covers it. A name that only a
// wildcard covers can be internal, and the certificate does not reveal it.
func shown(names []string, host string) string {
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	if host == "" || net.ParseIP(host) != nil {
		return ""
	}
	wildcard := ""
	if _, parent, ok := strings.Cut(host, "."); ok {
		wildcard = "*." + parent
	}
	out := ""
	for _, n := range names {
		switch strings.ToLower(n) {
		case host:
			return host
		case wildcard:
			out = wildcard
		}
	}
	return out
}

func (b *builder) services(ctx context.Context) error {
	b.monitors = map[string]*Service{}
	return b.rows(ctx, func(rows *sql.Rows) error {
		var host, sni, status, served, expected, raw, seen string
		var issued int64
		var paused bool
		var checked, changed, created, edited sql.NullInt64
		var certificate string
		s := Service{}
		if err := rows.Scan(&s.id, &host, &s.Port, &sni, &paused, &certificate, &checked, &status, &served, &expected, &issued, &raw, &seen, &changed, &created, &edited); err != nil {
			return err
		}
		if sni == "" {
			sni = host
		}
		s.host, s.sni = host, sni
		var facts struct {
			NotAfter    time.Time `json:"notAfter"`
			NameMatches *bool     `json:"nameMatches"`
			ChainResult string    `json:"chainResult"`
		}
		if err := json.Unmarshal([]byte(raw), &facts); err != nil {
			return err
		}
		var names []string
		if err := json.Unmarshal([]byte(seen), &names); err != nil {
			return err
		}
		if changed.Valid {
			s.since = store.T(changed.Int64)
		}
		if s.life.from = s.since; created.Valid && !changed.Valid {
			s.life.from = store.T(created.Int64)
		}
		// Nothing was checked after the last edit of one that is paused.
		if paused {
			if s.life.to = b.At; edited.Valid {
				s.life.to = store.T(edited.Int64)
			}
		}
		s.cert = b.byID[certificate]
		switch {
		case s.cert != nil:
			s.Name = shown(s.cert.names, sni)
		case b.Scope == ScopeAll, b.Scope == ScopeNames && covers(b.Domains, sni):
			// A monitor without a managed certificate has no owner. Its name
			// is public only if the served certificate carries it, or if it is
			// a domain the operator entered.
			if s.Name = shown(names, sni); b.Scope == ScopeNames && slices.Contains(b.Domains, strings.ToLower(sni)) {
				s.Name = sni
			}
		default:
			return nil
		}
		b.monitors[s.id] = &s
		if s.cert != nil && s.cert.former {
			return nil
		}
		// VERNIMP refused the call itself, so there is no check to report.
		checked.Valid = checked.Valid && status != store.MonitorNotChecked
		if checked.Valid {
			at := store.T(checked.Int64)
			s.Checked = &at
		}
		if !facts.NotAfter.IsZero() {
			s.NotAfter = &facts.NotAfter
		}
		if paused {
			b.PausedServices++
			return nil
		}
		covered := true
		if s.cert != nil && checked.Valid {
			_, covered = b.during(s.cert, *s.Checked)
		}
		chain := facts.ChainResult == tlsprobe.ChainIncomplete || facts.ChainResult == tlsprobe.ChainUntrusted
		switch {
		case !checked.Valid:
			s.Result = "unknown"
		case !covered:
			s.Result, s.Checked, s.NotAfter = "joined", nil, nil
		case status != "observed":
			s.Result, s.NotAfter = "unreachable", nil
		case !facts.NotAfter.IsZero() && !b.At.Before(facts.NotAfter):
			s.Result = "expired"
		case expected != "" && served != expected && checked.Int64 < issued:
			s.Result = "before"
		case expected != "" && served != expected:
			s.Result = "different"
		case facts.NameMatches != nil && !*facts.NameMatches:
			s.Result = "name"
		case expected != "" && chain:
			s.Result = "expectedchain"
		case expected != "":
			s.Result = "expected"
		case chain:
			s.Result = "chain"
		default:
			s.Result = "observed"
		}
		b.Services = append(b.Services, s)
		return nil
	}, `WITH moved AS MATERIALIZED (SELECT object_id,MIN(CASE WHEN action='monitor.endpoint.created' THEN ts_ms END) AS created,MAX(ts_ms) AS edited,
			-- An older audit entry does not say whether the address changed.
			MAX(CASE WHEN action='monitor.endpoint.updated' AND COALESCE(detail->>'connectionChanged',1) THEN ts_ms END) AS at
			FROM audit_log WHERE action IN ('monitor.endpoint.created','monitor.endpoint.updated') AND object_type='monitored_endpoint' GROUP BY object_id)
		SELECT e.id,e.host,e.port,e.sni,e.paused,COALESCE(e.certificate_id,''),o.checked_ms,COALESCE(`+store.MonitorStatus+`,''),COALESCE(o.fingerprint,''),
		COALESCE((SELECT fingerprint FROM versions WHERE certificate_id=e.certificate_id ORDER BY created_ms DESC,rowid DESC LIMIT 1),''),
		COALESCE((SELECT MAX(created_ms) FROM versions WHERE certificate_id=e.certificate_id),0),COALESCE(o.facts,'{}'),
		COALESCE((SELECT json_extract(facts,'$.names') FROM monitor_observations WHERE endpoint_id=e.id AND revision=e.revision AND status='observed'
			AND checked_ms<=?1 ORDER BY observation_id DESC LIMIT 1),'[]'),
		CASE WHEN e.revision>1 THEN moved.at END,moved.created,moved.edited
		FROM monitored_endpoints e LEFT JOIN moved ON moved.object_id=e.id LEFT JOIN monitor_observations o ON o.observation_id=(SELECT observation_id FROM monitor_observations
			WHERE endpoint_id=e.id AND revision=e.revision AND checked_ms<=?1 ORDER BY observation_id DESC LIMIT 1)
		ORDER BY e.sni,e.host,e.port,e.id`, store.Ms(b.At))
}

// Conditions that ask the provider's own staff for a decision, or that keep
// VERNIMP from checking, are no incidents of the customer's service.
var internalConditions = []string{"approval_due", "approval_missing", cause.SetupWaits, cause.CAReissueWaits, "manual_csr_ready", "adcs_agent_wait", "adcs_request_pending", cause.MonitorAddressRefused, cause.DiscoveryScanRefused}

func incidentKind(objectType, condition string) string {
	code, _, _ := strings.Cut(condition, ":")
	if slices.Contains(internalConditions, code) {
		return ""
	}
	switch code {
	case "expiring", "live_expiring", "discovery_expiring":
		return "expiring"
	case "expired", "discovery_expired":
		return "expired"
	case "deploy_failed":
		return "delivery"
	case "not_serving", "monitor_fingerprint_alternating":
		return "serving"
	case "chain_problem", "discovery_chain_incomplete", "discovery_chain_untrusted", "discovery_self_signed":
		return "chain"
	case "name_mismatch", "discovery_name_mismatch":
		return "name"
	case "device_unreachable":
		if objectType == "monitored_endpoint" {
			return "unreachable"
		}
	case cause.LeakedKey:
		return "leaked"
	case cause.RevokedInUse:
		return "revoked"
	case "discovery_weak_key", "discovery_weak_signature":
		return "weak"
	case "issuance_failed", "name_validation_unreachable", "renewal_too_soon", "renewal_not_extended", "clock_skew":
		return "issuance"
	}
	if objectType == "certificate" && strings.HasPrefix(code, "adcs_") {
		return "issuance"
	}
	return "other"
}

type alertKey struct{ objectType, object, condition string }

// episode is one alert from opening to closing, as recorded.
type episode struct {
	alertKey
	opened time.Time
	before bool
	closed *time.Time
	reason string
}

// about returns the certificate that an alert names, directly or by a binding.
func (b *builder) about(k alertKey) string {
	if k.objectType != "consumer" {
		return k.object
	}
	_, id, _ := strings.Cut(k.condition, ":")
	if certificate, ok := b.bindings[id]; ok {
		return certificate
	}
	return id
}

// incidents reads the audit log, because an alert row keeps only the newest
// episode. Alerts that were already open before the period come from the row.
func (b *builder) incidents(ctx context.Context) error {
	b.bindings = map[string]string{}
	if err := b.rows(ctx, func(rows *sql.Rows) error {
		var id, certificate string
		err := rows.Scan(&id, &certificate)
		b.bindings[id] = certificate
		return err
	}, `SELECT id,certificate_id FROM bindings WHERE certificate_id IN (SELECT value FROM json_each(?))`, b.ids); err != nil {
		return err
	}
	b.ended = map[string]time.Time{}
	if err := b.rows(ctx, func(rows *sql.Rows) error {
		var id string
		var at int64
		err := rows.Scan(&id, &at)
		b.ended[id] = store.T(at)
		return err
	}, `SELECT CASE action WHEN 'binding.removed' THEN object_id ELSE detail->>'previousBinding' END,ts_ms FROM audit_log
		WHERE action IN ('binding.removed','binding.switched') AND object_type='binding' ORDER BY seq`); err != nil {
		return err
	}
	open := map[alertKey]*episode{}
	var all []*episode
	start := func(k alertKey, at time.Time, before bool) *episode {
		e := &episode{alertKey: k, opened: at, before: before}
		open[k], all = e, append(all, e)
		return e
	}
	seen := map[alertKey]bool{}
	err := b.rows(ctx, func(rows *sql.Rows) error {
		var at int64
		var action, detail string
		var k alertKey
		if err := rows.Scan(&at, &action, &k.objectType, &k.object, &detail); err != nil {
			return err
		}
		var d struct{ Condition, Reason string }
		if err := json.Unmarshal([]byte(detail), &d); err != nil {
			return err
		}
		k.condition = d.Condition
		first := !seen[k]
		seen[k] = true
		when := store.T(at)
		if action == "alert.opened" {
			if when.Before(b.Period.To) {
				start(k, when, false)
			}
			return nil
		}
		e := open[k]
		if e == nil && first {
			e = start(k, b.Period.From, true)
		}
		if e != nil {
			delete(open, k)
			e.closed, e.reason = &when, d.Reason
		}
		return nil
	}, `SELECT ts_ms,action,object_type,object_id,detail FROM audit_log WHERE ts_ms>=? AND ts_ms<=? AND action IN ('alert.opened','alert.closed')
		AND object_type IN ('certificate','consumer','monitored_endpoint') ORDER BY seq`, store.Ms(b.Period.From), store.Ms(b.At))
	if err != nil {
		return err
	}
	if err := b.rows(ctx, func(rows *sql.Rows) error {
		var k alertKey
		var at int64
		if err := rows.Scan(&k.objectType, &k.object, &k.condition, &at); err != nil {
			return err
		}
		if !seen[k] {
			start(k, store.T(at), false)
		}
		return nil
	}, `SELECT object_type,object_id,condition,opened_ms FROM alerts WHERE state='open' AND opened_ms<?`, store.Ms(b.Period.From)); err != nil {
		return err
	}
	b.approvals = map[string]bool{}
	for _, e := range all {
		if code, _, _ := strings.Cut(e.condition, ":"); e.closed == nil && (code == "approval_due" || code == "approval_missing") {
			b.approvals[b.about(e.alertKey)] = true
		}
		b.Incidents = append(b.Incidents, b.incident(*e)...)
	}
	slices.SortFunc(b.Incidents, func(x, y Incident) int {
		if n := x.Opened.Compare(y.Opened); n != 0 {
			return n
		}
		return strings.Compare(x.Subject+x.Kind, y.Subject+y.Kind)
	})
	return nil
}

// incident returns what the report says about an episode: nothing if it is
// about someone else, and only the part in which the certificate belonged to
// the team of the report.
func (b *builder) incident(e episode) (out []Incident) {
	kind := incidentKind(e.objectType, e.condition)
	c, s := b.byID[b.about(e.alertKey)], (*Service)(nil)
	if e.objectType == "monitored_endpoint" {
		if s = b.monitors[e.object]; s == nil || e.opened.Before(s.since) {
			return nil // before that the service had another address
		}
		c = s.cert
	}
	if c == nil && s == nil || kind == "" {
		return nil
	}
	if _, marked := b.leaked[b.about(e.alertKey)]; kind == "leaked" && !marked {
		return nil // The report of the leak was taken back.
	}
	for _, during := range b.spans(c) {
		i := Incident{Kind: kind, Opened: e.opened, Before: e.before, Closed: e.closed, about: c}
		if s != nil {
			i.Subject, i.service = s.Name, s.id
			// The address can have been monitored before it had a certificate.
			if b.Scope == ScopeTeam && c.created.After(during.from) {
				during.from = c.created
			}
		}
		if i.Subject == "" && c != nil {
			i.Subject = c.Name
		}
		if i.Closed != nil && (!i.Closed.After(during.from) || i.Before && !i.Closed.After(b.Period.From)) {
			continue
		}
		if i.Opened.Before(during.from) {
			i.Opened, i.Before = during.from, true
		}
		if !i.Opened.Before(b.Period.To) || !during.to.IsZero() && (!i.Opened.Before(during.to) || !during.to.After(b.Period.From)) {
			continue
		}
		switch {
		case !during.to.IsZero() && (i.Closed == nil || !i.Closed.Before(during.to)):
			end := during.to
			i.Closed, i.Resolution = &end, "moved"
		case i.Closed != nil:
			i.Resolution = b.resolution(e, &i)
		}
		out = append(out, i)
	}
	return out
}

// resolution names only an outcome the records show between the opening and
// the closing. Anything else is "no longer detected".
func (b *builder) resolution(e episode, i *Incident) string {
	id := b.about(e.alertKey)
	system := e.object + "/" + id // Only a delivery to the same system ends its alert.
	within := func(times []time.Time) bool {
		return slices.ContainsFunc(times, func(t time.Time) bool { return !t.Before(i.Opened) && !t.After(*i.Closed) })
	}
	switch {
	case e.reason != "":
		return "ended"
	case b.byID[id] == nil:
		return "cleared"
	case (i.Kind == "delivery" || i.Kind == "serving") && within(b.live[system]):
		return "live"
	case i.Kind == "delivery" && within(b.delivered[system]):
		return "delivered"
	case i.Kind == "delivery" && within(b.restored[system]):
		return "restored"
	case (i.Kind == "issuance" || i.Kind == "expiring" || i.Kind == "expired") && within(b.issued[id]):
		return "issued"
	}
	return "cleared"
}

// RecordsFrom is when the records of this installation begin, zero without any.
func RecordsFrom(ctx context.Context, q store.Querier) (time.Time, error) {
	var first sql.NullInt64
	err := q.QueryRowContext(ctx, `SELECT MIN(ts_ms) FROM audit_log`).Scan(&first)
	if err != nil || !first.Valid {
		return time.Time{}, err
	}
	return store.T(first.Int64), nil
}
