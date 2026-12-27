package customer

import (
	"cmp"
	"context"
	"database/sql"
	"encoding/json"
	"maps"
	"net"
	"slices"
	"strings"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters"
	"github.com/Rismondo-NET/VERNIMP/internal/adapters/tlsprobe"
	"github.com/Rismondo-NET/VERNIMP/internal/authz"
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
	// A certificate that came into the selected domains goes only in the
	// current inventory. Keep it out of the period's counts and conclusions.
	currentOnly map[string]bool
	// limited says so to the reader. A certificate archived before the
	// period has nothing in this report that could be missing.
	limited    bool
	current    []*Certificate
	devices    []*Certificate // Not among Certificates. Facts.Devices counts them.
	Issues     []Issue
	Deliveries []Delivery
	Superseded int
	Services   []Service
	Incidents  []Incident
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
	device   bool   // It belongs to a client or device, see classify.
	state    string // of a device, see deviceState
	intune   string // what Intune said to the last report about it
	issuedAt *time.Time
	lifetime time.Duration
	created  time.Time
	since    time.Time // When the first known version was issued.
	// owned is when the certificate belonged to the team of the report.
	owned []span
	stays []stay // Evidence required only for a certificate no longer in this team.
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
	DB       *store.DB
	Now      time.Time
	Renewal  func(context.Context, store.Querier, store.Certificate, store.Version, time.Time) (time.Time, string, error)
	Registry *adapters.Registry
}

// Build reads the names, their history and the current inventory from one snapshot.
func Build(ctx context.Context, src Source, d Definition, p Period) (*Report, error) {
	var r *Report
	err := src.DB.Read(ctx, func(tx *sql.Tx) error {
		var err error
		r, err = build(ctx, tx, src, d, p)
		return err
	})
	return r, err
}

func build(ctx context.Context, tx *sql.Tx, src Source, d Definition, p Period) (*Report, error) {
	loc, err := location(d.TimeZone)
	if err != nil {
		return nil, err
	}
	if d.Scope == ScopeTeam {
		if err := teamExists(ctx, tx, d.TeamID); err != nil {
			return nil, err
		}
	}
	r := &Report{Definition: d, Period: p, At: src.Now.Truncate(time.Millisecond), loc: loc}
	if r.Provider, err = GetProvider(ctx, tx); err != nil {
		return nil, err
	}
	if r.RecordsFrom, err = RecordsFrom(ctx, tx); err != nil {
		return nil, err
	}
	b := builder{Report: r, db: tx, byID: map[string]*Certificate{}, registry: src.Registry}
	if src.Renewal != nil {
		b.renewal = func(ctx context.Context, c store.Certificate, v store.Version, at time.Time) (time.Time, string, error) {
			return src.Renewal(ctx, tx, c, v, at)
		}
	}
	for _, step := range []func(context.Context) error{b.certificates, b.issues, b.deliveries, b.services, b.incidents, b.facts, b.texts} {
		if err := step(ctx); err != nil {
			return nil, err
		}
	}
	return r, nil
}

type builder struct {
	*Report
	db       *sql.Tx
	renewal  reports.RenewalPlanner
	registry *adapters.Registry
	byID     map[string]*Certificate
	ids      string
	// Facts that explain how an incident ended: issued by certificate, the
	// others by system and certificate.
	issued, live, delivered, restored map[string][]time.Time
	monitors                          map[string]*Service
	bindings                          map[string]string    // binding to certificate
	ended                             map[string]time.Time // When a binding was removed.
	versions                          map[string][]version
	proof                             historyProof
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
	probes          []probe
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
		FROM certificates c LEFT JOIN versions v ON v.id=`+store.CurrentVersionID+`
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
	seq      int64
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
		err := rows.Scan(&id, &at, &m.from, &m.to, &m.seq)
		m.at = store.T(at)
		out[id] = append(out[id], m)
		return err
	}, `SELECT object_id,ts_ms,COALESCE(detail->>'from',''),COALESCE(detail->>'to',''),seq FROM audit_log
		WHERE action='certificate.owner_team_changed' AND object_type='certificate' AND outcome='ok' ORDER BY seq`)
	return out, err
}

// ownership says when a certificate provably belonged to the team of the
// report. Both ends of a range have to name the same team. The other ranges
// that name it at one end are gaps.
func (b *builder) ownership(c row, moves []move) (owned, gaps []span, stays []stay) {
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
			if i < len(moves) {
				var after int64
				if i > 0 {
					after = moves[i-1].seq
				}
				stays = append(stays, stay{s, after, moves[i].seq})
			}
		case start != end && (start == b.TeamID || end == b.TeamID):
			gaps = append(gaps, s)
		}
	}
	return owned, gaps, stays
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

// For a domain report read the previous names in the same pass as the
// archives. Once we know a name was outside, even an earlier stay inside
// the domains cannot establish continuous coverage. No date is needed.
func (b *builder) certificateEvents(ctx context.Context) (map[string]time.Time, map[string]bool, error) {
	if b.Scope != ScopeNames {
		archived, err := retention.ArchivedSince(ctx, b.db)
		return archived, nil, err
	}
	archived, outside := map[string]time.Time{}, map[string]bool{}
	err := b.rows(ctx, func(rows *sql.Rows) error {
		var id, action, raw string
		var at int64
		if err := rows.Scan(&id, &action, &at, &raw); err != nil {
			return err
		}
		if action == "certificate.archived" {
			if t := store.T(at); t.After(archived[id]) {
				archived[id] = t
			}
		} else if !outside[id] {
			var names []string
			if err := json.Unmarshal([]byte(raw), &names); err != nil {
				outside[id] = true
			} else if match, _ := b.match(names, ""); !match {
				outside[id] = true
			}
		}
		return nil
	}, `SELECT object_id,action,ts_ms,COALESCE(detail->'names_before','[]') FROM audit_log
		WHERE outcome='ok' AND (action='certificate.archived' OR (action='certificate.change_ordered' AND object_type='certificate'))`)
	return archived, outside, err
}

func (b *builder) certificates(ctx context.Context) error {
	moves, err := b.moves(ctx)
	if err != nil {
		return err
	}
	archived, outside, err := b.certificateEvents(ctx)
	if err != nil {
		return err
	}
	leaked, err := store.LeakedVersions(ctx, b.db, "", b.At)
	if err != nil {
		return err
	}
	b.leaked = map[string]bool{}
	for _, v := range leaked {
		b.leaked[v.CertificateID] = b.leaked[v.CertificateID] || v.Open
	}
	only, all, later := map[string]bool{}, map[string]bool{}, map[string]*Certificate{}
	b.currentOnly = map[string]bool{}
	var departed []string
	err = eachCertificate(ctx, b.db, func(in row) {
		match, _ := b.match(in.names, in.team)
		inPeriod := func(s span) bool { return s.overlaps(b.Period) }
		var owned, gaps []span
		var stays []stay
		if b.Scope == ScopeTeam {
			// The row decides present membership. A missing return leaves
			// a gap in history, not an empty inventory.
			if match {
				moves[in.id] = slices.DeleteFunc(moves[in.id], func(m move) bool { return m.at.After(b.At) })
			}
			owned, gaps, stays = b.ownership(in, moves[in.id])
			if !in.archived && slices.ContainsFunc(gaps, inPeriod) {
				b.Unproven++
			}
		}
		former := !match && slices.ContainsFunc(owned, inPeriod)
		if !match && !former {
			return
		}
		c := &Certificate{id: in.id, names: in.names, Test: in.environment != store.EnvProduction, created: in.created}
		if len(in.names) > 0 {
			c.Name, c.Others = in.names[0], in.names[1:]
		}
		currentOnly := outside[in.id]
		if currentOnly {
			b.currentOnly[in.id] = true
			b.limited = b.limited || !in.archived || archived[in.id].After(b.Period.From)
			if in.archived || !authz.VisibleOwner(ctx, in.team) {
				return
			}
			// The names are current even if the leaf cannot confirm its details.
			b.current = append(b.current, c)
		}
		if former {
			c.stays = stays
			departed = append(departed, in.id)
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
		c.owned, c.former = owned, former
		if parsed, err := pki.ParseCertificatesPEM([]byte(in.leaf)); err == nil && len(parsed) > 0 {
			parsed := parsed[0]
			if currentOnly {
				if match, _ := b.match(parsed.DNSNames, ""); !match {
					return
				}
				c.NotAfter = &parsed.NotAfter
			}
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
		if currentOnly {
			return
		}
		if !match {
			// Only the leaf in force at departure may supply these names.
			c.Name, c.Others, c.names = b.T("former"), nil, nil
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
	if err := b.classify(ctx, slices.Collect(maps.Values(b.byID)), slices.Collect(maps.Values(later)), b.current); err != nil {
		return err
	}
	// Without its dates a certificate has nothing to count. It keeps its line.
	b.current = slices.DeleteFunc(b.current, func(c *Certificate) bool {
		if c.device = c.device && c.NotAfter != nil; c.device {
			b.devices = append(b.devices, c)
		}
		return c.device
	})
	if len(departed) > 0 {
		if err := b.formerHistory(ctx, departed); err != nil {
			return err
		}
		if err := b.formerVersions(ctx, departed); err != nil {
			return err
		}
	}
	inventory, err := reports.InventoryOf(ctx, b.db, b.At, b.renewal, b.registry, only)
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
		if c.device {
			b.devices = append(b.devices, c)
			continue
		}
		b.Certificates = append(b.Certificates, c)
	}
	slices.SortStableFunc(b.Certificates, byName)
	slices.SortStableFunc(b.devices, byName)
	return nil
}

// currentState is what the dates of a certificate say on their own.
func (r *Report) currentState(c *Certificate) string {
	return r.T(pick(c.NotAfter != nil && !c.NotAfter.After(r.At), "domains.expired", "domains.current"))
}

func byName(x, y *Certificate) int { return strings.Compare(x.Name, y.Name) }

// inventory has a line each in the document: the servers and services.
func (r *Report) inventory() []*Certificate {
	if len(r.current) == 0 {
		return r.Certificates
	}
	all := slices.Concat(r.Certificates, r.current)
	slices.SortStableFunc(all, byName)
	return all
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
	rows, err := b.db.QueryContext(ctx, query, args...)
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
		if len(b.versions[id]) > 0 || deleted > 0 {
			i.Kind = "renewed"
		}
		if ok && deleted == old.deleted && b.sameStay(i.Certificate, old, key, i.At) {
			i.Previous = &old.expires
		}
		// The deleted versions lie between the one before and this one.
		if deleted > old.deleted && i.At.After(b.Period.From) && (!ok || old.at.Before(b.Period.To)) {
			b.Incomplete = true
		}
		if strings.HasPrefix(order, "import:") {
			i.Kind = "added"
		}
		previous[id] = version{key, fingerprint, i.NotAfter, i.At, deleted, i.Kind == "added"}
		// Retention counts cover the full sequence. Only proven receipts
		// can supply a serial, a prior expiry or a repair.
		if !i.Certificate.proves(b.proof.versions[key], i.At) {
			// A proven inherited leaf can expire here. Its receipt, serial
			// and fingerprint do not belong in this team's list of issues.
			if b.proof.inherited[id] == key && i.At.Before(i.Certificate.stays[0].from) {
				b.versions[id] = append(b.versions[id], previous[id])
			}
			return nil
		}
		if i.Kind != "added" {
			b.issued[id] = append(b.issued[id], i.At)
		}
		b.versions[id] = append(b.versions[id], previous[id])
		if _, ok := b.during(i.Certificate, i.At); ok && b.inPeriod(i.At) {
			b.Issues = append(b.Issues, i)
		}
		return nil
	}, `SELECT certificate_id,versions.id,order_id,not_after_ms,serial,fingerprint,COALESCE(received_ms,created_ms),deleted_before
		FROM json_each(?) wanted CROSS JOIN versions ON versions.certificate_id=wanted.value
		WHERE COALESCE(received_ms,created_ms)<=? AND NOT `+store.UnreleasedDeviceVersion+`
		ORDER BY certificate_id,created_ms,versions.rowid`, b.ids, store.Ms(b.At))
	for _, v := range previous {
		if v.deleted > 0 {
			b.Trimmed++
		}
	}
	slices.SortStableFunc(b.Issues, func(x, y Issue) int { return x.At.Compare(y.At) })
	return err
}

// The issue and its audit entry commit together, as do an assignment and
// its entry. Their sequence still orders them when the clock goes backwards.
func (b *builder) formerVersions(ctx context.Context, departed []string) error {
	type leaves struct{ First, Last string }
	wanted := map[string]leaves{}
	b.proof.inherited = map[string]string{}
	b.proof.versions = map[string]int64{}
	err := b.rows(ctx, func(rows *sql.Rows) error {
		var id, version string
		var seq int64
		if err := rows.Scan(&id, &version, &seq); err != nil {
			return err
		}
		b.proof.versions[version] = seq
		c := b.byID[id]
		if seq < c.departure() {
			v := wanted[id]
			if seq < c.stays[0].joined {
				v.First = version
			}
			v.Last = version
			wanted[id] = v
		}
		return nil
	}, `SELECT object_id,COALESCE(detail->>'version',''),seq FROM audit_log
		WHERE object_type='certificate' AND outcome='ok' AND object_id IN (SELECT value FROM json_each(?))
		AND action IN ('version.issued','version.imported','version.manual_uploaded') ORDER BY seq`, store.JSONString(departed))
	if err != nil || len(wanted) == 0 {
		return err
	}
	// The next number must be accounted for. An unaudited successor,
	// a gap or a missing last leaf leaves the neutral label in place.
	return b.rows(ctx, func(rows *sql.Rows) error {
		var id, key, leaf, successor string
		if err := rows.Scan(&id, &key, &leaf, &successor); err != nil {
			return err
		}
		c := b.byID[id]
		if key == wanted[id].First && (successor == "" || b.proof.versions[successor] > c.stays[0].joined) {
			b.proof.inherited[id] = key
		}
		if key != wanted[id].Last || successor != "" && b.proof.versions[successor] <= c.departure() {
			return nil
		}
		parsed, err := pki.ParseCertificatesPEM([]byte(leaf))
		if err == nil && len(parsed) > 0 && len(parsed[0].DNSNames) > 0 {
			names := parsed[0].DNSNames
			c.Name, c.Others, c.names = names[0], names[1:], names
		}
		return nil
	}, `WITH numbered AS (
			SELECT v.id, wanted.value AS leaves, v.deleted_before+row_number() OVER w AS number,
				lead(v.id,1,'') OVER w AS successor, lead(v.deleted_before,1,v.deleted_before) OVER w=v.deleted_before AS adjacent
			FROM json_each(?) wanted CROSS JOIN versions v ON v.certificate_id=wanted.key
			WINDOW w AS (PARTITION BY v.certificate_id ORDER BY v.created_ms,v.rowid)
		)
		SELECT v.certificate_id,v.id,v.leaf_pem,n.successor FROM numbered n JOIN versions v ON v.id=n.id
		WHERE n.id IN (n.leaves->>'First',n.leaves->>'Last') AND n.adjacent AND (v.certificate_id,n.number+1) NOT IN (
			SELECT object_id,detail->>'number' FROM audit_log
			WHERE object_type='certificate' AND action='certificate.version_deleted' AND outcome='ok'
		)`, store.JSONString(wanted))
}

func (c *Certificate) unnamedFormer() bool {
	return c.leftTeam() && len(c.names) == 0
}

// deliveries judges each place of a delivery by that delivery's own live
// checks. A later check of the same delivery cannot undo a confirmation; it
// belongs to the incidents.
func (b *builder) deliveries(ctx context.Context) error {
	b.placed = map[string][]placedAt{}
	b.live, b.delivered, b.restored = map[string][]time.Time{}, map[string][]time.Time{}, map[string][]time.Time{}
	checks, err := b.collectChecks(ctx)
	if err != nil {
		return err
	}
	return b.rows(ctx, func(rows *sql.Rows) error {
		var id, key, binding, consumer, state, place, endpoints, target, team, number, deployment string
		var created, updated, changed int64
		var superseded, retired, noProbe bool
		if err := rows.Scan(&id, &key, &binding, &consumer, &state, &place, &endpoints, &target, &team, &number, &created, &updated, &changed, &superseded, &retired, &noProbe, &deployment); err != nil {
			return err
		}
		c, system := b.byID[id], consumer+"/"+id
		out := Delivery{Certificate: c, At: store.T(created), Serial: serial(number)}
		during, ok := b.during(c, out.At)
		if !ok {
			return nil
		}
		var list []store.Endpoint
		if err := json.Unmarshal([]byte(endpoints), &list); err != nil {
			return err
		}
		var probes []probe
		var lost bool
		if c.leftTeam() {
			d, recorded := b.proof.deliveries[deployment]
			if !recorded || !c.proves(d.seq, out.At) || !slices.ContainsFunc(b.versions[id], func(v version) bool { return v.id == key }) {
				return nil
			}
			// A later state, supersession, retirement or probe cannot settle this delivery.
			state, place, updated, changed = d.To, d.Stage, store.Ms(d.at), store.Ms(d.at)
			superseded = d.superseded || d.places[binding] || d.To == deploy.StateSuperseded
			retired = retired && d.retired
			probes = b.proof.probes[[2]string{deployment, binding}]
			if plan, changed, gone := b.formerPlan(c, deployment, binding); gone {
				list, lost = nil, true
			} else if changed {
				list = plan
			}
		}
		// The system can belong to another team than the certificate.
		if b.ShowTargets && (b.Scope != ScopeTeam || team == b.TeamID) {
			out.Target = target
		}
		checkable := list
		if noProbe {
			checkable = nil
		}
		live, liveAt, checkFailed := checks.confirmedLive(deployment, binding, checkable, during)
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
		case lost && !superseded:
			// Never the next owner's result at addresses the team may not have had.
			out.Result = "unconfirmed"
		case live:
			out.Result, out.Checked = "live", &liveAt
			b.live[system] = append(b.live[system], liveAt)
		case superseded:
			out.Result = "superseded"
		case state == deploy.StatePending || state == deploy.StateRunning || state == deploy.StateRollingBack:
			out.Result = "progress"
		case !bound && (state == deploy.StateFailed || state == deploy.StateNeedsAttention):
			out.Result = "failed"
		case len(checkable) == 0 && bound && state == deploy.StateSucceeded:
			out.Result = "nocheck"
			b.delivered[system] = append(b.delivered[system], store.T(updated))
		case checkFailed:
			out.Result = "checkfailed"
		default:
			out.Result = "unconfirmed"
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
		b.placed[key] = append(b.placed[key], placedAt{binding, out.Result, out.At, store.T(updated), out.Checked, checkable,
			bound && slices.Contains([]string{"live", "nocheck", "checkfailed", "unconfirmed"}, out.Result) && during.has(store.T(changed)), probes})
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
		json_array(u.adapter,p.kind) IN (SELECT value FROM json_each(?4)) OR json_type(p.endpoints)<>'array',
		d.id
		FROM json_each(?1) wanted CROSS JOIN deployments d ON d.certificate_id=wanted.value
		JOIN deployment_bindings p ON p.deployment_id=d.id
		JOIN consumers u ON u.id=d.consumer_id
		JOIN versions v ON v.id=d.version_id
		WHERE d.mode=?3 AND d.created_ms<=?2
		ORDER BY d.created_ms,d.rowid,p.rowid`, b.ids, store.Ms(b.At), "deploy", b.registry.ReadBackOnlyKinds())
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
		// A linked monitor stays with its certificate even if its own name
		// would qualify it as a standalone service.
		if b.currentOnly[certificate] {
			return nil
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
		COALESCE(v.fingerprint,''),COALESCE(v.created_ms,0),COALESCE(o.facts,'{}'),
		COALESCE((SELECT json_extract(facts,'$.names') FROM monitor_observations WHERE endpoint_id=e.id AND revision=e.revision AND status='observed'
			AND checked_ms<=?1 ORDER BY observation_id DESC LIMIT 1),'[]'),
		CASE WHEN e.revision>1 THEN moved.at END,moved.created,moved.edited
		FROM monitored_endpoints e LEFT JOIN certificates c ON c.id=e.certificate_id LEFT JOIN versions v ON v.id=`+store.CurrentVersionID+`
		LEFT JOIN moved ON moved.object_id=e.id LEFT JOIN monitor_observations o ON o.observation_id=(SELECT observation_id FROM monitor_observations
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
	visit  int
	opened time.Time
	before bool
	closed *time.Time
	reason string
}

func (b *builder) alertCertificate(k alertKey) *Certificate {
	if k.objectType == "monitored_endpoint" {
		if s := b.monitors[k.object]; s != nil {
			return s.cert
		}
		return nil
	}
	return b.byID[b.about(k)]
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
	from := b.Period.From
	if b.proof.versions != nil && b.RecordsFrom.Before(from) {
		from = b.RecordsFrom
	}
	err := b.rows(ctx, func(rows *sql.Rows) error {
		var at, seq int64
		var action, detail string
		var k alertKey
		if err := rows.Scan(&at, &action, &k.objectType, &k.object, &detail, &seq); err != nil {
			return err
		}
		var d struct{ Condition, Reason string }
		if err := json.Unmarshal([]byte(detail), &d); err != nil {
			return err
		}
		k.condition = d.Condition
		when := store.T(at)
		c := b.alertCertificate(k)
		visit := -1
		if c.leftTeam() {
			// A later owner can neither open an alert here nor close one
			// carried over from a previous stay.
			visit = c.visit(seq, when)
			if visit < 0 {
				return nil
			}
		} else if when.Before(b.Period.From) {
			return nil
		}
		first := !seen[k]
		seen[k] = true
		if action == "alert.opened" {
			if when.Before(b.Period.To) {
				start(k, when, false).visit = visit
			}
			return nil
		}
		e := open[k]
		if e == nil && first && visit < 0 {
			e = start(k, b.Period.From, true)
		}
		if e != nil && (visit < 0 || e.visit == visit) {
			delete(open, k)
			e.closed, e.reason = &when, d.Reason
		}
		return nil
	}, `SELECT ts_ms,action,object_type,object_id,detail,seq FROM audit_log WHERE ts_ms>=? AND ts_ms<=? AND action IN ('alert.opened','alert.closed')
		AND object_type IN ('certificate','consumer','monitored_endpoint') ORDER BY seq`, store.Ms(from), store.Ms(b.At))
	if err != nil {
		return err
	}
	if err := b.rows(ctx, func(rows *sql.Rows) error {
		var k alertKey
		var at int64
		if err := rows.Scan(&k.objectType, &k.object, &k.condition, &at); err != nil {
			return err
		}
		if !seen[k] && !b.alertCertificate(k).leftTeam() {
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
	for n, during := range b.spans(c) {
		if c.leftTeam() && (n != e.visit || e.closed != nil && !e.closed.After(b.Period.From)) {
			continue
		}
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
