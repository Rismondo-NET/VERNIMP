package httpapi

import (
	"cmp"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/acme"
	"github.com/Rismondo-NET/VERNIMP/internal/adapters"
	"github.com/Rismondo-NET/VERNIMP/internal/adapters/tlsprobe"
	"github.com/Rismondo-NET/VERNIMP/internal/adcs"
	"github.com/Rismondo-NET/VERNIMP/internal/approval"
	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/backup"
	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/deploy"
	"github.com/Rismondo-NET/VERNIMP/internal/engine"
	"github.com/Rismondo-NET/VERNIMP/internal/lifecycle"
	"github.com/Rismondo-NET/VERNIMP/internal/reports"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/workerchan"
)

// fleet is what the certificate list, the systems and the incidents say about
// where certificates are used and what is wrong. One request reads it once, so
// the three answers cannot disagree. It holds only what the caller may see.
type fleet struct {
	now          time.Time
	notice       time.Duration // how long before a renewal a missing approval counts
	limited      bool          // the caller reads the objects of single teams
	certificates map[string]store.Certificate
	consumers    map[string]store.Consumer
	versions     map[string][]servedVersion // oldest first
	revoked      map[string]bool
	leaked       map[string][]string // see leakedVersions
	planned      map[string]bool     // certificates that nobody has to do anything for, see needs
	places       []usedPlace
	placesOf     map[string][]int     // by certificate
	placesOn     map[string][]int     // by consumer
	system       map[string]nameRef   // by consumer
	members      map[string][]string  // consumers by system
	host         map[string]fleetHost // by system
	connection   map[string]store.ConnectionProfile
	work         []activeWork
	atCA         map[string]bool // certificates whose newest order waits for an approval at the CA
	changes      map[string]bool // certificates whose last order was to change them and stopped, if they renew without it
	incidents    []*incidentView
	single       []*incidentView // the same, with a row for each computer that is silent, see joinSilent
	held         bool            // a restore waits for its review, and nothing renews until then
	alertsOf     map[string]deviceAlert
	about        map[string]*openOf // see open
	barred       map[string]bool    // CA profiles that fail the check of the scheduler, which then passes their certificates over
	scheduleOf   lifecycle.ScheduleReader
}

type servedVersion struct {
	id          string
	fingerprint string
	notAfter    time.Time
	number      int
	life        time.Duration
}

type fleetHost struct {
	id, name, state, version string
	seen                     time.Time
	environment, address     string
	connection               string
	trouble                  string // see workerchan.Channel.Trouble
}

// activeWork is an order, a delivery or a roll back that is not finished.
type activeWork struct {
	certificate, consumer string
	version               string // that is delivered or taken back, none for an order
	back                  bool
	// attempt is when VERNIMP goes on by itself. Zero means now.
	attempt time.Time
	// blocked waits for a maintenance window that never opens for it.
	blocked bool
	// late should have begun long ago: the queue stands still.
	late bool
	// decision is an order that waits for a person at the CA.
	decision bool
	// key is the connection of the computer that has to make the key first.
	key string
}

// recentCheck is how old a live check may be for the console to say "seen live".
const recentCheck = 24 * time.Hour

// What a target or its agent reported about a place.
const (
	installedVersion = "version" // one of the versions of the certificate
	installedOther   = "other"
	installedNone    = "none"
	installedUnknown = "unknown" // it was not asked, or could not say
	// The same where no live check is possible and no delivery has ended yet.
	installedNothing = "undelivered"
)

const (
	byPerson  = "person"
	byVernimp = "vernimp" // as soon as no pause or delivery window holds it back
)

const (
	seenRight  = "right"
	seenOld    = "old"
	seenOther  = "other"
	seenStale  = "stale"
	seenNever  = "never"
	seenCannot = "cannot"
)

// usedPlace is one address where a certificate is used, or one binding without.
type usedPlace struct {
	BindingID      string  `json:"bindingId"`
	Label          string  `json:"label"`
	Endpoint       string  `json:"endpoint,omitempty"`
	ServerName     string  `json:"serverName,omitempty"`
	Certificate    nameRef `json:"certificate"`
	System         nameRef `json:"system"`
	ConsumerID     string  `json:"consumerId"`
	Seen           string  `json:"seen"`
	CurrentVersion int     `json:"currentVersion"`
	// Served and CheckedAt are the last check that got a certificate,
	// AttemptedAt and Error the last check at all.
	ServedVersion     int     `json:"servedVersion"`
	ServedFingerprint string  `json:"servedFingerprint,omitempty"`
	ServedNotAfter    *string `json:"servedNotAfter"`
	CheckedAt         *string `json:"checkedAt"`
	AttemptedAt       *string `json:"attemptedAt"`
	Error             string  `json:"error,omitempty"`
	// ChainResult and NameMatch are of the check that got the certificate. That
	// it is the right one does not say that clients accept it.
	ChainResult string `json:"chainResult,omitempty"`
	NameMatch   *bool  `json:"nameMatch,omitempty"`
	// Installed is what the target or its agent reported. Nobody saw it served.
	Installed        string  `json:"installed"`
	InstalledVersion int     `json:"installedVersion"`
	InstalledAt      *string `json:"installedAt"`
	// NextCheckAt is set only by a repair, for a place that it has not seen.
	NextCheckAt *string `json:"nextCheckAt,omitempty"`
	// NextBy says who starts the first delivery that is still missing at a
	// place without a live check. Empty: nothing is missing, or it is not known.
	NextBy string `json:"nextBy,omitempty"`

	wasDelivered bool // a delivery ended here

	checked time.Time
	ends    time.Time // of the served certificate, zero when it is not known
	facts   placeFacts
	// delivered is the version that VERNIMP put here last, zero when it never did.
	delivered servedVersion
}

// liveCheck is one answer of an address, or why it gave none.
type liveCheck struct {
	at          time.Time // zero: there is none
	fingerprint string    // empty: no certificate
	ends        time.Time
	problem     string
	chain       string // empty: not checked
	covers      bool   // the name that was asked for
}

func (a liveCheck) newer(b liveCheck) bool { return a.at.After(b.at) }

// placeFacts is what is stored about a place or an address, before settle
// judges it.
type placeFacts struct {
	address  string    // empty: nothing to check
	answered liveCheck // the newest check that got a certificate
	tried    liveCheck // the newest check
	// What the target or its agent reported.
	installed string
	read      time.Time
	// written is when the last write began whose outcome nobody knows.
	written time.Time
}

// add keeps the newest of each fact.
func (a placeFacts) add(b placeFacts) placeFacts {
	if b.answered.newer(a.answered) {
		a.answered = b.answered
	}
	if b.tried.newer(a.tried) {
		a.tried = b.tried
	}
	if b.installed != "" && b.read.After(a.read) {
		a.installed, a.read = b.installed, b.read
	}
	if b.written.After(a.written) {
		a.written = b.written
	}
	return a
}

// after leaves out the checks of a device that was replaced since. They say
// nothing about the one that answers there now.
func (a placeFacts) after(replaced time.Time) placeFacts {
	if !a.answered.at.After(replaced) {
		a.answered = liveCheck{}
	}
	if !a.tried.at.After(replaced) {
		a.tried = liveCheck{}
	}
	return a
}

type statusView struct {
	Level string `json:"level"`
	Code  string `json:"code"`
}

const (
	levelRed     = "red"
	levelAmber   = "amber"
	levelRunning = "running"
	levelGreen   = "green"
	levelGrey    = "grey"

	// endsSoon is when an end date is red although nothing has failed.
	endsSoon = 7 * 24 * time.Hour
)

func (f *fleet) endsWithinAWeek(at time.Time) bool { return !at.IsZero() && at.Sub(f.now) <= endsSoon }

// also reads more in the snapshot of the versions and places, so that it agrees
// with them.
func (s *Server) loadFleet(c *call, also ...func(q store.Querier) error) (*fleet, error) {
	ctx, q := c.r.Context(), s.db()
	f := &fleet{now: s.Service.Clock.Now(), limited: !authz.VisibleOwner(ctx, ""),
		certificates: map[string]store.Certificate{}, consumers: map[string]store.Consumer{}, versions: map[string][]servedVersion{},
		placesOf: map[string][]int{}, placesOn: map[string][]int{}, barred: map[string]bool{}, planned: map[string]bool{}, scheduleOf: s.schedules(c)}
	certificates, err := store.ListCertificates(ctx, q)
	if err != nil {
		return nil, err
	}
	for _, v := range certificates {
		if authz.VisibleOwner(ctx, v.OwnerTeamID) {
			f.certificates[v.ID] = v
		}
	}
	consumers, err := store.ListConsumers(ctx, q)
	if err != nil {
		return nil, err
	}
	for _, v := range consumers {
		if authz.VisibleOwner(ctx, v.OwnerTeamID) {
			f.consumers[v.ID] = v
		}
	}
	if err := s.nameSystems(c, f, consumers); err != nil {
		return nil, err
	}
	if f.held, err = backup.Quarantined(ctx, q); err != nil {
		return nil, err
	}
	profiles, err := store.ListCAProfiles(ctx, q)
	if err != nil {
		return nil, err
	}
	for _, ca := range profiles {
		f.barred[ca.ID] = s.Service.Environments.CheckCAProfile(ctx, q, ca) != nil
	}
	if f.revoked, err = reports.RevokedFingerprints(ctx, q); err != nil {
		return nil, err
	}
	err = s.Service.DB.Read(ctx, func(tx *sql.Tx) error {
		var err error
		if f.leaked, err = leakedVersions(ctx, tx, f.now); err != nil {
			return err
		}
		if err := f.readVersions(ctx, tx); err != nil {
			return err
		}
		if err := s.readPlaces(ctx, tx, f); err != nil {
			return err
		}
		for _, read := range also {
			if err := read(tx); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	held, err := f.readWork(ctx, q)
	if err != nil {
		return nil, err
	}
	var asked []lifecycle.HeldDelivery
	if held {
		if asked, err = s.Service.HeldDeliveries(ctx, f.scheduleOf); err != nil {
			return nil, err
		}
	}
	for _, x := range asked {
		w := activeWork{certificate: x.CertificateID, consumer: x.ConsumerID}
		if x.Next.IsZero() || !f.sees(w) {
			continue
		}
		if x.Next.After(f.now) {
			w.attempt = x.Next
		}
		f.work = append(f.work, w)
	}
	if err := s.readStarts(ctx, f); err != nil {
		return nil, err
	}
	return f, s.findIncidents(c, f)
}

// nameSystems decides which system each consumer is part of. For a reader of
// everything that is its connection, with the agent behind it. A reader of
// single teams sees each consumer alone: that several share one connection, and
// its name, are not theirs to know.
func (s *Server) nameSystems(c *call, f *fleet, consumers []store.Consumer) error {
	f.system, f.members = map[string]nameRef{}, map[string][]string{}
	f.host, f.connection = map[string]fleetHost{}, map[string]store.ConnectionProfile{}
	connections, err := store.ListConnectionProfiles(c.r.Context(), s.db())
	if err != nil {
		return err
	}
	if f.limited {
		byID := map[string]store.ConnectionProfile{}
		for _, p := range connections {
			byID[p.ID] = p
		}
		for id, v := range f.consumers {
			f.system[id], f.members[id] = nameRef{ID: id, Name: v.Name}, []string{id}
			f.connection[id] = byID[v.ConnectionProfileID]
		}
		return nil
	}
	var hosts []workerchan.Host
	if s.Service.Workers != nil {
		if hosts, err = s.as(c).ListWorkerHosts(c.r.Context()); err != nil {
			return err
		}
	}
	for _, v := range consumers { // in name order
		f.members[v.ConnectionProfileID] = append(f.members[v.ConnectionProfileID], v.ID)
	}
	for _, h := range hosts {
		id := cmp.Or(h.ConnectionID, h.ID)
		if h.State == "revoked" && len(f.members[id]) == 0 {
			continue
		}
		f.host[id] = fleetHost{h.ID, cmp.Or(h.DisplayName, h.Hostname), h.State, h.AgentVersion, h.LastSeen, h.Environment, h.Address, h.ConnectionID, s.Service.Workers.Trouble(h)}
	}
	for _, p := range connections {
		f.connection[p.ID] = p
		name := p.Name
		if h, ok := f.host[p.ID]; ok {
			name = h.name
		} else if members := f.members[p.ID]; len(members) == 1 {
			name = f.consumers[members[0]].Name
		}
		for _, id := range f.members[p.ID] {
			f.system[id] = nameRef{ID: p.ID, Name: name}
		}
		if len(f.members[p.ID]) == 0 {
			f.members[p.ID] = nil
		}
	}
	return nil
}

// systemRef names a system that may have no consumer yet.
func (f *fleet) systemRef(id string) nameRef {
	if members := f.members[id]; len(members) > 0 {
		return f.system[members[0]]
	}
	if h, ok := f.host[id]; ok {
		return nameRef{ID: id, Name: h.name}
	}
	return nameRef{ID: id, Name: f.connection[id].Name}
}

// readVersions numbers the versions as store.ListVersions does.
func (f *fleet) readVersions(ctx context.Context, q store.Querier) error {
	rows, err := q.QueryContext(ctx, `SELECT certificate_id,id,fingerprint,not_before_ms,not_after_ms,deleted_before,`+store.UnreleasedDeviceVersion+`
		FROM versions ORDER BY certificate_id,created_ms,rowid`)
	if err != nil {
		return err
	}
	defer rows.Close()
	var previous string
	var number int
	for rows.Next() {
		var id, version, fingerprint string
		var starts, ends int64
		var deleted int
		var unreleased bool
		if err := rows.Scan(&id, &version, &fingerprint, &starts, &ends, &deleted, &unreleased); err != nil {
			return err
		}
		if id != previous {
			previous, number = id, 0
		}
		number++
		if _, visible := f.certificates[id]; !visible || unreleased {
			continue
		}
		f.versions[id] = append(f.versions[id], servedVersion{version, fingerprint, store.T(ends), deleted + number, store.T(ends).Sub(store.T(starts))})
	}
	return rows.Err()
}

// leakedVersions lists the versions with a leaked key by certificate, for those
// certificates where one of them is still valid.
func leakedVersions(ctx context.Context, q store.Querier, now time.Time) (map[string][]string, error) {
	marked, err := store.LeakedVersions(ctx, q, "", now)
	if err != nil {
		return nil, err
	}
	out := map[string][]string{}
	for _, l := range marked {
		if l.Open {
			out[l.CertificateID] = nil
		}
	}
	for _, l := range marked {
		if _, valid := out[l.CertificateID]; valid {
			out[l.CertificateID] = append(out[l.CertificateID], l.VersionID)
		}
	}
	return out, nil
}

// leaks reports whether a leaked key may still be in use at one of these
// places: until a version with another key was seen there, or was installed
// where nothing can be seen. An old check counts, because the key stays gone.
func (f *fleet) leaks(certificate string, places []int) bool {
	versions, valid := f.leaked[certificate]
	if !valid || slices.Contains(versions, f.newest(certificate).id) {
		return valid
	}
	replaced := func(fingerprint string) bool {
		v := f.version(certificate, fingerprint)
		return v.id != "" && !slices.Contains(versions, v.id)
	}
	return slices.ContainsFunc(places, func(i int) bool {
		p := &f.places[i]
		return p.Certificate.ID == certificate && !replaced(p.ServedFingerprint) && (p.Seen != seenCannot || !replaced(p.facts.installed))
	})
}

func (f *fleet) version(certificate, fingerprint string) servedVersion {
	for _, v := range f.versions[certificate] {
		if v.fingerprint == fingerprint {
			return v
		}
	}
	return servedVersion{}
}

func (f *fleet) newest(certificate string) servedVersion {
	if all := f.versions[certificate]; len(all) > 0 {
		return all[len(all)-1]
	}
	return servedVersion{}
}

// lastObservation finds the newest check of endpoint ep of binding b in every
// delivery of the pair. After a failed delivery the last good one is still what
// is served, and its checks are recorded with that older delivery.
func lastObservation(condition string) string {
	return `(SELECT last.rowid FROM deployments every JOIN observations last ON last.rowid=(
			SELECT o.rowid FROM observations o WHERE o.deployment_id=every.id AND o.binding_id=b.id
				AND o.host=json_extract(ep.value,'$.host') AND o.port=json_extract(ep.value,'$.port')
				AND o.sni IN (json_extract(ep.value,'$.sni'),COALESCE(NULLIF(json_extract(ep.value,'$.sni'),''),json_extract(ep.value,'$.host')))` + condition + `
			ORDER BY o.checked_ms DESC,o.rowid DESC LIMIT 1)
		WHERE every.certificate_id=b.certificate_id AND every.consumer_id=b.consumer_id
		ORDER BY last.checked_ms DESC,last.rowid DESC LIMIT 1)`
}

// The address of a binding is its own, or the one its target named in the plan
// of the newest delivery. A write without an outcome counts whichever delivery
// began it: a later one may have stopped before it wrote.
func placesQuery() string {
	return `SELECT b.id,b.consumer_id,b.certificate_id,c.adapter,b.kind,COALESCE(ep.value,''),
		` + store.DeliveredBindingSQL + `,
		COALESCE(CASE WHEN place.superseded_by<>'` + store.DeviceReplaced + `' THEN place.configured_fp END,''),COALESCE(CASE WHEN place.superseded_by<>'` + store.DeviceReplaced + `' THEN place.configured_read_ms END,0),
		COALESCE((SELECT MAX(CASE w.state WHEN '` + store.BindWriting + `' THEN COALESCE(d.last_bind_ms,d.updated_ms) ELSE d.updated_ms END)
			FROM deployments d JOIN deployment_bindings w ON w.deployment_id=d.id AND w.binding_id=b.id
				AND w.state IN ('` + store.BindWriting + `','` + store.BindRestoring + `')
			WHERE d.certificate_id=b.certificate_id AND d.consumer_id=b.consumer_id),0),
		COALESCE(good.checked_ms,0),COALESCE(good.served_leaf_fp,''),COALESCE(good.served_not_after_ms,0),
		COALESCE(good.chain_result,''),COALESCE(good.name_match,0),
		COALESCE(tried.checked_ms,0),COALESCE(tried.served_leaf_fp,''),COALESCE(tried.error,''),
		COALESCE((SELECT v.fingerprint FROM deployments d JOIN deployment_bindings w ON w.deployment_id=d.id AND w.binding_id=b.id
				AND w.state IN ('` + store.BindBound + `','` + store.BindVerified + `') AND w.superseded_by<>'` + store.DeviceReplaced + `' JOIN versions v ON v.id=d.version_id
			WHERE d.certificate_id=b.certificate_id AND d.consumer_id=b.consumer_id ORDER BY d.created_ms DESC,d.rowid DESC LIMIT 1),'')
	FROM bindings b JOIN consumers c ON c.id=b.consumer_id
	LEFT JOIN deployment_bindings place ON place.rowid=(` + store.LatestBindingPlanSQL + `)
	LEFT JOIN json_each(CASE WHEN json_array(c.adapter,b.kind) IN (SELECT value FROM json_each(?))
		THEN place.endpoints ELSE b.endpoints END) ep ON ep.type='object'
	LEFT JOIN observations good ON good.rowid=` + lastObservation(` AND o.served_leaf_fp<>''`) + `
	LEFT JOIN observations tried ON tried.rowid=` + lastObservation(``) + `
	ORDER BY b.created_ms,b.rowid,ep.key`
}

func (s *Server) readPlaces(ctx context.Context, q store.Querier, f *fleet) error {
	var restored, notice int64
	if err := q.QueryRowContext(ctx, `SELECT COALESCE(MAX(ts_ms),0),(SELECT approval_notice_days FROM policy WHERE id=1)
		FROM audit_log WHERE action='backup.restored'`).Scan(&restored, &notice); err != nil {
		return err
	}
	f.notice = time.Duration(notice) * 24 * time.Hour
	replaced, err := store.DeviceReplacements(ctx, q, f.now.Add(-recentCheck)) // an older check is stale anyway
	if err != nil {
		return err
	}
	kinds, fromTarget := map[[2]string]adapters.BindingKind{}, [][2]string{}
	if s.Service.Adapters != nil {
		for _, m := range s.Service.Adapters.Manifests() {
			for _, k := range m.BindingKinds {
				key := [2]string{m.Type, k.Kind}
				if kinds[key] = k; k.EndpointFromTarget {
					fromTarget = append(fromTarget, key)
				}
			}
		}
	}
	rows, err := q.QueryContext(ctx, placesQuery(), deploy.ModeImport, deploy.ModeImport, store.JSONString(fromTarget))
	if err != nil {
		return err
	}
	defer rows.Close()
	shown, all := map[string]placeFacts{}, map[string]placeFacts{} // by address: what the caller may see, and everything
	for rows.Next() {
		var p usedPlace
		var certificate, adapter, kind, address, delivered string
		var read, written, answered, ends, tried int64
		v := &p.facts
		if err := rows.Scan(&p.BindingID, &p.ConsumerID, &certificate, &adapter, &kind, &address, &p.wasDelivered, &v.installed, &read, &written,
			&answered, &v.answered.fingerprint, &ends, &v.answered.chain, &v.answered.covers, &tried, &v.tried.fingerprint, &v.tried.problem, &delivered); err != nil {
			return err
		}
		v.read, v.written = known(read), known(written)
		v.answered.at, v.answered.ends, v.tried.at = known(answered), known(ends), known(tried)
		cert, mine := f.certificates[certificate]
		consumer, ours := f.consumers[p.ConsumerID]
		visible := mine && ours
		k := kinds[[2]string{adapter, kind}]
		if address != "" && !k.ReadBackOnly {
			var e store.Endpoint
			if err := json.Unmarshal([]byte(address), &e); err != nil {
				return err
			}
			p.Endpoint, p.ServerName = net.JoinHostPort(e.Host, strconv.Itoa(e.Port)), cmp.Or(e.SNI, e.Host)
			v.address = strings.ToLower(p.Endpoint + " " + p.ServerName)
			if k.PublicEndpoint { // the same name can be another server inside
				v.address += " public"
			}
			if v.answered.ends.IsZero() {
				v.answered.ends = f.version(certificate, v.answered.fingerprint).notAfter
			}
			all[v.address] = all[v.address].add(*v)
			if visible {
				shown[v.address] = shown[v.address].add(*v)
			}
		}
		if !visible {
			continue
		}
		p.Label = cmp.Or(k.Description, kind)
		p.Certificate, p.System = nameRef{cert.ID, cert.Name}, f.system[consumer.ID]
		p.CurrentVersion, p.delivered = f.newest(certificate).number, f.version(certificate, delivered)
		switch p.Installed = installedUnknown; {
		case v.read.IsZero():
		case v.installed == "":
			p.Installed = installedNone
		default:
			p.InstalledVersion, p.InstalledAt = f.version(certificate, v.installed).number, stamp(v.read)
			if p.Installed = installedOther; p.InstalledVersion > 0 {
				p.Installed = installedVersion
			}
		}
		if p.Seen = seenCannot; v.address != "" || k.EndpointFromTarget {
			p.Seen = seenNever // no delivery has asked the target for its address yet
		}
		if p.Seen == seenCannot && p.Installed == installedUnknown && !p.wasDelivered {
			p.Installed = installedNothing
		}
		f.placesOf[certificate] = append(f.placesOf[certificate], len(f.places))
		f.placesOn[p.ConsumerID] = append(f.placesOn[p.ConsumerID], len(f.places))
		f.places = append(f.places, p)
	}
	if err := rows.Err(); err != nil {
		return err
	}
	for i := range f.places {
		if p := &f.places[i]; p.facts.address != "" {
			since := replaced[f.consumers[p.ConsumerID].ConnectionProfileID]
			f.settle(p, shown[p.facts.address].after(since), all[p.facts.address].after(since), known(restored))
		}
	}
	return nil
}

// known is the time of a stored value, or none for a value that is missing.
func known(ms int64) time.Time {
	if ms == 0 {
		return time.Time{}
	}
	return store.T(ms)
}

// settle is the one rule for which check counts at a place and what it proves
// today. Every date, colour and sentence about a place comes from here.
//
// The newest check of the address counts, whichever binding it was made for. It
// proves something for a day, and only while nothing is known to have changed
// since: no later check without an answer, no other certificate reported by the
// target, no write with an unknown outcome, and no restore of an older database.
//
// The answer comes from shown, what the caller may see of the address. All can
// only make it stale, so nobody learns more than that about a hidden place.
func (f *fleet) settle(p *usedPlace, shown, all placeFacts, restored time.Time) {
	seen, tried := shown.answered, shown.tried
	if !tried.at.IsZero() {
		p.AttemptedAt, p.Error = stamp(tried.at), tried.problem
	}
	if seen.at.IsZero() {
		return
	}
	served := f.version(p.Certificate.ID, seen.fingerprint)
	p.checked, p.ends = seen.at, seen.ends
	p.ServedVersion, p.ServedFingerprint = served.number, seen.fingerprint
	p.CheckedAt, p.ServedNotAfter = stamp(seen.at), stamp(seen.ends)
	if seen.chain != "" {
		p.ChainResult, p.NameMatch = seen.chain, &seen.covers
	}

	// Something else was put here after the check, so its date is over too.
	other := all.installed != "" && all.installed != seen.fingerprint && all.read.After(seen.at) ||
		all.answered.newer(seen) && all.answered.fingerprint != seen.fingerprint
	unanswered := all.tried.fingerprint == "" && !seen.newer(all.tried)
	since := restored
	if all.written.After(since) {
		since = all.written
	}
	age := f.now.Sub(seen.at)
	switch {
	case other:
		p.Seen, p.ends = seenStale, time.Time{}
	case unanswered, !seen.at.After(since), age < 0, age > recentCheck:
		// A check that is ahead of the clock proves nothing about now either.
		p.Seen = seenStale
	case seen.fingerprint == f.newest(p.Certificate.ID).fingerprint:
		p.Seen = seenRight
	case served.number > 0:
		p.Seen = seenOld
	default:
		p.Seen = seenOther
	}
}

// manifest is empty for an adapter this build does not know.
func (s *Server) manifest(adapter string) adapters.Manifest {
	if s.Service.Adapters == nil {
		return adapters.Manifest{}
	}
	a, err := s.Service.Adapters.Get(adapter)
	if err != nil {
		return adapters.Manifest{}
	}
	return a.Manifest()
}

// refused reports whether the right certificate is served and clients can still
// refuse it: for its chain, or because it does not cover the name.
func (p *usedPlace) refused() bool {
	return p.Seen == seenRight && p.NameMatch != nil && (!*p.NameMatch || slices.Contains([]string{tlsprobe.ChainIncomplete, tlsprobe.ChainUntrusted, tlsprobe.ChainNotYetValid}, p.ChainResult))
}

// sees reports whether the caller may know what w is about.
func (f *fleet) sees(w activeWork) bool {
	_, certificate := f.certificates[w.certificate]
	_, consumer := f.consumers[w.consumer]
	return certificate && (consumer || w.consumer == "")
}

// readWork reads what is queued or running for certificates and deliveries, and
// whether a host holds a delivery. It also reads the changes that stopped.
func (f *fleet) readWork(ctx context.Context, q store.Querier) (held bool, err error) {
	rows, err := q.QueryContext(ctx, `SELECT j.state='queued',j.state='needs_attention',j.next_run_ms,COALESCE(d.certificate_id,j.subject_id),COALESCE(d.consumer_id,''),
		COALESCE(d.version_id,''),COALESCE(d.rollback_job_id=j.id,0),j.cause_code=?1,COALESCE(json_extract(j.cause_evidence,'$.opensAt'),''),j.cause_code=?2,
		CASE WHEN j.state IN ('needs_attention','failed') AND j.kind='issue' AND json_extract(j.params,?4)<>'' THEN j.id ELSE '' END,`+lifecycle.KeyWaitSQL+`
		FROM jobs j LEFT JOIN deployments d ON j.subject_type='deployment' AND d.id=j.subject_id
		WHERE (j.state IN ('queued','running') OR j.state='needs_attention' AND j.cause_code IN (SELECT value FROM json_each(?3)))
			AND j.subject_type IN ('certificate','deployment')
			OR j.state IN ('needs_attention','failed') AND j.kind='issue' AND json_extract(j.params,?4)<>''
			AND NOT EXISTS(SELECT 1 FROM jobs later WHERE later.kind=j.kind AND later.subject_id=j.subject_id AND later.rowid>j.rowid)`,
		cause.DeliveryWindowClosed, cause.ADCSPending, store.JSONString(cause.HeldServices()), "$."+store.ChangeParam)
	if err != nil {
		return false, err
	}
	defer rows.Close()
	changes := map[string]string{} // the stopped order by certificate
	for rows.Next() {
		var w activeWork
		var queued, stopped, window bool
		var next int64
		var opens, change string
		if err := rows.Scan(&queued, &stopped, &next, &w.certificate, &w.consumer, &w.version, &w.back, &window, &opens, &w.decision, &change, &w.key); err != nil {
			return false, err
		}
		if change != "" {
			if f.sees(w) {
				changes[w.certificate] = change
			}
			continue
		}
		if stopped {
			held = true
			continue
		}
		if !f.sees(w) {
			continue
		}
		at := store.T(next)
		if queued && window {
			// It looks at the window every few minutes, and goes on when that opens.
			at = instant(&opens)
			w.blocked = at.IsZero()
		}
		w.late = queued && !w.blocked && f.now.Sub(at) > overdue
		if queued && at.After(f.now) {
			w.attempt = at
		}
		f.work = append(f.work, w)
	}
	if err := rows.Err(); err != nil {
		return false, err
	}
	// What the CA may have holds the renewal, as the scheduler sees it.
	f.changes = map[string]bool{}
	for certificate, job := range changes {
		collect, err := acme.CollectionJob(ctx, q, certificate)
		if err != nil {
			return false, err
		}
		request, err := adcs.ManagedRequest(ctx, q, engine.Job{ID: job})
		if err != nil {
			return false, err
		}
		f.changes[certificate] = collect == "" && !request.Open && !request.Answered
	}
	return held, f.readAtCA(ctx, q)
}

// readAtCA finds the certificates whose newest order waits until somebody at
// the CA approves it. An order that stopped for any other reason is none: what
// stopped it has to be repaired first.
func (f *fleet) readAtCA(ctx context.Context, q store.Querier) error {
	rows, err := q.QueryContext(ctx, `SELECT j.subject_id FROM jobs j JOIN adcs_requests r ON r.job_id=j.id
		WHERE j.kind='issue' AND j.subject_type='certificate' AND r.state='pending'
			AND (j.state IN ('queued','running') OR j.state='needs_attention' AND j.cause_code=?)
			AND NOT EXISTS(SELECT 1 FROM jobs later WHERE later.kind=j.kind AND later.subject_id=j.subject_id AND later.rowid>j.rowid)`, cause.ADCSPending)
	if err != nil {
		return err
	}
	defer rows.Close()
	f.atCA = map[string]bool{}
	for rows.Next() {
		var certificate string
		if err := rows.Scan(&certificate); err != nil {
			return err
		}
		if _, visible := f.certificates[certificate]; visible {
			f.atCA[certificate] = true
		}
	}
	return rows.Err()
}

// renewsUnchanged reports whether the last order of a certificate was to change
// it and stopped, and its renewal goes on without the change.
func (f *fleet) renewsUnchanged(certificate string) bool {
	return f.changes[certificate] && len(f.versions[certificate]) > 0
}

// readStarts finds who starts each first delivery that is still missing, by the
// rules of the scheduler. Only places without a live check ask for it: at the
// others the check says what is there.
//
// What the scheduler may not start alone waits for a person: an approval, or an
// agent that may only inspect. It says so in an alert of the consumer.
func (s *Server) readStarts(ctx context.Context, f *fleet) error {
	var missing [][3]any
	for i := range f.places {
		p := &f.places[i]
		if version := f.newest(p.Certificate.ID).id; version != "" && p.missing() {
			missing = append(missing, [3]any{i, p.BindingID, version})
		}
	}
	if len(missing) == 0 {
		return nil
	}
	rows, err := s.db().QueryContext(ctx, `SELECT json_extract(place.value,'$[0]'),json_extract(place.value,'$[2]'),b.first_delivery,
			EXISTS (SELECT 1 FROM deployments d WHERE d.version_id=v.id AND d.consumer_id=b.consumer_id AND d.mode<>? AND d.job_id<>'' AND d.superseded_by<>'`+store.DeviceReplaced+`'),
			COALESCE((SELECT json_extract(j.params,'$.'||?) FROM jobs j
				WHERE j.id=COALESCE((SELECT o.job_id FROM acme_orders o WHERE o.id=v.order_id),v.order_id) AND j.kind='issue' AND j.subject_id=v.certificate_id),''),
			EXISTS (SELECT 1 FROM alerts a WHERE a.object_type='consumer' AND a.object_id=b.consumer_id AND a.state='open' AND a.condition IN (?,?))
				OR EXISTS (SELECT 1 FROM deployments d JOIN jobs j ON j.id=d.job_id WHERE d.version_id=v.id AND d.consumer_id=b.consumer_id
					AND j.state=? AND j.cause_code IN (?,?)),
			COALESCE((SELECT json_extract(a.renewal_evidence,'$.certificateId') FROM alerts a
				WHERE a.object_type='consumer' AND a.object_id=b.consumer_id AND a.state='open' AND a.condition=?),'')
		FROM json_each(?) place JOIN bindings b ON b.id=json_extract(place.value,'$[1]') JOIN versions v ON v.id=json_extract(place.value,'$[2]')`,
		deploy.ModeImport, approval.ReissueDeliveryParam, cause.HostInspectOnly, cause.PriorAtomicUploadUnresolved,
		engine.JobNeedsAttention, cause.LossyRollbackAcknowledgementRequired, lifecycle.ConditionApproval, lifecycle.ConditionApproval, store.JSONString(missing))
	if err != nil {
		return err
	}
	defer rows.Close()
	type question struct {
		place   *usedPlace
		version string
	}
	var unsure []question // the alert names one certificate of several
	var requested []*usedPlace
	for rows.Next() {
		var i int
		var version, first, reissue, waits string
		var tried, refused bool
		if err := rows.Scan(&i, &version, &first, &tried, &reissue, &refused, &waits); err != nil {
			return err
		}
		p := &f.places[i]
		runs := slices.ContainsFunc(f.work, func(w activeWork) bool {
			return w.certificate == p.Certificate.ID && w.consumer == p.ConsumerID && !w.back && !w.blocked
		})
		switch {
		case runs:
			p.NextBy = byVernimp
		case first == store.FirstDeliveryHold, reissue == approval.ReissueLater, refused, waits == p.Certificate.ID:
			p.NextBy = byPerson
		case reissue == approval.ReissueAfter:
			// It comes by itself only if the approval of the order still fits.
		case first == store.FirstDeliveryAutomatic:
			requested = append(requested, p)
		case !tried:
			p.NextBy = byVernimp
			if waits != "" {
				unsure = append(unsure, question{p, version})
			}
		default:
			p.NextBy = byPerson
		}
	}
	if err := errors.Join(rows.Err(), rows.Close()); err != nil {
		return err
	}
	for _, p := range requested {
		b, err := store.GetBinding(ctx, s.db(), p.BindingID)
		if err != nil {
			return err
		}
		step, err := s.Service.FirstDeliveryStep(ctx, b, f.scheduleOf)
		if err != nil {
			return err
		}
		// A pause holds it for as long as the person wants, and changes nothing about who starts it.
		if p.NextBy = byVernimp; step != nil && step.State == lifecycle.SetupPerson && step.Action != "resume" {
			p.NextBy = byPerson
		}
	}
	for _, x := range unsure {
		approved, err := s.Service.DeliveryApproved(ctx, f.consumers[x.place.ConsumerID], store.Version{ID: x.version, CertificateID: x.place.Certificate.ID})
		if err != nil {
			return err
		}
		if !approved {
			x.place.NextBy = byPerson
		}
	}
	return nil
}

// current reports whether the target said that it has the newest version.
func (p *usedPlace) current() bool {
	return p.Installed == installedVersion && p.InstalledVersion == p.CurrentVersion
}

// blind reports a place that no live check can see and whose target did not
// report the newest version. Before its first delivery that is still missing
// there, and it is held when a person has to start it.
func (p *usedPlace) blind() bool   { return p.Seen == seenCannot && !p.current() }
func (p *usedPlace) missing() bool { return p.blind() && !p.wasDelivered }
func (p *usedPlace) held() bool    { return p.missing() && p.NextBy == byPerson }

// first is the place among these whose certificate ends first.
func (f *fleet) first(places []int) *usedPlace {
	var out *usedPlace
	for _, i := range places {
		if p := &f.places[i]; !p.ends.IsZero() && (out == nil || p.ends.Before(out.ends)) {
			out = p
		}
	}
	return out
}

// ends is when a certificate ends where it is used, or else its newest version.
func (f *fleet) ends(certificate string, places []int) time.Time {
	if p := f.first(places); p != nil {
		return p.ends
	}
	return f.newest(certificate).notAfter
}

// worstSeen says in one word what is known about several places.
func (f *fleet) worstSeen(places []int) string {
	for _, word := range []string{seenOther, seenOld, seenStale, seenNever, seenRight, seenCannot} {
		if slices.ContainsFunc(places, func(i int) bool { return f.places[i].Seen == word }) {
			return word
		}
	}
	return ""
}

// condition is what status needs to know about a certificate or a system.
type condition struct {
	failed, leaked, act, running, paused bool
	decision                             bool // what waits is for a person to decide
	planned                              bool // VERNIMP replaces it in time, and nobody has to do anything
	atCA                                 bool // its newest order waits for an approval at the CA
	ends                                 time.Time
	places                               []int
}

// openOf is what the open incidents say about one certificate, in
// their order.
type openOf struct {
	members               []*member // the alerts and stopped jobs that touch it
	listed, failed, waits bool      // in a row, failed there, and a person has to decide
}

// open reads the incidents once for all certificates, because the lists ask
// for each of thousands.
func (f *fleet) open(certificate string) openOf {
	if f.about == nil {
		f.about = map[string]*openOf{}
		of := func(id string) *openOf {
			if f.about[id] == nil {
				f.about[id] = &openOf{}
			}
			return f.about[id]
		}
		for _, row := range f.incidents {
			for i := range row.members {
				for _, id := range row.members[i].touches.certificates {
					one := of(id)
					one.members = append(one.members, &row.members[i])
				}
			}
			for _, v := range row.Certificates {
				one := of(v.ID)
				// A leaked key says what to do itself. When a place was last seen changes nothing about it.
				one.listed, one.failed, one.waits = true, one.failed || v.Failed, one.waits || row.decision() || row.shown.kind == cause.LeakedKey
			}
		}
	}
	if one := f.about[certificate]; one != nil {
		return *one
	}
	return openOf{}
}

// trouble adds what the open incidents say about a certificate.
func (f *fleet) trouble(c *condition, certificate string) {
	if about := f.open(certificate); about.listed {
		c.failed, c.act, c.decision = c.failed || about.failed, true, c.decision || about.waits
	}
}

// status is the one rule for colour. Red: something has failed, a leaked key is
// in use, or a certificate ended, or ends within a week and is not replaced by
// itself. Amber: nothing failed
// yet, but a person has to act, and what is known of a place says why, if that
// is the reason. The rest says only what is proved.
func (f *fleet) status(c condition) statusView {
	seen := f.worstSeen(c.places)
	wrong, unknown := seen == seenOld || seen == seenOther, seen == seenStale || seen == seenNever
	refused := slices.ContainsFunc(c.places, func(i int) bool { return f.places[i].refused() })
	person := c.act || !c.running && (refused || wrong)
	// Without a live check only a delivery and what the target reports count.
	blind := func(is func(p *usedPlace) bool) bool {
		return slices.ContainsFunc(c.places, func(i int) bool { return f.places[i].blind() && is(&f.places[i]) })
	}
	switch {
	case !c.ends.IsZero() && !f.now.Before(c.ends):
		return statusView{levelRed, "ended"}
	case c.failed:
		return statusView{levelRed, "failed"}
	case c.leaked:
		return statusView{levelRed, "leaked"}
	case slices.ContainsFunc(c.places, func(i int) bool { return !f.places[i].ends.IsZero() && f.revoked[f.places[i].ServedFingerprint] }):
		return statusView{levelRed, "revoked"}
	case f.endsWithinAWeek(c.ends) && !c.planned:
		return statusView{levelRed, "ends_soon"}
	case person && wrong:
		return statusView{levelAmber, "not_right"}
	case person && refused:
		return statusView{levelAmber, "not_accepted"}
	case c.atCA:
		return statusView{levelAmber, needsCA}
	case c.act && unknown && !c.decision:
		return statusView{levelAmber, "not_seen"}
	case c.act:
		return statusView{levelAmber, "act"}
	case c.running:
		return statusView{levelRunning, "running"}
	case c.paused:
		return statusView{levelGrey, "paused"}
	case blind((*usedPlace).held):
		return statusView{levelAmber, "undelivered"}
	case blind((*usedPlace).missing):
		return statusView{levelGrey, "undelivered"}
	case unknown:
		return statusView{levelGrey, "not_seen"}
	case seen == seenCannot || blind((*usedPlace).blind):
		return statusView{levelGrey, "cannot_see"}
	case seen == "":
		return statusView{levelGrey, "unused"}
	}
	return statusView{levelGreen, "ok"}
}

// reasonPlace is the place that a status speaks of: among those in the state it
// names, the one whose certificate ends first.
func (f *fleet) reasonPlace(status statusView, places []int) *usedPlace {
	wrong := func(p *usedPlace) bool { return p.Seen == seenOld || p.Seen == seenOther }
	// What ends. A check that is too old says so only if no newer one does.
	ends := func(within time.Duration) []func(p *usedPlace) bool {
		over := func(p *usedPlace) bool { return !p.ends.IsZero() && p.ends.Sub(f.now) <= within }
		return []func(p *usedPlace) bool{func(p *usedPlace) bool { return p.Seen != seenStale && over(p) }, over}
	}
	is := map[string][]func(p *usedPlace) bool{
		"ended":        ends(0),
		"ends_soon":    ends(endsSoon),
		"failed":       {wrong}, // what is served meanwhile says more than that something failed
		"not_right":    {wrong},
		"not_accepted": {(*usedPlace).refused},
		"undelivered":  {(*usedPlace).held, (*usedPlace).missing},
		"not_seen":     {func(p *usedPlace) bool { return p.Seen == seenStale }, func(p *usedPlace) bool { return p.Seen == seenNever }},
	}[status.Code]
	for _, is := range is {
		some := slices.DeleteFunc(slices.Clone(places), func(i int) bool { return !is(&f.places[i]) })
		if p := f.first(some); p != nil {
			return p
		} else if len(some) > 0 {
			return &f.places[some[0]]
		}
	}
	return nil
}

// certificateStatus is the status of one certificate and what happens next.
func (f *fleet) certificateStatus(v certificateView) (statusView, nextView) {
	status, next := f.statusAndNext(v)
	next.Deliver = !v.Archived && status.Level != levelRed &&
		slices.ContainsFunc(f.placesOf[v.ID], func(i int) bool { return f.places[i].NextBy == byPerson })
	return status, next
}

func (f *fleet) statusAndNext(v certificateView) (statusView, nextView) {
	places := f.placesOf[v.ID]
	// Its client renews it. It is stored as paused because VERNIMP never does.
	held := v.InventorySource.Source != ""
	c := condition{ends: f.ends(v.ID, places), leaked: f.leaks(v.ID, places), paused: v.Paused && !held, planned: f.planned[v.ID], atCA: f.atCA[v.ID], places: places}
	f.trouble(&c, v.ID)
	var work activeWork // the earliest, an order before a delivery
	blocked := false
	for _, w := range f.work {
		if w.certificate != v.ID {
			continue
		}
		if w.blocked {
			blocked = true
			continue
		}
		if !c.running || w.attempt.Before(work.attempt) || w.attempt.Equal(work.attempt) && w.consumer == "" {
			work = w
		}
		c.running = true
	}
	// The scheduler raises its alert at the same time.
	by, err := time.Parse(time.RFC3339, value(v.ApprovalNeededBy))
	early := err == nil && f.now.Before(by.Add(-f.notice))
	c.act = c.act || blocked || v.ApprovalNeededBy != nil && !early
	status := f.status(c)
	switch {
	case v.Archived:
		return statusView{levelGrey, "archived"}, nextView{Kind: "none"}
	case held && status.Code == "ended":
		status.Level = levelGrey // its client replaced or lost it, and nobody can renew it here
	case held && len(places) == 0 && f.revoked[f.newest(v.ID).fingerprint]:
		status = statusView{levelGrey, "revoked"} // nor this one
	case v.CurrentVersion > 0 && status.Level != levelRed && f.revoked[f.newest(v.ID).fingerprint]:
		status = statusView{levelRed, "revoked"}
	case v.CurrentVersion == 0 && (status.Level == levelGrey):
		status = statusView{levelGrey, "not_issued"}
	}
	switch {
	case c.atCA && !c.failed && (!c.running || work.consumer == ""):
		return status, nextView{Kind: needsCA, At: stamp(work.attempt), About: about(false)}
	case c.running && work.key != "" && !v.Paused:
		// Nothing failed: it looks again every minute, and goes on when the computer answers.
		return status, nextView{Kind: "running", About: about(false), WaitsFor: f.systemRef(work.key).Name}
	case c.running && work.attempt.IsZero():
		return status, nextView{Kind: "running", About: about(work.consumer != "")}
	case c.running:
		return status, nextView{Kind: "attempt", At: stamp(work.attempt), About: about(work.consumer != "")}
	case c.failed && (v.Trouble == nil || v.Trouble.Kind != "change"): // the renewal goes on without the change
		return status, nextView{Kind: "repair", About: about(v.Trouble == nil || v.Trouble.Kind != "renewal")}
	case blocked:
		return status, nextView{Kind: "repair", About: about(true)}
	case held:
		return status, nextView{Kind: "by_client"}
	case v.Paused:
		return status, nextView{Kind: "paused"}
	case v.ApprovalNeededBy != nil:
		return status, nextView{Kind: "approve", At: v.ApprovalNeededBy, About: about(v.ApprovalGap == approval.ActionDeliver), Early: early}
	}
	starts := v.RenewalStartsAt
	if at, err := time.Parse(time.RFC3339, value(starts)); err != nil || !at.After(f.now) {
		starts = nil // due now, or nobody can say when
	}
	switch {
	case v.RenewalSource == store.CASourceManual:
		return status, nextView{Kind: "by_hand", At: starts}
	case v.RenewalStartsAt != nil:
		return status, nextView{Kind: "renew", At: starts}
	}
	return status, nextView{Kind: "none"}
}

// renewalRule is by which rule a certificate renews. It says nothing about what
// runs just now: a delivery by hand does not make VERNIMP renew it. The words
// are those of nextView, and on_hold: VERNIMP would do it, but does not for now.
func (f *fleet) renewalRule(v certificateView) string {
	switch {
	case v.Archived:
		return "none"
	case v.InventorySource.Source != "":
		return "by_client"
	case v.Paused:
		return "paused"
	case v.RenewalSource == store.CASourceManual:
		return "by_hand"
	case f.held, v.RenewalSource == "held", v.RenewalProblem == cause.ClockOffset:
		return "on_hold"
	case v.RenewalStartsAt == nil, f.barred[v.CAProfileID]:
		return "none"
	case v.ApprovalNeededBy != nil:
		return "approve"
	}
	return "renew"
}

func about(delivery bool) string {
	if delivery {
		return "delivery"
	}
	return "order"
}

func value(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}

// troubleView is what is wrong with a certificate in one word, and the cause
// that has to go. The list needs both and does not read the incidents.
type troubleView struct {
	Kind string `json:"kind"`
	Code string `json:"code,omitempty"`
	// Title is that of the alert, for a kind the reader has no words for.
	Title string `json:"title,omitempty"`
	// Device renewal is initiated outside the console. Carry the reader's
	// alert explanation to the certificate instead of offering a renewal.
	Cause *causeView `json:"cause,omitempty"`
}

// troubleOf finds what is wrong with a certificate: a renewal that fails before
// a delivery that does, and both before what only waits for a person.
func (f *fleet) troubleOf(certificate string) *troubleView {
	var worst *member
	rank := func(m *member) int {
		switch {
		case !m.failed || m.certificate != certificate:
			return 100 + m.weight()
		}
		at := 0
		if m.consumer != "" {
			at = 2
		}
		if m.alert != nil && m.cause.Code == m.kind {
			at++ // the alert only says that it failed, and the job of it says why
		}
		return at
	}
	for _, m := range f.open(certificate).members {
		if worst == nil || rank(m) < rank(worst) {
			worst = m
		}
	}
	places := f.placesOf[certificate]
	if worst == nil {
		if at := slices.IndexFunc(places, func(i int) bool { return f.places[i].refused() }); at >= 0 {
			p := &f.places[places[at]]
			if !*p.NameMatch {
				return &troubleView{Kind: "not_accepted", Code: "name"}
			}
			return &troubleView{Kind: "not_accepted", Code: p.ChainResult}
		}
		return served(f.worstSeen(places), nil)
	}
	code := worst.cause.Code
	if replaced, _ := worst.cause.Evidence["credentialReplaced"].(bool); replaced {
		code = "" // the cause is gone, and the attempt has to be repeated
	}
	switch {
	case worst.kind == lifecycle.ConditionExpiring && worst.alert != nil && worst.alert.RenewalEvidence["deviceRenewal"] != nil:
		return &troubleView{Kind: worst.kind, Code: code, Title: worst.title, Cause: worst.cause}
	case rank(worst) >= 100:
		return &troubleView{Kind: worst.kind, Code: worst.cause.Code, Title: worst.title}
	case worst.consumer == "" && f.renewsUnchanged(certificate):
		return &troubleView{Kind: "change", Code: code, Title: worst.title}
	case worst.consumer == "":
		return &troubleView{Kind: "renewal", Code: code, Title: worst.title}
	}
	there := slices.DeleteFunc(slices.Clone(places), func(i int) bool { return f.places[i].ConsumerID != worst.consumer })
	return served(f.worstSeen(there), &troubleView{Kind: "delivery", Code: code, Title: worst.title})
}

// served says it more exactly where a check saw which certificate is served.
func served(seen string, v *troubleView) *troubleView {
	kind, known := map[string]string{seenOld: "old_served", seenOther: "wrong_served"}[seen]
	switch {
	case known && v == nil:
		return &troubleView{Kind: kind}
	case known:
		v.Kind = kind
	}
	return v
}

type nextView struct {
	Kind string  `json:"kind"`
	At   *string `json:"at"`
	// About says whether that is an order or the delivery of a version that
	// exists. It is empty where nothing runs, has failed or waits.
	About string `json:"about,omitempty"`
	// Early says of an approval that nobody has to give it yet: the days of
	// notice that the administrator has set have not begun.
	Early bool `json:"early,omitempty"`
	// WaitsFor is the computer that has to make the private key before
	// anything is ordered. Nothing failed.
	WaitsFor string `json:"waitsFor,omitempty"`
	// Deliver says that a person has to start a first delivery, whatever else
	// comes next. A paused certificate can be delivered too.
	Deliver bool `json:"deliver,omitempty"`
}

// describe adds where a certificate is used, until when it is served there and
// what is wrong with it.
func (f *fleet) describe(v *certificateView, enrolled map[string]store.Enrolled) {
	places := f.placesOf[v.ID]
	if p := f.first(places); p != nil {
		v.ServedNotAfter, v.LastCheckedAt = p.ServedNotAfter, p.CheckedAt
	}
	v.Seen, v.Systems = f.worstSeen(places), []nameRef{}
	for _, i := range places {
		if ref := f.places[i].System; !slices.Contains(v.Systems, ref) {
			v.Systems = append(v.Systems, ref)
		}
	}
	v.category(enrolled, f.limited)
	if !v.Archived {
		v.Trouble = f.troubleOf(v.ID)
	}
	v.Renewal = f.renewalRule(*v)
	if v.Category == store.Devices {
		v.DeviceState, v.DeviceReason = f.deviceState(*v)
	}
	f.planned[v.ID] = !v.Archived && len(f.needs(*v)) == 0
	status, next := f.certificateStatus(*v)
	v.Status, v.Next = &status, &next
}

// versionUse says where one version is, in numbers of places, and whether it is
// on its way there. Nothing is known about a place that is not counted.
type versionUse struct {
	Live      int    `json:"live,omitempty"`      // seen there within a day
	LastSeen  int    `json:"lastSeen,omitempty"`  // seen there before, and not known to be there now
	Installed int    `json:"installed,omitempty"` // reported by the target and not seen
	Work      string `json:"work,omitempty"`      // "delivering" or "rolling_back"
}

// uses says it for the versions of one certificate, by their ID.
func (f *fleet) uses(certificate string) map[string]*versionUse {
	out := map[string]*versionUse{}
	of := func(version string) *versionUse {
		if out[version] == nil {
			out[version] = &versionUse{}
		}
		return out[version]
	}
	for _, i := range f.placesOf[certificate] {
		p := &f.places[i]
		served, installed := f.version(certificate, p.ServedFingerprint).id, f.version(certificate, p.facts.installed).id
		switch p.Seen {
		case seenRight, seenOld, seenOther:
			of(served).Live++
			continue
		case seenStale:
			of(served).LastSeen++
		}
		if installed != served && p.facts.read.After(p.checked) {
			of(installed).Installed++
		}
	}
	for _, w := range f.work {
		switch {
		case w.certificate != certificate:
		case w.back:
			of(w.version).Work = "rolling_back"
		case of(w.version).Work == "":
			of(w.version).Work = "delivering"
		}
	}
	return out // under no ID: another certificate, or an order
}

func (f *fleet) usedPlaces(indexes []int) []usedPlace {
	out := make([]usedPlace, 0, len(indexes))
	for _, i := range indexes {
		out = append(out, f.places[i])
	}
	return out
}
