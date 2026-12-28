package notify

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/url"
	"slices"
	"strings"

	"github.com/Rismondo-NET/VERNIMP/internal/reports/customer"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

func (r Rule) scoped() bool { return r.TeamID != "" || r.Environment != "" }

// limited is true for a rule that may not name every object.
func (r Rule) limited() bool { return r.scoped() || len(r.CertificateIDs) > 0 }

// A notification can name several certificates (e.g. a shared consumer).
// Never authorize the full payload from just one matching certificate.
func (r Rule) covers(ctx context.Context, q store.Querier, m Message) (bool, error) {
	if len(r.CertificateIDs) > 0 {
		if len(m.CertificateIDs) == 0 {
			if !r.InstallationWide || m.Object == nil || !sharedObjects[m.Object.Type] {
				return false, nil
			}
			// A list of certificates says nothing about the teams and
			// environments whose systems the rule may name.
			if !r.scoped() && hasEnvironment(m.Object.Type) {
				return false, nil
			}
		}
		for _, id := range m.CertificateIDs {
			if !slices.Contains(r.CertificateIDs, id) {
				return false, nil
			}
		}
	}
	if !r.scoped() {
		return true, nil
	}
	if m.Object == nil {
		return false, nil
	}
	certificates := m.CertificateIDs
	if m.Cause != nil {
		if cert := m.Cause.Evidence["certificate"]; cert != "" && !slices.Contains(certificates, cert) {
			return false, nil
		}
		if consumer := m.Cause.Evidence["consumer"]; consumer != "" && (m.Object.Type != "consumer" || consumer != m.Object.ID) {
			var ok bool
			err := q.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM consumers WHERE id=? AND (?='' OR owner_team_id=?) AND (?='' OR environment=?))`, consumer, r.TeamID, r.TeamID, r.Environment, r.Environment).Scan(&ok)
			if err != nil || !ok {
				return false, err
			}
		}
	}
	ids, err := jsonText(certificates)
	if err != nil {
		return false, err
	}
	if len(m.CertificateIDs) > 0 {
		var ok bool
		// New requests reserve an ID before issuance. Only the exact ID
		// recorded on this request may be missing from inventory.
		err = q.QueryRowContext(ctx, `SELECT NOT EXISTS (
   SELECT 1 FROM json_each(?) j LEFT JOIN certificates c ON c.id=j.value
   WHERE (c.id IS NULL AND NOT EXISTS (
     SELECT 1 FROM certificate_requests WHERE ?='request' AND id=? AND kind='new_certificate'
       AND json_extract(input,'$.certificateId')=j.value))
   OR (c.id IS NOT NULL AND ((?<>'' AND c.owner_team_id IS NOT ?) OR (?<>'' AND c.environment<>?))))`,
			ids, m.Object.Type, m.Object.ID, r.TeamID, r.TeamID, r.Environment, r.Environment).Scan(&ok)
		if err != nil || !ok {
			return false, err
		}
	}
	// Requests may precede the certificate. Consumers and deployments can
	// carry a target's name or endpoint, so check the target independently.
	var query string
	switch m.Object.Type {
	case "request":
		query = `SELECT 1 FROM certificate_requests WHERE id=? AND (?='' OR team_id=?) AND (?='' OR environment=?)`
	case "consumer":
		query = `SELECT 1 FROM consumers WHERE id=? AND (?='' OR owner_team_id=?) AND (?='' OR environment=?)`
	case "system_setup":
		query = `SELECT 1 FROM system_setups s JOIN connection_profiles p ON p.id=s.connection_profile_id WHERE s.id=? AND (?='' OR s.owner_team_id=?) AND (?='' OR p.environment=?)`
	case "deployment":
		var ok bool
		err = q.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM deployments d JOIN consumers u ON u.id=d.consumer_id
			WHERE d.id=? AND d.certificate_id IN (SELECT value FROM json_each(?))
			AND (?='' OR u.owner_team_id=?) AND (?='' OR u.environment=?))`, m.Object.ID, ids, r.TeamID, r.TeamID, r.Environment, r.Environment).Scan(&ok)
		return ok, err
	case "certificate":
		return slices.Contains(m.CertificateIDs, m.Object.ID), nil
	case "job", "dns_record":
		if len(m.CertificateIDs) > 0 {
			return true, nil // every certificate matched above
		}
		return r.coversShared(ctx, q, *m.Object)
	case "monitored_endpoint":
		if len(m.CertificateIDs) == 0 {
			return r.coversShared(ctx, q, *m.Object)
		}
		var ok bool
		err = q.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM monitored_endpoints WHERE id=? AND certificate_id IN (SELECT value FROM json_each(?)))`, m.Object.ID, ids).Scan(&ok)
		return ok, err
	case "approval":
		var ok bool
		err = q.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM approvals WHERE id=? AND certificate_id IN (SELECT value FROM json_each(?)))`, m.Object.ID, ids).Scan(&ok)
		return ok, err
	default:
		return r.coversShared(ctx, q, *m.Object)
	}
	var ok bool
	err = q.QueryRowContext(ctx, `SELECT EXISTS(`+query+`)`, m.Object.ID, r.TeamID, r.TeamID, r.Environment, r.Environment).Scan(&ok)
	return ok, err
}

// teamHandoff leads from a settings page to the certificate. Team access opens
// no settings, and the console tells its readers the same.
func teamHandoff(m Message) Message {
	if m.Object == nil || m.Object.Type != "certificate" {
		return m
	}
	base, page, found := strings.Cut(m.URL, "#settings/")
	if !found {
		return m
	}
	page, query, _ := strings.Cut(page, "?")
	m.URL = base + "#certificates/" + url.PathEscape(m.Object.ID)
	if values, err := url.ParseQuery(query); err == nil && values.Get("linkHint") != "" {
		m.URL += "?linkHint=" + url.QueryEscape(values.Get("linkHint"))
	}
	switch {
	case m.Event == Resolved || m.NextAction == "":
	case page == "secret-stores":
		m.NextAction = StoreHandoff
	default:
		m.NextAction = AskAdministrator + m.NextAction
	}
	return m
}

// forReaders returns the message as everybody who reads the channel can use it.
// A channel gets one message, although several of its rules can match. If one
// of them is for a team, its members read the message of the others too. rs has
// to hold every rule of the channel, whatever its events, delivery or reminders.
func forReaders(ctx context.Context, q store.Querier, rs []Rule, channel string, m Message) (Message, error) {
	team := teamHandoff(m)
	if team.URL == m.URL {
		return m, nil
	}
	ok, err := teamReads(ctx, q, rs, channel, []string{m.Object.ID})
	if ok {
		return team, nil
	}
	return m, err
}

// teamReads chooses a link only. A team's narrower delivery filters do not
// change who can read the other messages on the same channel.
func teamReads(ctx context.Context, q store.Querier, rs []Rule, channel string, certificates []string) (bool, error) {
	var teams []string
	for _, r := range rs {
		if r.TeamID == "" || !slices.Contains(r.ChannelIDs, channel) {
			continue
		}
		teams = append(teams, r.TeamID)
	}
	if len(teams) == 0 || len(certificates) == 0 {
		return len(teams) > 0, nil // a profile with no known certificate leads teams to Alerts
	}
	var ok bool
	err := q.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM certificates
		WHERE id IN (SELECT value FROM json_each(?)) AND owner_team_id IN (SELECT value FROM json_each(?)))`,
		store.JSONString(certificates), store.JSONString(teams)).Scan(&ok)
	return ok, err
}

// limit returns the message as this rule may send it. A connection can serve
// several teams. A rule that asks for shared systems receives its alerts, but
// without the certificates on it, because some belong to others.
func (r Rule) limit(ctx context.Context, q store.Querier, m Message) (Message, bool, error) {
	ok, err := r.covers(ctx, q, m)
	if ok && r.TeamID != "" {
		m = teamHandoff(m)
	}
	if ok || err != nil || !r.InstallationWide || m.Object == nil || m.Object.Type != "connection_profile" || len(m.CertificateIDs) == 0 {
		return m, ok, err
	}
	m.CertificateIDs = nil
	if m.Cause != nil {
		c := *m.Cause
		c.Evidence = nil
		m.Cause = &c
	}
	ok, err = r.covers(ctx, q, m)
	return m, ok, err
}

// sharedObjects are the types of object without an owner team of their own.
var sharedObjects = map[string]bool{
	"acme_profile_account": true, "agent_release": true, "ca_profile": true, "connection_profile": true, "customer_report": true, "discovery_ct_watch": true,
	"discovery_ssh_host": true, "discovery_scan_job": true, "dns_profile": true, "dns_record": true, "found_certificate": true, "job": true, "monitored_endpoint": true, "notification_channel": true,
	"ca_reissue": true, "release": true, "scep_profile": true, "sign_in": true, "system": true, "tenant": true, "worker_host": true,
}

// hasEnvironment is true for the shared objects that belong to an environment
// and can belong to a team. The others are parts of the installation.
func hasEnvironment(kind string) bool {
	switch kind {
	case "acme_profile_account", "ca_profile", "connection_profile", "dns_profile", "dns_record", "job", "scep_profile", "worker_host":
		return true
	}
	return false
}

// sharedPlaces lists the shared objects with their environment and the one team
// that owns every consumer on them. Both are empty if there is none.
const (
	soleTeam     = `COALESCE((SELECT MAX(COALESCE(u.owner_team_id,'')) FROM consumers u WHERE u.connection_profile_id=%s HAVING COUNT(DISTINCT COALESCE(u.owner_team_id,''))=1),'')`
	sharedPlaces = `SELECT 'ca_profile' AS kind,id,environment,'' AS team FROM ca_profiles
 UNION ALL SELECT 'dns_profile',id,environment,'' FROM dns_profiles
 UNION ALL SELECT 'acme_profile_account',id,environment,'' FROM acmes_profiles
 UNION ALL SELECT 'scep_profile',id,environment,'' FROM scep_profiles
 UNION ALL SELECT 'connection_profile',p.id,p.environment,%[1]s FROM connection_profiles p
 UNION ALL SELECT 'worker_host',h.id,CASE WHEN h.environment_unassigned THEN '' ELSE h.environment END,%[2]s FROM worker_hosts h`
)

// A host that waits for its environment only holds a placeholder.
func sharedPlacesSQL() string {
	return fmt.Sprintf(sharedPlaces, fmt.Sprintf(soleTeam, "p.id"), fmt.Sprintf(soleTeam, "h.connection_id"))
}

// coversShared matches an object by its environment and, for a host or a
// connection, by the one team that owns every consumer on it. An object that
// has no team or environment matches only when the rule asks for such alerts.
func (r Rule) coversShared(ctx context.Context, q store.Querier, o Object) (bool, error) {
	if !sharedObjects[o.Type] {
		return false, nil
	}
	var environment, owner string
	switch kind, id := o.Type, o.ID; kind {
	case "agent_release":
		environment = "production" // a halted release only stops production hosts
	case "dns_record":
		err := q.QueryRowContext(ctx, `SELECT p.environment FROM dns_records r JOIN dns_profiles p ON p.id=r.dns_profile_id WHERE r.id=?`, id).Scan(&environment)
		if err != nil && err != sql.ErrNoRows {
			return false, err
		}
	case "worker_host", "connection_profile", "ca_profile", "dns_profile", "acme_profile_account", "scep_profile":
		if kind == "acme_profile_account" {
			id, _, _ = strings.Cut(id, "/")
		}
		err := q.QueryRowContext(ctx, `SELECT environment,team FROM (`+sharedPlacesSQL()+`) WHERE kind=? AND id=?`, kind, id).Scan(&environment, &owner)
		if err != nil && err != sql.ErrNoRows {
			return false, err
		}
	}
	match := func(want, got string) bool { return want == "" || got == want || (got == "" && r.InstallationWide) }
	return match(r.Environment, environment) && match(r.TeamID, owner), nil
}

// Keep [] exclusively for unrestricted queries. JSON null is an empty
// intersection and must not accidentally expand a digest to the whole fleet.
func (r Rule) certificateScope(ctx context.Context, q store.Querier) (string, error) {
	ids, err := jsonText(r.CertificateIDs)
	if err != nil {
		return "", err
	}
	if len(r.CertificateIDs) == 0 {
		ids = "[]"
	}
	if !r.scoped() {
		return ids, nil
	}
	var scope string
	err = q.QueryRowContext(ctx, `SELECT COALESCE(NULLIF(json_group_array(id ORDER BY id),'[]'),'null') FROM certificates
 WHERE (?='[]' OR id IN (SELECT value FROM json_each(?))) AND (?='' OR owner_team_id=?) AND (?='' OR environment=?)`, ids, ids, r.TeamID, r.TeamID, r.Environment, r.Environment).Scan(&scope)
	return scope, err
}

// A queued digest is an immutable snapshot. Discard it if membership changes
// while it waits on a channel, rather than trying to redact rendered text.
func (r Rule) digestScope(ctx context.Context, q store.Querier) (string, error) {
	scope, err := r.certificateScope(ctx, q)
	if err != nil {
		return "", err
	}
	var consumers, endpoints, shared string
	err = q.QueryRowContext(ctx, `SELECT
 (SELECT json_group_array(id ORDER BY id) FROM consumers WHERE (?='' OR owner_team_id=?) AND (?='' OR environment=?)),
 (SELECT json_group_array(json_array(id,certificate_id) ORDER BY id) FROM monitored_endpoints WHERE certificate_id IN (SELECT value FROM json_each(?))),
 (SELECT json_group_array(json_array(kind,id) ORDER BY kind,id) FROM (`+sharedPlacesSQL()+`)
   WHERE (?='' OR environment=? OR (environment='' AND ?)) AND (?='' OR team=? OR (team='' AND ?)))`,
		r.TeamID, r.TeamID, r.Environment, r.Environment, scope,
		r.Environment, r.Environment, r.InstallationWide, r.TeamID, r.TeamID, r.InstallationWide).Scan(&consumers, &endpoints, &shared)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256([]byte(scope + "\n" + consumers + "\n" + endpoints + "\n" + shared))
	return hex.EncodeToString(sum[:]), nil
}

// queuedRoute keeps the original restrictions with a queued message, even when
// the rule is later removed. A message about a silent computer waits, and until
// then another rule may be the one that covers it.
type queuedRoute struct {
	Rule
	Also []Rule `json:"also,omitempty"`
}

func (r Rule) restrictions() Rule {
	return Rule{ID: r.ID, RuleInput: RuleInput{Events: r.Events, CertificateIDs: r.CertificateIDs, TeamID: r.TeamID, Environment: r.Environment, InstallationWide: r.InstallationWide}}
}

func (s *Service) queueRule(ctx context.Context, tx *sql.Tx, r Rule, channel string, m Message, also ...Rule) (string, error) {
	id, err := s.queue(ctx, tx, channel, "system", m)
	if err != nil {
		return id, err
	}
	var stamp string
	if r.scoped() && (m.Summary != nil || m.ExpiryWindow != nil) {
		stamp, err = r.digestScope(ctx, tx)
		if err != nil {
			return "", err
		}
	}
	stored := queuedRoute{Rule: r.restrictions()}
	for _, other := range also {
		stored.Also = append(stored.Also, other.restrictions())
	}
	route, err := jsonText(stored)
	if err != nil {
		return "", err
	}
	_, err = tx.ExecContext(ctx, `UPDATE notification_outbox SET route_rule=?,digest_scope=? WHERE id=?`, route, stamp, id)
	if err == nil && silenceWait(m) > 0 {
		err = holdSilence(ctx, tx, channel, id, m)
	}
	return id, err
}

// eligible rechecks a message before each attempt, and returns the rule that
// sends it. A repeat is one whose last outcome is unknown.
func (s *Service) eligible(ctx context.Context, tx *sql.Tx, id string, repeat bool) (by Rule, ok bool, err error) {
	var rule, stamp, raw, eventID, channel, state string
	err = tx.QueryRowContext(ctx, `SELECT coalesce(json_extract(payload,'$.customer_report.send'),'') FROM notification_outbox WHERE id=? AND event=?`, id, CustomerReport).Scan(&raw)
	if err == nil {
		ok, err = customer.StillSends(ctx, tx, raw)
		return by, ok, err
	} else if err != sql.ErrNoRows {
		return by, false, err
	}
	err = tx.QueryRowContext(ctx, `SELECT route_rule,digest_scope,payload,event_id,channel_id,state FROM notification_outbox WHERE id=? AND state IN ('pending','retrying','unknown') AND route_rule<>''`, id).Scan(&rule, &stamp, &raw, &eventID, &channel, &state)
	if err == sql.ErrNoRows {
		return by, true, nil
	}
	if err != nil {
		return by, false, err
	}
	repeat = repeat || state == Unknown
	if strings.HasPrefix(eventID, groupPrefix) {
		ok, err = s.groupEligible(ctx, tx, rule, repeat)
		return by, ok, err
	}
	reminder := strings.HasPrefix(eventID, "reminder:")
	if reminder {
		var active bool
		err = tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM notification_reminders n JOIN alerts a USING(object_type,object_id,condition)
   JOIN notification_alert_state f USING(object_type,object_id,condition) WHERE n.message_id=? AND a.state='open' AND f.severity='error' AND json_extract(f.payload,'$.event')='failure')`, id).Scan(&active)
		if err != nil || !active {
			return by, false, err
		}
	}
	var route queuedRoute
	if err := json.Unmarshal([]byte(rule), &route); err != nil {
		return by, false, err
	}
	var m Message
	if err := json.Unmarshal([]byte(raw), &m); err != nil {
		return by, false, err
	}
	for _, original := range append([]Rule{route.Rule}, route.Also...) {
		if ok, err := stillSends(ctx, tx, original, channel, stamp, m, reminder, repeat); ok || err != nil {
			return original, ok, err
		}
	}
	return by, false, nil
}

// stillSends says whether a rule, as it was when the message was queued, still
// sends it to the channel.
func stillSends(ctx context.Context, tx *sql.Tx, original Rule, channel, stamp string, m Message, reminder, repeat bool) (bool, error) {
	r, err := ruleRow(tx.QueryRowContext(ctx, selectRule+` WHERE r.id=?`, original.ID))
	if err == store.ErrNotFound {
		// Deleting a rule leaves previously queued ordinary sends intact.
		if reminder || strings.HasPrefix(m.EventID, "summary:") || strings.HasPrefix(m.EventID, ExpiryDigest+":") {
			return false, nil
		}
		r = original
	} else if err != nil {
		return false, err
	} else if !slices.Contains(r.ChannelIDs, channel) || (reminder && r.ReminderHours == 0) ||
		r.TeamID != original.TeamID || r.InstallationWide != original.InstallationWide || r.Environment != original.Environment || !slices.Equal(r.CertificateIDs, original.CertificateIDs) ||
		(aboutSilence(m) && (r.Delivery == Collected || !slices.Contains(r.Events, m.Event))) {
		return false, nil
	}
	if stamp != "" {
		current, err := r.digestScope(ctx, tx)
		return stamp == current, err
	}
	if m.Summary != nil || m.ExpiryWindow != nil {
		return !r.scoped(), nil
	}
	if aboutSilence(m) {
		if len(original.Events) == 0 {
			original.Events = r.Events // queued by an older version
		}
		if ok, err := silenceStands(ctx, tx, channel, original, m, repeat); !ok || err != nil {
			return false, err
		}
	}
	ok, err := r.covers(ctx, tx, m)
	if !ok && err == nil && m.Event == Resolved && aboutSilence(m) {
		// A computer that was removed has no environment any more. The rule
		// covered it when its alert ended.
		err = tx.QueryRowContext(ctx, `SELECT NOT EXISTS(SELECT 1 FROM worker_hosts WHERE id=?)`, m.Object.ID).Scan(&ok)
	}
	return ok, err
}
