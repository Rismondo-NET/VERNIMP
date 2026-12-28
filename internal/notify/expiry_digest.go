package notify

import (
	"context"
	"database/sql"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

type ExpiryWindow struct {
	From             time.Time    `json:"from"`
	Through          time.Time    `json:"through"`
	Expired          []DigestItem `json:"expired,omitempty"`
	UpcomingExpiries []DigestItem `json:"upcoming_expiries"`
	RenewalAttention []DigestItem `json:"renewal_attention"`
	Truncated        bool         `json:"truncated"`
}

func (d ExpiryWindow) text() string {
	var b strings.Builder
	fmt.Fprintf(&b, "Certificate expiry and renewal attention through %s.\n", date(d.Through))
	for _, section := range d.sections() {
		fmt.Fprintf(&b, "\n%s\n", section.heading)
		if len(section.items) == 0 {
			fmt.Fprintln(&b, "None.")
		}
		for _, item := range section.items {
			fmt.Fprintf(&b, "- %s: %s (%s)\n  %s\n", item.Object.Name, item.Detail, date(item.At), item.URL)
		}
	}
	if d.Truncated {
		fmt.Fprintln(&b, "\nAdditional entries are available in the console.")
	}
	return b.String()
}

func (d ExpiryWindow) sections() []digestSection {
	return []digestSection{{"Expired", d.Expired}, {"Upcoming expiries", d.UpcomingExpiries}, {"Renewal attention", d.RenewalAttention}}
}

func (s *Service) scheduleExpiryDigest(ctx context.Context, tx *sql.Tx, r Rule, now, next time.Time) error {
	prefix := ExpiryDigest + ":" + r.ID + ":"
	var sending bool
	if err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM notification_outbox
		WHERE event='expiry_digest' AND instr(event_id,?)=1 AND state='sending')`, prefix).Scan(&sending); err != nil || sending {
		return err
	}
	days := 30
	if r.ExpiryDays != nil {
		days = *r.ExpiryDays
	}
	loc, err := r.Schedule.Location()
	if err != nil {
		return err
	}
	window := ExpiryWindow{From: now.UTC(), Through: now.In(loc).AddDate(0, 0, days).UTC()}
	if err := s.expiryItems(ctx, tx, r, &window); err != nil {
		return err
	}
	// A later calendar window supersedes any known retry from a prior slot.
	if _, err := tx.ExecContext(ctx, `UPDATE notification_outbox SET state='cancelled',next_ms=NULL,updated_ms=?,
		result='{"state":"cancelled","steps":[],"cause":{"code":"notification_summary_superseded","severity":"info","summary":"A newer expiry window supersedes this digest."}}'
		WHERE event='expiry_digest' AND instr(event_id,?)=1 AND state IN ('pending','retrying')`, store.Ms(now), prefix); err != nil {
		return err
	}
	if r.SendEmpty || len(window.Expired)+len(window.UpcomingExpiries)+len(window.RenewalAttention) != 0 {
		m := Message{Version: 1, Event: ExpiryDigest, EventID: prefix + fmt.Sprint(store.Ms(now)), OccurredAt: now,
			Subject: "VERNIMP expiry digest: " + r.Name, URL: s.consoleLink("reports"), ExpiryWindow: &window}
		for _, channel := range r.ChannelIDs {
			if _, err := s.queueRule(ctx, tx, r, channel, m); err != nil {
				return err
			}
		}
	}
	_, err = tx.ExecContext(ctx, `UPDATE notification_rules SET next_ms=? WHERE id=?`, store.Ms(next), r.ID)
	return err
}

func (s *Service) expiryItems(ctx context.Context, q store.Querier, r Rule, w *ExpiryWindow) error {
	scope, err := r.certificateScope(ctx, q)
	if err != nil {
		return err
	}
	// Include existing, unresolved renewal attention regardless of expiry.
	// An approval warning with a future due time is scoped by that deadline.
	const base = `WITH scoped AS (
		SELECT c.id,c.name FROM certificates c
		WHERE c.archived=0 AND (?='[]' OR c.id IN (SELECT value FROM json_each(?)))
	), latest AS (
		SELECT c.id,c.name,v.not_after_ms FROM scoped c
		JOIN versions v ON v.id=` + store.CurrentVersionID + `
	)`
	load := func(query, detail string, args ...any) ([]DigestItem, error) {
		rows, err := q.QueryContext(ctx, base+query, append([]any{scope, scope}, args...)...)
		if err != nil {
			return nil, err
		}
		items, err := listRows(rows, func(row rowScanner) (DigestItem, error) {
			var ms int64
			i := DigestItem{Object: Object{Type: "certificate"}, Detail: detail}
			if err := row.Scan(&i.Object.ID, &i.Object.Name, &ms); err != nil {
				return i, err
			}
			i.Object.Name, i.At, i.URL = display(i.Object.Name, 128), store.T(ms), s.link(i.Object)
			return i, nil
		})
		if err == nil {
			err = servicesFirst(ctx, q, items)
		}
		if len(items) > sectionLimit {
			w.Truncated = true
			items = items[:sectionLimit]
		}
		return items, err
	}
	w.Expired, err = load(`SELECT id,name,not_after_ms FROM latest WHERE not_after_ms<=? ORDER BY not_after_ms DESC,id`,
		"Newest certificate version expired", store.Ms(w.From))
	if err != nil {
		return err
	}
	w.UpcomingExpiries, err = load(`SELECT id,name,not_after_ms FROM latest WHERE not_after_ms>? AND not_after_ms<=? ORDER BY not_after_ms,id`,
		"Newest certificate version expires", store.Ms(w.From), store.Ms(w.Through))
	if err != nil {
		return err
	}
	w.RenewalAttention, err = load(`SELECT c.id,c.name,MIN(CASE WHEN a.condition='approval_due' THEN
		COALESCE(unixepoch(json_extract(a.renewal_evidence,'$.neededBy'))*1000,a.opened_ms) ELSE a.opened_ms END) AS attention_ms
		FROM scoped c JOIN alerts a ON a.object_id=c.id AND a.object_type='certificate'
		WHERE a.state='open' AND a.condition IN ('issuance_failed','approval_missing','approval_due','clock_skew','renewal_too_soon','renewal_not_extended','name_validation_unreachable','expiring',?,?,?,?,?,?,?)
		AND (a.condition<>'approval_due' OR COALESCE(unixepoch(json_extract(a.renewal_evidence,'$.neededBy'))*1000,a.opened_ms)<=?)
		GROUP BY c.id,c.name ORDER BY attention_ms,c.id`,
		"Open renewal alert", cause.IssuingCARetired, cause.ManualCSRReady, cause.ADCSCAError,
		cause.ADCSIssuedOutOfBand, cause.ADCSRevoked, cause.ADCSInvalidCertificate, cause.ADCSProfileChanged, store.Ms(w.Through))
	if err != nil {
		return err
	}
	return s.addObservedExpiries(ctx, q, r, scope, w)
}

func (s *Service) addObservedExpiries(ctx context.Context, q store.Querier, r Rule, scope string, w *ExpiryWindow) error {
	var discovered [][2]string
	if s.Adapters != nil {
		for _, manifest := range s.Adapters.Manifests() {
			for _, kind := range manifest.BindingKinds {
				if kind.EndpointFromTarget {
					discovered = append(discovered, [2]string{manifest.Type, kind.Kind})
				}
			}
		}
	}
	fromTarget, err := jsonText(discovered)
	if err != nil {
		return err
	}
	// A successful renewal can leave the previous leaf on a service. Compare
	// the observed fingerprint to inventory, not to the delivery's older goal.
	// Use current addresses unless the adapter discovers them in the plan.
	// CROSS JOIN keeps the indexed observation lookup after endpoint selection,
	// even on a fresh database without query planner statistics.
	const selected = `WITH served AS (
 SELECT 'monitored_endpoint' AS kind,e.id,e.name,e.certificate_id,CAST(unixepoch(json_extract(o.facts,'$.notAfter'))*1000 AS INTEGER) AS expires_ms
 FROM monitored_endpoints e JOIN monitor_observations o ON o.observation_id=(
  SELECT observation_id FROM monitor_observations WHERE endpoint_id=e.id AND revision=e.revision AND status='observed'
  ORDER BY observation_id DESC LIMIT 1)
 WHERE e.paused=0 AND (?='[]' OR e.certificate_id IN (SELECT value FROM json_each(?)))
 UNION ALL
 SELECT 'consumer',c.id,c.name || ' / ' || cert.name,cert.id,o.served_not_after_ms
 FROM bindings b JOIN consumers c ON c.id=b.consumer_id
 JOIN certificates cert ON cert.id=b.certificate_id
 JOIN versions v ON v.id=(SELECT id FROM versions WHERE certificate_id=b.certificate_id ORDER BY created_ms DESC,rowid DESC LIMIT 1)
 JOIN deployment_bindings p ON p.rowid=(` + store.LatestBindingPlanSQL + `)
 JOIN json_each(CASE WHEN (c.adapter,b.kind) IN (
   SELECT json_extract(value,'$[0]'),json_extract(value,'$[1]') FROM json_each(?))
   THEN p.endpoints ELSE b.endpoints END) ep ON ep.type='object'
 CROSS JOIN observations o ON o.rowid=(` + store.LatestEndpointObservationSQL + `)
 WHERE c.paused=0 AND cert.paused=0 AND p.superseded_by='' AND o.error=''
 AND json_array(c.adapter,b.kind) NOT IN (SELECT value FROM json_each(?))
 AND (?='' OR c.owner_team_id=?) AND (?='' OR c.environment=?)
 AND o.served_leaf_fp<>'' AND o.served_leaf_fp<>v.fingerprint AND o.checked_ms>=COALESCE(p.configured_read_ms,0)
 AND (?='[]' OR b.certificate_id IN (SELECT value FROM json_each(?)))
 ) SELECT kind,id,name,MIN(expires_ms) AS first_ms FROM served WHERE expires_ms`
	const grouped = " GROUP BY kind,id,certificate_id ORDER BY first_ms"
	for _, section := range []struct {
		target   *[]DigestItem
		rangeSQL string
		detail   string
		args     []any
		reverse  bool
	}{
		{&w.Expired, "<=?" + grouped + " DESC", "Served certificate expired", []any{store.Ms(w.From)}, true},
		{&w.UpcomingExpiries, ">? AND expires_ms<=?" + grouped, "Served certificate expires", []any{store.Ms(w.From), store.Ms(w.Through)}, false},
	} {
		args := []any{scope, scope, "import", fromTarget, s.Adapters.ReadBackOnlyKinds(), r.TeamID, r.TeamID, r.Environment, r.Environment, scope, scope}
		rows, err := q.QueryContext(ctx, selected+section.rangeSQL+",kind,id,certificate_id LIMIT ?", append(append(args, section.args...), sectionLimit+1)...)
		if err != nil {
			return err
		}
		items, err := listRows(rows, func(row rowScanner) (DigestItem, error) {
			i := DigestItem{Detail: section.detail}
			var ms int64
			err := row.Scan(&i.Object.Type, &i.Object.ID, &i.Object.Name, &ms)
			if i.Object.Type == "consumer" {
				i.Detail = "Last observed leaf differs from newest version. " + i.Detail
			}
			i.Object.Name, i.At, i.URL = display(i.Object.Name, 131), store.T(ms), s.link(i.Object)
			return i, err
		})
		if err != nil {
			return err
		}
		*section.target = append(*section.target, items...)
		slices.SortStableFunc(*section.target, func(a, b DigestItem) int {
			if section.reverse {
				return b.At.Compare(a.At)
			}
			return a.At.Compare(b.At)
		})
		if err := servicesFirst(ctx, q, *section.target); err != nil {
			return err
		}
		if len(*section.target) > sectionLimit {
			w.Truncated = true
			*section.target = (*section.target)[:sectionLimit]
		}
	}
	return nil
}
