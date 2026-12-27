package lifecycle

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/acme"
	"github.com/Rismondo-NET/VERNIMP/internal/deploy"
	"github.com/Rismondo-NET/VERNIMP/internal/notify"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

const (
	liveStale     = "live_stale:"
	windowExpiry  = "delivery_window_expiry:"
	windowInvalid = "delivery_window_invalid" // with ":" and a certificate for its own window
)

type expiryScan struct {
	at   time.Time
	held bool
}

// Called under the scheduler mutex, including when the update gate refuses
// work. Only stored facts and local alert transactions belong on this path.
// Do not use the normal scheduler, probe clocks, or queue notifications.
func (s *Service) localExpiry(ctx context.Context, held bool) error {
	now := s.Clock.Now()
	if age := now.Sub(s.expiryScan.at); held == s.expiryScan.held && age >= 0 && age < time.Minute {
		return nil
	}
	s.expiryScan = expiryScan{now, held}
	var inventoryErr error
	if held {
		policy, err := s.Policy(ctx)
		if err != nil {
			return err
		}
		// During normal scheduling the issuer already evaluates both clocks.
		inventoryErr = s.DB.Tx(ctx, func(tx *sql.Tx) error {
			return s.heldCertificateExpiry(notify.WithLocalAlerts(ctx), tx, policy, now)
		})
	}
	check, err := s.expiryCheck(ctx, held)
	if err != nil {
		return errors.Join(inventoryErr, err)
	}
	err = errors.Join(inventoryErr, s.DB.Tx(ctx, func(tx *sql.Tx) error { return check(ctx, tx) }))
	if err == nil && held {
		s.heldExpiryAt.Store(store.Ms(now))
	}
	return err
}

// expiryCheck reads when certificates are renewed. The check then compares the
// dates of every place in the transaction that it gets, also right after a
// change of the rules there.
func (s *Service) expiryCheck(ctx context.Context, held bool) (func(context.Context, *sql.Tx) error, error) {
	now := s.Clock.Now()
	policy, err := s.Policy(ctx)
	if err != nil {
		return nil, err
	}
	renewals, err := s.plannedRenewals(ctx, now)
	return func(ctx context.Context, tx *sql.Tx) error {
		return s.bindingExpiry(ctx, tx, policy, renewals, now, held)
	}, err
}

func (s *Service) heldCertificateExpiry(ctx context.Context, tx *sql.Tx, policy store.Policy, now time.Time) error {
	rows, err := tx.QueryContext(ctx, `SELECT c.id,c.ca_profile_id,ca.source,v.id,v.not_before_ms,v.not_after_ms,a.message
		FROM certificates c JOIN ca_profiles ca ON ca.id=c.ca_profile_id
		JOIN versions v ON v.id=`+store.CurrentVersionID+`
		LEFT JOIN alerts a ON a.object_type='certificate' AND a.object_id=c.id AND a.condition=? AND a.state='open'
		WHERE c.archived=0`, ConditionExpiring)
	if err != nil {
		return err
	}
	defer rows.Close()
	type leaf struct {
		id, ca, source, version string
		start, end              int64
		open                    sql.NullString
	}
	var leaves []leaf
	for rows.Next() {
		var v leaf
		if err := rows.Scan(&v.id, &v.ca, &v.source, &v.version, &v.start, &v.end, &v.open); err != nil {
			return err
		}
		leaves = append(leaves, v)
	}
	if err := rows.Err(); err != nil {
		return err
	}
	clocks := map[string]time.Time{}
	for _, v := range leaves {
		at, ok := clocks[v.ca]
		if !ok {
			at = now
			if v.source != store.CASourceManual {
				reading, measured, err := acme.ReadClock(ctx, tx, v.ca, now)
				if err != nil {
					return err
				}
				if measured && reading.Distrust != acme.ClockImplausible && reading.Offset() < 0 {
					at = now.Add(-reading.Offset())
				}
			}
			clocks[v.ca] = at
		}
		current := store.Version{ID: v.version, NotBefore: store.T(v.start), NotAfter: store.T(v.end)}
		left := current.NotAfter.Sub(at)
		report, err := expiryLeaf(ctx, tx, &current, &left)
		if err != nil {
			return err
		}
		near, err := nearExpiry(ctx, tx, policy, v.id, v.source == store.CASourceManual, left, current.NotAfter.Sub(current.NotBefore))
		if err != nil {
			return err
		}
		if near {
			message, facts, err := expiryWarning(ctx, tx, v.id, current.ID, current.NotAfter, left, report)
			if err != nil {
				return err
			}
			if v.open.String == message {
				continue
			}
			if err := deviceWindowNotice(ctx, tx, v.id, facts, true); err != nil {
				return err
			}
			if err := s.Audit.RaiseAlertEpisode(ctx, tx, "certificate", v.id, ConditionExpiring, message, facts); err != nil {
				return err
			}
			if err := store.SetAlertEvidence(ctx, tx, "certificate", v.id, ConditionExpiring, facts); err != nil {
				return err
			}
		} else if v.open.Valid {
			err = s.Audit.CloseAlert(ctx, tx, "certificate", v.id, ConditionExpiring)
		}
		if err != nil {
			return err
		}
	}
	return nil
}

type expiryKey struct{ consumer, condition string }

type bindingDates struct {
	consumer, id    string
	certificate     string
	newest, served  time.Time
	issued          time.Time // when the newest version was
	placed          time.Time // the end of the version last put in place, not checked live
	endpoint, stale string
	checksStopped   bool
	// The earliest served expiry that is due for a warning, and where.
	expiring, expiringAt time.Time
	expiringEndpoint     string
	// When the served expiry was observed, and what is known about the
	// endpoint that has no current check.
	servedAt                time.Time
	staleEndpoint           string
	staleChecked, staleEnds time.Time
}

// A delivery may stop before it even records a plan. The most recent
// successful TLS reading for a current endpoint can therefore belong to an
// older delivery. Keep its actual expiry, but treat it as new evidence only if
// the check was made after the newest delivery stopped and no later one failed.
// Checks are recorded with the newest plan, or with a delivery that has none.
// Drive the history lookup by consumer and deployment so observations can
// use their deployment index. Never infer a leaf from a delivery's goal.
const bindingDatesSQL = `SELECT b.consumer_id,b.id,b.certificate_id,v.created_ms,v.not_after_ms,c.paused OR cert.paused,d.state,
	json_extract(ep.value,'$.host'),json_extract(ep.value,'$.port'),json_extract(ep.value,'$.sni'),
	o.checked_ms,o.served_not_after_ms,
	(o.deployment_id=d.id OR o.checked_ms>d.updated_ms) AND o.rowid=latest.rowid
		AND o.checked_ms>=COALESCE(p.configured_read_ms,0) AND COALESCE(p.superseded_by,'')='',
	(SELECT l.not_after_ms-l.not_before_ms FROM versions l
		WHERE l.certificate_id=b.certificate_id AND l.fingerprint=o.served_leaf_fp LIMIT 1),
	EXISTS(SELECT 1 FROM ca_profiles ca WHERE ca.id=cert.ca_profile_id AND ca.source='` + store.CASourceManual + `'),
	(SELECT l.not_after_ms FROM deployments h JOIN deployment_bindings w ON w.deployment_id=h.id AND w.binding_id=b.id
		AND w.state IN ('` + store.BindBound + `','` + store.BindVerified + `') AND w.superseded_by<>'` + store.DeviceReplaced + `'
		JOIN versions l ON l.id=h.version_id
		WHERE h.consumer_id=b.consumer_id AND h.certificate_id=b.certificate_id AND h.mode<>?
		ORDER BY h.created_ms DESC,h.rowid DESC LIMIT 1)
	FROM bindings b JOIN active_consumers c ON c.id=b.consumer_id
	JOIN certificates cert ON cert.id=b.certificate_id AND cert.archived=0
	LEFT JOIN versions v ON v.id=(SELECT id FROM versions WHERE certificate_id=b.certificate_id
		ORDER BY created_ms DESC,rowid DESC LIMIT 1)
	LEFT JOIN deployments d ON d.id=(` + store.LatestBindingAttemptSQL + `)
	LEFT JOIN deployment_bindings p ON p.rowid=(` + store.LatestBindingPlanSQL + `)
	LEFT JOIN json_each(CASE
		WHEN (c.adapter,b.kind) IN (SELECT json_extract(value,'$[0]'),json_extract(value,'$[1]') FROM json_each(?)) THEN '[]'
		WHEN (c.adapter,b.kind) IN (SELECT json_extract(value,'$[0]'),json_extract(value,'$[1]') FROM json_each(?)) THEN p.endpoints
		ELSE b.endpoints END) ep ON ep.type='object'
	LEFT JOIN observations latest ON latest.rowid=(SELECT observed.rowid FROM observations observed
		WHERE observed.deployment_id=COALESCE(p.deployment_id,d.id) AND ` + store.ObservedEndpointSQL + `)
	LEFT JOIN observations o ON o.rowid=CASE WHEN latest.error='' AND latest.served_leaf_fp<>'' THEN latest.rowid
		ELSE (SELECT x.rowid FROM deployments h CROSS JOIN observations x
		WHERE ep.value IS NOT NULL AND h.consumer_id=b.consumer_id AND h.certificate_id=b.certificate_id
		AND h.mode<>? AND NOT EXISTS (SELECT 1 FROM retired_deliveries r WHERE r.id=h.id)
		AND x.deployment_id=h.id AND x.binding_id=b.id AND x.error='' AND x.served_leaf_fp<>''
		AND x.host=json_extract(ep.value,'$.host') AND x.port=json_extract(ep.value,'$.port')
		AND x.sni IN (json_extract(ep.value,'$.sni'),COALESCE(NULLIF(json_extract(ep.value,'$.sni'),''),json_extract(ep.value,'$.host')))
		ORDER BY h.created_ms DESC,h.rowid DESC,x.rowid DESC LIMIT 1) END
	ORDER BY b.id,ep.key`

// endpointKinds lists the binding kinds, as pairs of adapter and kind, that have
// no live check and those whose address the target names.
func (s *Service) endpointKinds() (readOnly, fromTarget [][2]string) {
	if s.Adapters == nil {
		return nil, nil
	}
	for _, m := range s.Adapters.Manifests() {
		for _, k := range m.BindingKinds {
			if k.ReadBackOnly {
				readOnly = append(readOnly, [2]string{m.Type, k.Kind})
			} else if k.EndpointFromTarget {
				fromTarget = append(fromTarget, [2]string{m.Type, k.Kind})
			}
		}
	}
	return readOnly, fromTarget
}

func (s *Service) bindingDates(ctx context.Context, q store.Querier, policy store.Policy, now time.Time, held bool) ([]bindingDates, error) {
	readOnly, fromTarget := s.endpointKinds()
	rows, err := q.QueryContext(ctx, bindingDatesSQL, deploy.ModeImport, deploy.ModeImport, deploy.ModeImport, store.JSONString(readOnly), store.JSONString(fromTarget), deploy.ModeImport)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []bindingDates
	for rows.Next() {
		var id, consumer, certificate string
		var issued, newest, port, checked, end, life, placed sql.NullInt64
		var state, host, sni sql.NullString
		var paused, manual bool
		var current sql.NullBool
		if err := rows.Scan(&consumer, &id, &certificate, &issued, &newest, &paused, &state, &host, &port, &sni, &checked, &end, &current, &life, &manual, &placed); err != nil {
			return nil, err
		}
		if len(out) == 0 || out[len(out)-1].id != id {
			out = append(out, bindingDates{consumer: consumer, id: id, certificate: certificate, placed: store.FromNullMs(placed)})
		}
		b := &out[len(out)-1]
		if newest.Valid {
			b.newest, b.issued = store.T(newest.Int64), store.T(issued.Int64)
		}
		// An explicit listener can be awaiting its first delivery. During a
		// pause or hold it has no reading yet. Target-derived listeners still
		// need a plan to supply their address.
		if !host.Valid {
			continue
		}
		endpoint := expiryEndpoint(host.String, int(port.Int64), sni.String)
		at := store.T(checked.Int64)
		if end.Valid && (b.served.IsZero() || store.T(end.Int64).Before(b.served)) {
			b.served, b.endpoint, b.servedAt = store.T(end.Int64), endpoint, at
		}
		if end.Valid && store.T(end.Int64).Before(now.Add(policy.ExpiryNotice(time.Duration(life.Int64)*time.Millisecond, !manual))) &&
			(b.expiring.IsZero() || store.T(end.Int64).Before(b.expiring)) {
			b.expiring, b.expiringEndpoint, b.expiringAt = store.T(end.Int64), endpoint, at
		}
		stopped := state.String == deploy.StateFailed || state.String == deploy.StateNeedsAttention || state.String == deploy.StateRolledBack
		b.checksStopped = held || paused || stopped
		if b.stale == "" && (!current.Bool || !end.Valid || at.After(now) || now.Sub(at) >= managedHealthy) {
			b.stale = "No current certificate check for " + endpoint + "."
			b.staleEndpoint, b.staleChecked, b.staleEnds = endpoint, store.FromNullMs(checked), store.FromNullMs(end)
			if checked.Valid {
				b.stale += " Last observed at " + at.Format(time.RFC3339) + "."
			}
			b.stale += " Review the delivery and check the endpoint when work can resume."
		}
	}
	return out, rows.Err()
}

// windowTooShort tells the two messages of systemWindowInvalid apart.
const windowTooShort = "shorter than 15 minutes"

// systemWindowInvalid is the message about the window of a system that cannot be
// used. Everybody who may read the system reads it, also without the right to
// all certificates there, so it says nothing about how many follow the window.
func systemWindowInvalid(short bool) string {
	what := "The maintenance window of this system has to be corrected."
	if short {
		what = "The maintenance window of this system is " + windowTooShort + ", so no change fits. Make it longer."
	}
	return what + " Certificates that follow the system's window wait. Certificates with a window of their own are not affected."
}

// AlertMessage is the text of an alert for a page. One about the window of a
// system can have been stored with the number of its certificates.
func AlertMessage(a store.Alert) string {
	if a.ObjectType == "consumer" && a.Condition == windowInvalid {
		return systemWindowInvalid(strings.Contains(a.Message, windowTooShort))
	}
	return a.Message
}

func (s *Service) bindingExpiry(ctx context.Context, tx *sql.Tx, policy store.Policy, renewals map[string]replacement, now time.Time, held bool) error {
	consumers, err := store.ListConsumers(ctx, tx)
	if err != nil {
		return err
	}
	own, err := store.PairWindows(ctx, tx)
	if err != nil {
		return err
	}
	dates, err := s.bindingDates(ctx, tx, policy, now, held)
	if err != nil {
		return err
	}
	// Nobody else reports that a certificate ends before it can be delivered, so
	// that goes out like any new alert. The rest repeats what a live check says.
	quiet := notify.WithLocalAlerts(ctx)
	told, err := notify.Told(ctx, tx, "consumer", windowExpiry)
	if err != nil {
		return err
	}
	telling := func(key expiryKey, held bool) context.Context {
		if held || !strings.HasPrefix(key.condition, windowExpiry) {
			return quiet
		}
		return ctx
	}
	byID := map[string]store.Consumer{}
	evidence := map[expiryKey]map[string]any{}
	warnings := map[expiryKey]string{}
	ended := map[expiryKey]bool{}
	// Resuming work does not by itself make a reading current. Keep an
	// existing stale warning until a successful check or endpoint removal.
	stillStale := map[expiryKey]string{}
	for _, c := range consumers {
		byID[c.ID] = c
		if opens, short, closed := OutsideDeliveryWindow(SystemSchedule(c), now); short || closed && opens.IsZero() {
			warnings[expiryKey{c.ID, windowInvalid}] = systemWindowInvalid(short)
		}
	}
	for pair, window := range own {
		c, active := byID[pair.ConsumerID]
		if !active {
			continue
		}
		opens, short, closed := OutsideDeliveryWindow(ScheduleOf(c, window), now)
		if !closed || !short && !opens.IsZero() {
			continue
		}
		cert, err := store.GetCertificate(ctx, tx, pair.CertificateID)
		if err != nil {
			return err
		}
		if cert.Archived {
			continue
		}
		what := "cannot be read. Correct it"
		if short {
			what = "is shorter than 15 minutes, so no change fits. Make it longer"
		}
		key := expiryKey{c.ID, windowInvalid + ":" + cert.ID}
		evidence[key] = map[string]any{"certificateId": cert.ID}
		warnings[key] = fmt.Sprintf("Automatic delivery of %s to this system is blocked. Its own maintenance window there %s, or let it follow the system.", store.CertificateDisplayName(cert.ID, cert.Name), what)
	}
	for _, b := range dates {
		if b.stale != "" {
			key := expiryKey{b.consumer, liveStale + b.id}
			if b.checksStopped {
				warnings[key] = b.stale
			} else {
				stillStale[key] = b.stale
			}
		}
		if !b.expiring.IsZero() {
			key := expiryKey{b.consumer, liveExpiring + b.id}
			ended[key] = !b.expiring.After(now)
			warnings[key] = servedExpiryMessage(b.expiringEndpoint, b.expiring, ended[key])
			evidence[key] = expiryEvidence(ended[key])
		}
		end, what := b.ends()
		if end.IsZero() {
			continue
		}
		key := expiryKey{b.consumer, windowExpiry + b.id}
		c := byID[b.consumer]
		if c.Paused {
			c.Blackouts = nil // it is the pause that holds deliveries there
		}
		rule := ScheduleOf(c, own[DeliveryPair{ConsumerID: b.consumer, CertificateID: b.certificate}])
		opens, period, _, closed := nextDelivery(rule, now)
		if at := end.Add(renewals[b.certificate].shift); !closed || opens.IsZero() || opens.Before(at) {
			if _, opens, period = blackoutGap(rule, at, b.replaced(renewals), now, blackoutLead); period == nil {
				continue
			}
		}
		if period == nil {
			warnings[key] = fmt.Sprintf("%s expires at %s. The next maintenance window opens at %s. Review the delivery schedule.", what, end.Format(time.RFC3339), opens.Format(time.RFC3339))
			continue
		}
		warnings[key], evidence[key] = blackoutWarning(what, end, opens, *period)
	}
	open, err := store.ListAlertsByState(ctx, tx, "open")
	if err != nil {
		return err
	}
	for _, a := range open {
		if a.ObjectType != "consumer" {
			continue
		}
		key := expiryKey{a.ObjectID, a.Condition}
		if text := stillStale[key]; text != "" {
			warnings[key] = text
		}
		if text, ok := warnings[key]; ok {
			sent, known := told[[2]string{key.consumer, key.condition}]
			if text == a.Message && (held || sent || !known) {
				delete(warnings, key)
			}
			continue
		}
		if strings.HasPrefix(a.Condition, windowInvalid) || strings.HasPrefix(a.Condition, windowExpiry) || strings.HasPrefix(a.Condition, liveStale) || strings.HasPrefix(a.Condition, liveExpiring) {
			// Offline too the end of a warning that was sent goes to the outbox, so
			// that a return is a new warning.
			if err := s.Audit.CloseAlert(telling(key, false), tx, "consumer", key.consumer, key.condition); err != nil {
				return err
			}
		}
	}
	for key, message := range warnings {
		facts := evidence[key]
		if err := s.Audit.RaiseAlertEpisode(telling(key, held), tx, "consumer", key.consumer, key.condition, message, facts); err != nil {
			return err
		}
		// The same warning can go over from the window to a period and back.
		if facts == nil && strings.HasPrefix(key.condition, windowExpiry) {
			facts = map[string]any{}
		}
		if facts != nil {
			if err := store.SetAlertEvidence(ctx, tx, "consumer", key.consumer, key.condition, facts); err != nil {
				return err
			}
		}
	}
	return nil
}
