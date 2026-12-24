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
	windowInvalid = "delivery_window_invalid"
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
	ctx = notify.WithLocalAlerts(ctx)
	policy, err := s.Policy(ctx)
	if err != nil {
		return err
	}
	var inventoryErr error
	if held {
		// During normal scheduling the issuer already evaluates both clocks.
		inventoryErr = s.DB.Tx(ctx, func(tx *sql.Tx) error {
			return s.heldCertificateExpiry(ctx, tx, policy, now)
		})
	}
	err = errors.Join(inventoryErr, s.DB.Tx(ctx, func(tx *sql.Tx) error {
		return s.bindingExpiry(ctx, tx, policy, now, held)
	}))
	if err == nil && held {
		s.heldExpiryAt.Store(store.Ms(now))
	}
	return err
}

func (s *Service) heldCertificateExpiry(ctx context.Context, tx *sql.Tx, policy store.Policy, now time.Time) error {
	rows, err := tx.QueryContext(ctx, `SELECT c.id,c.ca_profile_id,ca.source,v.not_before_ms,v.not_after_ms,a.message
		FROM certificates c JOIN ca_profiles ca ON ca.id=c.ca_profile_id
		JOIN versions v ON v.id=(SELECT id FROM versions WHERE certificate_id=c.id
			ORDER BY created_ms DESC,rowid DESC LIMIT 1)
		LEFT JOIN alerts a ON a.object_type='certificate' AND a.object_id=c.id AND a.condition=? AND a.state='open'
		WHERE c.archived=0`, ConditionExpiring)
	if err != nil {
		return err
	}
	defer rows.Close()
	type leaf struct {
		id, ca, source string
		start, end     int64
		open           sql.NullString
	}
	var leaves []leaf
	for rows.Next() {
		var v leaf
		if err := rows.Scan(&v.id, &v.ca, &v.source, &v.start, &v.end, &v.open); err != nil {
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
		end := store.T(v.end)
		near, err := nearExpiry(ctx, tx, policy, v.id, v.source == store.CASourceManual, end.Sub(at), end.Sub(store.T(v.start)))
		if err != nil {
			return err
		}
		if near {
			ended := !end.After(at)
			message := newestExpiryMessage(end, ended)
			if v.open.String == message {
				continue
			}
			err = s.Audit.RaiseAlertEpisode(ctx, tx, "certificate", v.id, ConditionExpiring, message, expiryEvidence(ended))
			if err == nil {
				err = store.SetAlertEvidence(ctx, tx, "certificate", v.id, ConditionExpiring, expiryEvidence(ended))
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
	newest, served  time.Time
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
const bindingDatesSQL = `SELECT b.consumer_id,b.id,v.not_after_ms,c.paused OR cert.paused,d.state,
	json_extract(ep.value,'$.host'),json_extract(ep.value,'$.port'),json_extract(ep.value,'$.sni'),
	o.checked_ms,o.served_not_after_ms,
	(o.deployment_id=d.id OR o.checked_ms>d.updated_ms) AND o.rowid=latest.rowid
		AND o.checked_ms>=COALESCE(p.configured_read_ms,0) AND COALESCE(p.superseded_by,'')='',
	(SELECT l.not_after_ms-l.not_before_ms FROM versions l
		WHERE l.certificate_id=b.certificate_id AND l.fingerprint=o.served_leaf_fp LIMIT 1),
	EXISTS(SELECT 1 FROM ca_profiles ca WHERE ca.id=cert.ca_profile_id AND ca.source='` + store.CASourceManual + `')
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

func (s *Service) bindingDates(ctx context.Context, tx *sql.Tx, policy store.Policy, now time.Time, held bool) ([]bindingDates, error) {
	readOnly, fromTarget := s.endpointKinds()
	rows, err := tx.QueryContext(ctx, bindingDatesSQL, deploy.ModeImport, deploy.ModeImport, store.JSONString(readOnly), store.JSONString(fromTarget), deploy.ModeImport)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []bindingDates
	for rows.Next() {
		var id, consumer string
		var newest, port, checked, end, life sql.NullInt64
		var state, host, sni sql.NullString
		var paused, manual bool
		var current sql.NullBool
		if err := rows.Scan(&consumer, &id, &newest, &paused, &state, &host, &port, &sni, &checked, &end, &current, &life, &manual); err != nil {
			return nil, err
		}
		if len(out) == 0 || out[len(out)-1].id != id {
			out = append(out, bindingDates{consumer: consumer, id: id})
		}
		b := &out[len(out)-1]
		if newest.Valid {
			b.newest = store.T(newest.Int64)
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

func (s *Service) bindingExpiry(ctx context.Context, tx *sql.Tx, policy store.Policy, now time.Time, held bool) error {
	consumers, err := store.ListConsumers(ctx, tx)
	if err != nil {
		return err
	}
	dates, err := s.bindingDates(ctx, tx, policy, now, held)
	if err != nil {
		return err
	}
	windows := map[string]time.Time{}
	warnings := map[expiryKey]string{}
	ended := map[expiryKey]bool{}
	// Resuming work does not by itself make a reading current. Keep an
	// existing stale warning until a successful check or endpoint removal.
	stillStale := map[expiryKey]string{}
	for _, c := range consumers {
		switch opens, short, closed := OutsideDeliveryWindow(c, now); {
		case short:
			warnings[expiryKey{c.ID, windowInvalid}] = "Automatic delivery is blocked. The maintenance window of this consumer is shorter than 15 minutes, so no change fits. Make it longer."
		case closed && opens.IsZero():
			warnings[expiryKey{c.ID, windowInvalid}] = "Automatic delivery is blocked. Correct the maintenance window on this consumer."
		case closed:
			windows[c.ID] = opens
		}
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
		}
		end, what := b.newest, "The newest certificate"
		if !b.served.IsZero() && (end.IsZero() || !b.served.After(end)) {
			end, what = b.served, "The certificate last observed on "+b.endpoint
		}
		if opens := windows[b.consumer]; !opens.IsZero() && !end.IsZero() && !opens.Before(end) {
			warnings[expiryKey{b.consumer, windowExpiry + b.id}] = fmt.Sprintf("%s expires at %s. The next maintenance window opens at %s. Review the delivery schedule.", what, end.Format(time.RFC3339), opens.Format(time.RFC3339))
		}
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
			if text == a.Message {
				delete(warnings, key)
			}
			continue
		}
		if a.Condition == windowInvalid || strings.HasPrefix(a.Condition, windowExpiry) || strings.HasPrefix(a.Condition, liveStale) || strings.HasPrefix(a.Condition, liveExpiring) {
			if err := s.Audit.CloseAlert(ctx, tx, "consumer", key.consumer, key.condition); err != nil {
				return err
			}
		}
	}
	for key, message := range warnings {
		over, live := ended[key]
		var evidence map[string]any
		if live {
			evidence = expiryEvidence(over)
		}
		if err := s.Audit.RaiseAlertEpisode(ctx, tx, "consumer", key.consumer, key.condition, message, evidence); err != nil {
			return err
		}
		if live {
			if err := store.SetAlertEvidence(ctx, tx, "consumer", key.consumer, key.condition, evidence); err != nil {
				return err
			}
		}
	}
	return nil
}
