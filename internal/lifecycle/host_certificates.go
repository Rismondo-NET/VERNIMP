package lifecycle

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/workerchan"
)

const unmanagedExpiring = cause.UnmanagedExpiring + ":"

type inspectedHost struct {
	id, hostname, connection string
	// name is what people call the host.
	name string
	// inspection is the job of the latest inventory.
	inspection string
	uses       []workerchan.CertificateInUse
}

// inspectedHosts are the enrolled hosts that an agent has inspected: only one, or
// with an empty id all of them. A restore suspends every host. Their certificates
// still end, so VERNIMP goes on warning about what it saw last.
func inspectedHosts(ctx context.Context, q store.Querier, only string) ([]inspectedHost, error) {
	rows, err := q.QueryContext(ctx, `SELECT h.id,h.hostname,COALESCE(NULLIF(h.display_name,''),h.hostname),COALESCE(h.connection_id,''),o.job_id,h.certificates_in_use FROM worker_hosts h
		JOIN worker_observations o ON o.rowid=(SELECT MAX(rowid) FROM worker_observations WHERE host_id=h.id AND kind='inventory')
		WHERE h.state='active' AND h.deleted_ms IS NULL AND ?1 IN ('',h.id) ORDER BY h.id`, only)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []inspectedHost
	for rows.Next() {
		var h inspectedHost
		var raw string
		if err := rows.Scan(&h.id, &h.hostname, &h.name, &h.connection, &h.inspection, &raw); err != nil {
			return nil, err
		}
		if h.uses, err = workerchan.ParseCertificatesInUse(raw); err != nil {
			return nil, fmt.Errorf("host %s: %w", h.id, err)
		}
		out = append(out, h)
	}
	return out, rows.Err()
}

// readEarlierInspections takes over what hosts said before an update of the
// server, once for each host.
func readEarlierInspections(ctx context.Context, tx *sql.Tx) error {
	rows, err := tx.QueryContext(ctx, `SELECT id FROM worker_hosts h WHERE state='active' AND deleted_ms IS NULL AND certificates_in_use=''
		AND EXISTS(SELECT 1 FROM worker_observations WHERE host_id=h.id AND kind='inventory')`)
	if err != nil {
		return err
	}
	defer rows.Close()
	var ids []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return err
		}
		ids = append(ids, id)
	}
	if err := errors.Join(rows.Err(), rows.Close()); err != nil {
		return err
	}
	for _, id := range ids {
		if err := workerchan.KeepCertificatesInUse(ctx, tx, id); err != nil {
			return fmt.Errorf("read the inspections of host %s: %w", id, err)
		}
	}
	return nil
}

// warningsPerHost keeps one host from filling the list of alerts. The host page
// has every certificate. A warning that is open stays until its reason is gone,
// also when another certificate ends earlier.
const warningsPerHost = 20

// unmanagedExpiry warns once per host and certificate about a certificate that
// a service uses and that nothing in VERNIMP renews or watches.
func (s *Service) unmanagedExpiry(ctx context.Context, tx *sql.Tx, policy store.Policy, now time.Time) error {
	if err := readEarlierInspections(ctx, tx); err != nil {
		return err
	}
	hosts, err := inspectedHosts(ctx, tx, "")
	if err != nil {
		return err
	}
	rules, err := store.HostCertificateChoices(ctx, tx)
	if err != nil {
		return err
	}
	check, err := newWarningCheck(ctx, tx, policy, now)
	if err != nil {
		return err
	}
	type warning struct {
		message  string
		evidence map[string]any
	}
	warnings := map[hostCondition]warning{}
	for _, h := range hosts {
		list, err := check.evaluate(ctx, h, rules)
		if err != nil {
			return err
		}
		for _, item := range list {
			end, ended := item.use.NotAfter.UTC().Format(time.RFC3339), !item.use.NotAfter.After(now)
			if item.condition == cause.RenewalUnseen {
				warnings[hostCondition{h.id, item.condition}] = warning{cause.RenewalUnseenSentence(item.service, h.hostname, end, ended),
					map[string]any{"service": item.service, "expires_at": end, "ended": ended}}
				continue
			}
			services := strings.Join(serviceLabels(item.places), ", ")
			name := plainName(item.use.Name)
			w := warning{cause.UnmanagedSentence(services, h.hostname, name, end, ended),
				map[string]any{"service": services, "expires_at": end, "ended": ended}}
			if name != "" {
				w.evidence["certificateName"] = name
			}
			warnings[hostCondition{h.id, item.condition}] = w
		}
	}
	for k, a := range check.open {
		if w, ok := warnings[k]; !ok {
			// The certificate can be renewed or gone, or only nobody wants to be
			// warned about it any more. Whoever reads the history has to see which.
			due, err := check.due(ctx, hosts, k)
			if err != nil {
				return err
			}
			reason := ""
			if due {
				reason = audit.NotWatched
			}
			if err := s.Audit.CloseAlertWithReason(ctx, tx, "worker_host", k.host, k.condition, reason); err != nil {
				return err
			}
		} else if w.message == a.Message && (a.RenewalEvidence["ended"] == true) == w.evidence["ended"] {
			delete(warnings, k)
		}
	}
	for k, w := range warnings {
		if err := s.Audit.RaiseAlertEpisode(ctx, tx, "worker_host", k.host, k.condition, w.message, w.evidence); err != nil {
			return err
		}
		if err := store.SetAlertEvidence(ctx, tx, "worker_host", k.host, k.condition, w.evidence); err != nil {
			return err
		}
	}
	return nil
}

// due reports whether the reason of an alert is still there, whatever anybody
// chose to be warned about.
func (c *warningCheck) due(ctx context.Context, hosts []inspectedHost, k hostCondition) (bool, error) {
	i := slices.IndexFunc(hosts, func(h inspectedHost) bool { return h.id == k.host })
	if i < 0 {
		return false, nil
	}
	list, err := c.evaluate(ctx, hosts[i], watchEverything())
	return slices.ContainsFunc(list, func(w hostAlert) bool { return w.condition == k.condition }), err
}

// serviceLabels names each service once.
func serviceLabels(places []workerchan.PlaceInUse) []string {
	var names []string
	for _, p := range places {
		if !slices.Contains(names, p.Label) {
			names = append(names, p.Label)
		}
	}
	return names
}

// unmanagedPlaces leaves the places of a certificate that nothing else warns
// about: not the newest version of a managed certificate, not one that a
// monitored endpoint serves, and not a place whose binding delivers here.
func unmanagedPlaces(ctx context.Context, q store.Querier, h inspectedHost, u workerchan.CertificateInUse) ([]workerchan.PlaceInUse, error) {
	var watched bool
	err := q.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM versions v JOIN certificates c ON c.id=v.certificate_id AND c.archived=0
			WHERE v.fingerprint=? AND v.id=(SELECT id FROM versions WHERE certificate_id=c.id ORDER BY created_ms DESC,rowid DESC LIMIT 1))
		OR EXISTS(SELECT 1 FROM monitored_endpoints e JOIN monitor_observations o ON o.observation_id=(
			SELECT MAX(observation_id) FROM monitor_observations WHERE endpoint_id=e.id AND revision=e.revision AND fingerprint<>'')
			WHERE e.paused=0 AND o.fingerprint=?)`, u.Fingerprint, u.Fingerprint).Scan(&watched)
	if err != nil || watched {
		return nil, err
	}
	if h.connection == "" {
		return workerchan.UnmanagedPlaces(u.Places, nil), nil
	}
	// Before the next inspection the host still reports the certificate that a
	// delivery has replaced since.
	rows, err := q.QueryContext(ctx, `SELECT b.kind,b.params FROM bindings b JOIN active_consumers c ON c.id=b.consumer_id
		WHERE c.connection_profile_id=? AND (EXISTS(SELECT 1 FROM versions v WHERE v.certificate_id=b.certificate_id AND v.fingerprint=?)
			OR EXISTS(SELECT 1 FROM deployment_bindings p WHERE p.binding_id=b.id AND ? IN (p.replaces_fp,p.configured_fp) AND p.state IN ('bound','verified')))`,
		h.connection, u.Fingerprint, u.Fingerprint)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var managed []workerchan.Binding
	for rows.Next() {
		var b workerchan.Binding
		var params string
		if err := rows.Scan(&b.Kind, &params); err != nil {
			return nil, err
		}
		if err := json.Unmarshal([]byte(params), &b.Params); err != nil {
			return nil, err
		}
		managed = append(managed, b)
	}
	return workerchan.UnmanagedPlaces(u.Places, managed), rows.Err()
}

// HostCertificate is what the console says about one certificate in use on a
// host that VERNIMP does not manage.
type HostCertificate struct {
	// Inspection is the latest one of the host, which the host page shows.
	Inspection  string    `json:"inspection"`
	Fingerprint string    `json:"fingerprint"`
	Name        string    `json:"name,omitempty"`
	NotAfter    time.Time `json:"notAfter"`
	// ObservedAt is when the host last said that a service uses it.
	ObservedAt time.Time               `json:"observedAt"`
	Places     []workerchan.PlaceInUse `json:"places"`
	// CanManage: VERNIMP can deliver to at least one of the places, and the host
	// reported the certificate itself, so it can be taken over.
	CanManage bool `json:"canManage"`
	// Connection is where a consumer for this host belongs.
	Connection string `json:"connection,omitempty"`
}

// UnmanagedHostCertificate reads one certificate for the alert about it. A
// certificate that is no longer in use there is store.ErrNotFound.
func (s *Service) UnmanagedHostCertificate(ctx context.Context, hostID, fingerprint string) (HostCertificate, error) {
	q := s.DB.SQL()
	hosts, err := inspectedHosts(ctx, q, hostID)
	if err != nil {
		return HostCertificate{}, err
	}
	if len(hosts) == 0 {
		return HostCertificate{}, store.ErrNotFound
	}
	h := hosts[0]
	n := slices.IndexFunc(h.uses, func(u workerchan.CertificateInUse) bool { return u.Fingerprint == fingerprint })
	if n < 0 {
		return HostCertificate{}, store.ErrNotFound
	}
	u := h.uses[n]
	places, err := unmanagedPlaces(ctx, q, h, u)
	if err == nil && len(places) == 0 {
		err = store.ErrNotFound
	}
	if err != nil {
		return HostCertificate{}, err
	}
	rules, err := store.HostCertificateChoices(ctx, q)
	if err != nil {
		return HostCertificate{}, err
	}
	if warned := certificateRules(rules).warned(hostID, u, places); len(warned) > 0 {
		places = warned
	}
	return HostCertificate{Inspection: h.inspection, Fingerprint: u.Fingerprint, Name: plainName(u.Name), NotAfter: u.NotAfter, ObservedAt: u.Seen, Places: places, Connection: h.connection,
		CanManage: u.Installed && slices.ContainsFunc(places, func(p workerchan.PlaceInUse) bool { return p.Kind != "" })}, nil
}

// watchHostCertificates looks once a minute at what the hosts use. It sends its
// alerts, so it does not run while an update or a restored backup holds work.
func (s *Service) watchHostCertificates(ctx context.Context, policy store.Policy) error {
	now := s.Clock.Now()
	if now.Before(s.nextHostWatch) && s.nextHostWatch.Sub(now) <= time.Minute {
		return nil
	}
	s.nextHostWatch = now.Add(time.Minute)
	return errors.Join(s.DB.Tx(ctx, func(tx *sql.Tx) error {
		return s.unmanagedExpiry(ctx, tx, policy, now)
	}), s.inspectAgain(ctx, policy, now))
}

// inspectAgain reads each host again when its last inspection is older than the
// policy says. Without it a certificate that somebody installed since, or
// replaced, would stay unseen until a person asked.
func (s *Service) inspectAgain(ctx context.Context, policy store.Policy, now time.Time) error {
	if policy.InspectDays == 0 || s.Workers == nil {
		return nil
	}
	rows, err := s.DB.SQL().QueryContext(ctx, `SELECT h.id FROM worker_hosts h WHERE h.state='active' AND h.deleted_ms IS NULL AND h.connection_id IS NOT NULL
		AND h.last_seen_ms>? AND MAX(h.created_ms,
			COALESCE((SELECT MAX(j.created_ms) FROM jobs j WHERE j.subject_type='worker_host' AND j.subject_id=h.id AND j.kind=? AND COALESCE(json_extract(j.params,'$.read'),'')=''),0))<=?
		ORDER BY h.id LIMIT ?`, store.Ms(now.Add(-hostSeenLately)), workerchan.InspectionKind, store.Ms(now.AddDate(0, 0, -policy.InspectDays)), inspectionsAtOnce)
	if err != nil {
		return err
	}
	defer rows.Close()
	var ids []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return err
		}
		ids = append(ids, id)
	}
	if err := errors.Join(rows.Err(), rows.Close()); err != nil {
		return err
	}
	var errs []error
	for _, id := range ids {
		_, _, err := s.Workers.SubmitInspection(ctx, s.Engine, id, "system", "")
		if err != nil && !errors.Is(err, workerchan.ErrConflict) && !errors.Is(err, workerchan.ErrUnavailable) {
			errs = append(errs, fmt.Errorf("inspect host %s again: %w", id, err))
		}
	}
	return errors.Join(errs...)
}

const (
	// inspectionsAtOnce is how many hosts the server asks per minute.
	inspectionsAtOnce = 10
	// hostSeenLately: a host that does not answer is not asked, it has its own alert.
	hostSeenLately = 15 * time.Minute
)
