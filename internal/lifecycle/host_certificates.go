package lifecycle

import (
	"cmp"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/workerchan"
)

const unmanagedExpiring = cause.UnmanagedExpiring + ":"

type inspectedHost struct {
	id, hostname, connection string
	// inspection is the job of the latest inventory.
	inspection string
	uses       []workerchan.CertificateInUse
}

// inspectedHosts are the enrolled hosts that an agent has inspected.
func inspectedHosts(ctx context.Context, q store.Querier) ([]inspectedHost, error) {
	rows, err := q.QueryContext(ctx, `SELECT h.id,h.hostname,COALESCE(h.connection_id,''),o.job_id,h.certificates_in_use FROM worker_hosts h
		JOIN worker_observations o ON o.rowid=(SELECT MAX(rowid) FROM worker_observations WHERE host_id=h.id AND kind='inventory')
		WHERE h.state='active' AND h.deleted_ms IS NULL ORDER BY h.id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []inspectedHost
	for rows.Next() {
		var h inspectedHost
		var raw string
		if err := rows.Scan(&h.id, &h.hostname, &h.connection, &h.inspection, &raw); err != nil {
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
	hosts, err := inspectedHosts(ctx, tx)
	if err != nil {
		return err
	}
	choices, err := store.HostCertificateChoices(ctx, tx, "")
	if err != nil {
		return err
	}
	elsewhere := map[[2]string]bool{}
	for _, c := range choices {
		elsewhere[[2]string{c.HostID, c.Fingerprint}] = true
	}
	alerts, err := store.ListAlertsByState(ctx, tx, "open")
	if err != nil {
		return err
	}
	type key struct{ host, condition string }
	open := map[key]store.Alert{}
	for _, a := range alerts {
		if a.ObjectType == "worker_host" && strings.HasPrefix(a.Condition, unmanagedExpiring) {
			open[key{a.ObjectID, a.Condition}] = a
		}
	}
	type warning struct {
		message  string
		evidence map[string]any
	}
	warnings := map[key]warning{}
	for _, h := range hosts {
		if elsewhere[[2]string{h.id, ""}] {
			continue
		}
		last := func(u workerchan.CertificateInUse) int {
			if _, ok := open[key{h.id, unmanagedExpiring + u.Fingerprint}]; ok {
				return 0
			}
			return 1
		}
		slices.SortFunc(h.uses, func(a, b workerchan.CertificateInUse) int {
			return cmp.Or(last(a)-last(b), a.NotAfter.Compare(b.NotAfter), strings.Compare(a.Fingerprint, b.Fingerprint))
		})
		count := 0
		for _, u := range h.uses {
			if count >= warningsPerHost && last(u) == 1 {
				break
			}
			// The agent does not report when the certificate began, so the
			// notice is the full one.
			if !u.NotAfter.Before(now.Add(policy.ExpiryNotice(0, false))) || elsewhere[[2]string{h.id, u.Fingerprint}] {
				continue
			}
			places, err := unmanagedPlaces(ctx, tx, h, u)
			if err != nil {
				return err
			}
			if len(places) == 0 {
				continue
			}
			count++
			services := placeLabels(places)
			verb, ended := "expires", !u.NotAfter.After(now)
			if ended {
				verb = "expired"
			}
			name := cmp.Or(u.Name, u.Fingerprint[:16]+"…")
			warnings[key{h.id, unmanagedExpiring + u.Fingerprint}] = warning{
				fmt.Sprintf("%s on %s uses the certificate %s, which %s on %s. VERNIMP does not manage it.", services, h.hostname, name, verb, u.NotAfter.UTC().Format(time.RFC3339)),
				map[string]any{"service": services, "certificateName": name, "expires_at": u.NotAfter.UTC().Format(time.RFC3339), "ended": ended},
			}
		}
	}
	for k, a := range open {
		if w, ok := warnings[k]; !ok {
			if err := s.Audit.CloseAlert(ctx, tx, "worker_host", k.host, k.condition); err != nil {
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

// placeLabels names each service once.
func placeLabels(places []workerchan.PlaceInUse) string {
	var names []string
	for _, p := range places {
		if !slices.Contains(names, p.Label) {
			names = append(names, p.Label)
		}
	}
	return strings.Join(names, ", ")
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
	hosts, err := inspectedHosts(ctx, q)
	if err != nil {
		return HostCertificate{}, err
	}
	i := slices.IndexFunc(hosts, func(h inspectedHost) bool { return h.id == hostID })
	if i < 0 {
		return HostCertificate{}, store.ErrNotFound
	}
	n := slices.IndexFunc(hosts[i].uses, func(u workerchan.CertificateInUse) bool { return u.Fingerprint == fingerprint })
	if n < 0 {
		return HostCertificate{}, store.ErrNotFound
	}
	u := hosts[i].uses[n]
	places, err := unmanagedPlaces(ctx, q, hosts[i], u)
	if err == nil && len(places) == 0 {
		err = store.ErrNotFound
	}
	if err != nil {
		return HostCertificate{}, err
	}
	return HostCertificate{Inspection: hosts[i].inspection, Fingerprint: u.Fingerprint, Name: u.Name, NotAfter: u.NotAfter, ObservedAt: u.Seen, Places: places, Connection: hosts[i].connection,
		CanManage: u.Installed && slices.ContainsFunc(places, func(p workerchan.PlaceInUse) bool { return p.Kind != "" })}, nil
}

// SetHostCertificatesElsewhere records that somebody renews a certificate of a
// host outside VERNIMP, or all of them with an empty fingerprint, and takes that
// back again. The alerts follow in the same step.
func (a Acting) SetHostCertificatesElsewhere(ctx context.Context, hostID, fingerprint string, elsewhere bool) error {
	if err := a.allowWork(ctx, authz.Manage); err != nil {
		return err
	}
	if fingerprint != "" && !hexPin.MatchString(fingerprint) {
		return invalid("name the certificate by its SHA-256 fingerprint, or leave it out for the whole host")
	}
	now := a.s.Clock.Now()
	policy, err := a.s.Policy(ctx)
	if err != nil {
		return err
	}
	return a.s.DB.Tx(ctx, func(tx *sql.Tx) error {
		h, err := workerchan.GetHost(ctx, tx, hostID)
		if err != nil {
			return err
		}
		if elsewhere && h.State != "active" && h.State != "suspended" {
			return conflictf("Only an enrolled host has certificates to watch.")
		}
		changed, err := store.SetHostCertificateChoice(ctx, tx, store.HostCertificateChoice{HostID: hostID, Fingerprint: fingerprint, Actor: a.who.ID, Created: now}, elsewhere)
		if err != nil || !changed {
			return err
		}
		detail := map[string]any{"handled_elsewhere": elsewhere}
		if fingerprint != "" {
			detail["fingerprint"] = fingerprint
		}
		if err := a.s.Audit.AppendTx(ctx, tx, audit.Event{Actor: a.who.ID, Action: "worker.certificate_warnings_changed", ObjectType: "worker_host", ObjectID: hostID, Detail: detail}); err != nil {
			return err
		}
		return a.s.unmanagedExpiry(ctx, tx, policy, now)
	})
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
