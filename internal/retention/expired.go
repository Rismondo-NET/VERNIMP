package retention

import (
	"context"
	"database/sql"
	"encoding/json"
	"strconv"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/approval"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// ExpiredVersion is an issued certificate that has expired.
type ExpiredVersion struct {
	ID, CertificateID, Fingerprint, Serial string
	// SecretID is the private key, empty once it is erased or if VERNIMP never
	// had it. SealedFor is the order or request it was sealed for.
	SecretID, SealedFor string
	// Number counts from the certificate's first version.
	Number int
	// Newest says that no later version of the certificate exists.
	Newest            bool
	NotAfter, Created time.Time
	// LastExpiry is when the last version of the certificate expires.
	LastExpiry time.Time
}

// ExpiredVersions lists them, longest expired first. An empty id means every
// certificate.
func ExpiredVersions(ctx context.Context, q store.Querier, id string, now time.Time) ([]ExpiredVersion, error) {
	rows, err := q.QueryContext(ctx, `SELECT id,certificate_id,fingerprint,serial,key_secret_id,order_id,number,age=1,not_after_ms,created_ms,last FROM (
			SELECT *, deleted_before+row_number() OVER (PARTITION BY certificate_id ORDER BY created_ms,rowid) AS number,
				row_number() OVER (PARTITION BY certificate_id ORDER BY created_ms DESC,rowid DESC) AS age,
				max(not_after_ms) OVER (PARTITION BY certificate_id) AS last
			FROM versions WHERE ?1='' OR certificate_id=?1)
		WHERE not_after_ms<=?2 ORDER BY not_after_ms,certificate_id,number`, id, store.Ms(now))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []ExpiredVersion
	for rows.Next() {
		var v ExpiredVersion
		var expired, created, last int64
		if err := rows.Scan(&v.ID, &v.CertificateID, &v.Fingerprint, &v.Serial, &v.SecretID, &v.SealedFor, &v.Number, &v.Newest, &expired, &created, &last); err != nil {
			return nil, err
		}
		v.NotAfter, v.Created, v.LastExpiry = store.T(expired), store.T(created), store.T(last)
		out = append(out, v)
	}
	return out, rows.Err()
}

// Uses says why a version must stay, by fingerprint and by version ID.
// A missing entry means that VERNIMP knows no use, not that there is none.
type Uses struct {
	fingerprints, versions map[string]string
}

// Of returns the reason to keep the version, or "".
func (u Uses) Of(versionID, fingerprint string) string {
	if why := u.versions[versionID]; why != "" {
		return why
	}
	return u.fingerprints[fingerprint]
}

// settled says that an unknown result of the delivery d no longer matters.
// Nothing repeats an ended job. A later delivery that succeeded says what the
// target has: one of the same certificate, or one to each place, which can
// have another certificate by now. A removed target has nothing to say.
const settled = `(NOT EXISTS (SELECT 1 FROM active_consumers WHERE id=d.consumer_id)
	OR EXISTS (SELECT 1 FROM deployments later WHERE later.consumer_id=d.consumer_id AND later.certificate_id=d.certificate_id
		AND later.state='succeeded' AND later.mode='deploy' AND later.created_ms>d.created_ms)
	OR (EXISTS (SELECT 1 FROM deployment_bindings WHERE deployment_id=d.id)
		AND NOT EXISTS (SELECT 1 FROM deployment_bindings p WHERE p.deployment_id=d.id AND NOT EXISTS (
			SELECT 1 FROM deployments later CROSS JOIN deployment_bindings now ON now.deployment_id=later.id AND now.binding_id=p.binding_id
				WHERE later.consumer_id=d.consumer_id AND later.created_ms>d.created_ms AND later.state='succeeded' AND later.mode='deploy'))))`

// deliveryJobs names the jobs of each delivery. A join with OR would compare
// every row of the one table with every row of the other.
const deliveryJobs = `WITH own(job_id,delivery_id) AS MATERIALIZED (SELECT job_id,id FROM deployments WHERE job_id<>''
	UNION SELECT rollback_job_id,id FROM deployments WHERE rollback_job_id<>'') `

// ReadUses collects every place where VERNIMP last saw or selected a
// certificate. Evidence never ages out: the last sighting at a place counts
// until something else is seen there.
func ReadUses(ctx context.Context, q store.Querier, now time.Time) (Uses, error) {
	u := Uses{fingerprints: map[string]string{}, versions: map[string]string{}}
	if err := u.deliveries(ctx, q); err != nil {
		return u, err
	}
	for _, s := range []struct {
		into  map[string]string
		why   string
		query string
		args  []any
	}{
		{u.fingerprints, "A verified endpoint of a binding still serves it.", `SELECT served_leaf_fp,max(rowid) FROM observations
			WHERE served_leaf_fp<>'' AND binding_id IN (SELECT id FROM bindings) GROUP BY binding_id,host,port,sni`, nil},
		{u.fingerprints, "A monitored endpoint still serves it.", `SELECT fingerprint,max(observation_id) FROM monitor_observations
			WHERE fingerprint<>'' GROUP BY endpoint_id`, nil},
		// Several certificates can be served at one place at the same time.
		{u.fingerprints, "A discovery scan last found it in use.", `SELECT s.fingerprint,0 FROM discovery_sightings s JOIN discovery_sources d ON d.id=s.source_id
			WHERE d.kind NOT IN ('ct_log','ssh_files') AND s.last_seen_ms=(SELECT max(last_seen_ms) FROM discovery_sightings WHERE source_id=s.source_id AND place=s.place)`, nil},
		{u.fingerprints, "The console uses it.", `SELECT fingerprint,0 FROM console_selections`, nil},
		{u.versions, "The console uses it.", `SELECT version_id,0 FROM console_selections`, nil},
		{u.versions, "Its revocation at the CA is not confirmed yet.", `SELECT version_id,0 FROM acme_revocations WHERE state='unknown'`, nil},
		// The target may still need the key when the outcome is settled.
		{u.versions, "A delivery of it is not finished.", `SELECT version_id,0 FROM deployments WHERE state NOT IN ('succeeded','failed','rolled_back','superseded')
			UNION ALL SELECT d.version_id,0 FROM deployment_bindings p JOIN deployments d ON d.id=p.deployment_id WHERE p.state IN ('binding','restoring') AND p.superseded_by=''
			UNION ALL SELECT d.version_id,0 FROM jobs j JOIN deployments d ON (j.subject_type='deployment' AND j.subject_id=d.id)
				OR j.id IN (d.job_id,d.rollback_job_id) OR j.idempotency_key='retire_import:'||d.id WHERE j.state NOT IN ('succeeded','failed','cancelled')`, nil},
		{u.versions, "The result of an agent operation for it was never confirmed.", deliveryJobs + `, open AS MATERIALIZED (SELECT delivery_id,job_id,state NOT IN ('reported','unknown') OR artifact_digest IS NOT NULL OR password_secret_id IS NOT NULL waits
				FROM worker_operations WHERE state<>'reported' AND (state<>'unknown' OR lease<>'') OR artifact_digest IS NOT NULL OR password_secret_id IS NOT NULL),
			found AS (SELECT delivery_id,max(waits) waits FROM (SELECT delivery_id,waits FROM open UNION ALL SELECT own.delivery_id,open.waits FROM open JOIN own ON own.job_id=open.job_id) GROUP BY delivery_id)
			SELECT d.version_id,0 FROM found CROSS JOIN deployments d ON d.id=found.delivery_id WHERE found.waits OR (d.state<>'succeeded' AND NOT ` + settled + `)
			UNION ALL SELECT d.version_id,0 FROM service_apply_journal a JOIN own ON own.job_id=a.job_id JOIN deployments d ON d.id=own.delivery_id
				WHERE ` + store.OpenServiceApply, nil},
		// The named steps only read.
		{u.versions, "The result of a delivery step is unknown, and no later delivery to this target succeeded.", deliveryJobs + `, open AS MATERIALIZED (SELECT DISTINCT job_id FROM steps
				WHERE state IN ('intended','unknown') AND name NOT IN ('plan','verify','verify_control')),
			found AS (SELECT own.delivery_id FROM open JOIN own ON own.job_id=open.job_id
				UNION SELECT j.subject_id FROM open JOIN jobs j ON j.id=open.job_id WHERE j.subject_type='deployment')
			SELECT d.version_id,0 FROM found CROSS JOIN deployments d ON d.id=found.delivery_id WHERE NOT ` + settled, nil},
		{u.versions, "Another version uses the same key.", `SELECT id,0 FROM versions WHERE key_secret_id IN (
			SELECT key_secret_id FROM versions WHERE key_secret_id<>'' GROUP BY key_secret_id HAVING count(*)>1)`, nil},
		{u.versions, "An active approval names it.", `SELECT v.id,0 FROM versions v JOIN approvals a ON a.state='active' AND a.action<>?1
			AND (a.expires_ms=0 OR a.expires_ms>?2) AND (instr(a.objects,v.id)>0
				OR EXISTS (SELECT 1 FROM deployments d WHERE d.version_id=v.id AND instr(a.objects,d.id)>0))`, []any{approval.ActionExpiredKeyErase, store.Ms(now)}},
	} {
		if err := collect(ctx, q, s.into, s.why, s.query, s.args...); err != nil {
			return u, err
		}
	}
	if err := u.registrations(ctx, q); err != nil {
		return u, err
	}
	hosts, err := hostInspections(ctx, q)
	if err != nil {
		return u, err
	}
	for _, h := range hosts {
		for fp := range h.uses {
			u.fingerprints[fp] = "A host agent last reported it in use."
		}
	}
	return u, nil
}

func collect(ctx context.Context, q store.Querier, into map[string]string, why, query string, args ...any) error {
	rows, err := q.QueryContext(ctx, query, args...)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var id string
		var order int64
		if err := rows.Scan(&id, &order); err != nil {
			return err
		}
		into[id] = why
	}
	return rows.Err()
}

// registrations keeps the current version of a certificate with which a SCEP
// profile answers devices.
func (u Uses) registrations(ctx context.Context, q store.Querier) error {
	rows, err := q.QueryContext(ctx, `SELECT v.id,p.name FROM scep_profiles p JOIN versions v ON v.id=(SELECT id FROM versions
		WHERE certificate_id=json_extract(p.policy,'$.registrationCertificateId') ORDER BY created_ms DESC,rowid DESC LIMIT 1) ORDER BY p.name`)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var id, name string
		if err := rows.Scan(&id, &name); err != nil {
			return err
		}
		u.versions[id] = "The SCEP profile " + strconv.Quote(name) + " uses it as its registration certificate."
	}
	return rows.Err()
}

// deliveries keeps what each existing binding uses: everything from its latest
// delivery back to the last one that succeeded, what that one replaced, and the
// version that succeeded before it.
func (u Uses) deliveries(ctx context.Context, q store.Querier) error {
	rows, err := q.QueryContext(ctx, `SELECT p.binding_id,d.consumer_id,d.version_id,d.state,d.mode,p.configured_fp,p.replaces_fp,p.replaces,p.previous
		FROM deployment_bindings p JOIN deployments d ON d.id=p.deployment_id JOIN bindings b ON b.id=p.binding_id
		ORDER BY p.binding_id,d.created_ms DESC,d.rowid DESC`)
	if err != nil {
		return err
	}
	defer rows.Close()
	type object struct{ consumer, name string }
	restores := map[object]bool{}
	const (
		installed = "A binding uses it."
		rollback  = "It is the rollback copy of a binding."
	)
	keep := func(m map[string]string, id, why string) {
		if id != "" && m[id] != installed {
			m[id] = why
		}
	}
	var binding, settled string
	done := false
	for rows.Next() {
		var id, consumer, version, state, mode, configured, replacesFP, replaces, previous string
		if err := rows.Scan(&id, &consumer, &version, &state, &mode, &configured, &replacesFP, &replaces, &previous); err != nil {
			return err
		}
		if id != binding {
			binding, settled, done = id, "", false
		}
		if done {
			continue
		}
		if settled != "" {
			if state == "succeeded" && version != settled {
				keep(u.versions, version, rollback)
				done = true
			}
			continue
		}
		keep(u.versions, version, installed)
		keep(u.fingerprints, configured, installed)
		keep(u.fingerprints, replacesFP, rollback)
		var names []string
		if json.Unmarshal([]byte(previous), &names) != nil {
			names = nil
		}
		for _, name := range append(names, replaces) {
			if name != "" {
				keep(u.fingerprints, name, rollback)
				restores[object{consumer, name}] = true
			}
		}
		if state == "succeeded" && mode == "deploy" {
			settled = version
		}
	}
	if err := rows.Err(); err != nil || len(restores) == 0 {
		return err
	}
	named, err := q.QueryContext(ctx, `SELECT DISTINCT consumer_id,object_name,version_id FROM deployments WHERE object_name<>''`)
	if err != nil {
		return err
	}
	defer named.Close()
	for named.Next() {
		var o object
		var version string
		if err := named.Scan(&o.consumer, &o.name, &version); err != nil {
			return err
		}
		if restores[o] {
			keep(u.versions, version, rollback)
		}
	}
	return named.Err()
}

// ArchivedSince says when each certificate was last archived.
func ArchivedSince(ctx context.Context, q store.Querier) (map[string]time.Time, error) {
	rows, err := q.QueryContext(ctx, `SELECT object_id,max(ts_ms) FROM audit_log WHERE action='certificate.archived' AND outcome='ok' GROUP BY object_id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]time.Time{}
	for rows.Next() {
		var id string
		var at sql.NullInt64
		if err := rows.Scan(&id, &at); err != nil {
			return nil, err
		}
		out[id] = store.FromNullMs(at)
	}
	return out, rows.Err()
}
