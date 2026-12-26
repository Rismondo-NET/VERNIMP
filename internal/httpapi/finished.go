package httpapi

import (
	"database/sql"

	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// finishedAlone selects the jobs that succeeded and that nobody started or
// repeated by hand. The audit log says who did. A job and its entry are written
// in one transaction, so the times find the entry without reading the whole log.
const finishedAlone = `state=? AND EXISTS(SELECT 1 FROM audit_log a WHERE a.ts_ms BETWEEN jobs.created_ms-60000 AND jobs.created_ms+60000
		AND a.object_id=jobs.id AND a.action='job.submitted' AND a.actor='system')
	AND NOT EXISTS(SELECT 1 FROM audit_log a WHERE a.ts_ms BETWEEN jobs.created_ms AND jobs.updated_ms
		AND a.object_id=jobs.id AND a.action='job.retried' AND a.actor<>'system')`

type jobResult struct {
	Certificate *nameRef `json:"certificate,omitempty"`
	// Category is that of the certificate now.
	Category store.Category `json:"category,omitempty"`
	// VersionID is the version that was issued or delivered.
	VersionID string   `json:"versionId,omitempty"`
	System    *nameRef `json:"system,omitempty"`
	// SeenAt is when the live check of this delivery saw the delivered version.
	SeenAt *string `json:"seenAt,omitempty"`
}

// systemNames is the system that each consumer is part of.
func (s *Server) systemNames(c *call) (map[string]nameRef, error) {
	f := &fleet{limited: !authz.VisibleOwner(c.r.Context(), ""), consumers: map[string]store.Consumer{}}
	consumers, err := store.ListConsumers(c.r.Context(), s.db())
	if err != nil {
		return nil, err
	}
	for _, v := range consumers {
		f.consumers[v.ID] = v
	}
	err = s.nameSystems(c, f, consumers)
	return f.system, err
}

func (s *Server) addJobResults(c *call, views []jobView) error {
	ids := make([]string, len(views))
	for i, v := range views {
		ids[i] = v.ID
	}
	systems, err := s.systemNames(c)
	if err != nil {
		return err
	}
	rows, err := s.db().QueryContext(c.r.Context(), `SELECT j.id,c.id,c.name,COALESCE(d.consumer_id,''),
			COALESCE(d.version_id,(SELECT v.id FROM versions v WHERE v.certificate_id=c.id AND (v.order_id=j.id OR v.order_id IN (SELECT id FROM acme_orders WHERE job_id=j.id))),''),
			(SELECT max(o.checked_ms) FROM observations o WHERE o.deployment_id=d.id AND o.purpose='deploy' AND o.fingerprint_match=1 AND o.error='')
		FROM jobs j LEFT JOIN deployments d ON j.subject_type='deployment' AND d.id=j.subject_id
		JOIN certificates c ON c.id=CASE j.subject_type WHEN 'certificate' THEN j.subject_id ELSE d.certificate_id END
		WHERE j.id IN (SELECT value FROM json_each(?))`, store.JSONString(ids))
	if err != nil {
		return err
	}
	defer rows.Close()
	results, certificates := map[string]*jobResult{}, []string{}
	for rows.Next() {
		var id, consumer, version string
		var certificate nameRef
		var seen sql.NullInt64
		if err := rows.Scan(&id, &certificate.ID, &certificate.Name, &consumer, &version, &seen); err != nil {
			return err
		}
		certificate.Name = store.CertificateDisplayName(certificate.ID, certificate.Name)
		out := &jobResult{Certificate: &certificate, VersionID: version, SeenAt: stamp(store.FromNullMs(seen))}
		if ref, ok := systems[consumer]; ok {
			out.System = &ref
		}
		results[id], certificates = out, append(certificates, certificate.ID)
	}
	if err := rows.Err(); err != nil {
		return err
	}
	categories, err := store.Categories(c.r.Context(), s.db(), certificates)
	if err != nil {
		return err
	}
	for _, out := range results {
		out.Category = store.CategoryOf(categories, out.Certificate.ID)
	}
	for i := range views {
		views[i].Result = results[views[i].ID]
	}
	return nil
}
