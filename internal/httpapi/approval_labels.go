package httpapi

import (
	"context"
	"strings"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters"
	"github.com/Rismondo-NET/VERNIMP/internal/approval"
	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/workerchan"
)

// Only collect references from the final, permission-filtered views. In particular
// a team view omits profiles, people and usedBy. Never return the global names map.
func (s *Server) approvalLabels(ctx context.Context, views []approvalView, names map[string]string) (map[string]string, error) {
	global := authz.VisibleOwner(ctx, "")
	labels := map[string]string{}
	wanted := map[string][]string{}
	add := func(kind, id string) {
		if id == "" {
			return
		}
		switch kind {
		case "certificate", "consumer", "binding", "deployment", "version", "ca_profile":
			wanted[kind] = append(wanted[kind], id)
		case "worker_host", "acme_profile", "scep_profile", "dns_profile", "connection_profile", approval.KeyComputerType, "job", "renewal_job":
			if name := names[id]; global && name != "" {
				labels[kind+":"+id] = name
			}
		case approval.PlaceType:
			place, _, _ := strings.Cut(id, " ")
			for _, m := range s.Service.Adapters.Manifests() {
				if _, ok := m.BindingKind(place); ok {
					labels[kind+":"+id] = adapters.KindName(m, place)
				}
			}
		}
	}
	for _, a := range views {
		add("certificate", a.CertificateID)
		add("ca_profile", a.CAProfileID)
		for _, id := range a.BindingIDs {
			add("binding", id)
		}
		for _, ref := range a.Objects {
			add(ref.Type, ref.ID)
		}
		for _, id := range a.EnrollmentAgentIDs {
			add("worker_host", id)
		}
		if kind, id, ok := strings.Cut(a.UsedBy, ":"); ok {
			add(kind, id)
		}
	}
	if len(wanted) == 0 {
		return labels, nil
	}
	// Match by type as well as ID. Resolve both sides of a pairing together,
	// without loading target configuration, binding parameters or delivery history.
	rows, err := s.db().QueryContext(ctx, `
		SELECT 'certificate',id,name,owner_team_id,owner_team_id,'','',id,'','','' FROM certificates
			WHERE id IN (SELECT value FROM json_each(?1,'$.certificate'))
		UNION ALL SELECT 'consumer',id,COALESCE(removed_name,name),owner_team_id,owner_team_id,'','','','','','' FROM consumers
			WHERE id IN (SELECT value FROM json_each(?1,'$.consumer'))
		UNION ALL SELECT 'binding',b.id,COALESCE(k.removed_name,k.name),c.owner_team_id,k.owner_team_id,k.adapter,b.kind,'','',b.connection_profile_id,b.params
			FROM bindings b JOIN consumers k ON k.id=b.consumer_id JOIN certificates c ON c.id=b.certificate_id
			WHERE b.id IN (SELECT value FROM json_each(?1,'$.binding'))
		UNION ALL SELECT 'deployment',d.id,c.name,c.owner_team_id,k.owner_team_id,'','',c.id,' → ' || COALESCE(k.removed_name,k.name),'',''
			FROM deployments d JOIN consumers k ON k.id=d.consumer_id JOIN certificates c ON c.id=d.certificate_id
			WHERE d.id IN (SELECT value FROM json_each(?1,'$.deployment'))
		UNION ALL SELECT 'version',v.id,c.name,NULL,NULL,'','',c.id,', version ' || (v.deleted_before+(SELECT count(*) FROM versions p
			WHERE p.certificate_id=v.certificate_id AND (p.created_ms,p.rowid)<=(v.created_ms,v.rowid))),'',''
			FROM versions v JOIN certificates c ON c.id=v.certificate_id
			WHERE v.id IN (SELECT value FROM json_each(?1,'$.version'))
		UNION ALL SELECT 'ca_profile',id,name,NULL,NULL,'','','','','','' FROM ca_profiles
			WHERE id IN (SELECT value FROM json_each(?1,'$.ca_profile'))`, store.JSONString(wanted))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	type pairing struct{ connection, params, kind string }
	pairings := map[string]pairing{}
	for rows.Next() {
		var kind, id, name, adapter, place, certificate, rest, connection, params string
		var left, right *string
		if err := rows.Scan(&kind, &id, &name, &left, &right, &adapter, &place, &certificate, &rest, &connection, &params); err != nil {
			return nil, err
		}
		if !global && (left == nil || right == nil || !authz.VisibleOwner(ctx, *left) || !authz.VisibleOwner(ctx, *right)) {
			continue
		}
		name = store.CertificateDisplayName(certificate, name) + rest
		if kind == "binding" {
			name += ": " + s.approvalBindingLabel(adapter, place)
			pairings[id] = pairing{connection, params, place}
		}
		labels[kind+":"+id] = name
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	rows.Close()
	for id, p := range pairings {
		// Whoever approves reads which servers the change reaches unseen.
		servers, err := workerchan.UnenrolledFarmServers(ctx, s.db(), p.connection, p.kind, p.params)
		if err != nil {
			return nil, err
		}
		if len(servers) != 0 {
			labels["binding:"+id] += ". Also changes " + strings.Join(servers, ", ") + ", where no agent is enrolled here"
		}
	}
	return labels, nil
}

func (s *Server) approvalBindingLabel(adapter, place string) string {
	if s.Service.Adapters == nil {
		return place
	}
	a, err := s.Service.Adapters.Get(adapter)
	if err != nil {
		return place
	}
	if b, ok := a.Manifest().BindingKind(place); ok && b.Description != "" {
		return b.Description
	}
	return place
}
