package store

import (
	"context"
	"database/sql"
	"slices"
	"time"
)

// issuingCRLKept says which generations keep their revocation list up to date,
// with the time now as ?1: the active one, one with a valid certificate, and
// every one that a retired CA still publishes. A retired CA knows no last
// certificate for sure, because a restore can have lost some.
const issuingCRLKept = `(g.active=1 OR g.last_leaf_expiry_ms>?1 OR (g.serve_until_ms>?1
	AND EXISTS(SELECT 1 FROM ca_profiles p WHERE p.id=g.ca_profile_id AND p.retired_ms IS NOT NULL)))`

// RetireIssuingCA ends all signing of a VERNIMP CA. Its keys stay. Every
// certificate of the CA that is still valid stays published until it ends, also
// one whose publication had ended, except when one of its addresses was taken.
func RetireIssuingCA(ctx context.Context, tx *sql.Tx, id string, now time.Time) error {
	end, err := GetIssuingCAEnd(ctx, tx, id, now)
	if err != nil {
		return err
	}
	taken := make([]int, len(end.Unpublished))
	for i, g := range end.Unpublished {
		taken[i] = g.Generation
	}
	if _, err := tx.ExecContext(ctx, `UPDATE issuing_ca_generations SET active=0,serve_until_ms=MAX(COALESCE(serve_until_ms,0),not_after_ms)
		WHERE ca_profile_id=?2 AND (active=1 OR serve_until_ms>?1 OR not_after_ms>?1)
		AND generation NOT IN (SELECT value FROM json_each(?3))`, Ms(now), id, JSONString(taken)); err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, `UPDATE ca_profiles SET retired_ms=? WHERE id=? AND source=?`, Ms(now), id, CASourceVernimp)
	return err
}

// IssuingCAEnd says how long the retirement of a CA keeps its publication.
type IssuingCAEnd struct {
	Newest         int       // generation of its newest certificate
	PublishedUntil time.Time // the latest end of all its published certificates
	// Unpublished are its valid certificates whose address was taken.
	Unpublished []IssuingCAPublicationInfo
}

// GetIssuingCAEnd gives the same answer before and after the retirement. A CA
// that never had a certificate is not found.
func GetIssuingCAEnd(ctx context.Context, q Querier, id string, now time.Time) (IssuingCAEnd, error) {
	ca, err := GetCAProfile(ctx, q, id)
	if err != nil {
		return IssuingCAEnd{}, err
	}
	var used []issuingAddress // the retirement recorded its decision
	if ca.Retired.IsZero() {
		if used, err = issuingAddresses(ctx, q); err != nil {
			return IssuingCAEnd{}, err
		}
	}
	rows, err := q.QueryContext(ctx, `SELECT id,generation,active,cert_der,issuer_url,crl_url,not_after_ms,serve_until_ms
		FROM issuing_ca_generations WHERE ca_profile_id=? ORDER BY generation`, id)
	if err != nil {
		return IssuingCAEnd{}, err
	}
	defer rows.Close()
	var out IssuingCAEnd
	for rows.Next() {
		var g IssuingCAPublicationInfo
		var notAfter int64
		var serveUntil sql.NullInt64
		if err := rows.Scan(&g.ID, &g.Generation, &g.Active, &g.CertDER, &g.IssuerURL, &g.CRLURL, &notAfter, &serveUntil); err != nil {
			return IssuingCAEnd{}, err
		}
		g.NotAfter, g.ServeUntil, out.Newest = T(notAfter), FromNullMs(serveUntil), g.Generation
		// The retirement extended all others to their own end.
		unpublished := g.ServeUntil.Before(g.NotAfter)
		if ca.Retired.IsZero() {
			unpublished = !g.Active && !g.ServeUntil.After(now) && slices.ContainsFunc(used, func(o issuingAddress) bool {
				newer := o.caID == id && o.generation > g.Generation && o.notAfter.After(now)
				return o.id != g.ID && (o.servedAt(now) || newer) && o.sharesAddress(g.IssuerURL, g.CRLURL)
			})
		}
		switch {
		case !unpublished && g.NotAfter.After(out.PublishedUntil):
			out.PublishedUntil = g.NotAfter
		case unpublished && g.NotAfter.After(now):
			out.Unpublished = append(out.Unpublished, g)
		}
	}
	if err := rows.Err(); err != nil {
		return IssuingCAEnd{}, err
	}
	if out.Newest == 0 {
		return IssuingCAEnd{}, ErrNotFound
	}
	return out, nil
}

// IssuingCARestored is true when the server was restored after this CA became
// active. Certificates that it signed after the backup are then unknown here.
func IssuingCARestored(ctx context.Context, q Querier, id string) (bool, error) {
	var restored bool
	err := q.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM audit_log WHERE `+restoreRecorded+` AND seq>COALESCE((SELECT MIN(seq) FROM audit_log
		WHERE object_type='ca_profile' AND object_id=? AND action='issuing_ca.activated'),0))`, id).Scan(&restored)
	return restored, err
}

// keyOutside is true for a certificate c whose key VERNIMP can't use: a device
// or a person asked for it, and VERNIMP never renews it by itself.
const keyOutside = `(EXISTS(SELECT 1 FROM csr_enrollments e WHERE e.certificate_id=c.id) OR EXISTS(SELECT 1 FROM certificate_public_csrs e WHERE e.certificate_id=c.id)
	OR EXISTS(SELECT 1 FROM scep_requests e WHERE e.certificate_id=c.id))`

// HoldersOfIssuingCA lists what has to move or end before a VERNIMP CA can be
// retired, most important kind first.
func HoldersOfIssuingCA(ctx context.Context, q Querier, id string, now time.Time) ([]CAUser, error) {
	return caUsers(ctx, q, `SELECT need,id,name FROM (
		SELECT 1 AS rank,'certificates' AS need,c.id,c.name FROM certificates c WHERE c.ca_profile_id=?1 AND c.archived=0 AND NOT `+keyOutside+`
		UNION ALL SELECT 2,'acme',p.id,p.name FROM acmes_profiles p WHERE p.ca_id=?1 AND EXISTS(SELECT 1 FROM acmes_eab e WHERE e.profile_id=p.id AND e.revoked_ms IS NULL)
		UNION ALL SELECT 3,'scep',p.id,p.name FROM scep_profiles p WHERE p.ca_id=?1 AND (p.enabled=1
			OR EXISTS(SELECT 1 FROM scep_requests r WHERE r.profile_id=p.id AND r.state IN ('pending','issuing'))
			OR EXISTS(SELECT 1 FROM approvals a WHERE a.id=p.grant_id AND a.state='active' AND a.superseded_by='' AND a.expires_ms>?2))
		UNION ALL SELECT 4,'team',t.id,t.name FROM team_ca_profiles c JOIN teams t ON t.id=c.team_id WHERE c.ca_profile_id=?1
		UNION ALL SELECT 5,'setup',s.id,COALESCE(p.name,'') FROM system_setups s LEFT JOIN connection_profiles p ON p.id=s.connection_profile_id
			WHERE s.state<>'finished' AND json_extract(s.plan,'$.caProfileId')=?1
		UNION ALL SELECT 6,'reissue',COALESCE(r.ca_profile_id,''),COALESCE(p.name,'a selection of certificates') FROM ca_reissues r LEFT JOIN ca_profiles p
			ON p.id=CASE WHEN r.ca_profile_id=?1 THEN r.target_ca_profile_id ELSE r.ca_profile_id END
			WHERE r.state IN ('running','paused') AND ?1 IN (r.ca_profile_id,r.target_ca_profile_id)
		UNION ALL SELECT 7,'renewal','','' FROM (`+issuingDraftKinds+`) d WHERE d.id=?1 AND d.kind='`+IssuingDraftRenewal+`'
		UNION ALL SELECT 8,'job',j.id,COALESCE(c.name,'') FROM jobs j LEFT JOIN certificates c ON j.subject_type='certificate' AND c.id=j.subject_id
			WHERE j.state IN ('queued','running','needs_attention') AND (j.subject_id=?1 OR instr(j.params,?1)>0)
		UNION ALL SELECT 9,'request',r.id,COALESCE(json_extract(r.input,'$.name'),'') FROM certificate_requests r
			WHERE r.state IN ('submitted','approved','running') AND json_extract(r.input,'$.caProfileId')=?1
		) ORDER BY rank,name,id`, id, Ms(now))
}

// CSRDraftLifetime is how long a request can wait for a person to sign it.
const CSRDraftLifetime = 24 * time.Hour

// UnsignedRequests lists the requests that a person prepared for a CA and that
// can still be signed. They hold nothing, but a retired CA signs none of them.
func UnsignedRequests(ctx context.Context, q Querier, id string, now time.Time) ([]CAUser, error) {
	return caUsers(ctx, q, `SELECT 'unsigned',c.id,c.name FROM csr_enrollments e JOIN certificates c ON c.id=e.certificate_id
		WHERE c.ca_profile_id=? AND e.source='csr' AND e.version_id IS NULL AND c.created_ms>? ORDER BY c.name,c.id`, id, Ms(now.Add(-CSRDraftLifetime)))
}

// ValidOutsideCertificates lists the certificates of a CA that are valid now
// and whose key is outside VERNIMP, the longest valid one first. They stay
// valid when the CA is retired, but nobody can renew them there.
func ValidOutsideCertificates(ctx context.Context, q Querier, id string, now time.Time) ([]ProfileCertificate, error) {
	return profileCertificates(ctx, q, `SELECT c.id,c.name,max(v.not_after_ms) FROM certificates c JOIN versions v ON v.certificate_id=c.id
		WHERE c.ca_profile_id=?1 AND c.archived=0 AND v.not_after_ms>?2 AND `+keyOutside+`
		AND NOT EXISTS(SELECT 1 FROM issuing_ca_revocations r WHERE r.version_id=v.id)
		GROUP BY c.id ORDER BY 3 DESC,2`, id, Ms(now))
}
