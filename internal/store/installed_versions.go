package store

import "context"

// InstalledVersion identifies a matching certificate record without loading
// certificate bodies or any key references. Apply owner visibility before
// returning a record to a caller.
type InstalledVersion struct {
	Fingerprint, CertificateID, OwnerTeamID string
}

// InstalledVersions includes historical versions because an older certificate
// can still be in use. Archived records are outside active inventory.
func InstalledVersions(ctx context.Context, q Querier, fingerprints []string) ([]InstalledVersion, error) {
	if len(fingerprints) == 0 {
		return nil, nil
	}
	rows, err := q.QueryContext(ctx, `SELECT DISTINCT v.fingerprint,v.certificate_id,COALESCE(c.owner_team_id,'')
		FROM versions v JOIN certificates c ON c.id=v.certificate_id
		WHERE c.archived=0 AND v.fingerprint IN (SELECT value FROM json_each(?))
		ORDER BY v.fingerprint,v.certificate_id`, jsonString(fingerprints))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []InstalledVersion
	for rows.Next() {
		var v InstalledVersion
		if err := rows.Scan(&v.Fingerprint, &v.CertificateID, &v.OwnerTeamID); err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, rows.Err()
}
