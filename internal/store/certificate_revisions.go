package store

import "context"

func LinkCertificateRevision(ctx context.Context, q Querier, original, revision string) error {
	_, err := q.ExecContext(ctx, `INSERT INTO certificate_revisions(original_id,revision_id) VALUES(?,?)`, original, revision)
	return err
}

type CertificateRevisionLink struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	Original bool   `json:"original"`
	Archived bool   `json:"archived"`
}

// CertificateRevisionLinks returns only direct neighbours. Show to global administrators only.
func CertificateRevisionLinks(ctx context.Context, q Querier, id string) ([]CertificateRevisionLink, error) {
	rows, err := q.QueryContext(ctx, `SELECT c.id,c.name,c.id=r.original_id,c.archived
        FROM certificate_revisions r JOIN certificates c ON c.id IN (r.original_id,r.revision_id)
        WHERE (r.original_id=? OR r.revision_id=?) AND c.id<>? ORDER BY c.created_ms,c.id`, id, id, id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var links []CertificateRevisionLink
	for rows.Next() {
		var link CertificateRevisionLink
		if err := rows.Scan(&link.ID, &link.Name, &link.Original, &link.Archived); err != nil {
			return nil, err
		}
		links = append(links, link)
	}
	return links, rows.Err()
}
