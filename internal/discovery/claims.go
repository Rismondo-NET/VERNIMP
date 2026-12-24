package discovery

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// Draft keeps a proposed destination separate from active delivery pairings.
type Draft struct {
	Mode       string            `json:"mode"`
	ConsumerID string            `json:"consumerId,omitempty"`
	Kind       string            `json:"kind,omitempty"`
	Params     map[string]string `json:"params,omitempty"`
	Host       string            `json:"host"`
	Port       int               `json:"port"`
	Protocol   string            `json:"protocol"`
}

type Claim struct {
	SightingID      string `json:"sightingId"`
	CertificateID   string `json:"certificateId"`
	CertificateName string `json:"certificateName"`
	// Archived is true once the certificate was archived. The sighting can
	// then be claimed again.
	Archived  bool      `json:"archived,omitempty"`
	ClaimedAt time.Time `json:"claimedAt"`
	Draft     *Draft    `json:"draft,omitempty"`
}

func GetClaim(ctx context.Context, q store.Querier, sightingID string) (*Claim, error) {
	c := Claim{SightingID: sightingID}
	var draft string
	var at int64
	err := q.QueryRowContext(ctx, `SELECT d.certificate_id,c.name,c.archived,d.draft,d.claimed_ms
		FROM discovery_claims d JOIN certificates c ON c.id=d.certificate_id WHERE d.sighting_id=?`, sightingID).
		Scan(&c.CertificateID, &c.CertificateName, &c.Archived, &draft, &at)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	c.ClaimedAt = store.T(at)
	if draft != "" {
		if err := json.Unmarshal([]byte(draft), &c.Draft); err != nil {
			return nil, err
		}
	}
	return &c, nil
}

// SaveClaim replaces only the claim of an archived certificate.
func SaveClaim(ctx context.Context, q store.Querier, c Claim) error {
	draft := ""
	if c.Draft != nil {
		draft = store.JSONString(c.Draft)
	}
	if _, err := q.ExecContext(ctx, `DELETE FROM discovery_claims WHERE sighting_id=?
		AND certificate_id IN (SELECT id FROM certificates WHERE archived=1)`, c.SightingID); err != nil {
		return err
	}
	_, err := q.ExecContext(ctx, `INSERT INTO discovery_claims(sighting_id,certificate_id,draft,claimed_ms) VALUES(?,?,?,?)`,
		c.SightingID, c.CertificateID, draft, store.Ms(c.ClaimedAt))
	if store.IsUnique(err) {
		return store.ErrConflict
	}
	return err
}

// RemoveDraft drops the planned delivery and keeps the claim.
func RemoveDraft(ctx context.Context, q store.Querier, sightingID string) error {
	_, err := q.ExecContext(ctx, `UPDATE discovery_claims SET draft='' WHERE sighting_id=?`, sightingID)
	return err
}

// claimedBy lists the certificates in use that were created from a sighting.
func claimedBy(ctx context.Context, q store.Querier) (map[string]MatchCandidate, error) {
	rows, err := q.QueryContext(ctx, `SELECT d.sighting_id,c.id,c.name FROM discovery_claims d
		JOIN certificates c ON c.id=d.certificate_id WHERE c.archived=0`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]MatchCandidate{}
	for rows.Next() {
		var id string
		var c MatchCandidate
		if err := rows.Scan(&id, &c.CertificateID, &c.Name); err != nil {
			return nil, err
		}
		out[id] = c
	}
	return out, rows.Err()
}
