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
	SightingID    string    `json:"sightingId"`
	CertificateID string    `json:"certificateId"`
	ClaimedAt     time.Time `json:"claimedAt"`
	Draft         *Draft    `json:"draft,omitempty"`
}

func GetClaim(ctx context.Context, q store.Querier, sightingID string) (*Claim, error) {
	c := Claim{SightingID: sightingID}
	var draft string
	var at int64
	err := q.QueryRowContext(ctx, `SELECT certificate_id,draft,claimed_ms FROM discovery_claims WHERE sighting_id=?`, sightingID).
		Scan(&c.CertificateID, &draft, &at)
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

func SaveClaim(ctx context.Context, q store.Querier, c Claim) error {
	draft := ""
	if c.Draft != nil {
		draft = store.JSONString(c.Draft)
	}
	_, err := q.ExecContext(ctx, `INSERT INTO discovery_claims(sighting_id,certificate_id,draft,claimed_ms) VALUES(?,?,?,?)`,
		c.SightingID, c.CertificateID, draft, store.Ms(c.ClaimedAt))
	if store.IsUnique(err) {
		return store.ErrConflict
	}
	return err
}
