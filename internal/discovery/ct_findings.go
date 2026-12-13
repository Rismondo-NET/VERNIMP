package discovery

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"strings"
	"time"
	"unicode"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

const (
	ctUnknown      = "unknown"
	ctOurs         = "ours"
	ctAcknowledged = "acknowledged"
)

type CTFinding struct {
	ctIssuance
	Names           []string  `json:"names"`
	FirstSeen       time.Time `json:"firstSeen"`
	Class           string    `json:"class"`
	Origin          string    `json:"origin,omitempty"`
	Acknowledgement string    `json:"acknowledgement,omitempty"`
}

func ctFindings(ctx context.Context, q store.Querier, watch CTWatch, held matchIndex, now time.Time) ([]CTFinding, error) {
	rows, err := q.QueryContext(ctx, `SELECT s.id,s.fingerprint,s.ct_tbs,s.facts,s.first_seen_ms,w.acknowledgement
		FROM discovery_ct_watch_issuances w JOIN discovery_sightings s ON s.id=w.sighting_id
		WHERE w.watch_id=? AND w.present=1 AND s.source_id=?
		ORDER BY s.first_seen_ms DESC,s.id`, watch.ID, watch.SourceID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []CTFinding{}
	for rows.Next() {
		var x Sighting
		var facts, note string
		var first int64
		if err := rows.Scan(&x.ID, &x.Fingerprint, &x.ctTBS, &facts, &first, &note); err != nil {
			return nil, err
		}
		if err := json.Unmarshal([]byte(facts), &x.Facts); err != nil {
			return nil, err
		}
		class, origin := ctUnknown, ""
		if x.CTProblem == "" {
			if !now.Before(x.NotAfter) || !matchesDomain(x.Names, watch.Domain) {
				continue
			}
			_, origin = held.ctHeldMatch(x)
		}
		if origin != "" {
			class, note = ctOurs, ""
		} else if note != "" {
			class = ctAcknowledged
		}
		out = append(out, CTFinding{ctIssuance: issuanceOf(x), Names: x.Names, FirstSeen: store.T(first),
			Class: class, Origin: origin, Acknowledgement: note})
	}
	return out, rows.Err()
}

func (s *Service) CTFindings(ctx context.Context, id string) ([]CTFinding, error) {
	var out []CTFinding
	err := s.DB.Tx(ctx, func(tx *sql.Tx) error {
		watch, err := ctWatch(ctx, tx, id)
		if err != nil {
			return err
		}
		held, err := loadMatches(ctx, tx)
		if err != nil {
			return err
		}
		out, err = ctFindings(ctx, tx, watch, held, s.Clock.Now())
		return err
	})
	return out, err
}

func (s *Service) AcknowledgeCT(ctx context.Context, actor, watchID, sightingID, note string, undo bool) error {
	clean := strings.TrimSpace(note)
	if !undo && (clean == "" || len(clean) > 500 || strings.ContainsFunc(clean, unicode.IsControl)) {
		return fmt.Errorf("%w: enter a note of 1 to 500 bytes without control characters", ErrInvalid)
	}
	note = clean
	return s.DB.Tx(ctx, func(tx *sql.Tx) error {
		watch, err := ctWatch(ctx, tx, watchID)
		if err != nil {
			return err
		}
		held, err := loadMatches(ctx, tx)
		if err != nil {
			return err
		}
		findings, err := ctFindings(ctx, tx, watch, held, s.Clock.Now())
		if err != nil {
			return err
		}
		for i, finding := range findings {
			if finding.Sighting != sightingID {
				continue
			}
			if finding.Class == ctOurs {
				return fmt.Errorf("%w: this certificate matches a version VERNIMP holds", store.ErrConflict)
			}
			action, class := "discovery.ct_issuance.acknowledged", ctAcknowledged
			if undo {
				note, action, class = "", "discovery.ct_issuance.acknowledgement_undone", ctUnknown
			}
			if note == finding.Acknowledgement {
				return nil
			}
			if _, err := tx.ExecContext(ctx, `UPDATE discovery_ct_watch_issuances SET acknowledgement=?
				WHERE watch_id=? AND sighting_id=?`, note, watchID, sightingID); err != nil {
				return err
			}
			if err := s.Audit.AppendTx(ctx, tx, audit.Event{Actor: actor, Action: action, ObjectType: ctWatchType, ObjectID: watchID,
				Detail: map[string]any{"sighting": sightingID, "note": note, "previousNote": finding.Acknowledgement, "fingerprint": finding.Fingerprint}}); err != nil {
				return err
			}
			findings[i].Class, findings[i].Acknowledgement = class, note
			return s.updateCTAlert(ctx, tx, watch, findings, watch.LastPollPartial)
		}
		return store.ErrNotFound
	})
}
