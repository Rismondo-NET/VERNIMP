package discovery

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"regexp"
	"slices"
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
	members         []string
	precertificate  bool
	syncReview      bool
	Names           []string  `json:"names"`
	FirstSeen       time.Time `json:"firstSeen"`
	Class           string    `json:"class"`
	Origin          string    `json:"origin,omitempty"`
	Acknowledgement string    `json:"acknowledgement,omitempty"`
}

func ctFindings(ctx context.Context, q store.Querier, watch CTWatch, held matchIndex, now time.Time) ([]CTFinding, error) {
	rows, err := q.QueryContext(ctx, `SELECT s.id,s.fingerprint,s.ct_tbs,s.facts,s.first_seen_ms,w.acknowledgement,s.source_id
		FROM discovery_ct_watch_issuances w JOIN discovery_sightings s ON s.id=w.sighting_id
		WHERE w.watch_id=? AND w.present=1 AND s.source_id IN (?,NULLIF(?,''))
		ORDER BY s.first_seen_ms DESC,s.id`, watch.ID, watch.SourceID, watch.FallbackSourceID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []CTFinding{}
	fingerprints := map[string]int{}
	precerts, finals := map[string]int{}, map[string]int{}
	for rows.Next() {
		var x Sighting
		var facts, note string
		var first int64
		if err := rows.Scan(&x.ID, &x.Fingerprint, &x.ctTBS, &facts, &first, &note, &x.SourceID); err != nil {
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
		f := CTFinding{ctIssuance: issuanceOf(x), Names: x.Names, FirstSeen: store.T(first),
			Class: class, Origin: origin, Acknowledgement: note, precertificate: x.Precertificate}
		// Preserve separate raw observations. Never trust a claimed digest on
		// an invalid row, or combine distinct signed finals on TBS alone.
		if watch.FallbackSourceID != "" && x.CTProblem == "" {
			same, opposite := finals, precerts
			if x.Precertificate {
				same, opposite = precerts, finals
			}
			idx, found := fingerprints[x.Fingerprint]
			if !found && x.ctTBS != "" {
				idx, found = opposite[x.ctTBS]
				found = found && out[idx].precertificate != x.Precertificate
			}
			if !found {
				idx = len(out)
			}
			fingerprints[x.Fingerprint] = idx
			if x.ctTBS != "" {
				same[x.ctTBS] = idx
			}
			if found {
				prev := out[idx]
				// Rows are newest first. Retain the earliest date and
				// link to a final certificate in preference to a precertificate.
				f.members = []string{prev.Sighting, x.ID}
				if x.Precertificate && !prev.precertificate {
					f.ctIssuance, f.Names, f.precertificate = prev.ctIssuance, prev.Names, prev.precertificate
				}
				f.SourceIDs = []string{prev.SourceID, x.SourceID}
				if prev.Class == ctOurs || (prev.Class == ctAcknowledged && f.Class == ctUnknown) {
					f.Class, f.Origin, f.Acknowledgement = prev.Class, prev.Origin, prev.Acknowledgement
				}
				f.syncReview = f.Class == ctAcknowledged && prev.Acknowledgement != note
				out[idx] = f
				continue
			}
		}
		out = append(out, f)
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

func saveCTReview(ctx context.Context, tx *sql.Tx, watchID string, finding CTFinding, note string) error {
	members := finding.members
	if len(members) == 0 {
		members = []string{finding.Sighting}
	}
	// A source removed from the watch or absent from a snapshot can return.
	// Keep its review in sync so an old note cannot undo a later decision.
	// Match against the displayed certificate, never through an intermediate
	// precertificate that could connect two distinct signed finals.
	_, err := tx.ExecContext(ctx, `UPDATE discovery_ct_watch_issuances SET acknowledgement=?
		WHERE watch_id=? AND (sighting_id IN (SELECT value FROM json_each(?)) OR
			(present=0 AND EXISTS (
				SELECT 1 FROM discovery_sightings old JOIN discovery_sightings shown ON shown.id=?
				WHERE old.id=discovery_ct_watch_issuances.sighting_id
					AND json_extract(old.facts,'$.ctProblem') IS NULL AND json_extract(shown.facts,'$.ctProblem') IS NULL
					AND (old.fingerprint=shown.fingerprint OR (old.ct_tbs<>'' AND old.ct_tbs=shown.ct_tbs
						AND COALESCE(json_extract(old.facts,'$.precertificate'),0)<>COALESCE(json_extract(shown.facts,'$.precertificate'),0)))
			)))`, note, watchID, store.JSONString(members), finding.Sighting)
	return err
}

func (s *Service) AcknowledgeCT(ctx context.Context, actor, watchID, sightingID, note string, undo bool) error {
	return s.changeCTReview(ctx, actor, watchID, sightingID, note, undo, "")
}

var ctFingerprint = regexp.MustCompile(`^[0-9a-f]{64}$`)

// AcknowledgeSelectedCT binds a review to the unknown issuance the administrator saw.
func (s *Service) AcknowledgeSelectedCT(ctx context.Context, actor, watchID, sightingID, note, expectedFingerprint string) error {
	if !ctFingerprint.MatchString(expectedFingerprint) {
		return fmt.Errorf("%w: expectedFingerprint must contain 64 lowercase hexadecimal digits", ErrInvalid)
	}
	return s.changeCTReview(ctx, actor, watchID, sightingID, note, false, expectedFingerprint)
}

func (s *Service) changeCTReview(ctx context.Context, actor, watchID, sightingID, note string, undo bool, expectedFingerprint string) error {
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
			if finding.Sighting != sightingID && !slices.Contains(finding.members, sightingID) {
				continue
			}
			// A member can still exist after the representative has changed.
			// Check the current finding before even accepting an identical note.
			if expectedFingerprint != "" && (finding.Class != ctUnknown || finding.Problem != "" ||
				finding.Sighting != sightingID || finding.Fingerprint != expectedFingerprint) {
				return store.ErrConflict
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
			if err := saveCTReview(ctx, tx, watchID, finding, note); err != nil {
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
