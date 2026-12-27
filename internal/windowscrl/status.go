package windowscrl

import (
	"context"
	"database/sql"
	"encoding/json"
	"math/big"
	"strings"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

const (
	Unknown   = "unknown"
	Proven    = "proven"
	NotListed = "not_listed"
)

type Status struct {
	Enabled                                                             bool
	Key, BaseReview, Review, Ticket, Problem                            string
	Due, Started, Read, Published, Expires, Delta, DeltaExpires, Failed time.Time
	Checkpoint                                                          Checkpoint
	Freshest                                                            []string
	Lower, Accepted                                                     *LowerNumber
}

func Load(ctx context.Context, q store.Querier, id string) (map[string]Status, error) {
	rows, err := q.QueryContext(ctx, `SELECT signer,enabled,base_review,review,ticket,due_ms,started_ms,read_ms,published_ms,expires_ms,delta_ms,delta_expires_ms,failed_ms,
 problem,checkpoint,freshest,lower_candidate,accepted_lower FROM adcs_revocation_lists WHERE ca_profile_id=?`, id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	states := map[string]Status{}
	for rows.Next() {
		var s Status
		var started, due int64
		var read, published, expires, delta, deltaExpires, failed sql.NullInt64
		var raw, fresh, lower, accepted string
		if err := rows.Scan(&s.Key, &s.Enabled, &s.BaseReview, &s.Review, &s.Ticket, &due, &started, &read, &published, &expires, &delta, &deltaExpires, &failed, &s.Problem, &raw, &fresh, &lower, &accepted); err != nil {
			return nil, err
		}
		s.Started, s.Due = store.T(started), store.T(due)
		s.Read, s.Published, s.Expires = store.FromNullMs(read), store.FromNullMs(published), store.FromNullMs(expires)
		s.Delta, s.DeltaExpires, s.Failed = store.FromNullMs(delta), store.FromNullMs(deltaExpires), store.FromNullMs(failed)
		if err := json.Unmarshal([]byte(raw), &s.Checkpoint); err != nil {
			return nil, err
		}
		if err := json.Unmarshal([]byte(fresh), &s.Freshest); err != nil {
			return nil, err
		}
		if err := json.Unmarshal([]byte(lower), &s.Lower); err != nil {
			return nil, err
		}
		if err := json.Unmarshal([]byte(accepted), &s.Accepted); err != nil {
			return nil, err
		}
		states[s.Key] = s
	}
	return states, rows.Err()
}

func (s Status) UnknownAt(now time.Time) time.Time {
	if s.Published.IsZero() {
		return s.Started
	}
	if now.Before(s.Published) || now.Before(s.Delta) {
		return now
	}
	if !now.Before(s.Expires) {
		return s.Expires
	}
	return time.Time{}
}

func (s Status) LowerReview() string {
	if s.Lower == nil {
		return ""
	}
	return digest([]byte(store.JSONString([]any{s.Review, s.Ticket, s.Checkpoint, s.Lower})))
}

// SaveEvidence is called inside the publication transaction after checking
// the source again. Never overwrite the first permanent proof. Only write
// versions issued by this key, even if a different key reused the serial.
func SaveEvidence(ctx context.Context, tx *sql.Tx, id string, src Source, snap *Snapshot, keepDelta bool) error {
	type proof struct {
		ID                           string
		Reason                       *int
		Revoked, BaseHold, DeltaHold *int64
		BaseUnknown                  bool
		Number                       string
	}
	entries := make([]proof, 0, len(src.Members))
	for _, v := range src.Members {
		e := proof{ID: v.ID, BaseUnknown: snap.BaseUnknown[v.Serial]}
		if b, ok := snap.BaseEntries[v.Serial]; ok {
			ms := store.Ms(b.Since)
			if b.Reason == 6 {
				e.BaseHold = &ms
			} else if snap.HasDelta && b != snap.Entries[v.Serial] {
				// The first read may already include a change of reason.
				// Apply the full list first using the same rule as later reads.
				entries = append(entries, proof{ID: v.ID, Reason: &b.Reason, Revoked: &ms, Number: b.Number})
			}
		}
		if entry, ok := snap.Entries[v.Serial]; ok {
			ms := store.Ms(entry.Since)
			if entry.Reason != 6 {
				e.Revoked, e.Reason, e.Number = &ms, &entry.Reason, entry.Number
			} else if snap.HasDelta {
				e.DeltaHold = &ms
			}
		}
		entries = append(entries, e)
	}
	// During a failed refresh of a still-current delta, don't claim absence
	// for newly issued certificates which that delta has never been matched to.
	// Reason 4 (superseded) may allow key reuse. Any other permanent reason
	// outranks it. Key and CA compromise (1 and 2) outrank all other reasons.
	// Within each level the earliest reason wins.
	_, err := tx.ExecContext(ctx, `INSERT INTO adcs_revocation_evidence AS e
 (version_id,ca_profile_id,signer,first_reason,reason,revoked_ms,list_number,base_hold_ms,delta_hold_ms,base_unknown)
 SELECT value->>'ID',?1,?2,value->>'Reason',value->>'Reason',value->>'Revoked',NULLIF(value->>'Number',''),
        value->>'BaseHold',value->>'DeltaHold',value->>'BaseUnknown'
 FROM json_each(?3) WHERE NOT ?4 OR value->>'Reason' IS NOT NULL ORDER BY key
 ON CONFLICT(version_id) DO UPDATE SET reason=excluded.reason,first_reason=COALESCE(e.first_reason,excluded.first_reason),
 revoked_ms=COALESCE(e.revoked_ms,excluded.revoked_ms),list_number=COALESCE(e.list_number,excluded.list_number),
 base_hold_ms=excluded.base_hold_ms,delta_hold_ms=excluded.delta_hold_ms,base_unknown=excluded.base_unknown
 WHERE e.signer=excluded.signer AND e.ca_profile_id=excluded.ca_profile_id AND (
   (e.reason IS NULL AND (excluded.reason IS NOT NULL OR e.base_hold_ms IS NOT excluded.base_hold_ms
      OR e.delta_hold_ms IS NOT excluded.delta_hold_ms OR e.base_unknown<>excluded.base_unknown))
   OR (e.reason=4 AND excluded.reason<>4)
   OR (e.reason NOT IN (1,2) AND excluded.reason IN (1,2)))`,
		id, src.Key, store.JSONString(entries), keepDelta)
	return err
}

type Reader struct{ Clock clock.Clock }
type Evidence struct {
	State  string     `json:"state"`
	Since  *time.Time `json:"since,omitempty"`
	Held   bool       `json:"held,omitempty"`
	Reason int        `json:"-"`
	Number string     `json:"listNumber,omitempty"`
	Future bool       `json:"future,omitempty"`
}

// Revoked is a convenience for callers with an unambiguous hexadecimal
// serial. Version-based callers can join adcs_revocation_proofs directly.
func (r Reader) Revoked(ctx context.Context, q store.Querier, caProfileID, serial string) (Evidence, error) {
	unknown := Evidence{State: Unknown}
	number, ok := new(big.Int).SetString(serial, 16)
	if !ok || number.Sign() <= 0 || number.BitLen() > 160 || strings.HasPrefix(serial, "+") {
		return unknown, nil
	}
	p, err := Versions(ctx, q, caProfileID, r.Clock.Now(), number.Text(16), 0)
	if err != nil || len(p.Certificates) != 1 {
		return unknown, err
	}
	return p.Certificates[0].Evidence, nil
}

type Version struct {
	Name   string `json:"name"`
	Serial string `json:"serial"`
	Key    string `json:"key,omitempty"`
	Evidence
}
type Page struct {
	Certificates []Version `json:"certificates,omitempty"`
	More         bool      `json:"more,omitempty"`
	Total        int       `json:"total"`
	Listed       int       `json:"listed"`
	Unknown      int       `json:"unknown"`
}

// Versions counts the whole profile before paging and puts proof first.
// An expired delta falls back to the signed base even between scheduler passes.
func Versions(ctx context.Context, q store.Querier, id string, now time.Time, serial string, offset int) (Page, error) {
	var p Page
	filter := ""
	args := []any{id, store.Ms(now)}
	if serial != "" {
		filter = " AND v.serial=?3"
		args = append(args, serial)
	}
	const size = 20
	query := `WITH issued AS (
 SELECT v.id,c.name,v.serial,v.created_ms,v.rowid rid ` + issued + filter + `),
 results AS (SELECT v.*,e.signer,p.reason,p.revoked_ms,p.list_number,
 CASE WHEN l.enabled AND NOT e.base_unknown AND l.published_ms<=?2 AND ?2<l.expires_ms AND (l.delta_ms IS NULL OR l.delta_ms<=?2)
 THEN CASE WHEN ?2<l.delta_expires_ms THEN l.delta_ms ELSE l.published_ms END END published
 FROM issued v LEFT JOIN adcs_revocation_evidence e ON e.version_id=v.id AND e.ca_profile_id=?1
 LEFT JOIN adcs_revocation_lists l ON l.ca_profile_id=e.ca_profile_id AND l.signer=e.signer
 LEFT JOIN adcs_revocation_proofs p ON p.version_id=v.id AND p.ca_profile_id=?1 AND
 (p.until_ms IS NULL OR p.from_ms<=?2 AND ?2<p.until_ms))
 SELECT name,serial,COALESCE(signer,''),reason,revoked_ms,COALESCE(list_number,''),published,count(*) OVER(),count(reason) OVER(),
 count(*) FILTER(WHERE reason IS NULL AND published IS NULL) OVER()
 FROM results ORDER BY reason IS NOT NULL DESC,created_ms DESC,rid DESC LIMIT ? OFFSET ?`
	rows, err := q.QueryContext(ctx, query, append(args, size+1, offset)...)
	if err != nil {
		return p, err
	}
	defer rows.Close()
	for rows.Next() {
		if len(p.Certificates) == size {
			p.More = true
			break
		}
		var v Version
		var reason, revoked, published sql.NullInt64
		if err := rows.Scan(&v.Name, &v.Serial, &v.Key, &reason, &revoked, &v.Number, &published, &p.Total, &p.Listed, &p.Unknown); err != nil {
			return p, err
		}
		v.State = Unknown
		if reason.Valid {
			since := store.T(revoked.Int64)
			v.State, v.Since, v.Reason, v.Held = Proven, &since, int(reason.Int64), reason.Int64 == 6
			v.Future = since.After(now.Add(10 * time.Minute))
		} else if published.Valid {
			at := store.T(published.Int64)
			v.State, v.Since = NotListed, &at
		}
		p.Certificates = append(p.Certificates, v)
	}
	return p, rows.Err()
}
