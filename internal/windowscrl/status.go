package windowscrl

import (
	"context"
	"database/sql"
	"encoding/json"
	"math/big"
	"slices"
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

// Status is what is saved for one key of a CA. Enabled holds only while the
// checks of the CA and of this key are both on.
type Status struct {
	KeyOff, Uploaded, Chosen, Live                                      bool   // Live: an unexpired version was matched to the key
	Address                                                             string // the administrator's own one
	Enabled                                                             bool
	Key, BaseReview, Review, Ticket, Problem                            string
	Due, Started, Read, Published, Expires, Delta, DeltaExpires, Failed time.Time
	Checkpoint                                                          Checkpoint
	Freshest                                                            []string
	Lower, Accepted                                                     *LowerNumber
}

func Load(ctx context.Context, q store.Querier, id string, now time.Time) (map[string]Status, error) {
	rows, err := q.QueryContext(ctx, `SELECT l.signer,l.enabled AND p.crl_checks,NOT l.enabled,l.address,l.uploaded,l.chosen,
 EXISTS(SELECT 1 FROM adcs_revocation_evidence e JOIN versions v ON v.id=e.version_id WHERE e.ca_profile_id=l.ca_profile_id AND e.signer=l.signer AND v.not_after_ms>?),
 base_review,review,ticket,due_ms,started_ms,read_ms,published_ms,expires_ms,delta_ms,delta_expires_ms,failed_ms,
 problem,checkpoint,freshest,lower_candidate,accepted_lower FROM adcs_revocation_lists l JOIN adcs_profiles p ON p.ca_profile_id=l.ca_profile_id WHERE l.ca_profile_id=?`, store.Ms(now), id)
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
		if err := rows.Scan(&s.Key, &s.Enabled, &s.KeyOff, &s.Address, &s.Uploaded, &s.Chosen, &s.Live, &s.BaseReview, &s.Review, &s.Ticket, &due, &started, &read, &published, &expires, &delta, &deltaExpires, &failed, &s.Problem, &raw, &fresh, &lower, &accepted); err != nil {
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

// Checks reports whether the lists of the CA are read, and the last mark.
func Checks(ctx context.Context, q store.Querier, id string) (on bool, seen string, err error) {
	err = q.QueryRowContext(ctx, `SELECT crl_checks,crl_seen FROM adcs_profiles WHERE ca_profile_id=?`, id).Scan(&on, &seen)
	return on, seen, err
}

// Current reports whether a signed list counts now.
func (s Status) Current(now time.Time) bool { return s.UnknownAt(now).IsZero() }

// Quiet reports a failure that only the console shows: nobody asked for these
// checks and they never worked, or an uploaded list still counts.
func (s Status) Quiet(now time.Time) bool {
	return !s.Chosen && s.Read.IsZero() || s.Uploaded && s.Current(now)
}

// deltaGrace is how long the retries of a delta that never worked may go on
// before somebody has to look: the usual time between two reads.
const deltaGrace = time.Hour

// DeltaOnly reports that the last read got a current full list and failed only
// at its delta. A failure of the full list itself starts after the last read.
func (s Status) DeltaOnly(now time.Time) bool {
	return s.Problem != "" && s.BaseReview != "" && len(s.Freshest) > 0 && s.Current(now) && !s.Failed.IsZero() && !s.Read.Before(s.Failed)
}

// retryingDelta reports a delta that nobody asked for and that never worked,
// while its first retries go on. The console shows it from the first failure.
func (s Status) retryingDelta(now time.Time) bool {
	return !s.Chosen && s.Checkpoint.Delta == (Publication{}) && s.DeltaOnly(now) && now.Before(s.Failed.Add(deltaGrace))
}

// Ended reports a key with nothing left to check: all certificates matched to
// it have expired. While its reads fail nothing new can be matched, so a key
// that still has an address goes on until a read works again.
func (s Status) Ended() bool {
	failing := s.Enabled && s.Problem != "" && s.BaseReview != ""
	return !s.Read.IsZero() && !s.Live && !failing
}

// Alerts reports a failure that needs somebody.
func (s Status) Alerts(now time.Time) bool {
	return s.Enabled && s.Problem != "" && !s.Quiet(now) && !s.retryingDelta(now) && !s.Ended()
}

// What a person sees first about a list. The order is that of a CA with
// several keys: the first one that applies to any of them.
const (
	StateExpired       = "expired"
	StateNeverRead     = "never_read"
	StateFailing       = "failing"
	StateNoAddress     = "no_address"
	StateWaiting       = "waiting"
	StateCurrent       = "current"
	StateOff           = "off"
	StateNoCertificate = "no_certificate"
)

var stateOrder = []string{StateExpired, StateNeverRead, StateFailing, StateNoAddress, StateWaiting, StateCurrent, StateOff}

// State keeps an uploaded list visible while the checks are off: nothing else
// tells that it has expired.
func (s Status) State(now time.Time) string {
	switch {
	case !s.Enabled && !s.Uploaded:
		return StateOff
	case s.Published.IsZero() && s.BaseReview == "" && s.Problem == "":
		return StateNoAddress
	case s.Published.IsZero() && s.Problem != "":
		return StateNeverRead
	case s.Published.IsZero():
		return StateWaiting
	case !s.Current(now):
		return StateExpired
	case s.Problem != "" && !s.Uploaded:
		return StateFailing
	}
	return StateCurrent
}

// Summary is the one state that the list of CAs shows.
type Summary struct {
	State string     `json:"state"`
	Since *time.Time `json:"since,omitempty"`
}

// Summarize reads only saved results. A key that has ended says nothing about
// the CA any more.
func Summarize(ctx context.Context, q store.Querier, id string, now time.Time) (*Summary, error) {
	on, _, err := Checks(ctx, q, id)
	if err != nil {
		return nil, err
	}
	out := &Summary{State: StateNoCertificate}
	if !on {
		out.State = StateOff
	}
	states, err := Load(ctx, q, id, now)
	if err != nil {
		return nil, err
	}
	at := len(stateOrder)
	for _, st := range states {
		if st.Ended() {
			continue
		}
		state := st.State(now)
		if i := slices.Index(stateOrder, state); i < at {
			at, out.State, out.Since = i, state, nil
			if state == StateExpired {
				since := st.UnknownAt(now)
				out.Since = &since
			}
		}
	}
	return out, nil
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
 CASE WHEN NOT e.base_unknown AND l.published_ms<=?2 AND ?2<l.expires_ms AND (l.delta_ms IS NULL OR l.delta_ms<=?2)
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
