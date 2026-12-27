package lifecycle

import (
	"cmp"
	"context"
	"database/sql"
	"slices"
	"strings"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/updates"
)

// HeldExpiry is what stays readable of Alerts during an update hold: the open
// warnings of the five conditions the local pass still evaluates.
type HeldExpiry struct {
	Held bool `json:"held"`
	// EvaluatedAt is the last complete pass since the server started, nil
	// before the first one. An unchanged warning does not touch its alert, so
	// no alert time says this.
	EvaluatedAt *time.Time          `json:"evaluatedAt"`
	Warnings    []HeldExpiryWarning `json:"warnings"`
}

// HeldExpiryWarning has names and dates but no identifiers: nothing can be
// done about a warning until the hold ends.
type HeldExpiryWarning struct {
	Kind            string `json:"kind"`
	CertificateName string `json:"certificateName,omitempty"`
	ConsumerName    string `json:"consumerName,omitempty"`
	Endpoint        string `json:"endpoint,omitempty"`
	// ExpiresAt is of the newest version or of the certificate last observed
	// at the endpoint, whichever the warning is about.
	ExpiresAt *time.Time `json:"expiresAt"`
	// LastCheckedAt is the last successful reading of the endpoint. It is nil
	// where the date comes from the inventory or nothing was ever observed.
	LastCheckedAt *time.Time `json:"lastCheckedAt"`
}

// The kinds use the names of the counts in updates.LocalWarnings.
const (
	heldExpiring      = "expiring"
	heldLiveExpiring  = "liveExpiring"
	heldLiveStale     = "liveStale"
	heldWindowExpiry  = "windowExpiry"
	heldWindowInvalid = "windowInvalid"
)

// HeldExpiryWarnings reads the stored warnings in one read-only transaction.
// Outside a hold it reads nothing, because Alerts answers then. An unreadable
// marker counts as a hold, as it does for the gate. A failed read is an error:
// an empty list would say that nothing expires.
func (s *Service) HeldExpiryWarnings(ctx context.Context) (HeldExpiry, error) {
	out := HeldExpiry{Warnings: []HeldExpiryWarning{}}
	if !authz.VisibleOwner(ctx, "") {
		return out, authz.ErrRole
	}
	if held, err := updates.Hold(s.Updates.Dir); !held && err == nil {
		return out, nil
	}
	out.Held = true
	if at := s.heldExpiryAt.Load(); at != 0 {
		out.EvaluatedAt = known(store.T(at))
	}
	tx, err := s.DB.SQL().BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return out, err
	}
	defer tx.Rollback()
	rows, err := tx.QueryContext(ctx, `SELECT a.condition,COALESCE(own.name,windowed.name,paired.name,''),COALESCE(c.removed_name,c.name,''),
		COALESCE(unixepoch(json_extract(a.renewal_evidence,'$.expires_at'))*1000,v.not_after_ms) -- a device may still have the version before
		FROM alerts a
		LEFT JOIN certificates own ON a.object_type='certificate' AND own.id=a.object_id
		LEFT JOIN certificates windowed ON a.object_type='consumer' AND windowed.id=CASE WHEN a.condition GLOB '`+windowInvalid+`:*' THEN substr(a.condition,instr(a.condition,':')+1) END
		LEFT JOIN versions v ON v.id=(SELECT id FROM versions WHERE certificate_id=COALESCE(own.id,windowed.id) ORDER BY created_ms DESC,rowid DESC LIMIT 1)
		LEFT JOIN consumers c ON a.object_type='consumer' AND c.id=a.object_id
		LEFT JOIN bindings b ON b.consumer_id=c.id AND b.id=substr(a.condition,instr(a.condition,':')+1)
		LEFT JOIN certificates paired ON paired.id=b.certificate_id
		WHERE a.state='open' AND ((a.object_type='certificate' AND a.condition=?)
			OR (a.object_type='consumer' AND (a.condition GLOB ? OR a.condition GLOB ? OR a.condition GLOB ? OR a.condition GLOB ?)))`, localWarningConditions()...)
	if err != nil {
		return out, err
	}
	defer rows.Close()
	bindings := map[int]string{}
	for rows.Next() {
		var condition string
		var w HeldExpiryWarning
		var newest sql.NullInt64
		if err := rows.Scan(&condition, &w.CertificateName, &w.ConsumerName, &newest); err != nil {
			return out, err
		}
		prefix, binding, _ := strings.Cut(condition, ":")
		switch prefix + ":" {
		case liveExpiring:
			w.Kind = heldLiveExpiring
		case liveStale:
			w.Kind = heldLiveStale
		case windowExpiry:
			w.Kind = heldWindowExpiry
		default:
			w.Kind = heldExpiring
			if prefix == windowInvalid {
				w.Kind, binding = heldWindowInvalid, ""
			}
			w.ExpiresAt = known(store.FromNullMs(newest))
		}
		if binding != "" {
			bindings[len(out.Warnings)] = binding
		}
		out.Warnings = append(out.Warnings, w)
	}
	if err := rows.Err(); err != nil {
		return out, err
	}
	if len(bindings) != 0 {
		policy, err := store.GetPolicy(ctx, tx)
		if err != nil {
			return out, err
		}
		dates, err := s.bindingDates(ctx, tx, policy, s.Clock.Now(), true)
		if err != nil {
			return out, err
		}
		byID := make(map[string]bindingDates, len(dates))
		for _, d := range dates {
			byID[d.id] = d
		}
		for i, id := range bindings {
			out.Warnings[i].observed(byID[id])
		}
	}
	slices.SortStableFunc(out.Warnings, func(a, b HeldExpiryWarning) int {
		if (a.ExpiresAt == nil) != (b.ExpiresAt == nil) {
			if a.ExpiresAt == nil {
				return 1
			}
			return -1
		}
		if a.ExpiresAt != nil && !a.ExpiresAt.Equal(*b.ExpiresAt) {
			return a.ExpiresAt.Compare(*b.ExpiresAt)
		}
		return cmp.Or(strings.Compare(a.CertificateName, b.CertificateName), strings.Compare(a.ConsumerName, b.ConsumerName),
			strings.Compare(a.Endpoint, b.Endpoint), strings.Compare(a.Kind, b.Kind))
	})
	return out, nil
}

func (w *HeldExpiryWarning) observed(d bindingDates) {
	switch w.Kind {
	case heldLiveExpiring:
		if !d.expiring.IsZero() {
			w.Endpoint, w.ExpiresAt, w.LastCheckedAt = d.expiringEndpoint, known(d.expiring), known(d.expiringAt)
			return
		}
		w.Endpoint, w.ExpiresAt, w.LastCheckedAt = d.endpoint, known(d.served), known(d.servedAt)
	case heldLiveStale:
		w.Endpoint, w.ExpiresAt, w.LastCheckedAt = d.staleEndpoint, known(d.staleEnds), known(d.staleChecked)
	case heldWindowExpiry:
		// The earlier date, as in the warning itself.
		if w.ExpiresAt = known(d.newest); !d.served.IsZero() && (d.newest.IsZero() || !d.served.After(d.newest)) {
			w.Endpoint, w.ExpiresAt, w.LastCheckedAt = d.endpoint, known(d.served), known(d.servedAt)
		}
	}
}

func known(at time.Time) *time.Time {
	if at.IsZero() {
		return nil
	}
	at = at.UTC()
	return &at
}
