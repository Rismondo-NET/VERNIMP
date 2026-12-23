package retention

import (
	"context"
	"database/sql"
	"encoding/json"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// Inspect host saves standalone inventory and one read per configured
// selector. Like the Hosts page, take the last receipt in insertion order,
// even if a clock correction made an older receipt look newer.
const inspections = `
SELECT COALESCE(h.connection_id,h.id),h.linux_scope<>'',o.kind,o.observed_ms,o.result
FROM worker_hosts h
LEFT JOIN worker_observations o ON o.host_id=h.id AND o.rowid IN (
 SELECT max(rowid) FROM worker_observations GROUP BY host_id,kind,binding
)`

type reportedUse struct {
	file, service bool
}

type inspection struct {
	linux   bool
	at      time.Time
	partial bool
	uses    map[string]reportedUse
}

// The key is the host's connection, or its own ID while it has none.
// Only positive matches provide evidence. A bounded inspection cannot prove
// absence. Discovery labels, file paths and selectors never leave this lookup.
func hostInspections(ctx context.Context, q store.Querier) (map[string]*inspection, error) {
	rows, err := q.QueryContext(ctx, inspections)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]*inspection{}
	for rows.Next() {
		var id string
		var linux bool
		var kind, result sql.NullString
		var observed sql.NullInt64
		if err := rows.Scan(&id, &linux, &kind, &observed, &result); err != nil {
			return nil, err
		}
		h := out[id]
		if h == nil {
			h = &inspection{linux: linux, uses: map[string]reportedUse{}}
			out[id] = h
		}
		if !kind.Valid {
			continue
		}
		var r struct {
			Fingerprint  string `json:"fingerprint"`
			Certificates []struct {
				Fingerprint string            `json:"fingerprint"`
				Paths       []json.RawMessage `json:"paths"`
			} `json:"certificates"`
			Discovery struct {
				Coverage map[string]string `json:"coverage"`
				Uses     []struct {
					Fingerprint string `json:"fingerprint"`
				} `json:"uses"`
			} `json:"discovery"`
		}
		if json.Unmarshal([]byte(result.String), &r) != nil {
			h.partial = true
			continue
		}
		if kind.String == "read_binding" {
			h.note(r.Fingerprint, false)
			continue
		}
		h.at = store.FromNullMs(observed)
		for _, c := range r.Certificates {
			if len(c.Paths) > 0 {
				h.note(c.Fingerprint, true)
			}
		}
		for _, u := range r.Discovery.Uses {
			h.note(u.Fingerprint, false)
		}
		for _, v := range r.Discovery.Coverage {
			if v != "read" && v != "absent" {
				h.partial = true
			}
		}
		if len(r.Discovery.Coverage) == 0 && !linux {
			h.partial = true
		}
	}
	return out, rows.Err()
}

func (h *inspection) note(fp string, file bool) {
	if fp == "" {
		return
	}
	u := h.uses[fp]
	if file {
		u.file = true
	} else {
		u.service = true
	}
	h.uses[fp] = u
}

// No inspection can promote a version to review or release a rollback hold.
// In particular, a Linux file may still be read by another service outside
// the agent's allowed paths. Its presence does not prove a live TLS binding.
func (i *Item) checkHost(h *inspection, now time.Time) {
	if h == nil || i.State == "pending" || i.State == "current" || i.State == "rollback" {
		return
	}
	use := h.uses[i.Fingerprint]
	previous := ""
	if i.State == "unknown" && i.Reason != "" {
		previous = i.Reason + " "
	}
	switch {
	case use.service:
		i.State, i.ReviewAfter = "unknown", nil
		i.Reason = previous + "Keep this version. A host inspection reported a matching service or binding. Inspect the host again and check certificate usage."
	case use.file:
		i.State, i.ReviewAfter = "unknown", nil
		i.Reason = previous + "Keep this version. A host inspection found a matching certificate file. Review its paths under Agents and check which services use them."
	case h.at.IsZero() || h.at.After(now) || now.Sub(h.at) > maxAge:
		i.Reason += " Run Inspect now for a current usage report."
	case h.partial:
		i.Reason += " Review incomplete inspection coverage under Agents."
	case h.linux:
		i.Reason += " Check services and files outside the agent’s allowed directories."
	default:
		i.Reason += " Confirm service bindings and shared listeners on the host."
	}
}
