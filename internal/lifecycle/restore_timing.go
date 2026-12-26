package lifecycle

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

type restoredTiming struct {
	version string
	systems []string
}

// Only the pause made by the latest archive restore counts. A later manual
// pause must never reinstate it. Recovery points pause no systems.
func restoredTimings(ctx context.Context, q store.Querier, ids []string) (map[string]restoredTiming, error) {
	out := map[string]restoredTiming{}
	var restore int64
	if err := q.QueryRowContext(ctx, `SELECT COALESCE(max(seq),0) FROM audit_log WHERE action='backup.restored'`).Scan(&restore); err != nil || restore == 0 {
		return out, err
	}
	rows, err := q.QueryContext(ctx, `WITH resumed AS (
		SELECT object_id FROM audit_log WHERE seq>? AND action='consumer.paused_set' AND json_extract(detail,'$.paused')=0
	), issued AS (
		SELECT object_id FROM audit_log WHERE seq>? AND action IN ('version.issued','version.imported','version.manual_uploaded')
	)
	SELECT DISTINCT b.certificate_id,u.name,COALESCE(u.owner_team_id,''),u.id,
		(SELECT id FROM versions WHERE certificate_id=b.certificate_id ORDER BY created_ms DESC,rowid DESC LIMIT 1)
	FROM audit_log a, json_each(a.detail,'$.systems_paused') p
	JOIN active_consumers u ON u.id=p.value JOIN bindings b ON b.consumer_id=u.id
	WHERE a.seq=? AND u.paused=1 AND b.certificate_id IN (SELECT value FROM json_each(?))
		AND u.id NOT IN resumed AND b.certificate_id NOT IN issued
		AND NOT EXISTS (SELECT 1 FROM audit_log WHERE seq>a.seq AND action='tenant.restored')
	ORDER BY u.name,u.id`, restore, restore, restore, store.JSONString(ids))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var id, name, team, system string
		var version *string
		if err := rows.Scan(&id, &name, &team, &system, &version); err != nil {
			return nil, err
		}
		if version == nil {
			continue
		}
		t := out[id]
		t.version = *version
		if !authz.VisibleOwner(ctx, team) {
			name = "a system outside your team"
		}
		t.systems = append(t.systems, name)
		out[id] = t
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	for id, t := range out {
		// Revocation or an exposed key takes precedence over this wait.
		if blocked, err := store.VersionDeliveryBlocked(ctx, q, t.version); err != nil {
			return nil, err
		} else if blocked {
			delete(out, id)
		}
	}
	return out, nil
}

func (f renewalFacts) afterRestore(c store.Certificate, v store.Version, p RenewalPlan, now time.Time) RenewalPlan {
	t, ok := f.restored[c.ID]
	if !ok || t.version != v.ID || p.Starts.IsZero() || p.early {
		return p
	}
	safe := latestOrder(v.NotBefore, v.NotAfter, time.Time{}, false)
	if p.shift < 0 {
		safe = safe.Add(p.shift)
	}
	if now.Before(safe) && safe.After(p.OrderAt()) {
		p.Starts = safe.Add(-p.shift)
		p.RestoreNote = fmt.Sprintf("Automatic renewal waits for %s to resume after restore and starts by %s even if still paused.", strings.Join(t.systems, ", "), safe.UTC().Format(time.RFC3339))
	}
	return p
}
