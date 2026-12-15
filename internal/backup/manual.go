package backup

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// ManualResult describes the last console attempt. It is not a Record and
// never contributes to backup age, retention or restore readiness.
type ManualResult struct {
	Outcome    string    `json:"outcome"`
	RecordedAt time.Time `json:"recordedAt"`
	Name       string    `json:"name,omitempty"`
}

// ArchiveBasename accepts only a generated archive name for this instance.
// In particular, do not extract a path component from arbitrary audit text.
func ArchiveBasename(name, instance string) string {
	if match := archiveName.FindStringSubmatch(name); len(match) == 2 && match[1] == instance {
		return name
	}
	return ""
}

// ReadManualResult runs when no console backup is in flight. Console requests
// are serialized. Match the latest one by actor and sequence so scheduled
// backups cannot supply its result, even at the same clock reading. A restored
// snapshot includes its own request but predates publication on the old host.
func ReadManualResult(ctx context.Context, q store.Querier) (*ManualResult, error) {
	var instance, action, outcome, name string
	var ms int64
	var authenticated bool
	err := q.QueryRowContext(ctx, `WITH latest AS (
		SELECT seq, action, actor, object_id FROM audit_log
		WHERE object_type='instance' AND object_id=(SELECT instance_id FROM instance WHERE id=1)
		  AND action IN ('backup.requested','backup.restored')
		ORDER BY seq DESC LIMIT 1
	)
	SELECT a.object_id, a.action, a.outcome, a.ts_ms, COALESCE(json_extract(a.detail,'$.name'),''),
	       COALESCE(json_extract(a.detail,'$.authenticated'),0)
	FROM latest r JOIN audit_log a ON a.seq>=r.seq AND a.actor=r.actor
	    AND a.object_type='instance' AND a.object_id=r.object_id
	WHERE r.action='backup.requested' AND a.action IN ('backup.requested','backup.created','backup.failed','backup.unconfirmed')
	ORDER BY a.seq DESC LIMIT 1`).Scan(&instance, &action, &outcome, &ms, &name, &authenticated)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	// A lone intent survives interruption or a second audit-write failure.
	// Never infer a name from the directory or a different success record.
	result := &ManualResult{Outcome: "unconfirmed", RecordedAt: store.T(ms)}
	switch action {
	case "backup.failed":
		result.Outcome = "failed"
	case createdAction, "backup.unconfirmed":
		result.Name = ArchiveBasename(name, instance)
		if action == createdAction && outcome == audit.OutcomeOK && authenticated && result.Name != "" {
			result.Outcome = "created"
		}
	}
	return result, nil
}
