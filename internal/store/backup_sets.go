package store

import (
	"context"
	"database/sql"
	"time"
)

type BackupSet struct {
	ID, State         string
	Created, Finished time.Time
}

type BackupSetMember struct {
	SetID, Target, State, Archive string
	SHA256                        [32]byte
	Finished                      time.Time
}

// CreateBackupSet records the expected roster before the first archive. A
// tenant-only backup may omit the platform; a full set must explicitly name it.
func CreateBackupSet(ctx context.Context, tx *sql.Tx, id string, targets []string, now time.Time) error {
	if len(targets) == 0 {
		return ErrConflict
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO backup_sets(id,state,created_ms) VALUES(?,'pending',?)`, id, Ms(now)); err != nil {
		return mapUnique(err)
	}
	for _, target := range targets {
		if err := platformChange(tx.ExecContext(ctx, `INSERT INTO backup_set_members(set_id,target,tenant_id,state)
			SELECT ?,?,nullif(?,'platform'),'pending' WHERE ?='platform' OR EXISTS(SELECT 1 FROM tenants WHERE id=? AND state<>'deleted')`, id, target, target, target, target)); err != nil {
			return err
		}
	}
	return nil
}

func scanBackupSet(r platformRow) (BackupSet, error) {
	var s BackupSet
	var created int64
	var finished sql.NullInt64
	err := r.Scan(&s.ID, &s.State, &created, &finished)
	s.Created, s.Finished = T(created), FromNullMs(finished)
	return s, notFound(err)
}

func GetBackupSet(ctx context.Context, q Querier, id string) (BackupSet, error) {
	return scanBackupSet(q.QueryRowContext(ctx, `SELECT id,state,created_ms,finished_ms FROM backup_sets WHERE id=?`, id))
}

func ListBackupSets(ctx context.Context, q Querier) ([]BackupSet, error) {
	return platformList(ctx, q, scanBackupSet, `SELECT id,state,created_ms,finished_ms FROM backup_sets ORDER BY created_ms DESC,id`)
}

func PendingBackupSets(ctx context.Context, q Querier) ([]BackupSet, error) {
	return platformList(ctx, q, scanBackupSet, `SELECT id,state,created_ms,finished_ms FROM backup_sets WHERE state='pending' ORDER BY created_ms,id`)
}

func scanBackupMember(r platformRow) (BackupSetMember, error) {
	var m BackupSetMember
	var digest []byte
	var finished sql.NullInt64
	err := r.Scan(&m.SetID, &m.Target, &m.State, &m.Archive, &digest, &finished)
	copy(m.SHA256[:], digest)
	m.Finished = FromNullMs(finished)
	return m, err
}

func ListBackupSetMembers(ctx context.Context, q Querier, id string) ([]BackupSetMember, error) {
	return platformList(ctx, q, scanBackupMember, `SELECT set_id,target,state,coalesce(archive,''),sha256,finished_ms FROM backup_set_members WHERE set_id=? ORDER BY target`, id)
}

// AbandonBackupSet parks a run without certifying a manifest or discarding
// confirmed results. A failed member means no confirmed backup, not proof
// that a link never happened. Preserve all publication intents for inspection.
func AbandonBackupSet(ctx context.Context, tx *sql.Tx, id, reason string, now time.Time) error {
	if reason == "" {
		return ErrConflict
	}
	if err := platformChange(tx.ExecContext(ctx, `UPDATE backup_sets SET state='incomplete',finished_ms=?
		WHERE id=? AND state='pending' AND created_ms<=? AND NOT EXISTS
		(SELECT 1 FROM backup_set_members WHERE set_id=? AND finished_ms>?)`, Ms(now), id, Ms(now), id, Ms(now))); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `UPDATE backup_set_members SET state='failed',finished_ms=? WHERE set_id=? AND state='pending'`, Ms(now), id); err != nil {
		return err
	}
	_, err := tx.ExecContext(ctx, `INSERT INTO journal(job_id,step,attempt,event,outcome,detail,at_ms)
		VALUES(?,'plan',1,'outcome','abandoned',?,?)`, "backup-set:"+id, reason, Ms(now))
	return err
}

// SuccessfulBackups includes good members of finalized incomplete sets.
// Pending and abandoned sets may have no usable manifest; never prune them.
func SuccessfulBackups(ctx context.Context, q Querier, target string) ([]BackupSetMember, error) {
	return platformList(ctx, q, scanBackupMember, `SELECT m.set_id,m.target,m.state,m.archive,m.sha256,m.finished_ms
		FROM backup_set_members m JOIN backup_sets s ON s.id=m.set_id
		WHERE m.target=? AND m.state='success' AND s.state<>'pending'
		AND NOT EXISTS (SELECT 1 FROM journal j WHERE j.job_id='backup-set:'||s.id AND j.step='plan' AND j.event='outcome' AND j.outcome='abandoned')
		ORDER BY m.finished_ms DESC,m.set_id DESC`, target)
}

// BackupIntent records a planned operation, not a result. In particular 0102
// correctly reserves archive and sha256 on the member for confirmed success.
func BackupIntent(ctx context.Context, q Querier, id, step, key, detail string, at time.Time) error {
	_, err := q.ExecContext(ctx, `INSERT INTO journal(job_id,step,attempt,event,idempotency_key,detail,at_ms)
		VALUES(?,?,1,'intent',?,?,?)`, "backup-set:"+id, step, key, detail, Ms(at))
	return err
}

func LastBackupIntent(ctx context.Context, q Querier, id, step, key string) (string, error) {
	var detail string
	err := q.QueryRowContext(ctx, `SELECT detail FROM journal WHERE job_id=? AND step=? AND idempotency_key=? AND event='intent' ORDER BY id DESC LIMIT 1`, "backup-set:"+id, step, key).Scan(&detail)
	return detail, notFound(err)
}

func FinishBackupMember(ctx context.Context, q Querier, m BackupSetMember) error {
	var digest []byte
	switch m.State {
	case "success":
		if m.SHA256 == [32]byte{} {
			return ErrConflict
		}
		digest = m.SHA256[:]
	case "failed":
		if m.SHA256 != [32]byte{} {
			return ErrConflict
		}
	default:
		return ErrConflict
	}
	return platformChange(q.ExecContext(ctx, `UPDATE backup_set_members SET state=?,archive=nullif(?,''),sha256=?,finished_ms=?
		WHERE set_id=? AND target=? AND state='pending' AND EXISTS
		(SELECT 1 FROM backup_sets WHERE id=set_id AND state='pending' AND created_ms<=?)`, m.State, m.Archive, digest, Ms(m.Finished), m.SetID, m.Target, Ms(m.Finished)))
}

// A failure does not short-circuit the remaining archives. An unresolved
// member blocks finalization until its outcome has been reconciled.
func FinishBackupSet(ctx context.Context, q Querier, id string, now time.Time) error {
	return platformChange(q.ExecContext(ctx, `UPDATE backup_sets SET finished_ms=?,state=CASE WHEN EXISTS
		(SELECT 1 FROM backup_set_members WHERE set_id=backup_sets.id AND state='failed') THEN 'incomplete' ELSE 'complete' END
		WHERE id=? AND state='pending' AND EXISTS(SELECT 1 FROM backup_set_members WHERE set_id=backup_sets.id)
		AND NOT EXISTS(SELECT 1 FROM backup_set_members WHERE set_id=backup_sets.id AND (state='pending' OR finished_ms>?))`, Ms(now), id, Ms(now)))
}
