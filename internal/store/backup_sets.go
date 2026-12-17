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

func ListBackupSetMembers(ctx context.Context, q Querier, id string) ([]BackupSetMember, error) {
	return platformList(ctx, q, func(r platformRow) (BackupSetMember, error) {
		var m BackupSetMember
		var digest []byte
		var finished sql.NullInt64
		err := r.Scan(&m.SetID, &m.Target, &m.State, &m.Archive, &digest, &finished)
		copy(m.SHA256[:], digest)
		m.Finished = FromNullMs(finished)
		return m, err
	}, `SELECT set_id,target,state,coalesce(archive,''),sha256,finished_ms FROM backup_set_members WHERE set_id=? ORDER BY target`, id)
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
