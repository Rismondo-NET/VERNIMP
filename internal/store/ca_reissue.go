package store

import (
	"context"
	"database/sql"
	"errors"
	"time"
)

// CAReissue replaces the certificates of one CA, a few at a time.
type CAReissue struct {
	ID, CAProfileID, TargetCAProfileID string
	// KeyPolicy is the key type of the new certificates, or empty to keep each.
	KeyPolicy   string
	State, Note string
	// Actor is the administrator who started or last resumed it.
	Actor             string
	Created, Finished time.Time
	// Run counts up with every resume. A scheduler pass acts only on the run
	// it has read.
	Run int
}

const (
	ReissueRunning  = "running"
	ReissuePaused   = "paused"
	ReissueStopped  = "stopped"
	ReissueFinished = "finished"

	ReissueItemWaiting = "waiting"
	ReissueItemOrdered = "ordered" // its job says the rest
	ReissueItemRenewed = "renewed" // a renewal in the meantime made the order unnecessary
	ReissueItemSkipped = "skipped"
	ReissueItemStopped = "stopped"
)

type CAReissueItem struct {
	ID, ReissueID, CertificateID string
	Position                     int
	// VersionID is the version that is replaced, Review the reviewed definition.
	VersionID, Review string
	ApprovalID, JobID string
	// Run is the run of the reissue that placed the order.
	Run           int
	State, Reason string
}

const reissueCols = `id,ca_profile_id,target_ca_profile_id,key_policy,state,note,actor,created_ms,run,finished_ms`
const reissueItemCols = `id,reissue_id,position,certificate_id,version_id,review,approval_id,job_id,run,state,reason`

func scanReissue(r interface{ Scan(...any) error }) (CAReissue, error) {
	var out CAReissue
	var created int64
	var finished sql.NullInt64
	err := r.Scan(&out.ID, &out.CAProfileID, &out.TargetCAProfileID, &out.KeyPolicy, &out.State, &out.Note, &out.Actor, &created, &out.Run, &finished)
	out.Created, out.Finished = T(created), FromNullMs(finished)
	return out, notFound(err)
}

func GetCAReissue(ctx context.Context, q Querier, id string) (CAReissue, error) {
	return scanReissue(q.QueryRowContext(ctx, `SELECT `+reissueCols+` FROM ca_reissues WHERE id=?`, id))
}

// LatestCAReissue is the open reissue of a CA, or its last one. The clock can
// step back, so the order is that of the rows.
func LatestCAReissue(ctx context.Context, q Querier, caProfileID string) (CAReissue, error) {
	return scanReissue(q.QueryRowContext(ctx, `SELECT `+reissueCols+` FROM ca_reissues WHERE ca_profile_id=? ORDER BY state IN ('running','paused') DESC,rowid DESC LIMIT 1`, caProfileID))
}

func RunningCAReissues(ctx context.Context, q Querier) ([]CAReissue, error) {
	rows, err := q.QueryContext(ctx, `SELECT `+reissueCols+` FROM ca_reissues WHERE state='running' ORDER BY rowid`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []CAReissue
	for rows.Next() {
		r, err := scanReissue(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func scanReissueItem(r interface{ Scan(...any) error }) (CAReissueItem, error) {
	var i CAReissueItem
	err := r.Scan(&i.ID, &i.ReissueID, &i.Position, &i.CertificateID, &i.VersionID, &i.Review, &i.ApprovalID, &i.JobID, &i.Run, &i.State, &i.Reason)
	return i, notFound(err)
}

func GetCAReissueItem(ctx context.Context, q Querier, id string) (CAReissueItem, error) {
	return scanReissueItem(q.QueryRowContext(ctx, `SELECT `+reissueItemCols+` FROM ca_reissue_items WHERE id=?`, id))
}

func CAReissueItems(ctx context.Context, q Querier, id string) ([]CAReissueItem, error) {
	rows, err := q.QueryContext(ctx, `SELECT `+reissueItemCols+` FROM ca_reissue_items WHERE reissue_id=? ORDER BY position`, id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []CAReissueItem
	for rows.Next() {
		i, err := scanReissueItem(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, i)
	}
	return out, rows.Err()
}

func CreateCAReissue(ctx context.Context, tx *sql.Tx, r CAReissue, items []CAReissueItem) error {
	if _, err := tx.ExecContext(ctx, `INSERT INTO ca_reissues(`+reissueCols+`) VALUES(?,?,?,?,?,?,?,?,1,NULL)`,
		r.ID, r.CAProfileID, r.TargetCAProfileID, r.KeyPolicy, r.State, r.Note, r.Actor, Ms(r.Created)); err != nil {
		return mapUnique(err)
	}
	for n, i := range items {
		if _, err := tx.ExecContext(ctx, `INSERT INTO ca_reissue_items(`+reissueItemCols+`) VALUES(?,?,?,?,?,?,?,'',0,'waiting','')`,
			i.ID, r.ID, n, i.CertificateID, i.VersionID, i.Review, i.ApprovalID); err != nil {
			return err
		}
	}
	return nil
}

// SetCAReissueState changes a reissue only as the caller saw it: in the same
// state and the same run.
func SetCAReissueState(ctx context.Context, tx *sql.Tx, seen CAReissue, to, note, actor string, now time.Time) error {
	var finished any
	if to == ReissueStopped || to == ReissueFinished {
		finished = Ms(now)
	}
	return changedOne(tx.ExecContext(ctx, `UPDATE ca_reissues SET state=?1,note=?2,actor=?3,finished_ms=?4,run=run+(?1='running')
		WHERE id=?5 AND state=?6 AND run=?7`, to, note, actor, finished, seen.ID, seen.State, seen.Run))
}

// SetCAReissueItem moves an item out of waiting, or notes why it still waits.
func SetCAReissueItem(ctx context.Context, tx *sql.Tx, id, state, reason string) error {
	return changedOne(tx.ExecContext(ctx, `UPDATE ca_reissue_items SET state=?,reason=? WHERE id=? AND state='waiting'`, state, reason, id))
}

// OrderCAReissueItem records the order of a waiting item.
func OrderCAReissueItem(ctx context.Context, tx *sql.Tx, id, job string, run int) error {
	return changedOne(tx.ExecContext(ctx, `UPDATE ca_reissue_items SET state='ordered',reason='',job_id=?,run=? WHERE id=? AND state='waiting'`, job, run, id))
}

func changedOne(res sql.Result, err error) error {
	if err != nil {
		return err
	}
	if n, err := res.RowsAffected(); err != nil || n != 1 {
		return errors.Join(ErrConflict, err)
	}
	return nil
}

// VersionOfIssueJob is the version that an issue job stored.
func VersionOfIssueJob(ctx context.Context, q Querier, job string) (Version, error) {
	v, err := scanVersion(q.QueryRowContext(ctx, `SELECT `+verCols+` FROM versions
		WHERE order_id=?1 OR order_id IN (SELECT id FROM acme_orders WHERE job_id=?1) ORDER BY rowid DESC LIMIT 1`, job))
	return v, notFound(err)
}

// SetCertificateIssuer changes what issues the next version. The versions so
// far keep the CA that issued them, for delivery, rollback and revocation, and
// their key type.
func SetCertificateIssuer(ctx context.Context, tx *sql.Tx, old, next Certificate) error {
	if _, err := tx.ExecContext(ctx, `UPDATE versions SET ca_profile_id=COALESCE(ca_profile_id,NULLIF(?1,?2)),key_policy=COALESCE(key_policy,NULLIF(?3,?4))
		WHERE certificate_id=?5`, old.CAProfileID, next.CAProfileID, old.KeyPolicy, next.KeyPolicy, old.ID); err != nil {
		return err
	}
	return changedOne(tx.ExecContext(ctx, `UPDATE certificates SET ca_profile_id=?,dns_profile_ids=?,key_policy=?,template_id=NULLIF(?,''),template_version_id=NULLIF(?,'')
		WHERE id=? AND ca_profile_id=? AND key_policy=?`,
		next.CAProfileID, JSONString(next.DNSProfileIDs), next.KeyPolicy, next.TemplateID, next.TemplateVersionID, old.ID, old.CAProfileID, old.KeyPolicy))
}
