package store

import (
	"context"
	"database/sql"
	"errors"
	"time"
)

// CAReissue replaces many certificates, a few at a time.
type CAReissue struct {
	ID string
	// CAProfileID is the CA whose certificates are replaced, or empty for a
	// selection from any CA. TargetCAProfileID issues the new ones; empty is the
	// own CA of each certificate.
	CAProfileID, TargetCAProfileID string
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
	// CAProfileID is the CA that has the order, empty before.
	CAProfileID   string
	State, Reason string
}

const newReissueCols = `id,ca_profile_id,target_ca_profile_id,key_policy,state,note,actor,created_ms,run,finished_ms`
const reissueCols = `id,COALESCE(ca_profile_id,''),COALESCE(target_ca_profile_id,''),key_policy,state,note,actor,created_ms,run,finished_ms`
const reissueItemCols = `id,reissue_id,position,certificate_id,version_id,review,approval_id,job_id,COALESCE(ca_profile_id,''),state,reason`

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

// OpenCAReissues are the running and the paused ones.
func OpenCAReissues(ctx context.Context, q Querier) ([]CAReissue, error) {
	return listReissues(ctx, q, `WHERE state IN ('running','paused') ORDER BY rowid`)
}

// ListCAReissues gives every open replacement and the last ended ones.
func ListCAReissues(ctx context.Context, q Querier, ended int) ([]CAReissue, error) {
	return listReissues(ctx, q, `ORDER BY state IN ('running','paused') DESC,rowid DESC
		LIMIT (SELECT COUNT(*) FROM ca_reissues WHERE state IN ('running','paused'))+?`, ended)
}

// CAReissueStanding is how the certificate and the order of an item stand now.
type CAReissueStanding struct {
	Name, Environment string
	// CAProfileID and CAName are the CA of the certificate.
	CAProfileID, CAName string
	JobState, JobError  string
	// IssuedVersionID is what the order issued, LatestVersionID the newest version.
	IssuedVersionID, LatestVersionID string
}

// CAReissueStandings reads the standing of every item of a replacement by the ID
// of the item.
func CAReissueStandings(ctx context.Context, q Querier, id string) (map[string]CAReissueStanding, error) {
	rows, err := q.QueryContext(ctx, `SELECT i.id,c.name,c.environment,ca.id,ca.name,COALESCE(j.state,''),COALESCE(j.last_error,''),
		COALESCE((SELECT v.id FROM versions v WHERE v.certificate_id=c.id AND i.job_id IN (v.order_id,(SELECT job_id FROM acme_orders WHERE id=v.order_id)) ORDER BY v.rowid DESC LIMIT 1),''),
		COALESCE((SELECT v.id FROM versions v WHERE v.certificate_id=c.id ORDER BY v.created_ms DESC,v.rowid DESC LIMIT 1),'')
		FROM ca_reissue_items i JOIN certificates c ON c.id=i.certificate_id JOIN ca_profiles ca ON ca.id=c.ca_profile_id
		LEFT JOIN jobs j ON j.id=i.job_id WHERE i.reissue_id=?`, id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]CAReissueStanding{}
	for rows.Next() {
		var item string
		var s CAReissueStanding
		if err := rows.Scan(&item, &s.Name, &s.Environment, &s.CAProfileID, &s.CAName, &s.JobState, &s.JobError, &s.IssuedVersionID, &s.LatestVersionID); err != nil {
			return nil, err
		}
		out[item] = s
	}
	return out, rows.Err()
}

// ReplacedVersion is what is recorded about the version that a replacement
// replaces.
type ReplacedVersion struct {
	ID string
	// NotAfter is zero if the version is deleted.
	NotAfter time.Time
	// Revocation is empty without a request, or revoked, unknown, rejected or
	// not_sent.
	Revocation string
	// UnpublishedCAID is the VERNIMP CA whose published list lacks the revocation.
	UnpublishedCAID string
	// Revocable versions come from a VERNIMP CA or an ACME order of VERNIMP.
	Revocable bool
}

// ReplacedVersions reads them for a replacement by the ID of the certificate.
func ReplacedVersions(ctx context.Context, q Querier, id string) (map[string]ReplacedVersion, error) {
	rows, err := q.QueryContext(ctx, `WITH own AS MATERIALIZED (
		SELECT v.fingerprint,CASE WHEN r.published_ms IS NULL THEN g.ca_profile_id ELSE '' END unpublished FROM issuing_ca_revocations r
		JOIN issuing_ca_versions s ON s.version_id=r.version_id JOIN issuing_ca_generations g ON g.id=s.generation_id JOIN versions v ON v.id=r.version_id)
		SELECT i.certificate_id,i.version_id,v.not_after_ms,COALESCE(a.state,CASE WHEN own.fingerprint IS NULL THEN '' ELSE 'revoked' END),COALESCE(own.unpublished,''),
			EXISTS(SELECT 1 FROM issuing_ca_versions s WHERE s.version_id=i.version_id) OR i.version_id IN (`+ownedACMEOrders+`)
		FROM ca_reissue_items i LEFT JOIN versions v ON v.id=i.version_id LEFT JOIN acme_revocations a ON a.fingerprint=v.fingerprint
		LEFT JOIN own ON own.fingerprint=v.fingerprint WHERE i.reissue_id=? AND i.version_id<>''`, id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]ReplacedVersion{}
	for rows.Next() {
		var certificate string
		var v ReplacedVersion
		var end sql.NullInt64
		if err := rows.Scan(&certificate, &v.ID, &end, &v.Revocation, &v.UnpublishedCAID, &v.Revocable); err != nil {
			return nil, err
		}
		v.NotAfter = FromNullMs(end)
		out[certificate] = v
	}
	return out, rows.Err()
}

// CAReissueCAs is the CA of each certificate of a replacement now.
func CAReissueCAs(ctx context.Context, q Querier, id string) (map[string]string, error) {
	return pairsOf[string](ctx, q, `SELECT c.id,c.ca_profile_id FROM ca_reissue_items i JOIN certificates c ON c.id=i.certificate_id WHERE i.reissue_id=?`, id)
}

// OpenOrders counts the open orders at a CA other than except, whoever asked
// for them. An order that moves its certificate to another CA counts there from
// the start, although the certificate changes only with its new version.
func OpenOrders(ctx context.Context, q Querier, caProfileID, except string) (n int, err error) {
	err = q.QueryRowContext(ctx, `SELECT COUNT(*) FROM jobs j JOIN certificates c ON c.id=j.subject_id LEFT JOIN ca_reissue_items i ON i.job_id=j.id
		WHERE j.kind='issue' AND j.state IN ('queued','running') AND j.id<>? AND COALESCE(i.ca_profile_id,json_extract(NULLIF(json_extract(j.params,'$.`+ChangeParam+`'),''),'$.caProfileId'),c.ca_profile_id)=?`, except, caProfileID).Scan(&n)
	return n, err
}

// ReissueFailures counts how many orders of all replacements failed in a row
// at a CA. A trigger on jobs keeps the count (migration 0152): a success
// ends the row, but not one of ReissueHoldsAt failures.
func ReissueFailures(ctx context.Context, q Querier, caProfileID string) (n int, err error) {
	err = q.QueryRowContext(ctx, `SELECT replace_failures FROM ca_profiles WHERE id=?`, caProfileID).Scan(&n)
	return n, notFound(err)
}

// ReissueHoldsAt failures in a row hold the orders of replacements at a CA back
// until ForgiveReissueFailures. The trigger has the same number.
const ReissueHoldsAt = 5

// ForgiveReissueFailures lets the count start again at one CA, or at every CA
// without one.
func ForgiveReissueFailures(ctx context.Context, tx *sql.Tx, caProfileID string) error {
	_, err := tx.ExecContext(ctx, `UPDATE ca_profiles SET replace_failures=0 WHERE replace_failures>0 AND ?1 IN ('',id)`, caProfileID)
	return err
}

// ReissueOrderCA is the CA that has the order of a replacement, or empty for the
// job of any other order.
func ReissueOrderCA(ctx context.Context, q Querier, job string) (string, error) {
	var ca string
	err := q.QueryRowContext(ctx, `SELECT ca_profile_id FROM ca_reissue_items WHERE job_id=? AND state='ordered'`, job).Scan(&ca)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	return ca, err
}

func pairsOf[V any](ctx context.Context, q Querier, query string, args ...any) (map[string]V, error) {
	rows, err := q.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]V{}
	for rows.Next() {
		var key string
		var value V
		if err := rows.Scan(&key, &value); err != nil {
			return nil, err
		}
		out[key] = value
	}
	return out, rows.Err()
}

// UnstartedDelivery is a system that no delivery of a version was started for.
type UnstartedDelivery struct {
	CertificateID, ConsumerID string
	Places                    int
	// Held says that a person starts the first delivery to each of these places,
	// Paused that the certificate is paused.
	Held, Paused bool
	// Since is when the version, the last of the places or the last approval of
	// the certificate came.
	Since time.Time
}

// UnstartedDeliveries finds them for the version of each certificate.
func UnstartedDeliveries(ctx context.Context, q Querier, versions map[string]string) (map[string][]UnstartedDelivery, error) {
	rows, err := q.QueryContext(ctx, `SELECT b.certificate_id,b.consumer_id,COUNT(*),MIN(b.first_delivery=?),c.paused,MAX(v.created_ms,MAX(b.created_ms),COALESCE(a.at,0))
		FROM json_each(?) wanted CROSS JOIN bindings b ON b.certificate_id=wanted.key JOIN certificates c ON c.id=b.certificate_id JOIN versions v ON v.id=wanted.value
		LEFT JOIN (SELECT certificate_id,MAX(created_ms) AS at FROM approvals WHERE state='active' GROUP BY 1) a ON a.certificate_id=c.id
		WHERE NOT EXISTS(SELECT 1 FROM deployments d WHERE d.certificate_id=b.certificate_id AND d.consumer_id=b.consumer_id AND d.version_id=v.id)
		GROUP BY 1,2 ORDER BY 1,2`, FirstDeliveryHold, jsonString(versions))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string][]UnstartedDelivery{}
	for rows.Next() {
		var d UnstartedDelivery
		var since int64
		if err := rows.Scan(&d.CertificateID, &d.ConsumerID, &d.Places, &d.Held, &d.Paused, &since); err != nil {
			return nil, err
		}
		d.Since = T(since)
		out[d.CertificateID] = append(out[d.CertificateID], d)
	}
	return out, rows.Err()
}

// CertificatesOnOrder have an open order.
func CertificatesOnOrder(ctx context.Context, q Querier) (map[string]bool, error) {
	return pairsOf[bool](ctx, q, `SELECT DISTINCT subject_id,1 FROM jobs WHERE kind='issue' AND state IN ('queued','running')`)
}

// WaitsInCAReissue says whether a certificate still waits for its turn in an
// open replacement other than except.
func WaitsInCAReissue(ctx context.Context, q Querier, certificateID, except string) (bool, error) {
	var waits bool
	err := q.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM ca_reissue_items i JOIN ca_reissues r ON r.id=i.reissue_id
		WHERE i.certificate_id=? AND i.state='waiting' AND r.id<>? AND r.state IN ('running','paused'))`, certificateID, except).Scan(&waits)
	return waits, err
}

func listReissues(ctx context.Context, q Querier, where string, args ...any) ([]CAReissue, error) {
	rows, err := q.QueryContext(ctx, `SELECT `+reissueCols+` FROM ca_reissues `+where, args...)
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
	err := r.Scan(&i.ID, &i.ReissueID, &i.Position, &i.CertificateID, &i.VersionID, &i.Review, &i.ApprovalID, &i.JobID, &i.CAProfileID, &i.State, &i.Reason)
	return i, notFound(err)
}

func GetCAReissueItem(ctx context.Context, q Querier, id string) (CAReissueItem, error) {
	return scanReissueItem(q.QueryRowContext(ctx, `SELECT `+reissueItemCols+` FROM ca_reissue_items WHERE id=?`, id))
}

func CAReissueItems(ctx context.Context, q Querier, id string) ([]CAReissueItem, error) {
	return listReissueItems(ctx, q, `WHERE reissue_id=? ORDER BY position`, id)
}

func listReissueItems(ctx context.Context, q Querier, where string, args ...any) ([]CAReissueItem, error) {
	rows, err := q.QueryContext(ctx, `SELECT `+reissueItemCols+` FROM ca_reissue_items `+where, args...)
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
	if _, err := tx.ExecContext(ctx, `INSERT INTO ca_reissues(`+newReissueCols+`) VALUES(?,NULLIF(?,''),NULLIF(?,''),?,?,?,?,?,1,NULL)`,
		r.ID, r.CAProfileID, r.TargetCAProfileID, r.KeyPolicy, r.State, r.Note, r.Actor, Ms(r.Created)); err != nil {
		return mapUnique(err)
	}
	for n, i := range items {
		if _, err := tx.ExecContext(ctx, `INSERT INTO ca_reissue_items(id,reissue_id,position,certificate_id,version_id,review,approval_id,state) VALUES(?,?,?,?,?,?,?,'waiting')`,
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

// ApproveCAReissueItem gives a waiting item another approval.
func ApproveCAReissueItem(ctx context.Context, tx *sql.Tx, id, approval string) error {
	return changedOne(tx.ExecContext(ctx, `UPDATE ca_reissue_items SET approval_id=?,reason='' WHERE id=? AND state='waiting'`, approval, id))
}

// OrderCAReissueItem records the order of a waiting item and the CA that has it.
func OrderCAReissueItem(ctx context.Context, tx *sql.Tx, id, job, caProfileID string) error {
	return changedOne(tx.ExecContext(ctx, `UPDATE ca_reissue_items SET state='ordered',reason='',job_id=?,ca_profile_id=? WHERE id=? AND state='waiting'`, job, caProfileID, id))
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
