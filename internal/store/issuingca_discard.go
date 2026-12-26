package store

import (
	"context"
	"database/sql"
	"errors"
	"time"
)

// What an issuing CA holds that was never active.
const (
	IssuingDraftCA      = "ca"      // the whole CA: it never had a certificate in use
	IssuingDraftRenewal = "renewal" // the next certificate of an active CA
)

// IssuingCADraft is the part of an issuing CA that was never active. A root
// that nobody prepared for activation has neither key nor public data yet.
type IssuingCADraft struct {
	Kind        string
	Generation  int
	KeySecretID string
	Public      []byte // DER of the request or of the prepared root certificate
}

const issuingDraftKinds = `SELECT p.ca_profile_id AS id,CASE
	WHEN NOT EXISTS(SELECT 1 FROM issuing_ca_generations g WHERE g.ca_profile_id=p.ca_profile_id) THEN 'ca'
	WHEN EXISTS(SELECT 1 FROM (SELECT ca_profile_id,generation FROM issuing_ca_requests UNION ALL SELECT ca_profile_id,generation FROM issuing_ca_root_drafts) d
		WHERE d.ca_profile_id=p.ca_profile_id AND d.generation>(SELECT MAX(generation) FROM issuing_ca_generations g WHERE g.ca_profile_id=p.ca_profile_id)) THEN 'renewal'
	ELSE '' END AS kind FROM issuing_ca_profiles p`

// IssuingCADraftKinds names what can be discarded of each issuing CA.
func IssuingCADraftKinds(ctx context.Context, q Querier) (map[string]string, error) {
	rows, err := q.QueryContext(ctx, `SELECT id,kind FROM (`+issuingDraftKinds+`) WHERE kind<>''`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]string{}
	for rows.Next() {
		var id, kind string
		if err := rows.Scan(&id, &kind); err != nil {
			return nil, err
		}
		out[id] = kind
	}
	return out, rows.Err()
}

func IssuingCADraftKind(ctx context.Context, q Querier, id string) (string, error) {
	var kind string
	err := q.QueryRowContext(ctx, `SELECT kind FROM (`+issuingDraftKinds+`) WHERE id=?`, id).Scan(&kind)
	return kind, notFound(err)
}

// GetIssuingCADraft returns a draft without Kind when the CA has none.
func GetIssuingCADraft(ctx context.Context, q Querier, id string) (IssuingCADraft, error) {
	kind, err := IssuingCADraftKind(ctx, q, id)
	if err != nil || kind == "" {
		return IssuingCADraft{}, err
	}
	draft := IssuingCADraft{Kind: kind, Generation: 1}
	err = q.QueryRowContext(ctx, `SELECT generation,key_secret_id,csr_der FROM issuing_ca_requests WHERE ca_profile_id=?1
		UNION ALL SELECT generation,key_secret_id,cert_der FROM issuing_ca_root_drafts WHERE ca_profile_id=?1`, id).
		Scan(&draft.Generation, &draft.KeySecretID, &draft.Public)
	if errors.Is(err, sql.ErrNoRows) && kind == IssuingDraftCA {
		err = nil
	}
	return draft, err
}

// issuingKeyUsers finds every record that needs a signing key.
const issuingKeyUsers = `SELECT 1 FROM issuing_ca_generations WHERE key_secret_id=?1
	UNION ALL SELECT 1 FROM issuing_ca_requests WHERE key_secret_id=?1
	UNION ALL SELECT 1 FROM issuing_ca_root_drafts WHERE key_secret_id=?1
	UNION ALL SELECT 1 FROM issuing_ca_versions WHERE key_secret_id=?1
	UNION ALL SELECT 1 FROM issuing_ca_crl_failures WHERE key_secret_id=?1
	UNION ALL SELECT 1 FROM issuing_ca_crl_restore_margin WHERE key_secret_id=?1`

// IssuingKeyOnlyInDraft says whether the key goes with the draft: one record,
// the draft itself, uses it.
func IssuingKeyOnlyInDraft(ctx context.Context, q Querier, keyID string) (bool, error) {
	var users int
	err := q.QueryRowContext(ctx, `SELECT count(*) FROM (`+issuingKeyUsers+`)`, keyID).Scan(&users)
	return users == 1, err
}

// DiscardIssuingCADraft deletes the draft and, if nothing else uses it, its
// key. It reports whether a key was deleted. The caller has checked in the
// same transaction that nothing needs the draft.
func DiscardIssuingCADraft(ctx context.Context, tx *sql.Tx, id string, draft IssuingCADraft) (bool, error) {
	statements := []string{
		`DELETE FROM issuing_ca_requests WHERE ca_profile_id=?`,
		`DELETE FROM issuing_ca_root_drafts WHERE ca_profile_id=?`,
	}
	if draft.Kind == IssuingDraftCA {
		// Its templates belong to it alone. A generation, a certificate or a
		// profile that refers to the CA stops these deletions.
		statements = append(statements,
			`DELETE FROM certificate_templates WHERE ca_profile_id=?`,
			`DELETE FROM issuing_ca_policy_versions WHERE ca_profile_id=?`,
			`DELETE FROM issuing_ca_profiles WHERE ca_profile_id=?`,
			`DELETE FROM ca_profiles WHERE id=?`)
	}
	for _, statement := range statements {
		if _, err := tx.ExecContext(ctx, statement, id); err != nil {
			return false, err
		}
	}
	if draft.KeySecretID == "" {
		return false, nil
	}
	res, err := tx.ExecContext(ctx, `DELETE FROM secrets WHERE id=?1 AND NOT EXISTS(`+issuingKeyUsers+`)`, draft.KeySecretID)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n > 0, err
}

// IssuingCADraftPast is what the history says about a draft. The hashes name
// events of one history, also after an older database came back.
type IssuingCADraftPast struct {
	Prepared string   // the event that made the draft; a prepared root has none of its own
	Saved    bool     // a backup was made since
	Restores []string // every restore or undone update since, in order
}

// restoreRecorded finds the events after which this database can be older than
// what it did.
const restoreRecorded = `action IN ('backup.restored','tenant.restored','update.rollback_restored')`

// GetIssuingCADraftPast reads the history of a draft. An event of the CA that
// is missing counts as older than any backup or restore.
func GetIssuingCADraftPast(ctx context.Context, q Querier, id string) (IssuingCADraftPast, error) {
	var since int64
	var past IssuingCADraftPast
	err := q.QueryRowContext(ctx, `SELECT since, COALESCE((SELECT hash FROM audit_log WHERE seq=since),''),
		EXISTS(SELECT 1 FROM audit_log WHERE action IN ('backup.created','update.backup_created','migration.backup_created') AND seq>since)
		FROM (SELECT COALESCE(MAX(seq),0) AS since FROM audit_log WHERE object_id=?1 AND object_type='ca_profile'
			AND action IN ('ca_profile.created','issuing_ca.csr_prepared','issuing_ca.activated'))`, id).Scan(&since, &past.Prepared, &past.Saved)
	if err != nil {
		return IssuingCADraftPast{}, err
	}
	rows, err := q.QueryContext(ctx, `SELECT hash FROM audit_log
		WHERE `+restoreRecorded+` AND seq>?1
		ORDER BY seq`, since)
	if err != nil {
		return IssuingCADraftPast{}, err
	}
	defer rows.Close()
	for rows.Next() {
		var hash string
		if err := rows.Scan(&hash); err != nil {
			return IssuingCADraftPast{}, err
		}
		past.Restores = append(past.Restores, hash)
	}
	return past, rows.Err()
}

// CAActivationApproved says whether an approval to activate a certificate of
// this CA is still open.
func CAActivationApproved(ctx context.Context, q Querier, id string, now time.Time) (bool, error) {
	var found bool
	err := q.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM approvals WHERE state='active' AND superseded_by='' AND action='ca_activate'
		AND (ca_profile_id=? OR instr(objects,?)>0) AND `+LiveApprovalExpiry+`)`, id, id, Ms(now)).Scan(&found)
	return found, err
}

// CAUser is one object that names a CA.
type CAUser struct{ Need, ID, Name string }

// UsersOfCA lists what names a CA, most important kind first.
func UsersOfCA(ctx context.Context, q Querier, id string) ([]CAUser, error) {
	return caUsers(ctx, q, `SELECT need,id,name FROM (
		SELECT 1 AS rank,'certificates' AS need,id,name FROM certificates WHERE ca_profile_id=?1 AND archived=0
		UNION ALL SELECT 2,'archived',id,name FROM certificates WHERE ca_profile_id=?1 AND archived<>0
		UNION ALL SELECT 3,'acme',id,name FROM acmes_profiles WHERE ca_id=?1
		UNION ALL SELECT 4,'scep',id,name FROM scep_profiles WHERE ca_id=?1
		UNION ALL SELECT 5,'team',t.id,t.name FROM team_ca_profiles c JOIN teams t ON t.id=c.team_id WHERE c.ca_profile_id=?1
		UNION ALL SELECT 6,'setup',s.id,COALESCE(p.name,'') FROM system_setups s LEFT JOIN connection_profiles p ON p.id=s.connection_profile_id
			WHERE s.state<>'finished' AND json_extract(s.plan,'$.caProfileId')=?1
		UNION ALL SELECT 7,'history','','' WHERE EXISTS(SELECT 1 FROM versions WHERE ca_profile_id=?1 UNION ALL SELECT 1 FROM ca_reissues WHERE ca_profile_id=?1 OR target_ca_profile_id=?1
			UNION ALL SELECT 1 FROM ca_reissue_items WHERE ca_profile_id=?1 UNION ALL SELECT 1 FROM acme_orders WHERE ca_profile_id=?1)
		) ORDER BY rank,name,id`, id)
}

func caUsers(ctx context.Context, q Querier, query string, args ...any) ([]CAUser, error) {
	rows, err := q.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []CAUser
	for rows.Next() {
		var u CAUser
		if err := rows.Scan(&u.Need, &u.ID, &u.Name); err != nil {
			return nil, err
		}
		out = append(out, u)
	}
	return out, rows.Err()
}

// CountOwnTemplates counts the templates that a person added or changed. The
// ones every CA starts with have its ID in their own and one version.
func CountOwnTemplates(ctx context.Context, q Querier, id string) (int, error) {
	var n int
	err := q.QueryRowContext(ctx, `SELECT count(*) FROM certificate_templates t WHERE ca_profile_id=?1 AND (instr(t.id,?1)=0
		OR EXISTS(SELECT 1 FROM certificate_template_versions v WHERE v.template_id=t.id AND v.version>1))`, id).Scan(&n)
	return n, err
}

// CurrentTemplateVersions names every template of a CA with its current
// version.
func CurrentTemplateVersions(ctx context.Context, q Querier, id string) ([]string, error) {
	rows, err := q.QueryContext(ctx, `SELECT t.id||' '||v.id FROM certificate_templates t JOIN certificate_template_versions v ON v.template_id=t.id
		WHERE t.ca_profile_id=? AND `+latestTemplateVersion+` ORDER BY t.id`, id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var s string
		if err := rows.Scan(&s); err != nil {
			return nil, err
		}
		out = append(out, s)
	}
	return out, rows.Err()
}
