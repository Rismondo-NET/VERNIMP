package store

import (
	"context"
	"errors"
	"time"
)

// IssuingCAPolicyVersion is what a CA was allowed to issue from Created on. The
// first one has no author: the CA was created with it.
type IssuingCAPolicyVersion struct {
	ID, CAProfileID string
	Revision        int
	Policy          string
	CreatedBy       string
	Created         time.Time
}

const policyVersionRows = `SELECT id,ca_profile_id,revision,policy,created_by,created_ms FROM issuing_ca_policy_versions`

func scanPolicyVersion(r interface{ Scan(...any) error }) (IssuingCAPolicyVersion, error) {
	var v IssuingCAPolicyVersion
	var created int64
	err := r.Scan(&v.ID, &v.CAProfileID, &v.Revision, &v.Policy, &v.CreatedBy, &created)
	v.Created = T(created)
	return v, notFound(err)
}

// addIssuingCAPolicy records the next revision. A zero time is the one at which
// the CA was created.
func addIssuingCAPolicy(ctx context.Context, q Querier, id, policy, actor string, at time.Time) error {
	_, err := q.ExecContext(ctx, `INSERT INTO issuing_ca_policy_versions(id,ca_profile_id,revision,policy,created_by,created_ms)
		SELECT ?1||':'||n,?1,n,?2,?3,COALESCE(NULLIF(?4,0),(SELECT created_ms FROM ca_profiles WHERE id=?1))
		FROM (SELECT COALESCE(MAX(revision),0)+1 AS n FROM issuing_ca_policy_versions WHERE ca_profile_id=?1)`, id, policy, actor, Ms(at))
	return mapUnique(err)
}

// SetIssuingCAPolicy changes what the CA may issue from now on. Approvals keep
// the version that they were given under.
func SetIssuingCAPolicy(ctx context.Context, q Querier, id, policy, actor string, now time.Time) error {
	if _, err := q.ExecContext(ctx, `UPDATE issuing_ca_profiles SET policy=? WHERE ca_profile_id=?`, policy, id); err != nil {
		return err
	}
	return addIssuingCAPolicy(ctx, q, id, policy, actor, now)
}

func GetIssuingCAPolicyVersion(ctx context.Context, q Querier, id string) (IssuingCAPolicyVersion, error) {
	return scanPolicyVersion(q.QueryRowContext(ctx, policyVersionRows+` WHERE id=?`, id))
}

// CurrentIssuingCAPolicy is the newest version. It is empty for a CA that is not
// a VERNIMP CA.
func CurrentIssuingCAPolicy(ctx context.Context, q Querier, caID string) (IssuingCAPolicyVersion, error) {
	v, err := scanPolicyVersion(q.QueryRowContext(ctx, policyVersionRows+` WHERE ca_profile_id=? ORDER BY revision DESC LIMIT 1`, caID))
	if errors.Is(err, ErrNotFound) {
		return IssuingCAPolicyVersion{}, nil
	}
	return v, err
}

// ApprovalsUnderFormerPolicy are the standing approvals of these certificates
// that were given before the policy of their CA changed.
func ApprovalsUnderFormerPolicy(ctx context.Context, q Querier, certificateIDs []string) (map[string]bool, error) {
	rows, err := q.QueryContext(ctx, `SELECT a.id FROM approvals a WHERE a.kind='standing' AND a.state='active' AND a.certificate_id IN (SELECT value FROM json_each(?))
		AND a.ca_policy<>(SELECT v.id FROM issuing_ca_policy_versions v WHERE v.ca_profile_id=a.ca_profile_id ORDER BY v.revision DESC LIMIT 1)`, jsonString(certificateIDs))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]bool{}
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		out[id] = true
	}
	return out, rows.Err()
}

// IssuingCAPolicyVersions is the history of a CA, newest first.
func IssuingCAPolicyVersions(ctx context.Context, q Querier, caID string) ([]IssuingCAPolicyVersion, error) {
	rows, err := q.QueryContext(ctx, policyVersionRows+` WHERE ca_profile_id=? ORDER BY revision DESC`, caID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []IssuingCAPolicyVersion
	for rows.Next() {
		v, err := scanPolicyVersion(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, rows.Err()
}

// CertificatesRenewedAtCA are the certificates that VERNIMP itself orders again
// from a VERNIMP CA. A device or a person renews the others.
func CertificatesRenewedAtCA(ctx context.Context, q Querier, caID string) ([]Certificate, error) {
	rows, err := q.QueryContext(ctx, `SELECT `+certCols+` FROM certificates c WHERE ca_profile_id=? AND archived=0 AND NOT `+keyOutside+` ORDER BY name,id`, caID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Certificate
	for rows.Next() {
		c, err := scanCert(rows)
		if err != nil {
			return nil, err
		}
		if !c.Deleted {
			out = append(out, c)
		}
	}
	return out, rows.Err()
}
