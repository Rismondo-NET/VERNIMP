package store

import (
	"context"
	"database/sql"
	"time"
)

type IssuingRevocationTarget struct {
	VersionID, CertificateID, CertificateName, CAProfileID string
	GenerationID, Serial                                   string
	Generation                                             int
	NotAfter                                               time.Time
}

const issuingRevocationTargetCols = `v.id,c.id,c.name,g.ca_profile_id,g.id,v.serial,g.generation,v.not_after_ms`
const issuingRevocationJoin = ` FROM issuing_ca_versions AS i JOIN versions AS v ON v.id=i.version_id
	JOIN certificates AS c ON c.id=v.certificate_id JOIN issuing_ca_generations AS g ON g.id=i.generation_id`

func GetIssuingRevocationTarget(ctx context.Context, q Querier, id string) (IssuingRevocationTarget, error) {
	var target IssuingRevocationTarget
	var expiry int64
	err := q.QueryRowContext(ctx, `SELECT `+issuingRevocationTargetCols+issuingRevocationJoin+` WHERE v.id=?`, id).
		Scan(&target.VersionID, &target.CertificateID, &target.CertificateName, &target.CAProfileID, &target.GenerationID,
			&target.Serial, &target.Generation, &expiry)
	target.NotAfter, target.CertificateName = T(expiry), CertificateDisplayName(target.CertificateID, target.CertificateName)
	return target, notFound(err)
}

type IssuingRevocation struct {
	IssuingRevocationTarget
	ReasonCode         int
	Revoked, Published time.Time
	CRLNumber          int64
}

const issuingRevocations = `SELECT ` + issuingRevocationTargetCols + `,r.reason_code,r.revoked_ms,r.published_ms,r.crl_number` +
	issuingRevocationJoin + ` JOIN issuing_ca_revocations AS r ON r.version_id=i.version_id`

func scanIssuingRevocation(row interface{ Scan(...any) error }) (IssuingRevocation, error) {
	var r IssuingRevocation
	var expiry, revoked int64
	var published, number sql.NullInt64
	err := row.Scan(&r.VersionID, &r.CertificateID, &r.CertificateName, &r.CAProfileID, &r.GenerationID, &r.Serial, &r.Generation,
		&expiry, &r.ReasonCode, &revoked, &published, &number)
	r.CertificateName = CertificateDisplayName(r.CertificateID, r.CertificateName)
	r.NotAfter, r.Revoked, r.Published, r.CRLNumber = T(expiry), T(revoked), FromNullMs(published), number.Int64
	return r, notFound(err)
}

func GetIssuingRevocation(ctx context.Context, q Querier, versionID string) (IssuingRevocation, error) {
	return scanIssuingRevocation(q.QueryRowContext(ctx, issuingRevocations+` WHERE v.id=?`, versionID))
}

func ListIssuingRevocations(ctx context.Context, q Querier, caID string) ([]IssuingRevocation, error) {
	return listIssuingRevocations(ctx, q, issuingRevocations+` WHERE g.ca_profile_id=? ORDER BY r.revoked_ms DESC,r.version_id`, caID)
}

func IssuingGenerationRevocations(ctx context.Context, q Querier, generationID string) ([]IssuingRevocation, error) {
	return listIssuingRevocations(ctx, q, issuingRevocations+` WHERE i.generation_id=? ORDER BY i.serial`, generationID)
}

func listIssuingRevocations(ctx context.Context, q Querier, query, id string) ([]IssuingRevocation, error) {
	rows, err := q.QueryContext(ctx, query, id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []IssuingRevocation
	for rows.Next() {
		r, err := scanIssuingRevocation(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func RecordIssuingRevocation(ctx context.Context, q Querier, r IssuingRevocation) error {
	_, err := q.ExecContext(ctx, `INSERT INTO issuing_ca_revocations(version_id,reason_code,revoked_ms) VALUES(?,?,?)`,
		r.VersionID, r.ReasonCode, Ms(r.Revoked))
	return mapUnique(err)
}

func MarkIssuingRevocationsPublished(ctx context.Context, q Querier, g IssuingCAGeneration) error {
	_, err := q.ExecContext(ctx, `UPDATE issuing_ca_revocations SET published_ms=?,crl_number=? WHERE published_ms IS NULL
		AND version_id IN (SELECT version_id FROM issuing_ca_versions WHERE generation_id=?)`,
		Ms(g.CRLThis), g.CRLNumber, g.ID)
	return err
}

func HasPendingIssuingRevocations(ctx context.Context, q Querier, generationID string) (bool, error) {
	var pending bool
	err := q.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM issuing_ca_versions AS i JOIN issuing_ca_revocations AS r
		ON r.version_id=i.version_id WHERE i.generation_id=? AND r.published_ms IS NULL)`, generationID).Scan(&pending)
	return pending, err
}

func IsVersionRevoked(ctx context.Context, q Querier, versionID string) (bool, error) {
	var revoked bool
	err := q.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM issuing_ca_revocations WHERE version_id=?)
		OR EXISTS(SELECT 1 FROM acme_revocations WHERE state='revoked' AND fingerprint=(SELECT fingerprint FROM versions WHERE id=?))
		OR EXISTS(SELECT 1 FROM adcs_requests WHERE revoked_ms IS NOT NULL AND job_id=(SELECT order_id FROM versions WHERE id=?))`, versionID, versionID, versionID).Scan(&revoked)
	return revoked, err
}

func IsFingerprintRevoked(ctx context.Context, q Querier, fingerprint string) (bool, error) {
	var revoked bool
	err := q.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM versions AS v JOIN issuing_ca_revocations AS r
		ON r.version_id=v.id WHERE v.fingerprint=?)
		OR EXISTS(SELECT 1 FROM acme_revocations WHERE state='revoked' AND fingerprint=?)
		OR EXISTS(SELECT 1 FROM adcs_requests WHERE revoked_ms IS NOT NULL AND job_id IN (SELECT order_id FROM versions WHERE fingerprint=?))`, fingerprint, fingerprint, fingerprint).Scan(&revoked)
	return revoked, err
}
