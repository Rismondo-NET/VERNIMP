package store

import "context"

type IssuingCARootDraft struct {
	CAProfileID, KeySecretID string
	Generation               int
	CertDER                  []byte
	ReuseKey                 bool
	IssuerURL, CRLURL        string
}

func GetIssuingCARootDraft(ctx context.Context, q Querier, id string) (IssuingCARootDraft, error) {
	draft := IssuingCARootDraft{CAProfileID: id}
	err := q.QueryRowContext(ctx, `SELECT generation,key_secret_id,cert_der,reuse_key,issuer_url,crl_url
		FROM issuing_ca_root_drafts WHERE ca_profile_id=?`, id).
		Scan(&draft.Generation, &draft.KeySecretID, &draft.CertDER, &draft.ReuseKey, &draft.IssuerURL, &draft.CRLURL)
	return draft, notFound(err)
}

func SaveIssuingCARootDraft(ctx context.Context, q Querier, d IssuingCARootDraft) error {
	_, err := q.ExecContext(ctx, `INSERT INTO issuing_ca_root_drafts
		(ca_profile_id,generation,key_secret_id,cert_der,reuse_key,issuer_url,crl_url) VALUES(?,?,?,?,?,?,?)
		ON CONFLICT(ca_profile_id) DO UPDATE SET generation=excluded.generation,key_secret_id=excluded.key_secret_id,
		cert_der=excluded.cert_der,reuse_key=excluded.reuse_key,issuer_url=excluded.issuer_url,crl_url=excluded.crl_url`,
		d.CAProfileID, d.Generation, d.KeySecretID, d.CertDER, d.ReuseKey, d.IssuerURL, d.CRLURL)
	return err
}

func DeleteIssuingCARootDraft(ctx context.Context, q Querier, id string) error {
	_, err := q.ExecContext(ctx, `DELETE FROM issuing_ca_root_drafts WHERE ca_profile_id=?`, id)
	return err
}
