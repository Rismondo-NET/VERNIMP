package issuingca

import (
	"context"
	"crypto"
	"crypto/x509"
	"errors"
	"fmt"

	"github.com/Rismondo-NET/VERNIMP/internal/keystore"
	"github.com/Rismondo-NET/VERNIMP/internal/pki"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// ProveSnapshotKeys checks every issuing CA key against its saved certificate
// or CSR before a verified snapshot is installed by restore.
func ProveSnapshotKeys(ctx context.Context, q store.Querier, keys *keystore.Keystore) error {
	return eachKeyProof(ctx, q, keys, func(_, _ string, err error) error { return err })
}

// UnprovenKeys returns the CA profile of every issuing CA key that
// ProveSnapshotKeys would refuse, by the ID of the stored key.
func UnprovenKeys(ctx context.Context, q store.Querier, keys *keystore.Keystore) (map[string]string, error) {
	out := map[string]string{}
	err := eachKeyProof(ctx, q, keys, func(caID, keyID string, err error) error {
		if err != nil {
			out[keyID] = caID
		}
		return ctx.Err()
	})
	return out, err
}

func eachKeyProof(ctx context.Context, q store.Querier, keys *keystore.Keystore, result func(caID, keyID string, err error) error) error {
	var installed bool
	if err := q.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM schema_migrations WHERE version=18)`).Scan(&installed); err != nil || !installed {
		return err
	}
	rows, err := q.QueryContext(ctx, `SELECT ca_profile_id,key_secret_id,cert_der,0 FROM issuing_ca_generations
		UNION ALL SELECT ca_profile_id,key_secret_id,csr_der,1 FROM issuing_ca_requests
		UNION ALL SELECT ca_profile_id,key_secret_id,cert_der,0 FROM issuing_ca_root_drafts`)
	if err != nil {
		return err
	}
	type proof struct {
		caID, keyID string
		der         []byte
		csr         bool
	}
	var proofs []proof
	for rows.Next() {
		var p proof
		if err := rows.Scan(&p.caID, &p.keyID, &p.der, &p.csr); err != nil {
			_ = rows.Close()
			return err
		}
		proofs = append(proofs, p)
	}
	if err := errors.Join(rows.Err(), rows.Close()); err != nil {
		return err
	}
	for _, p := range proofs {
		err := proveSnapshotKey(ctx, q, keys, p.caID, p.keyID, p.der, p.csr)
		if err != nil {
			err = fmt.Errorf("issuing CA %s: %w", p.caID, err)
		}
		if err := result(p.caID, p.keyID, err); err != nil {
			return err
		}
	}
	return nil
}

func proveSnapshotKey(ctx context.Context, q store.Querier, keys *keystore.Keystore, caID, keyID string, der []byte, csr bool) error {
	// A backup is proved in the schema it was made with. One that knows secret
	// stores is read as the server reads it: an issuing key that a credential of
	// a store names does not open there, although its sealed value does.
	read := keys.Get
	var stores bool
	if err := q.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name='secret_store_credentials')`).Scan(&stores); err != nil {
		return err
	} else if !stores {
		read = keys.Typed
	}
	secret, err := read(ctx, q, keyID, caID, keyPurpose)
	if err != nil {
		return errors.New("cannot open the issuing CA key")
	}
	defer secret.Zero()
	key, err := pki.ParsePKCS8(secret)
	if err != nil {
		return errors.New("cannot parse the issuing CA key")
	}
	if csr {
		request, err := x509.ParseCertificateRequest(der)
		if err != nil || request.CheckSignature() != nil {
			return errors.New("cannot verify the stored CSR")
		}
		public, ok := request.PublicKey.(interface{ Equal(crypto.PublicKey) bool })
		if !ok || !public.Equal(key.Public()) {
			return errors.New("the issuing CA key differs from the CSR")
		}
		return nil
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil || pki.KeyMatchesCertificate(key, cert) != nil {
		return errors.New("the issuing CA key differs from the certificate")
	}
	return nil
}
