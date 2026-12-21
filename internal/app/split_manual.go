package app

import (
	"bytes"
	"context"
	"crypto/x509"
	"database/sql"
	"slices"

	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/pki"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// Only the existing local profile can carry a completed manual request.
// Authenticate its CSR and the single issuer at the recorded upload time.
// This is not a new verification or a decision to trust a live endpoint.
func (s splitPreviewSource) manualOK(ctx context.Context, tx *sql.Tx) bool {
	var requests int
	if tx.QueryRowContext(ctx, "SELECT count(*) FROM main.manual_certificate_requests").Scan(&requests) != nil {
		return false
	}
	if requests == 0 {
		return true
	}
	var der []byte
	var cert, version string
	if requests != 1 || !s.usedLocal || s.keys == nil || s.keys.Vault == nil || !splitVersionNamesSafe(ctx, tx) ||
		tx.QueryRowContext(ctx, `SELECT csr_der,certificate_id,version_id FROM main.manual_certificate_requests
			WHERE typeof(csr_der)='blob' AND length(csr_der) BETWEEN 1 AND 65536 AND chain_trust=? AND untrusted_acknowledged=0`,
			store.ManualTrustEnvironment).Scan(&der, &cert, &version) != nil {
		return false
	}
	c, err := store.GetCertificate(ctx, tx, cert)
	if err != nil || c.Environment != store.EnvStaging || len(c.Names) != 1 || c.KeyPolicy != string(pki.ECDSAP256) {
		return false
	}
	key, policy, err := pki.CSRPublicKey(der)
	if err != nil || policy != pki.ECDSAP256 {
		return false
	}
	csr, err := x509.ParseCertificateRequest(der)
	if err != nil || !slices.Equal(csr.DNSNames, c.Names) || csr.Subject.CommonName != c.Names[0] || len(csr.Subject.Names) != 1 {
		return false
	}
	v, err := store.GetVersion(ctx, tx, version)
	if err != nil || v.Created.IsZero() || v.CertificateID != cert || !checkSplitLeaf(ctx, tx, s.keys.Vault, v) {
		return false
	}
	leaves, err := pki.ParseCertificatesPEM([]byte(v.LeafPEM))
	if err != nil || len(leaves) != 1 {
		return false
	}
	leaf := leaves[0]
	if leaf.IsCA || pki.PublicKeyMatchesCertificate(key, leaf) != nil || !slices.Equal(leaf.DNSNames, c.Names) ||
		len(leaf.IPAddresses)+len(leaf.URIs)+len(leaf.EmailAddresses) != 0 {
		return false
	}
	chain, err := pki.ParseCertificatesPEM([]byte(v.ChainPEM))
	if err != nil || len(chain) != 1 || !chain[0].IsCA || !bytes.Equal(chain[0].RawIssuer, chain[0].RawSubject) ||
		chain[0].CheckSignatureFrom(chain[0]) != nil {
		return false
	}
	env := authz.Environments{IssuingCAAnchors: s.anchors}
	class, err := env.IssuingCAEnvironment(ctx, tx, v.ChainPEM)
	if err != nil || class != store.EnvStaging {
		return false
	}
	roots := x509.NewCertPool()
	roots.AddCert(chain[0])
	_, err = leaf.Verify(x509.VerifyOptions{Roots: roots, CurrentTime: v.Created, DNSName: c.Names[0]})
	return err == nil && ctx.Err() == nil
}
