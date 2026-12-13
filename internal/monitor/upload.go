package monitor

import (
	"bytes"
	"context"
	"crypto/x509"
	"database/sql"
	"encoding/pem"
	"errors"
	"net"
	"slices"
	"strings"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/discovery"
	"github.com/Rismondo-NET/VERNIMP/internal/keystore"
	"github.com/Rismondo-NET/VERNIMP/internal/pki"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

func ipName(name string) bool { return net.ParseIP(name) != nil }

func signedBundle(data string) (pki.Bundle, error) {
	bad := invalid("upload one TLS leaf and its issuer chain as certificate PEM")
	if len(data) > 256<<10 {
		return pki.Bundle{}, bad
	}
	var certs []*x509.Certificate
	rest := bytes.TrimSpace([]byte(data))
	for len(rest) > 0 {
		if len(certs) == 32 || !bytes.HasPrefix(rest, []byte("-----BEGIN CERTIFICATE-----")) {
			return pki.Bundle{}, bad
		}
		block, tail := pem.Decode(rest)
		if block == nil || block.Type != "CERTIFICATE" || len(block.Headers) != 0 ||
			bytes.Count(rest[:len(rest)-len(tail)], []byte("-----BEGIN ")) != 1 {
			return pki.Bundle{}, bad
		}
		c, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return pki.Bundle{}, bad
		}
		certs = append(certs, c)
		rest = bytes.TrimSpace(tail)
	}
	// Portals often return the issuer chain separately or in reverse order.
	// Keep every supplied certificate and require a single signing path.
	leaf := -1
	for i, cert := range certs {
		if !cert.IsCA {
			if leaf >= 0 || discovery.IsPrecertificate(cert) {
				return pki.Bundle{}, bad
			}
			leaf = i
		}
	}
	if leaf < 0 {
		return pki.Bundle{}, bad
	}
	certs[0], certs[leaf] = certs[leaf], certs[0]
	for i := 1; i < len(certs); i++ {
		child, parent := certs[i-1], -1
		for j := i; j < len(certs); j++ {
			issuer := certs[j]
			if bytes.Equal(child.Raw, issuer.Raw) {
				return pki.Bundle{}, bad
			}
			if !bytes.Equal(child.RawIssuer, issuer.RawSubject) || child.CheckSignatureFrom(issuer) != nil {
				continue
			}
			if parent >= 0 {
				return pki.Bundle{}, invalid("include only one signing path for the requested certificate")
			}
			parent = j
		}
		if parent < 0 {
			return pki.Bundle{}, invalid("include only the requested certificate and its signing chain")
		}
		certs[i], certs[parent] = certs[parent], certs[i]
	}
	return pki.Bundle{Leaf: certs[0], Chain: certs[1:]}, nil
}

func (s *Service) checkUploadEnvironment(ctx context.Context, tx *sql.Tx, c store.Certificate, b pki.Bundle, acknowledged bool) (store.ManualVersionTrust, error) {
	var trust store.ManualVersionTrust
	if c.Environment == store.EnvProduction {
		result, err := s.productionChainTrust(ctx, tx, b)
		if err != nil {
			return trust, err
		}
		trust.ChainTrust = result
		if result != store.ManualTrustSystem {
			if !acknowledged {
				return trust, invalid("acknowledge that this chain could not be verified against the server's system roots")
			}
			trust.UntrustedAcknowledged = true
		}
		return trust, nil
	}
	requireAnchor := invalid("include the signing root trusted for this lab or staging environment")
	root := includedRoot(b)
	if root == nil {
		return trust, requireAnchor
	}
	env, err := s.Environments.IssuingCAEnvironment(ctx, tx, string(pki.EncodeCertificatesPEM(root)))
	if err != nil {
		return trust, err
	}
	if env != c.Environment {
		return trust, requireAnchor
	}
	roots := x509.NewCertPool()
	roots.AddCert(root)
	if _, err := s.verifyServerChain(b, roots); err != nil {
		return trust, requireAnchor
	}
	trust.ChainTrust = store.ManualTrustEnvironment
	return trust, nil
}

func includedRoot(b pki.Bundle) *x509.Certificate {
	if len(b.Chain) == 0 {
		return nil
	}
	root := b.Chain[len(b.Chain)-1]
	if !bytes.Equal(root.RawIssuer, root.RawSubject) || root.CheckSignatureFrom(root) != nil {
		return nil
	}
	return root
}

func (s *Service) verifyServerChain(b pki.Bundle, roots *x509.CertPool) ([][]*x509.Certificate, error) {
	intermediates := x509.NewCertPool()
	for _, cert := range b.Chain {
		intermediates.AddCert(cert)
	}
	return b.Leaf.Verify(x509.VerifyOptions{Roots: roots, Intermediates: intermediates, CurrentTime: s.Clock.Now(),
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}})
}

func (s *Service) productionChainTrust(ctx context.Context, tx *sql.Tx, b pki.Bundle) (string, error) {
	checkAnchor := func(cert *x509.Certificate) error {
		env, err := s.Environments.IssuingCAEnvironment(ctx, tx, string(pki.EncodeCertificatesPEM(cert)))
		if err == nil && env != store.EnvProduction {
			return invalid("a production upload cannot chain to a configured lab or staging anchor")
		}
		return err
	}
	for _, cert := range b.Chain {
		if err := checkAnchor(cert); err != nil {
			return "", err
		}
	}
	system, available := discovery.OfflineSystemRoots()
	if available {
		if chains, err := s.verifyServerChain(b, system); err == nil {
			for _, chain := range chains {
				if err := checkAnchor(chain[len(chain)-1]); err != nil {
					return "", err
				}
			}
			return store.ManualTrustSystem, nil
		}
	}
	root := includedRoot(b)
	if root == nil {
		return "", invalid("include the signing root when the chain cannot be verified against the server's system roots")
	}
	supplied := x509.NewCertPool()
	supplied.AddCert(root)
	if _, err := s.verifyServerChain(b, supplied); err != nil {
		return "", invalid("the uploaded chain does not validate for TLS server authentication")
	}
	if !available {
		return store.ManualTrustRootsUnavailable, nil
	}
	return store.ManualTrustUntrusted, nil
}

func checkProductionLeaf(leaf *x509.Certificate, names []string) error {
	for _, attribute := range leaf.Subject.Names {
		if attribute.Type.String() != "2.5.4.3" {
			continue
		}
		cn, _ := attribute.Value.(string)
		if cn == "" || !slices.ContainsFunc(names, func(name string) bool {
			return discovery.SameNames([]string{cn}, []string{name})
		}) {
			return invalid("the certificate common name must be one of the requested SANs")
		}
	}
	usage := x509.KeyUsageDigitalSignature
	if leaf.PublicKeyAlgorithm == x509.RSA {
		usage |= x509.KeyUsageKeyEncipherment
	}
	if leaf.KeyUsage != 0 && leaf.KeyUsage&usage == 0 {
		return invalid("the certificate key usage does not allow TLS server authentication")
	}
	return nil
}

type Version struct {
	ID            string `json:"id"`
	CertificateID string `json:"certificateId"`
	Fingerprint   string `json:"fingerprint"`
	store.ManualVersionTrust
}

func (s *Service) Upload(ctx context.Context, actor, certificateID, requestID, certificatePEM string, acknowledged bool) (Version, error) {
	bundle, err := signedBundle(certificatePEM)
	if err != nil {
		return Version{}, err
	}
	leaf := bundle.Leaf
	leafPEM := string(pki.EncodeCertificatesPEM(leaf))
	chainPEM := string(pki.EncodeCertificatesPEM(bundle.Chain...))
	names := slices.Clone(leaf.DNSNames)
	for _, ip := range leaf.IPAddresses {
		names = append(names, ip.String())
	}
	var v store.Version
	var trust store.ManualVersionTrust
	err = s.DB.Tx(ctx, func(tx *sql.Tx) error {
		c, err := store.GetCertificate(ctx, tx, certificateID)
		if err != nil {
			return err
		}
		var keyID string
		var existing sql.NullString
		err = tx.QueryRowContext(ctx, `SELECT key_secret_id,version_id FROM manual_certificate_requests WHERE id=? AND certificate_id=?`,
			requestID, certificateID).Scan(&keyID, &existing)
		if errors.Is(err, sql.ErrNoRows) {
			return store.ErrNotFound
		}
		if err != nil {
			return err
		}
		if existing.Valid {
			v, err = store.GetVersion(ctx, tx, existing.String)
			if err == nil && (v.LeafPEM != leafPEM || v.ChainPEM != chainPEM) {
				err = store.ErrConflict
			}
			if err == nil {
				trust, err = store.GetManualVersionTrust(ctx, tx, v.ID)
			}
			return err
		}
		if !discovery.SameNames(names, c.Names) || len(leaf.EmailAddresses) > 0 || len(leaf.URIs) > 0 {
			return invalid("the certificate names must match the request")
		}
		now := s.Clock.Now()
		if now.Before(leaf.NotBefore) || !now.Before(leaf.NotAfter) {
			return invalid("the signed certificate must be valid at the current time")
		}
		if c.Environment == store.EnvProduction {
			if err := checkProductionLeaf(leaf, names); err != nil {
				return err
			}
		}
		keyPEM, err := s.Keys.Get(ctx, tx, keyID, requestID, keystore.PurposeCertificateKey)
		if err != nil {
			return err
		}
		defer keyPEM.Zero()
		key, err := pki.ParsePKCS8(keyPEM)
		if err != nil {
			return err
		}
		if pki.KeyMatchesCertificate(key, leaf) != nil {
			return invalid("the signed certificate does not match the request's private key")
		}
		trust, err = s.checkUploadEnvironment(ctx, tx, c, bundle, acknowledged)
		if err != nil {
			return err
		}
		v = store.Version{ID: store.NewID("ver"), CertificateID: certificateID, OrderID: requestID, KeySecretID: keyID, LeafPEM: leafPEM,
			ChainPEM: chainPEM, Fingerprint: pki.Fingerprint(leaf), NotBefore: leaf.NotBefore, NotAfter: leaf.NotAfter,
			Serial: strings.ToLower(leaf.SerialNumber.Text(16)), Created: now}
		if err := store.CreateVersion(ctx, tx, v); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `UPDATE manual_certificate_requests SET version_id=?,chain_trust=?,untrusted_acknowledged=? WHERE id=?`,
			v.ID, trust.ChainTrust, trust.UntrustedAcknowledged, requestID); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `UPDATE manual_certificate_profiles SET renewal_csr_cancelled_for=NULL WHERE certificate_id=?`,
			certificateID); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `UPDATE monitored_endpoints SET next_probe_ms=? WHERE certificate_id=?`, store.Ms(now), certificateID); err != nil {
			return err
		}
		if err := s.Audit.CloseAlert(ctx, tx, "certificate", certificateID, cause.ManualCSRReady); err != nil {
			return err
		}
		return s.Audit.AppendTx(ctx, tx, audit.Event{Actor: actor, Action: "version.manual_uploaded", ObjectType: "certificate", ObjectID: certificateID,
			Detail: map[string]any{"version": v.ID, "request": requestID, "fingerprint": v.Fingerprint,
				"chain_trust": trust.ChainTrust, "untrusted_acknowledged": trust.UntrustedAcknowledged}})
	})
	return Version{ID: v.ID, CertificateID: v.CertificateID, Fingerprint: v.Fingerprint, ManualVersionTrust: trust}, err
}

// Keep the generic expiry warning on manual certificates useful even when
// their signer has no automated issuance handler.
func (s *Service) CheckManualExpiry(ctx context.Context, id string, v store.Version) error {
	q := s.DB.SQL()
	if v.NotAfter.Sub(s.Clock.Now()) < 14*24*time.Hour {
		return s.Audit.RaiseAlert(ctx, q, "certificate", id, cause.Expiring, "The newest manual certificate version is due to expire or has expired.")
	}
	return s.Audit.CloseAlert(ctx, q, "certificate", id, cause.Expiring)
}
