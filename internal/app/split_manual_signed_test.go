package app

import (
	"crypto"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"database/sql"
	"math/big"
	"net"
	"net/url"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/keystore"
	"github.com/Rismondo-NET/VERNIMP/internal/pki"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

type manualTestSigner struct {
	cert *x509.Certificate
	key  crypto.Signer
}

func (s manualTestSigner) issue(t *testing.T, template *x509.Certificate, public crypto.PublicKey) *x509.Certificate {
	t.Helper()
	der, err := x509.CreateCertificate(rand.Reader, template, s.cert, public, s.key)
	splitCheck(t, err)
	cert, err := x509.ParseCertificate(der)
	splitCheck(t, err)
	return cert
}

func manualTestIssuer(t *testing.T, now time.Time, serial int64, parent *manualTestSigner) manualTestSigner {
	t.Helper()
	key, err := pki.GenerateKey(pki.ECDSAP256)
	splitCheck(t, err)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: "Sample CA"},
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign, NotBefore: now.Add(-7 * 24 * time.Hour), NotAfter: now.Add(365 * 24 * time.Hour)}
	if parent == nil {
		parent = &manualTestSigner{tpl, key}
	} else {
		tpl.Subject.CommonName = "Sample intermediate"
	}
	cert := parent.issue(t, tpl, key.Public())
	issuer := parent.cert
	if issuer == tpl {
		issuer = cert
	}
	splitCheck(t, cert.CheckSignatureFrom(issuer))
	return manualTestSigner{cert, key}
}

// Replace only the rows read by manualOK, inside a savepoint. Never rewrite
// audit history. The store's relational checks and real audit are exercised
// separately by the installation test.
func checkManualSignedVariants(t *testing.T, src splitPreviewSource, tx *sql.Tx, v store.Version) {
	t.Helper()
	ctx := t.Context()
	secret, err := src.keys.Get(ctx, tx, v.KeySecretID, v.OrderID, keystore.PurposeCertificateKey)
	splitCheck(t, err)
	key, err := pki.ParsePKCS8(secret)
	secret.Zero()
	splitCheck(t, err)
	var der []byte
	splitCheck(t, tx.QueryRowContext(ctx, "SELECT csr_der FROM manual_certificate_requests WHERE id=?", v.OrderID).Scan(&der))
	csr, err := x509.ParseCertificateRequest(der)
	splitCheck(t, err)
	splitCheck(t, csr.CheckSignature())
	now := v.Created.Truncate(time.Second)
	root := manualTestIssuer(t, now, 1, nil)
	other := manualTestIssuer(t, now, 2, nil)
	mid := manualTestIssuer(t, now, 3, &root)
	for i, name := range []string{"valid", "production", "lab", "intermediate", "extra-root", "wrong-signer", "other-key", "extra-dns", "ip", "email", "uri", "csr-subject", "future", "expired", "ca-leaf"} {
		t.Run(name, func(t *testing.T) {
			_, err := tx.ExecContext(ctx, "SAVEPOINT signed")
			splitCheck(t, err)
			defer func() {
				_, err := tx.ExecContext(ctx, "ROLLBACK TO signed; RELEASE signed")
				splitCheck(t, err)
			}()
			update := func(stmt string, args ...any) {
				t.Helper()
				r, err := tx.ExecContext(ctx, stmt, args...)
				splitCheck(t, err)
				if n, err := r.RowsAffected(); err != nil || n != 1 {
					t.Fatal("missing variant row")
				}
			}
			candidate := src
			anchor := pki.SPKIFingerprint(root.cert)
			candidate.anchors = authz.IssuingCAAnchors{Staging: []string{anchor}}
			class := store.EnvStaging
			tpl := &x509.Certificate{SerialNumber: big.NewInt(int64(i) + 10), Subject: csr.Subject, DNSNames: []string{csr.DNSNames[0]},
				NotBefore: now.Add(-time.Hour), NotAfter: now.Add(80 * 24 * time.Hour), ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
			signer := root
			public := key.Public()
			chain := []*x509.Certificate{root.cert}
			switch name {
			case "production":
				// An unknown anchor is classified as production by default.
				// Without an explicit production anchor that is never enough,
				// and the certificate itself is staging.
				candidate.anchors = authz.IssuingCAAnchors{Staging: []string{pki.SPKIFingerprint(other.cert)}}
				class = store.EnvProduction
			case "lab":
				candidate.anchors = authz.IssuingCAAnchors{Lab: []string{anchor}}
				class = store.EnvLab
			case "intermediate":
				signer = mid
				chain = []*x509.Certificate{mid.cert, root.cert}
				candidate.anchors.Staging = append(candidate.anchors.Staging, pki.SPKIFingerprint(mid.cert))
			case "extra-root":
				chain = append(chain, other.cert)
				candidate.anchors.Staging = append(candidate.anchors.Staging, pki.SPKIFingerprint(other.cert))
			case "wrong-signer":
				signer = other
			case "other-key":
				// Keep the sealed key and leaf consistent. Only the original
				// signed CSR still names the previous key.
				fresh, err := pki.GenerateKey(pki.ECDSAP256)
				splitCheck(t, err)
				public = fresh.Public()
				raw, err := pki.MarshalPKCS8(fresh)
				splitCheck(t, err)
				sealed, err := src.keys.Vault.Seal(v.OrderID, keystore.PurposeCertificateKey, raw)
				raw.Zero()
				splitCheck(t, err)
				update("UPDATE secrets SET key_version=?,wrapped_dek=?,ciphertext=? WHERE id=?", sealed.KeyVersion, sealed.WrappedDEK, sealed.Ciphertext, v.KeySecretID)
			case "extra-dns":
				tpl.DNSNames = append(tpl.DNSNames, "additional.example.test")
			case "ip":
				tpl.IPAddresses = []net.IP{net.IPv4(192, 0, 2, 8)}
			case "email":
				tpl.EmailAddresses = []string{"sample@example.test"}
			case "uri":
				tpl.URIs = []*url.URL{{Scheme: "https", Host: "manual.example.test"}}
			case "csr-subject":
				request := &x509.CertificateRequest{Subject: pkix.Name{CommonName: csr.Subject.CommonName, Organization: []string{"Example"}}, DNSNames: csr.DNSNames}
				raw, err := x509.CreateCertificateRequest(rand.Reader, request, key)
				splitCheck(t, err)
				altered, err := x509.ParseCertificateRequest(raw)
				splitCheck(t, err)
				splitCheck(t, altered.CheckSignature())
				if len(altered.Subject.Names) != 2 {
					t.Fatal("missing second CSR attribute")
				}
				update("UPDATE manual_certificate_requests SET csr_der=? WHERE id=?", raw, v.OrderID)
			case "future":
				tpl.NotBefore = now.Add(time.Hour)
			case "expired":
				tpl.NotBefore = now.Add(-48 * time.Hour)
				tpl.NotAfter = now.Add(-time.Hour)
			case "ca-leaf":
				tpl.IsCA = true
				tpl.BasicConstraintsValid = true
				tpl.KeyUsage = x509.KeyUsageCertSign
			}
			leaf := signer.issue(t, tpl, public)
			splitCheck(t, leaf.CheckSignatureFrom(signer.cert))
			if (pki.PublicKeyMatchesCertificate(csr.PublicKey, leaf) != nil) != (name == "other-key") {
				t.Fatal("unexpected CSR key binding")
			}
			roots := x509.NewCertPool()
			roots.AddCert(root.cert)
			intermediates := x509.NewCertPool()
			if name == "intermediate" {
				intermediates.AddCert(mid.cert)
			}
			_, verifyErr := leaf.Verify(x509.VerifyOptions{Roots: roots, Intermediates: intermediates, CurrentTime: v.Created, DNSName: csr.DNSNames[0]})
			if (verifyErr != nil) != (name == "future" || name == "expired" || name == "wrong-signer") {
				t.Fatal("unexpected test chain or validity")
			}
			pem := string(pki.EncodeCertificatesPEM(chain...))
			env := authz.Environments{IssuingCAAnchors: candidate.anchors}
			got, err := env.IssuingCAEnvironment(ctx, tx, pem)
			splitCheck(t, err)
			if got != class {
				t.Fatal("wrong test anchor classification")
			}
			update(`UPDATE versions SET leaf_pem=?,chain_pem=?,fingerprint=?,serial=?,not_before_ms=?,not_after_ms=? WHERE id=?`,
				string(pki.EncodeCertificatesPEM(leaf)), pem, pki.Fingerprint(leaf), leaf.SerialNumber.Text(16), store.Ms(leaf.NotBefore), store.Ms(leaf.NotAfter), v.ID)
			version, err := store.GetVersion(ctx, tx, v.ID)
			splitCheck(t, err)
			if !checkSplitLeaf(ctx, tx, src.keys.Vault, version) {
				t.Fatal("inconsistent signed leaf metadata or sealed key")
			}
			// A completed upload through an intermediate is a valid case the
			// single-issuer check used to exclude on purpose.
			if candidate.manualOK(ctx, tx) != (name == "valid" || name == "intermediate") {
				t.Fatal("unexpected signed manual evidence decision")
			}
		})
	}
}
