package app

import (
	"crypto"
	"crypto/x509"
	"crypto/x509/pkix"
	"database/sql"
	"math/big"
	"net"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/keystore"
	"github.com/Rismondo-NET/VERNIMP/internal/pki"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

// Reuses the staging upload fixture and rewrites only the rows manualOK
// reads, each inside a savepoint. Every certificate and name is invented.
func TestSplitManualEnvironmentsAndHistory(t *testing.T) {
	t.Parallel()
	s, _, v := manualSite(t)
	db, err := store.OpenExisting(t.Context(), s.cfg.Database)
	splitCheck(t, err)
	defer db.Close()
	ring, err := vault.Load(s.cfg.KEKFile, 1)
	splitCheck(t, err)
	defer ring.Zero()
	src := splitPreviewSource{usedLocal: true, keys: &keystore.Keystore{Vault: ring}}
	ctx := t.Context()
	splitCheck(t, db.Tx(ctx, func(tx *sql.Tx) error {
		checkManualEnvironmentVariants(t, src, tx, v)
		return nil
	}))
}

func checkManualEnvironmentVariants(t *testing.T, src splitPreviewSource, tx *sql.Tx, v store.Version) {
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
	now := v.Created.Truncate(time.Second)
	root := manualTestIssuer(t, now, 1, nil)
	other := manualTestIssuer(t, now, 2, nil)
	mid := manualTestIssuer(t, now, 3, &root)
	fp := func(s manualTestSigner) string { return pki.SPKIFingerprint(s.cert) }
	exec := func(t *testing.T, stmt string, args ...any) {
		t.Helper()
		r, err := tx.ExecContext(ctx, stmt, args...)
		splitCheck(t, err)
		if n, err := r.RowsAffected(); err != nil || n < 1 {
			t.Fatal("variant changed no row")
		}
	}
	serial := int64(100)
	leafFor := func(t *testing.T, signer manualTestSigner, public crypto.PublicKey, subject pkix.Name, dns []string, ips []net.IP) *x509.Certificate {
		t.Helper()
		serial++
		return signer.issue(t, &x509.Certificate{SerialNumber: big.NewInt(serial), Subject: subject, DNSNames: dns, IPAddresses: ips,
			NotBefore: now.Add(-time.Hour), NotAfter: now.Add(80 * 24 * time.Hour), ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}, public)
	}
	setVersion := func(t *testing.T, id string, leaf *x509.Certificate, chain ...*x509.Certificate) {
		t.Helper()
		exec(t, `UPDATE versions SET leaf_pem=?,chain_pem=?,fingerprint=?,serial=?,not_before_ms=?,not_after_ms=? WHERE id=?`,
			string(pki.EncodeCertificatesPEM(leaf)), string(pki.EncodeCertificatesPEM(chain...)), pki.Fingerprint(leaf),
			leaf.SerialNumber.Text(16), store.Ms(leaf.NotBefore), store.Ms(leaf.NotAfter), id)
	}
	setEnvironment := func(t *testing.T, env string) {
		t.Helper()
		_, err := tx.ExecContext(ctx, `INSERT INTO ca_profiles(id,name,directory_url,environment,source,created_ms)
			VALUES(?,?,'',?,'manual',?) ON CONFLICT(id) DO NOTHING`, "manual-csr-"+env, "Manual CSR ("+env+")", env, store.Ms(now))
		splitCheck(t, err)
		exec(t, "UPDATE certificates SET environment=?,ca_profile_id=? WHERE id=?", env, "manual-csr-"+env, v.CertificateID)
	}
	setTrust := func(t *testing.T, trust string, acknowledged bool) {
		t.Helper()
		exec(t, "UPDATE manual_certificate_requests SET chain_trust=?,untrusted_acknowledged=? WHERE id=?", trust, acknowledged, v.OrderID)
	}
	keys := keystore.Keystore{Vault: src.keys.Vault, Clock: clock.NewFake(now)}
	// addRequest seals a fresh key for a new completed request, as the
	// upload does, and stores its version with the given leaf and chain.
	addRequest := func(t *testing.T, cert string, signer crypto.Signer, csrDER []byte, leaf *x509.Certificate, chain ...*x509.Certificate) {
		t.Helper()
		id := store.NewID("csr")
		raw, err := pki.MarshalPKCS8(signer)
		splitCheck(t, err)
		secretID, err := keys.Put(ctx, tx, id, keystore.PurposeCertificateKey, raw)
		raw.Zero()
		splitCheck(t, err)
		version := store.Version{ID: store.NewID("ver"), CertificateID: cert, OrderID: id, KeySecretID: secretID,
			LeafPEM: string(pki.EncodeCertificatesPEM(leaf)), ChainPEM: string(pki.EncodeCertificatesPEM(chain...)),
			Fingerprint: pki.Fingerprint(leaf), NotBefore: leaf.NotBefore, NotAfter: leaf.NotAfter,
			Serial: leaf.SerialNumber.Text(16), Created: now.Add(time.Second)}
		splitCheck(t, store.CreateVersion(ctx, tx, version))
		exec(t, `INSERT INTO manual_certificate_requests(id,certificate_id,csr_der,key_secret_id,created_ms,version_id,chain_trust,untrusted_acknowledged)
			VALUES(?,?,?,?,?,?,?,0)`, id, cert, csrDER, secretID, store.Ms(now), version.ID, store.ManualTrustEnvironment)
	}
	public := key.Public()
	names := csr.DNSNames
	cases := []struct {
		name    string
		anchors authz.IssuingCAAnchors
		valid   bool
		apply   func(t *testing.T)
	}{
		{"production-root-anchor", authz.IssuingCAAnchors{Production: []string{fp(root)}}, true, func(t *testing.T) {
			setEnvironment(t, store.EnvProduction)
			setTrust(t, store.ManualTrustSystem, false)
			setVersion(t, v.ID, leafFor(t, root, public, csr.Subject, names, nil), root.cert)
		}},
		// The default classification of an unknown root is production. It
		// must never stand in for an explicitly configured anchor.
		{"production-default-only", authz.IssuingCAAnchors{}, false, func(t *testing.T) {
			setEnvironment(t, store.EnvProduction)
			setTrust(t, store.ManualTrustSystem, false)
			setVersion(t, v.ID, leafFor(t, root, public, csr.Subject, names, nil), root.cert)
		}},
		{"production-other-anchor", authz.IssuingCAAnchors{Production: []string{fp(other)}}, false, func(t *testing.T) {
			setEnvironment(t, store.EnvProduction)
			setTrust(t, store.ManualTrustSystem, false)
			setVersion(t, v.ID, leafFor(t, root, public, csr.Subject, names, nil), root.cert)
		}},
		{"production-staging-anchor", authz.IssuingCAAnchors{Staging: []string{fp(root)}}, false, func(t *testing.T) {
			setEnvironment(t, store.EnvProduction)
			setTrust(t, store.ManualTrustSystem, false)
			setVersion(t, v.ID, leafFor(t, root, public, csr.Subject, names, nil), root.cert)
		}},
		{"production-overlapping-anchor", authz.IssuingCAAnchors{Staging: []string{fp(root)}, Production: []string{fp(root)}}, false, func(t *testing.T) {
			setEnvironment(t, store.EnvProduction)
			setTrust(t, store.ManualTrustSystem, false)
			setVersion(t, v.ID, leafFor(t, root, public, csr.Subject, names, nil), root.cert)
		}},
		{"production-intermediate-anchor-without-root", authz.IssuingCAAnchors{Production: []string{fp(mid)}}, true, func(t *testing.T) {
			setEnvironment(t, store.EnvProduction)
			setTrust(t, store.ManualTrustSystem, false)
			setVersion(t, v.ID, leafFor(t, mid, public, csr.Subject, names, nil), mid.cert)
		}},
		{"production-root-anchor-through-intermediate", authz.IssuingCAAnchors{Production: []string{fp(root)}}, true, func(t *testing.T) {
			setEnvironment(t, store.EnvProduction)
			setTrust(t, store.ManualTrustSystem, false)
			setVersion(t, v.ID, leafFor(t, mid, public, csr.Subject, names, nil), mid.cert, root.cert)
		}},
		{"production-staging-intermediate", authz.IssuingCAAnchors{Production: []string{fp(root)}, Staging: []string{fp(mid)}}, false, func(t *testing.T) {
			setEnvironment(t, store.EnvProduction)
			setTrust(t, store.ManualTrustSystem, false)
			setVersion(t, v.ID, leafFor(t, mid, public, csr.Subject, names, nil), mid.cert, root.cert)
		}},
		{"production-acknowledged-untrusted", authz.IssuingCAAnchors{Production: []string{fp(root)}}, true, func(t *testing.T) {
			setEnvironment(t, store.EnvProduction)
			setTrust(t, store.ManualTrustUntrusted, true)
			setVersion(t, v.ID, leafFor(t, root, public, csr.Subject, names, nil), root.cert)
		}},
		{"production-unacknowledged-untrusted", authz.IssuingCAAnchors{Production: []string{fp(root)}}, false, func(t *testing.T) {
			setEnvironment(t, store.EnvProduction)
			setTrust(t, store.ManualTrustUntrusted, false)
			setVersion(t, v.ID, leafFor(t, root, public, csr.Subject, names, nil), root.cert)
		}},
		{"production-environment-trust", authz.IssuingCAAnchors{Production: []string{fp(root)}}, false, func(t *testing.T) {
			setEnvironment(t, store.EnvProduction)
			setVersion(t, v.ID, leafFor(t, root, public, csr.Subject, names, nil), root.cert)
		}},
		{"production-without-chain", authz.IssuingCAAnchors{Production: []string{fp(root)}}, false, func(t *testing.T) {
			setEnvironment(t, store.EnvProduction)
			setTrust(t, store.ManualTrustSystem, false)
			setVersion(t, v.ID, leafFor(t, root, public, csr.Subject, names, nil))
		}},
		{"production-label-on-staging-certificate", authz.IssuingCAAnchors{Production: []string{fp(root)}}, false, func(t *testing.T) {
			setTrust(t, store.ManualTrustSystem, false)
			setVersion(t, v.ID, leafFor(t, root, public, csr.Subject, names, nil), root.cert)
		}},
		{"lab", authz.IssuingCAAnchors{Lab: []string{fp(root)}}, true, func(t *testing.T) {
			setEnvironment(t, store.EnvLab)
			setVersion(t, v.ID, leafFor(t, root, public, csr.Subject, names, nil), root.cert)
		}},
		{"lab-with-staging-anchor", authz.IssuingCAAnchors{Staging: []string{fp(root)}}, false, func(t *testing.T) {
			setEnvironment(t, store.EnvLab)
			setVersion(t, v.ID, leafFor(t, root, public, csr.Subject, names, nil), root.cert)
		}},
		{"staging-unlisted-intermediate", authz.IssuingCAAnchors{Staging: []string{fp(root)}}, true, func(t *testing.T) {
			setVersion(t, v.ID, leafFor(t, mid, public, csr.Subject, names, nil), mid.cert, root.cert)
		}},
		{"staging-intermediate-listed-for-production", authz.IssuingCAAnchors{Staging: []string{fp(root)}, Production: []string{fp(mid)}}, false, func(t *testing.T) {
			setVersion(t, v.ID, leafFor(t, mid, public, csr.Subject, names, nil), mid.cert, root.cert)
		}},
		{"staging-reordered-chain", authz.IssuingCAAnchors{Staging: []string{fp(root)}}, false, func(t *testing.T) {
			setVersion(t, v.ID, leafFor(t, mid, public, csr.Subject, names, nil), root.cert, mid.cert)
		}},
		{"pending-request", authz.IssuingCAAnchors{Staging: []string{fp(root)}}, false, func(t *testing.T) {
			setVersion(t, v.ID, leafFor(t, root, public, csr.Subject, names, nil), root.cert)
			exec(t, `INSERT INTO manual_certificate_requests(id,certificate_id,csr_der,key_secret_id,created_ms) VALUES(?,?,?,?,?)`,
				store.NewID("csr"), v.CertificateID, der, v.KeySecretID, store.Ms(now))
		}},
		{"version-without-request", authz.IssuingCAAnchors{Staging: []string{fp(root)}}, false, func(t *testing.T) {
			leaf := leafFor(t, root, public, csr.Subject, names, nil)
			setVersion(t, v.ID, leaf, root.cert)
			orphan := leafFor(t, root, public, csr.Subject, names, nil)
			splitCheck(t, store.CreateVersion(ctx, tx, store.Version{ID: store.NewID("ver"), CertificateID: v.CertificateID, OrderID: store.NewID("csr"),
				KeySecretID: v.KeySecretID, LeafPEM: string(pki.EncodeCertificatesPEM(orphan)), ChainPEM: string(pki.EncodeCertificatesPEM(root.cert)),
				Fingerprint: pki.Fingerprint(orphan), NotBefore: orphan.NotBefore, NotAfter: orphan.NotAfter,
				Serial: orphan.SerialNumber.Text(16), Created: now.Add(time.Second)}))
		}},
		// A renewal: a second completed request with its own key and CSR.
		{"renewal", authz.IssuingCAAnchors{Staging: []string{fp(root)}}, true, func(t *testing.T) {
			setVersion(t, v.ID, leafFor(t, root, public, csr.Subject, names, nil), root.cert)
			next, err := pki.GenerateKey(pki.ECDSAP256)
			splitCheck(t, err)
			raw, err := pki.NewManualCSR(next, names, pkix.Name{})
			splitCheck(t, err)
			addRequest(t, v.CertificateID, next, raw, leafFor(t, mid, next.Public(), csr.Subject, names, nil), mid.cert, root.cert)
		}},
		{"renewal-reusing-previous-key", authz.IssuingCAAnchors{Staging: []string{fp(root)}}, false, func(t *testing.T) {
			setVersion(t, v.ID, leafFor(t, root, public, csr.Subject, names, nil), root.cert)
			next, err := pki.GenerateKey(pki.ECDSAP256)
			splitCheck(t, err)
			raw, err := pki.NewManualCSR(next, names, pkix.Name{})
			splitCheck(t, err)
			addRequest(t, v.CertificateID, next, raw, leafFor(t, root, public, csr.Subject, names, nil), root.cert)
		}},
		// A second certificate with an RSA key, a profile subject, a wildcard
		// and an IP name; the CA returns the SANs in another order.
		{"second-certificate-rsa-sans", authz.IssuingCAAnchors{Staging: []string{fp(root)}}, true, func(t *testing.T) {
			setVersion(t, v.ID, leafFor(t, root, public, csr.Subject, names, nil), root.cert)
			id := store.NewID("cert")
			sans := []string{"service.example.test", "*.service.example.test", "192.0.2.10"}
			splitCheck(t, store.CreateCertificate(ctx, tx, store.Certificate{ID: id, Name: "Second sample", Names: sans,
				KeyPolicy: string(pki.RSA3072), Environment: store.EnvStaging, CAProfileID: "manual-csr-staging", RenewBeforeDays: 30, Created: now}))
			exec(t, "INSERT INTO manual_certificate_profiles(certificate_id,subject) VALUES(?,?)", id,
				`{"commonName":"","organization":"Example","organizationalUnit":"","country":"","province":"","locality":""}`)
			signer, err := pki.GenerateKey(pki.RSA3072)
			splitCheck(t, err)
			raw, err := pki.NewManualCSR(signer, sans, pkix.Name{Organization: []string{"Example"}})
			splitCheck(t, err)
			request, err := x509.ParseCertificateRequest(raw)
			splitCheck(t, err)
			leaf := leafFor(t, root, signer.Public(), request.Subject, []string{sans[1], sans[0]}, []net.IP{net.ParseIP(sans[2])})
			addRequest(t, id, signer, raw, leaf, root.cert)
		}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			_, err := tx.ExecContext(ctx, "SAVEPOINT environment")
			splitCheck(t, err)
			defer func() {
				_, err := tx.ExecContext(ctx, "ROLLBACK TO environment; RELEASE environment")
				splitCheck(t, err)
			}()
			c.apply(t)
			candidate := src
			candidate.anchors = c.anchors
			if candidate.manualOK(ctx, tx) != c.valid {
				t.Fatal("unexpected manual evidence decision")
			}
			if c.valid {
				// The same state without the usedLocal selection stays refused.
				candidate.usedLocal = false
				if candidate.manualOK(ctx, tx) {
					t.Fatal("manual evidence accepted without the used-local selection")
				}
			}
		})
	}
}
