package app

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"database/sql"
	"errors"
	"math/big"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/keystore"
	"github.com/Rismondo-NET/VERNIMP/internal/pki"
	"github.com/Rismondo-NET/VERNIMP/internal/splitrecovery"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

// Conversion proves custody of every stored key and nothing else about the
// inventory: an issuer, name, state or profile that would not be accepted for a
// new order is still what the installation holds, and is carried as it is.
func TestSplitACMECustody(t *testing.T) {
	seed := prepareRegisterSite(t, store.NewID("test"))
	for _, tc := range []struct {
		name       string
		keyless    bool
		unreadable bool
		lost       bool
		mutate     string
	}{
		{name: "valid"},
		{name: "valid public csr", keyless: true},
		{name: "foreign issuer"},
		{name: "foreign csr", keyless: true, lost: true},
		{name: "keys made on a computer", keyless: true},
		{name: "names", mutate: `UPDATE certificates SET names='["other.example.test"]'`},
		{name: "abandoned order", mutate: `UPDATE acme_orders SET state='abandoned'`},
		{name: "no account url", mutate: `UPDATE ca_profiles SET account_url=''`},
		{name: "another key", unreadable: true, mutate: `UPDATE versions SET fingerprint='unrelated'`},
		{name: "account key envelope", unreadable: true, mutate: `UPDATE secrets SET wrapped_dek=randomblob(length(wrapped_dek)) WHERE purpose='acme-account-key'`},
		{name: "certificate key envelope", unreadable: true, mutate: `UPDATE secrets SET ciphertext=randomblob(length(ciphertext)) WHERE purpose='certificate-key'`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := t.Context()
			s := seed.copySite(t)
			ring, err := vault.Load(s.cfg.KEKFile, 1)
			splitCheck(t, err)
			defer ring.Zero()
			keys := &keystore.Keystore{Vault: ring, Clock: s.clk}
			db, err := store.OpenExisting(ctx, s.cfg.Database)
			splitCheck(t, err)
			syntheticACMEInventory(t, ctx, db, keys, s.clk.Now().Truncate(time.Second), tc.keyless,
				tc.name == "foreign issuer", tc.name == "foreign csr" || tc.name == "keys made on a computer")
			if tc.name == "keys made on a computer" {
				// The stored request is the one of the newest order only.
				var cert string
				splitCheck(t, db.SQL().QueryRowContext(ctx, `SELECT id FROM certificates WHERE name='Sample'`).Scan(&cert))
				computer := store.ConnectionProfile{ID: store.NewID("conn"), Name: "web01", Adapter: "agent", Environment: store.EnvProduction, Created: s.clk.Now()}
				splitCheck(t, store.CreateConnectionProfile(ctx, db.SQL(), computer))
				splitCheck(t, store.SetCertificateLocalKey(ctx, db.SQL(), cert, computer.ID, s.clk.Now()))
			}
			if tc.mutate != "" {
				_, err = db.SQL().ExecContext(ctx, tc.mutate)
				splitCheck(t, err)
			}
			splitCheck(t, db.Close())
			source, err := store.OpenReadOnly(ctx, s.cfg.Database)
			splitCheck(t, err)
			defer source.Close()
			splitCheck(t, source.Tx(ctx, func(tx *sql.Tx) error {
				found, err := combinedObstacles(ctx, tx, s.cfg.Database, keys)
				splitCheck(t, err)
				if tc.unreadable {
					if !slices.Equal(found.codes, []string{"keys_unreadable"}) || len(found.objects["keys_unreadable"]) != 1 || found.objects["keys_unreadable"][0].Label == "" {
						t.Fatalf("lost key custody reported as %v %v", found.codes, found.objects)
					}
				} else if tc.lost {
					if !slices.Equal(found.codes, []string{"key_missing"}) {
						t.Fatalf("unexplained missing key reported as %v", found.codes)
					}
				} else if len(found.codes) != 0 {
					t.Fatalf("stored inventory refused: %v %v", found.codes, found.objects)
				}
				return nil
			}))
		})
	}
}

// The plan commitment must see ACME, binding and key rows, and must stay
// equal across the admission writes it does not cover.
func TestSplitACMEPlanProjection(t *testing.T) {
	seed := prepareRegisterSite(t, store.NewID("test"))
	ctx := t.Context()
	s := seed.copySite(t)
	ring, err := vault.Load(s.cfg.KEKFile, 1)
	splitCheck(t, err)
	defer ring.Zero()
	keys := &keystore.Keystore{Vault: ring, Clock: s.clk}
	db, err := store.OpenExisting(ctx, s.cfg.Database)
	splitCheck(t, err)
	defer db.Close()
	var access string
	splitCheck(t, db.Tx(ctx, func(tx *sql.Tx) error {
		var e error
		access, e = splitrecovery.PlanProjectionSHA256(ctx, tx, seed.installation, seed.adminID)
		return e
	}))
	syntheticACMEInventory(t, ctx, db, keys, s.clk.Now().Truncate(time.Second), false, false, false)
	splitCheck(t, db.Tx(ctx, func(tx *sql.Tx) error {
		digest := func() string {
			out, e := splitrecovery.PlanProjectionSHA256(ctx, tx, seed.installation, seed.adminID)
			splitCheck(t, e)
			return out
		}
		exec := func(query string) {
			if _, e := tx.ExecContext(ctx, query); e != nil {
				t.Fatalf("%s: %v", query, e)
			}
		}
		base := digest()
		if base == access || digest() != base {
			t.Fatal("ACME plan projection missing or unstable")
		}
		for _, change := range []string{
			`UPDATE certificates SET paused=1`,
			`UPDATE acme_orders SET certificate_url='https://ca.example.test/cert/other'`,
			`UPDATE versions SET early_replacement=1`,
			`UPDATE ca_profiles SET contact_email='ops@example.test'`,
			`UPDATE secrets SET created_ms=created_ms+1 WHERE purpose='acme-account-key'`,
			`INSERT INTO jobs(id,kind,idempotency_key,subject_type,subject_id,lock_key,state,params,attempt,next_run_ms,last_error,created_ms,updated_ms)
				VALUES('job_extra','deploy','k-extra','certificate','x','l-extra','succeeded','{}',0,0,'',0,0)`,
		} {
			exec("SAVEPOINT drift")
			exec(change)
			changed := digest()
			exec("ROLLBACK TO drift")
			exec("RELEASE drift")
			if changed == base {
				t.Fatalf("plan projection ignores %q", change)
			}
		}
		if digest() != base {
			t.Fatal("rollback not restored")
		}
		return nil
	}))
}

// syntheticACMEInventory writes one ACME profile with a sealed account key,
// one valid order and its version: a leaf signed by a test intermediate, with
// the order key or, if keyless, a public CSR. All names are invented.
func syntheticACMEInventory(t *testing.T, ctx context.Context, db *store.DB, keys *keystore.Keystore, at time.Time, keyless, foreignIssuer, foreignCSR bool) string {
	t.Helper()
	q := db.SQL()
	ca := store.CAProfile{ID: store.NewID("ca"), Name: "Sample ACME", Environment: store.EnvProduction,
		DirectoryURL: "https://ca.example.test/directory", Source: "acme", Created: at.Add(-time.Hour)}
	splitCheck(t, store.CreateCAProfile(ctx, q, ca))
	account, err := pki.GenerateKey(pki.ECDSAP256)
	splitCheck(t, err)
	sealed, err := pki.MarshalPKCS8(account)
	splitCheck(t, err)
	sid, err := keys.Put(ctx, q, ca.ID, keystore.PurposeAccountKey, sealed)
	sealed.Zero()
	splitCheck(t, err)
	ok, err := store.SetCAAccountKey(ctx, q, ca.ID, sid)
	if err != nil || !ok {
		t.Fatal("account key not set")
	}
	_, err = q.ExecContext(ctx, `UPDATE ca_profiles SET account_url='https://ca.example.test/acct/1' WHERE id=?`, ca.ID)
	splitCheck(t, err)
	cert := store.Certificate{ID: store.NewID("cert"), Name: "Sample", Names: []string{"www.example.test", "example.test"},
		CAProfileID: ca.ID, KeyPolicy: string(pki.ECDSAP256), RenewBeforeDays: 30, Environment: store.EnvProduction,
		Created: at.Add(-time.Hour), DNSProfileIDs: []string{}, ACMEPreauthorizedOnly: true}
	splitCheck(t, store.CreateCertificate(ctx, q, cert))

	root, rootKey := syntheticACMEIssuer(t, nil, nil, "Sample Root", at)
	inter, interKey := syntheticACMEIssuer(t, root, rootKey, "Sample Issuer", at)
	signer, signerCert := interKey, inter
	if foreignIssuer {
		other, otherKey := syntheticACMEIssuer(t, root, rootKey, "Sample Issuer", at)
		signer, signerCert = otherKey, other
	}
	leafKey, err := pki.GenerateKey(pki.ECDSAP256)
	splitCheck(t, err)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(at.Unix()), Subject: pkix.Name{CommonName: "www.example.test"},
		DNSNames: []string{"example.test", "www.example.test"}, NotBefore: at.Add(-time.Minute), NotAfter: at.Add(90 * 24 * time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, tpl, signerCert, leafKey.Public(), signer)
	splitCheck(t, err)
	leaf, err := x509.ParseCertificate(der)
	splitCheck(t, err)

	orderID := store.NewID("ord")
	keyID := ""
	if keyless {
		csrKey := leafKey
		if foreignCSR {
			csrKey, err = pki.GenerateKey(pki.ECDSAP256)
			splitCheck(t, err)
		}
		csr, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{DNSNames: cert.Names}, csrKey)
		splitCheck(t, err)
		splitCheck(t, store.SetCertificatePublicCSR(ctx, q, cert.ID, csr))
	} else {
		secret, err := pki.MarshalPKCS8(leafKey)
		splitCheck(t, err)
		keyID, err = keys.Put(ctx, q, orderID, keystore.PurposeCertificateKey, secret)
		secret.Zero()
		splitCheck(t, err)
	}
	_, err = q.ExecContext(ctx, `INSERT INTO acme_orders(id,certificate_id,job_id,ca_profile_id,state,key_secret_id,created_ms,updated_ms,directory_url,account_url)
		VALUES(?,?,?,?,'valid',?,?,?,?,?)`, orderID, cert.ID, store.NewID("job"), ca.ID, keyID, store.Ms(at), store.Ms(at), ca.DirectoryURL, "https://ca.example.test/acct/1")
	splitCheck(t, err)
	v := store.Version{ID: store.NewID("ver"), CertificateID: cert.ID, OrderID: orderID, KeySecretID: keyID,
		LeafPEM: string(pki.EncodeCertificatesPEM(leaf)), ChainPEM: string(pki.EncodeCertificatesPEM(inter, root)),
		Fingerprint: pki.Fingerprint(leaf), Serial: leaf.SerialNumber.Text(16), NotBefore: leaf.NotBefore, NotAfter: leaf.NotAfter, Created: at}
	splitCheck(t, store.CreateVersion(ctx, q, v))
	return orderID
}

func syntheticACMEIssuer(t *testing.T, parent *x509.Certificate, parentKey crypto.Signer, name string, at time.Time) (*x509.Certificate, crypto.Signer) {
	t.Helper()
	key, err := pki.GenerateKey(pki.ECDSAP256)
	splitCheck(t, err)
	serial, err := rand.Int(rand.Reader, big.NewInt(1<<62))
	splitCheck(t, err)
	tpl := &x509.Certificate{SerialNumber: serial, Subject: pkix.Name{CommonName: name}, NotBefore: at.Add(-24 * time.Hour),
		NotAfter: at.Add(365 * 24 * time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	signer, issuer := crypto.Signer(key), tpl
	if parent != nil {
		signer, issuer = parentKey, parent
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, issuer, key.Public(), signer)
	splitCheck(t, err)
	c, err := x509.ParseCertificate(der)
	splitCheck(t, err)
	return c, key
}

// Rewrap an ACME inventory on a synthetic copy and check that the account
// key and both kinds of version still open, or are refused, with each ring.
func TestSplitACMETransfer(t *testing.T) {
	seed := prepareRegisterSite(t, store.NewID("test"))
	for _, name := range []string{"keyed", "public csr", "writer account drift"} {
		t.Run(name, func(t *testing.T) {
			ctx := t.Context()
			s := seed.copySite(t)
			from, err := vault.Load(s.cfg.KEKFile, 1)
			splitCheck(t, err)
			defer from.Zero()
			var material [vault.KeySize]byte
			_, err = rand.Read(material[:])
			splitCheck(t, err)
			to, err := vault.New(1, material[:])
			clear(material[:])
			splitCheck(t, err)
			defer to.Zero()
			keys := &keystore.Keystore{Vault: from, Clock: s.clk}
			db, err := store.OpenExisting(ctx, s.cfg.Database)
			splitCheck(t, err)
			instance, _, err := store.GetInstance(ctx, db.SQL())
			splitCheck(t, err)
			syntheticACMEInventory(t, ctx, db, keys, s.clk.Now().Truncate(time.Second), name == "public csr", false, false)
			splitCheck(t, db.Close())
			data, err := os.ReadFile(s.cfg.Database)
			splitCheck(t, err)
			path := filepath.Join(t.TempDir(), "copy.db")
			splitCheck(t, os.WriteFile(path, data, 0600))
			clear(data)
			source, err := store.OpenReadOnly(ctx, s.cfg.Database)
			splitCheck(t, err)
			defer source.Close()
			dest, err := store.OpenExisting(ctx, path)
			splitCheck(t, err)
			defer dest.Close()
			stop := errors.New("stop before flip")
			result := source.Tx(ctx, func(left *sql.Tx) error {
				return dest.Tx(ctx, func(right *sql.Tx) error {
					if name == "writer account drift" {
						if _, e := right.ExecContext(ctx, `UPDATE ca_profiles SET account_url='https://ca.example.test/acct/2'`); e != nil {
							t.Fatal(e)
						}
					}
					err := transferSplitSecrets(ctx, left, right, instance, from, to)
					if name == "writer account drift" {
						if err == nil {
							t.Fatal("drifted account accepted")
						}
						return stop
					}
					splitCheck(t, err)
					if !checkSplitACMEAccounts(ctx, left, right, to) || checkSplitACMEAccounts(ctx, left, right, from) {
						t.Fatal("account key not rewrapped to the cell ring")
					}
					return stop
				})
			})
			if !errors.Is(result, stop) {
				t.Fatalf("rollback boundary missed: %v", result)
			}
		})
	}
}
