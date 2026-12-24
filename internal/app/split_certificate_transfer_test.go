package app

import (
	"context"
	"crypto/rand"
	"crypto/x509"
	"database/sql"
	"errors"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/keystore"
	"github.com/Rismondo-NET/VERNIMP/internal/pki"
	"github.com/Rismondo-NET/VERNIMP/internal/splitrecovery"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/tenancy"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

// Exercise the transfer boundary on a synthetic copy. No approval or
// conversion of this inventory is implied by a successful transfer.
func TestSplitCertificateTransfer(t *testing.T) {
	seed := prepareRegisterSite(t, store.NewID("test"))
	for _, name := range []string{"valid", "wrong key", "fingerprint", "serial", "expiry", "extra leaf", "broken chain", "writer drift", "missing version", "shadow"} {
		// What a version records beside its key is history. It is carried as it is.
		carried := name == "valid" || name == "serial" || name == "expiry" || name == "broken chain"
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
			keys := keystore.Keystore{Vault: from, Clock: s.clk}
			db, err := store.OpenExisting(ctx, s.cfg.Database)
			splitCheck(t, err)
			instance, _, err := store.GetInstance(ctx, db.SQL())
			splitCheck(t, err)
			ca := store.CAProfile{ID: store.NewID("ca"), Name: "Sample CA", Environment: store.EnvStaging, DirectoryURL: "https://ca.example.test/directory", Created: s.clk.Now()}
			splitCheck(t, store.CreateCAProfile(ctx, db.SQL(), ca))
			cert := store.Certificate{ID: store.NewID("cert"), Name: "Sample", Names: []string{"leaf.example.test"}, CAProfileID: ca.ID, KeyPolicy: string(pki.ECDSAP256), RenewBeforeDays: 30, Environment: store.EnvStaging, Created: s.clk.Now(), DNSProfileIDs: []string{}, ACMEPreauthorizedOnly: true}
			splitCheck(t, store.CreateCertificate(ctx, db.SQL(), cert))
			var last store.Version
			for i := range 2 {
				at := s.clk.Now().Truncate(time.Second).Add(time.Duration(i-1) * 48 * time.Hour)
				v := syntheticTransferVersion(t, ctx, db, &keys, cert, at, i == 1 && name == "wrong key")
				splitCheck(t, store.CreateVersion(ctx, db.SQL(), v))
				last = v
			}
			mutate := func(q store.Querier, update string) {
				_, err := q.ExecContext(ctx, "UPDATE versions SET "+update+" WHERE id=?", last.ID)
				splitCheck(t, err)
			}
			switch name {
			case "fingerprint":
				mutate(db.SQL(), "fingerprint='unrelated'")
			case "serial":
				mutate(db.SQL(), "serial='other'")
			case "expiry":
				mutate(db.SQL(), "not_after_ms=not_after_ms+1")
			case "extra leaf":
				mutate(db.SQL(), "leaf_pem=leaf_pem||leaf_pem")
			case "broken chain":
				mutate(db.SQL(), "chain_pem='invalid'")
			}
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
				plan, e := store.ReadSplitSecretPlan(ctx, left)
				if e != nil || plan[last.KeySecretID] != store.SplitSecretTenant {
					t.Fatal("unclassified source")
				}
				sourceValid := carried || name == "writer drift" || name == "missing version" || name == "shadow"
				for _, ring := range []*vault.Vault{from, to} {
					unreadable, lost, ok := splitUnreadableKeys(ctx, left, plan, ring, nil, clock.Real().Now())
					if !ok || len(lost) != 0 || (len(unreadable) == 0) != (sourceValid && ring == from) {
						t.Fatal("source validation mismatch")
					}
				}
				blockers, e := combinedBlockers(ctx, left, s.cfg.Database, &keys)
				if e != nil || sourceValid && len(blockers) != 0 || !sourceValid && (len(blockers) != 1 || blockers[0] != "keys_unreadable") {
					t.Fatalf("unexpected blocker codes %v", blockers)
				}
				return dest.Tx(ctx, func(right *sql.Tx) error {
					switch name {
					case "shadow":
						_, err := right.ExecContext(ctx, "CREATE TEMP TABLE versions AS SELECT * FROM main.versions")
						splitCheck(t, err)
						_, err = right.ExecContext(ctx, "UPDATE main.versions SET serial='unrelated' WHERE id=?", last.ID)
						splitCheck(t, err)
					case "writer drift":
						mutate(right, "created_ms=created_ms+1")
					case "missing version":
						_, err := right.ExecContext(ctx, "DELETE FROM versions WHERE id=?", last.ID)
						splitCheck(t, err)
					}
					err := transferSplitSecrets(ctx, left, right, instance, from, to)
					if !carried {
						if err != tenancy.ErrUnavailable {
							t.Fatal("inconsistent certificate accepted")
						}
						return stop
					}
					splitCheck(t, err)
					target := keystore.Keystore{Vault: to, Clock: s.clk}
					versions, e := store.ListVersions(ctx, right, cert.ID)
					if e != nil || len(versions) != 2 {
						t.Fatal("lost version")
					}
					for _, v := range versions {
						value, e := target.Get(ctx, right, v.KeySecretID, v.OrderID, keystore.PurposeCertificateKey)
						splitCheck(t, e)
						signer, e := pki.ParsePKCS8(value)
						value.Zero()
						splitCheck(t, e)
						leaves, e := pki.ParseCertificatesPEM([]byte(v.LeafPEM))
						if e != nil || len(leaves) != 1 || pki.KeyMatchesCertificate(signer, leaves[0]) != nil {
							t.Fatal("incorrect target key")
						}
					}
					if checkSplitVersions(ctx, left, right, plan, from) {
						t.Fatal("old ring accepted after transfer")
					}
					splitCheck(t, splitrecovery.CheckRetainedTenantTables(ctx, left, right))
					cancelled, cancel := context.WithCancel(ctx)
					cancel()
					if splitrecovery.CheckRetainedTenantTables(cancelled, left, right) == nil ||
						splitrecovery.CheckRetainedTenantTables(ctx, right, left) == nil ||
						splitrecovery.CheckRetainedTenantTables(ctx, left, left) == nil {
						t.Fatal("invalid comparison accepted")
					}
					const shadow = "CREATE TEMP TABLE versions AS SELECT * FROM main.versions"
					for _, change := range []string{
						"UPDATE main.versions SET early_replacement=1",
						"UPDATE main.versions SET ca_date_ms=0",
						"UPDATE main.certificates SET paused=1",
						"UPDATE main.ca_profiles SET name='Changed'",
						shadow,
					} {
						_, e = right.ExecContext(ctx, "SAVEPOINT drift")
						splitCheck(t, e)
						_, e = right.ExecContext(ctx, change)
						splitCheck(t, e)
						if change != shadow && !checkSplitVersions(ctx, left, right, plan, to) {
							t.Fatal("case already rejected by version model")
						}
						if splitrecovery.CheckRetainedTenantTables(ctx, left, right) == nil {
							t.Fatal("retained row or schema drift accepted")
						}
						_, e = right.ExecContext(ctx, "ROLLBACK TO drift")
						splitCheck(t, e)
						_, e = right.ExecContext(ctx, "RELEASE drift")
						splitCheck(t, e)
						splitCheck(t, splitrecovery.CheckRetainedTenantTables(ctx, left, right))
					}
					_, e = right.ExecContext(ctx, "UPDATE main.versions SET import_restriction='expired' WHERE id=?", versions[1].ID)
					splitCheck(t, e)
					if checkSplitVersions(ctx, left, right, plan, to) {
						t.Fatal("historical version drift after reseal")
					}
					return stop
				})
			})
			if !errors.Is(result, stop) {
				t.Fatal("rollback boundary missed")
			}
			original, err := keys.Get(ctx, dest.SQL(), last.KeySecretID, last.OrderID, keystore.PurposeCertificateKey)
			original.Zero()
			splitCheck(t, err)
		})
	}
}

func syntheticTransferVersion(t *testing.T, ctx context.Context, db *store.DB, keys *keystore.Keystore, cert store.Certificate, at time.Time, wrong bool) store.Version {
	t.Helper()
	key, err := pki.GenerateKey(pki.ECDSAP256)
	splitCheck(t, err)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(at.Unix()), DNSNames: cert.Names, NotBefore: at, NotAfter: at.Add(24 * time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, key.Public(), key)
	splitCheck(t, err)
	leaf, err := x509.ParseCertificate(der)
	splitCheck(t, err)
	if wrong {
		key, err = pki.GenerateKey(pki.ECDSAP256)
		splitCheck(t, err)
	}
	secret, err := pki.MarshalPKCS8(key)
	splitCheck(t, err)
	defer secret.Zero()
	id := store.NewID("ver")
	order := "import:" + id
	sid, err := keys.Put(ctx, db.SQL(), order, keystore.PurposeCertificateKey, secret)
	splitCheck(t, err)
	return store.Version{ID: id, CertificateID: cert.ID, OrderID: order, KeySecretID: sid, LeafPEM: string(pki.EncodeCertificatesPEM(leaf)), Fingerprint: pki.Fingerprint(leaf), Serial: leaf.SerialNumber.Text(16), NotBefore: leaf.NotBefore, NotAfter: leaf.NotAfter, Created: at}
}
