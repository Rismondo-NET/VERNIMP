package app

import (
	"crypto/rand"
	"crypto/x509"
	"database/sql"
	"errors"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/erasure"
	"github.com/Rismondo-NET/VERNIMP/internal/keystore"
	"github.com/Rismondo-NET/VERNIMP/internal/pki"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

// A version may lack its key only for a reason that the installation recorded.
func TestSplitKeylessVersions(t *testing.T) {
	seed := prepareRegisterSite(t, store.NewID("test"))
	for name, want := range map[string]string{
		"erased":                  "",
		"requester kept the key":  "",
		"signed by own CA":        "",
		"earlier key of a device": "",
		"device has another key":  "key_missing",
		"certificate deleted":     "",
		"deletion refused":        "", // no record explains it, but nothing uses it either
		"deleted but still there": "key_missing",
		"lost":                    "key_missing",
		"lost and replaced":       "",
		"lost but archived":       "",
		"lost but served":         "key_missing",
		"lost rollback copy":      "key_missing",
		"another version erased":  "key_missing",
		"request for another key": "key_missing",
		"own CA lost the key":     "key_missing",
		"ledger lost":             "erasure_unverified",
	} {
		t.Run(name, func(t *testing.T) {
			ctx := t.Context()
			s := seed.copySite(t)
			ring, err := vault.Load(s.cfg.KEKFile, 1)
			splitCheck(t, err)
			defer ring.Zero()
			keys := &keystore.Keystore{Vault: ring, Clock: s.clk}
			db, err := store.OpenExisting(ctx, s.cfg.Database)
			splitCheck(t, err)
			fillIssuingCAs(t, ctx, db.SQL(), keys)
			cert := store.Certificate{ID: store.NewID("cert"), Name: "Sample", Names: []string{"leaf.example.test"}, CAProfileID: "ca_root", KeyPolicy: string(pki.ECDSAP256), RenewBeforeDays: 30, Environment: store.EnvStaging, Created: s.clk.Now(), DNSProfileIDs: []string{}, ACMEPreauthorizedOnly: true}
			splitCheck(t, store.CreateCertificate(ctx, db.SQL(), cert))
			v := syntheticTransferVersion(t, ctx, db, keys, cert, s.clk.Now().Truncate(time.Second), false)
			splitCheck(t, store.CreateVersion(ctx, db.SQL(), v))
			switch name {
			case "lost and replaced", "lost but served", "lost rollback copy":
				next := syntheticTransferVersion(t, ctx, db, keys, cert, s.clk.Now().Truncate(time.Second).Add(time.Minute), false)
				splitCheck(t, store.CreateVersion(ctx, db.SQL(), next))
				if name != "lost and replaced" {
					splitCheck(t, fillTable(t, ctx, db.SQL(), keys, "connection_profiles"))
					splitCheck(t, fillTable(t, ctx, db.SQL(), keys, "consumers", "id", "con_a"))
					splitCheck(t, fillTable(t, ctx, db.SQL(), keys, "bindings", "id", "bnd_a", "consumer_id", "con_a", "certificate_id", cert.ID))
				}
				if name != "lost and replaced" {
					for i, id := range []string{v.ID, next.ID} {
						if i == 0 && name == "lost but served" {
							continue // only the live check still sees it
						}
						dep := "dep_" + string(rune('a'+i))
						splitCheck(t, fillTable(t, ctx, db.SQL(), keys, "deployments", "id", dep, "consumer_id", "con_a", "certificate_id", cert.ID, "version_id", id,
							"state", "succeeded", "mode", "deploy", "created_ms", i+1))
						splitCheck(t, fillTable(t, ctx, db.SQL(), keys, "deployment_bindings", "deployment_id", dep, "binding_id", "bnd_a", "state", "verified",
							"replaces", "", "replaces_fp", "", "previous", "[]"))
					}
				}
				if name == "lost but served" {
					splitCheck(t, fillTable(t, ctx, db.SQL(), keys, "observations", "deployment_id", "dep_b", "binding_id", "bnd_a", "served_leaf_fp", v.Fingerprint))
				}
			case "lost but archived":
				_, err := db.SQL().ExecContext(ctx, `UPDATE certificates SET archived=1,paused=1 WHERE id=?`, cert.ID)
				splitCheck(t, err)
			}
			record := erasure.Key{SecretID: v.KeySecretID, VersionID: v.ID, Fingerprint: v.Fingerprint}
			switch name {
			case "requester kept the key", "request for another key":
				secret, err := keys.Get(ctx, db.SQL(), v.KeySecretID, v.OrderID, keystore.PurposeCertificateKey)
				splitCheck(t, err)
				key, err := pki.ParsePKCS8(secret)
				secret.Zero()
				splitCheck(t, err)
				if name == "request for another key" {
					key, err = pki.GenerateKey(pki.ECDSAP256)
					splitCheck(t, err)
				}
				der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{DNSNames: cert.Names}, key)
				splitCheck(t, err)
				splitCheck(t, store.SetCertificatePublicCSR(ctx, db.SQL(), cert.ID, der))
			case "signed by own CA", "own CA lost the key":
				_, err := db.SQL().ExecContext(ctx, `INSERT INTO issuing_ca_versions(version_id,generation_id,key_secret_id,serial)
					SELECT ?,id,key_secret_id,'1' FROM issuing_ca_generations LIMIT 1`, v.ID)
				splitCheck(t, err)
				if name == "own CA lost the key" {
					splitCheck(t, fillTable(t, ctx, db.SQL(), keys, "jobs", "id", v.OrderID, "state", "succeeded"))
				}
			case "earlier key of a device", "device has another key":
				// The device renewed since, so the stored request has its new key.
				next, err := pki.GenerateKey(pki.ECDSAP256)
				splitCheck(t, err)
				der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{DNSNames: cert.Names}, next)
				splitCheck(t, err)
				splitCheck(t, store.SetCertificatePublicCSR(ctx, db.SQL(), cert.ID, der))
				leaves, err := pki.ParseCertificatesPEM([]byte(v.LeafPEM))
				splitCheck(t, err)
				hash := pki.SPKIFingerprint(leaves[0])
				if name == "device has another key" {
					hash = strings.Repeat("0", len(hash))
				}
				splitCheck(t, fillTable(t, ctx, db.SQL(), keys, "scep_profiles"))
				splitCheck(t, fillTable(t, ctx, db.SQL(), keys, "scep_requests", "state", "issued", "certificate_id", cert.ID, "version_id", v.ID, "key_hash", hash))
			case "another version erased":
				record.VersionID = store.NewID("ver")
			}
			journal := audit.New(db, s.clk)
			splitCheck(t, db.Tx(ctx, func(tx *sql.Tx) error {
				if slices.Contains([]string{"erased", "another version erased", "ledger lost"}, name) {
					if err := erasure.Record(ctx, tx, db.Path(), keys, journal, []erasure.Key{record}); err != nil {
						return err
					}
					if err := journal.AppendTx(ctx, tx, erasure.ErasedEvent("system:retention", cert.ID, record)); err != nil {
						return err
					}
				}
				if slices.Contains([]string{"certificate deleted", "deletion refused", "deleted but still there"}, name) {
					// As before the record of erased keys existed.
					event := audit.Event{Actor: "usr_admin", Action: "certificate.deleted", ObjectType: "certificate", ObjectID: cert.ID, Detail: map[string]any{"name": cert.Name}}
					if name == "deletion refused" {
						event.Outcome = audit.OutcomeDenied
					}
					if err := journal.AppendTx(ctx, tx, event); err != nil {
						return err
					}
					if name != "deleted but still there" {
						if _, err := tx.ExecContext(ctx, `UPDATE certificates SET archived=1,paused=1 WHERE id=?`, cert.ID); err != nil {
							return err
						}
						if _, err := store.DeleteCertificate(ctx, tx, cert.ID, cert.Name, "certificate_delete"); err != nil {
							return err
						}
					}
				}
				return errors.Join(store.ReleaseKey(ctx, tx, v.KeySecretID), store.DeleteSecret(ctx, tx, v.KeySecretID))
			}))
			splitCheck(t, db.Close())
			if name == "ledger lost" {
				splitCheck(t, os.Remove(s.cfg.Database+erasure.Suffix))
			}
			source, err := store.OpenReadOnly(ctx, s.cfg.Database)
			splitCheck(t, err)
			defer source.Close()
			splitCheck(t, source.Tx(ctx, func(tx *sql.Tx) error {
				found, err := combinedObstacles(ctx, tx, s.cfg.Database, keys)
				splitCheck(t, err)
				if want == "" && len(found.codes) != 0 || want != "" && !slices.Equal(found.codes, []string{want}) {
					t.Fatalf("got %v", found.codes)
				}
				if want == "key_missing" && (len(found.objects[want]) != 1 || !strings.HasPrefix(found.objects[want][0].Label, "Certificate Sample")) {
					t.Fatalf("not named: %v", found.objects)
				}
				if name == "lost" && !strings.Contains(found.objects[want][0].Hint, "More → Edit automatic renewal… → Renew now") {
					t.Fatal("the missing key hint must point to the renewal menu")
				}
				if why := map[string]string{"lost": "It is the current version.", "lost but served": "A verified endpoint of a binding still serves it.",
					"lost rollback copy": "It is the rollback copy of a binding."}[name]; why != "" && found.objects[want][0].Label != "Certificate Sample, version 1: "+why {
					t.Fatalf("reason missing: %v", found.objects)
				}
				return nil
			}))
		})
	}
}
