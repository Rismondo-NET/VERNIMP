package discovery

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"database/sql"
	"encoding/asn1"
	"math/big"
	"path/filepath"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

func TestCTTBSKeepsEncodedIssuerAndNonCTFields(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	marshal := func(value any) []byte {
		t.Helper()
		raw, err := asn1.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	now := time.Date(2026, 12, 10, 0, 0, 0, 0, time.UTC)
	sign := func(tpl, parent *x509.Certificate) *x509.Certificate {
		t.Helper()
		der, err := x509.CreateCertificate(rand.Reader, tpl, parent, &key.PublicKey, key)
		if err != nil {
			t.Fatal(err)
		}
		leaf, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatal(err)
		}
		return leaf
	}
	makeIssuer := func(tag int) *x509.Certificate {
		rn := pkix.RDNSequence{{{Type: asn1.ObjectIdentifier{2, 5, 4, 3},
			Value: asn1.RawValue{Tag: tag, Bytes: []byte("Test issuer")}}}}
		tpl := &x509.Certificate{SerialNumber: big.NewInt(1), RawSubject: marshal(rn),
			NotBefore: now, NotAfter: now.Add(48 * time.Hour), SubjectKeyId: []byte{1, 2, 3},
			IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
		return sign(tpl, tpl)
	}
	issuer, alternate := makeIssuer(asn1.TagPrintableString), makeIssuer(asn1.TagUTF8String)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(42), Subject: pkix.Name{CommonName: "example.test"},
		DNSNames: []string{"example.test"}, NotBefore: now, NotAfter: now.Add(time.Hour)}
	tpl.ExtraExtensions = []pkix.Extension{{Id: ctSCTList, Value: marshal([]byte{0, 0})}}
	final := sign(tpl, issuer)
	tpl.ExtraExtensions = []pkix.Extension{{Id: ctPoison, Critical: true, Value: marshal(asn1.RawValue{Tag: asn1.TagNull})}}
	precert, differentEncoding := sign(tpl, issuer), sign(tpl, alternate)
	if final.Issuer.String() != differentEncoding.Issuer.String() || bytes.Equal(final.RawIssuer, differentEncoding.RawIssuer) {
		t.Fatal("fixture must reproduce the same decoded issuer with different encoded bytes")
	}
	if ctTBS(final) == "" || ctTBS(final) != ctTBS(precert) {
		t.Fatal("the poison and SCT list must be excluded from the TBS comparison")
	}
	if ctTBS(final) == ctTBS(differentEncoding) {
		t.Fatal("the original encoded issuer must participate in the comparison")
	}
	tpl.NotAfter = tpl.NotAfter.Add(time.Minute)
	if ctTBS(final) == ctTBS(sign(tpl, issuer)) {
		t.Fatal("the same names, key, issuer and serial cannot hide a different validity period")
	}
}

func TestCTWithoutTBSIdentityKeepsSeparateSightings(t *testing.T) {
	ctx := t.Context()
	db, err := store.Open(ctx, filepath.Join(t.TempDir(), "discovery.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	now := time.Date(2026, 12, 10, 0, 0, 0, 0, time.UTC)
	precert := Sighting{ID: "precertificate", SourceID: "ct_crtsh", Place: "ct:ct_crtsh",
		Fingerprint: "precertificate fingerprint", FirstSeen: now, LastSeen: now,
		Facts: Facts{Serial: "42", Precertificate: true}}
	final := precert
	final.ID, final.Fingerprint, final.Precertificate = "final", "final fingerprint", false
	err = db.Tx(ctx, func(tx *sql.Tx) error {
		for _, x := range []*Sighting{&precert, &final} {
			if err := recordCTIssuance(ctx, tx, x, matchIndex{}); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	var count int
	if err := db.SQL().QueryRowContext(ctx, `SELECT count(*) FROM discovery_sightings`).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 2 {
		t.Fatal("two certificate fingerprints with unavailable TBS identities were folded together")
	}
}
