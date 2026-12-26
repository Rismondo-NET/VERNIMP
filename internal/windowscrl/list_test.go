package windowscrl

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"math/big"
	"testing"
	"time"
)

var instant = time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)

type fixture struct {
	ca  *x509.Certificate
	key *ecdsa.PrivateKey
}

func authority(t testing.TB) fixture {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	c := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Example CA"}, IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCRLSign | x509.KeyUsageCertSign, NotBefore: instant.Add(-48 * time.Hour), NotAfter: instant.Add(48 * time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, c, c, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	c, err = x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return fixture{c, key}
}

func (f fixture) list(t testing.TB, number int64, edit func(*x509.RevocationList)) []byte {
	t.Helper()
	l := &x509.RevocationList{Number: big.NewInt(number), ThisUpdate: instant.Add(-time.Hour), NextUpdate: instant.Add(time.Hour)}
	if edit != nil {
		edit(l)
	}
	der, err := x509.CreateRevocationList(rand.Reader, l, f.ca, f.key)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

func revoked(serial int64, reason int) x509.RevocationListEntry {
	return x509.RevocationListEntry{SerialNumber: big.NewInt(serial), ReasonCode: reason, RevocationTime: instant.Add(-2 * time.Hour)}
}

func indicator(n int) pkix.Extension {
	der, _ := asn1.Marshal(n)
	return pkix.Extension{Id: asn1.ObjectIdentifier{2, 5, 29, 27}, Critical: true, Value: der}
}

func TestBaseAndDelta(t *testing.T) {
	f := authority(t)
	base := f.list(t, 5, func(l *x509.RevocationList) {
		l.RevokedCertificateEntries = []x509.RevocationListEntry{revoked(2, 1), revoked(3, 6)}
	})
	delta := f.list(t, 8, func(l *x509.RevocationList) {
		l.ExtraExtensions = []pkix.Extension{indicator(4)}
		l.RevokedCertificateEntries = []x509.RevocationListEntry{revoked(3, 8), revoked(4, 6)}
	})
	result, err := Verify(context.Background(), f.ca, instant, base, delta, Checkpoint{})
	if err != nil {
		t.Fatal(err)
	}
	if len(result.Entries) != 2 || result.Entries["2"].Reason != 1 || result.Entries["4"].Reason != 6 {
		t.Fatalf("entries %+v", result.Entries)
	}
	if again, err := Verify(t.Context(), f.ca, instant, base, nil, result.Checkpoint); err != nil || again.Checkpoint.Delta != result.Checkpoint.Delta || again.HasDelta {
		t.Fatal("base fallback lost the independent delta mark")
	}
}
