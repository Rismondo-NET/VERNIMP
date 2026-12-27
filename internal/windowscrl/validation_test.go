package windowscrl

import (
	"context"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"testing"
	"time"
)

var (
	oidNumber      = asn1.ObjectIdentifier{2, 5, 29, 20}
	oidScope       = asn1.ObjectIdentifier{2, 5, 29, 28}
	oidEntryIssuer = asn1.ObjectIdentifier{2, 5, 29, 29}
	oidFreshest    = asn1.ObjectIdentifier{2, 5, 29, 46}
)

func extra(e pkix.Extension) func(*x509.RevocationList) {
	return func(l *x509.RevocationList) { l.ExtraExtensions = []pkix.Extension{e} }
}

func TestRefuseUnusableLists(t *testing.T) {
	f := authority(t)
	other := authority(t)
	good := f.list(t, 5, nil)
	signed := append([]byte(nil), good...)
	signed[len(signed)-1] ^= 1
	noHold := f.list(t, 4, func(l *x509.RevocationList) { l.RevokedCertificateEntries = []x509.RevocationListEntry{revoked(2, 1)} })
	withEntries := func(entries ...x509.RevocationListEntry) []byte {
		return f.list(t, 4, func(l *x509.RevocationList) { l.RevokedCertificateEntries = entries })
	}
	ext := pkix.Extension{Id: asn1.ObjectIdentifier{1, 2, 3, 4}, Critical: true, Value: []byte{5, 0}}
	badEntry := revoked(2, 6)
	badEntry.ExtraExtensions = []pkix.Extension{ext}
	indirect := revoked(2, 6)
	indirect.ExtraExtensions = []pkix.Extension{{Id: oidEntryIssuer, Value: []byte{5, 0}}}
	release := f.list(t, 7, func(l *x509.RevocationList) {
		l.ExtraExtensions = []pkix.Extension{indicator(4)}
		l.RevokedCertificateEntries = []x509.RevocationListEntry{revoked(2, 8)}
	})
	checkpoint, err := Verify(t.Context(), f.ca, instant, good, nil, Checkpoint{})
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name        string
		base, delta []byte
		prior       Checkpoint
	}{
		{"empty", nil, nil, Checkpoint{}}, {"oversize", make([]byte, MaxBytes+1), nil, Checkpoint{}},
		{"trailing", append(append([]byte(nil), good...), 0), nil, Checkpoint{}}, {"wrong signer", other.list(t, 6, nil), nil, Checkpoint{}}, {"signature", signed, nil, Checkpoint{}},
		{"future", f.list(t, 6, func(l *x509.RevocationList) { l.ThisUpdate = instant.Add(time.Minute) }), nil, Checkpoint{}},
		{"expired", f.list(t, 6, func(l *x509.RevocationList) { l.NextUpdate = instant }), nil, Checkpoint{}},
		{"critical", f.list(t, 6, extra(ext)), nil, Checkpoint{}}, {"critical entry", withEntries(badEntry), nil, Checkpoint{}},
		{"issuer entry", withEntries(indirect), nil, Checkpoint{}}, {"duplicate", withEntries(revoked(2, 1), revoked(2, 6)), nil, Checkpoint{}},
		{"scope", f.list(t, 6, extra(pkix.Extension{Id: oidScope, Value: []byte{48, 0}})), nil, Checkpoint{}},
		{"duplicate OID", f.list(t, 6, extra(pkix.Extension{Id: oidNumber, Value: []byte{2, 1, 6}})), nil, Checkpoint{}},
		{"unknown reason", withEntries(revoked(2, 7)), nil, Checkpoint{}},
		{"base downgrade", noHold, nil, checkpoint.Checkpoint}, {"equivocation", f.list(t, 5, func(l *x509.RevocationList) { l.NextUpdate = instant.Add(4 * time.Hour) }), nil, checkpoint.Checkpoint},
		{"base is delta", release, nil, Checkpoint{}}, {"delta is complete", good, noHold, Checkpoint{}}, {"delta too old", good, f.list(t, 4, extra(indicator(3))), Checkpoint{}},
		{"delta needs newer base", good, f.list(t, 8, extra(indicator(6))), Checkpoint{}},
		{"delta older time", good, f.list(t, 8, func(l *x509.RevocationList) {
			l.ThisUpdate = instant.Add(-2 * time.Hour)
			l.ExtraExtensions = []pkix.Extension{indicator(4)}
		}), Checkpoint{}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if snap, err := Verify(t.Context(), f.ca, instant, tc.base, tc.delta, tc.prior); err == nil || snap != nil {
				t.Fatal("unusable evidence accepted")
			}
		})
	}
	if _, err := Verify(t.Context(), f.ca, instant, good, nil, checkpoint.Checkpoint); err != nil {
		t.Fatalf("idempotent read: %v", err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := Verify(ctx, f.ca, instant, good, nil, Checkpoint{}); err == nil {
		t.Fatal("cancelled read")
	}
}

func pointDER(t testing.TB, addr string) []byte {
	t.Helper()
	// Use the same structure as the standard library's certificate encoder.
	type dpName struct {
		FullName []asn1.RawValue `asn1:"optional,tag:0"`
	}
	type dp struct {
		DistributionPoint dpName `asn1:"optional,tag:0"`
	}
	b, err := asn1.Marshal([]dp{{dpName{[]asn1.RawValue{{Class: asn1.ClassContextSpecific, Tag: 6, Bytes: []byte(addr)}}}}})
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestDistributionURLs(t *testing.T) {
	leaf := &x509.Certificate{Extensions: []pkix.Extension{{Id: asn1.ObjectIdentifier{2, 5, 29, 31}, Value: pointDER(t, "ldap:///CN=Example")}}}
	a, err := DistributionURLs(leaf)
	if err != nil || len(a) != 1 || a[0] != "ldap:///CN=Example" {
		t.Fatal(a, err)
	}
	for _, value := range [][]byte{{48, 0}, append(pointDER(t, "http://ca.example.test/base.crl"), 0)} {
		if _, err := distributionURLs(value); err == nil {
			t.Fatal("accepted unusable distribution point")
		}
	}
}

func FuzzVerify(f *testing.F) {
	ca := authority(f)
	base := ca.list(f, 5, nil)
	delta := ca.list(f, 6, extra(indicator(4)))
	f.Add(base, []byte{})
	f.Add(base, delta)
	f.Add([]byte{48, 0}, delta)
	f.Add(base, []byte{48, 1, 0})
	f.Fuzz(func(t *testing.T, base, delta []byte) {
		s, err := Verify(t.Context(), ca.ca, instant, base, delta, Checkpoint{})
		if (s == nil) != (err != nil) {
			t.Fatal("partial result")
		}
	})
}
