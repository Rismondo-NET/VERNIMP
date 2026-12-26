package windowscrl

import (
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// AD CS creates a matching delta with every full publication, and
// backdates ThisUpdate by ClockSkewMinutes [MS-CSRA] 3.1.4.1.6.
func TestWindowsPublication(t *testing.T) {
	f := authority(t)
	ctx := t.Context()
	const address = "http://pki.example.test/CA+.crl"
	base := f.list(t, 5, func(l *x509.RevocationList) {
		l.ThisUpdate = instant.Add(-12 * time.Minute)
		l.ExtraExtensions = []pkix.Extension{{Id: oidFreshest, Value: pointDER(t, address)}}
		l.RevokedCertificateEntries = []x509.RevocationListEntry{
			{SerialNumber: big.NewInt(9), ReasonCode: 1, RevocationTime: instant.Add(-7 * time.Minute)},
			{SerialNumber: big.NewInt(10), ReasonCode: 6, RevocationTime: instant.Add(time.Hour)},
		}
	})
	first, err := Verify(ctx, f.ca, instant, base, nil, Checkpoint{})
	if err != nil || len(first.Freshest) != 1 || first.Freshest[0] != address || len(first.Entries) != 2 {
		t.Fatal(first, err)
	}
	delta := f.list(t, 5, func(l *x509.RevocationList) {
		l.ThisUpdate = instant.Add(-12 * time.Minute)
		l.ExtraExtensions = []pkix.Extension{indicator(4)}
		l.RevokedCertificateEntries = []x509.RevocationListEntry{revoked(9, 8)}
	})
	pair, err := Verify(ctx, f.ca, instant, base, delta, first.Checkpoint)
	if err != nil || !pair.HasDelta || pair.Entries["9"].Reason != 1 || pair.Checkpoint.Base.Digest == pair.Checkpoint.Delta.Digest {
		t.Fatal(pair, err)
	}
	next, err := Verify(ctx, f.ca, instant, base, f.list(t, 6, func(l *x509.RevocationList) {
		l.ThisUpdate = instant.Add(-10 * time.Minute)
		l.ExtraExtensions = []pkix.Extension{indicator(5)}
	}), pair.Checkpoint)
	if err != nil {
		t.Fatal(err)
	}
	var lower *LowerNumber
	if _, err = Verify(ctx, f.ca, instant, base, delta, next.Checkpoint); !errors.As(err, &lower) || lower.Kind != "delta" {
		t.Fatal(err)
	}
	if _, err = Verify(ctx, f.ca, instant, base, f.list(t, 6, func(l *x509.RevocationList) {
		l.ThisUpdate = instant.Add(-10 * time.Minute)
		l.ExtraExtensions = []pkix.Extension{indicator(4)}
	}), next.Checkpoint); err == nil || errors.As(err, &lower) {
		t.Fatal("delta number reused")
	}
	// Base can advance to the same number already seen in the delta.
	if _, err = Verify(ctx, f.ca, instant, f.list(t, 6, nil), nil, next.Checkpoint); err != nil {
		t.Fatal(err)
	}
}

func TestWindowsAddress(t *testing.T) {
	const addr = "http://pki.example.test/Example%20CA(1).crl"
	var s Source
	var all []string
	for _, a := range []string{"file://\\\\server\\file", "http://pki.example.test/path?hidden", "http://user@pki.example.test/path", "HTTP" + addr[4:]} {
		values, err := distributionURLs(pointDER(t, a))
		if err != nil {
			t.Fatal(err)
		}
		all = append(all, values...)
	}
	if got := s.selectHTTP(all); got != addr || len(s.Unread) != 3 || s.Unread[1] != "Unsupported address (hidden)" {
		t.Fatal(got, s.Unread)
	}
	f := authority(t)
	var points []asn1.RawValue
	if _, err := asn1.Unmarshal(pointDER(t, addr), &points); err != nil {
		t.Fatal(err)
	}
	idp := points[0].FullBytes
	for _, tc := range []struct {
		name, address string
		der           []byte
		want          bool
	}{
		{"direct", addr, idp, true}, {"different", addr + "+", idp, false}, {"unknown", "", idp, false},
		{"additional fields", addr, append(idp, 0), false},
	} {
		l := f.list(t, 5, extra(pkix.Extension{Id: oidScope, Critical: true, Value: tc.der}))
		if _, err := verifyBase(t.Context(), f.ca, instant, l, Checkpoint{}, tc.address); (err == nil) != tc.want {
			t.Fatal(tc.name, err)
		}
	}
}

func TestWindowsFullListRemoval(t *testing.T) {
	f := authority(t)
	full := f.list(t, 5, func(l *x509.RevocationList) {
		l.RevokedCertificateEntries = []x509.RevocationListEntry{revoked(2, 8), revoked(3, 1)}
	})
	s, err := Verify(t.Context(), f.ca, instant, full, nil, Checkpoint{})
	if err != nil || len(s.Entries) != 1 || s.Entries["3"].Reason != 1 || len(s.BaseUnknown) != 1 || !s.BaseUnknown["2"] {
		t.Fatal(s, err)
	}
}

func TestWindowsLargeList(t *testing.T) {
	f := authority(t)
	der := f.list(t, 42, func(l *x509.RevocationList) {
		hi := new(big.Int).Lsh(big.NewInt(0x5b), 144)
		for i := range 100000 {
			e := revoked(1, 1)
			e.SerialNumber = new(big.Int).Add(hi, big.NewInt(int64(i)))
			l.RevokedCertificateEntries = append(l.RevokedCertificateEntries, e)
		}
	})
	if MaxBytes != 16<<20 || len(der) <= 2<<20 {
		t.Fatal(len(der))
	}
	if s, err := Verify(t.Context(), f.ca, instant, der, nil, Checkpoint{}); err != nil || len(s.Entries) != 100000 {
		t.Fatal(err)
	}
}

func TestWindowsIssuerRenewal(t *testing.T) {
	f := authority(t)
	der := f.list(t, 5, nil)
	delta := f.list(t, 6, extra(indicator(5)))
	prev, err := Verify(t.Context(), f.ca, instant, der, nil, Checkpoint{})
	if err != nil {
		t.Fatal(err)
	}
	for _, usage := range []x509.KeyUsage{0, x509.KeyUsageCertSign, x509.KeyUsageCRLSign | x509.KeyUsageCertSign} {
		tmpl := *f.ca
		tmpl.SerialNumber = big.NewInt(2)
		// Both lists were published an hour ago, before this renewal.
		tmpl.NotBefore = instant.Add(-10 * time.Minute)
		tmpl.NotAfter = tmpl.NotAfter.Add(time.Hour)
		tmpl.KeyUsage = usage
		newDER, err := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, &f.key.PublicKey, f.key)
		if err != nil {
			t.Fatal(err)
		}
		renewed, err := x509.ParseCertificate(newDER)
		if err != nil {
			t.Fatal(err)
		}
		_, err = Verify(t.Context(), renewed, instant, der, delta, prev.Checkpoint)
		if (err == nil) != (usage != x509.KeyUsageCertSign) {
			t.Fatal(usage, err)
		}
		if _, err := Verify(t.Context(), renewed, renewed.NotBefore.Add(-time.Minute), der, nil, prev.Checkpoint); err == nil {
			t.Fatal("accepted a signer outside its validity interval")
		}
	}
}

func TestWindowsDistributionNames(t *testing.T) {
	const base = "http://pki.example.test/CA.crl"
	const delta = "http://pki.example.test/CA+.crl"
	const mirror = "http://mirror.example.test/CA.crl"
	const ldap = "ldap:///CN=Example"
	f := authority(t)
	idp := func(indirect bool, addresses ...string) pkix.Extension {
		type fullName struct {
			URIs []asn1.RawValue `asn1:"tag:0"`
		}
		point := struct {
			Name     fullName `asn1:"tag:0"`
			Indirect bool     `asn1:"optional,tag:4"`
		}{Indirect: indirect}
		for _, addr := range addresses {
			point.Name.URIs = append(point.Name.URIs, asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 6, Bytes: []byte(addr)})
		}
		der, err := asn1.Marshal(point)
		if err != nil {
			t.Fatal(err)
		}
		return pkix.Extension{Id: oidScope, Critical: true, Value: der}
	}
	for _, tc := range []struct {
		name  string
		point pkix.Extension
		want  bool
	}{
		{"HTTP and LDAP", idp(false, base, ldap), true},
		{"two HTTP servers", idp(false, mirror, base), true},
		{"missing address", idp(false, ldap, mirror), false},
		{"indirect", idp(true, base, mirror), false},
	} {
		if _, err := verifyBase(t.Context(), f.ca, instant, f.list(t, 5, extra(tc.point)), Checkpoint{}, base); (err == nil) != tc.want {
			t.Fatal(tc.name, err)
		}
	}
	fresh := pkix.Extension{Id: oidFreshest, Value: pointDER(t, delta)}
	s, err := verifyBase(t.Context(), f.ca, instant, f.list(t, 5, extra(fresh)), Checkpoint{}, base)
	if err != nil {
		t.Fatal(err)
	}
	fresh.Value = pointDER(t, mirror)
	changes := func(point pkix.Extension) []byte {
		return f.list(t, 5, func(l *x509.RevocationList) {
			l.ExtraExtensions = []pkix.Extension{indicator(4), fresh, point}
			l.RevokedCertificateEntries = []x509.RevocationListEntry{revoked(3, 1)}
		})
	}
	pair, err := s.withDelta(t.Context(), f.ca, instant, changes(idp(false, ldap, delta)), delta)
	if err != nil || len(pair.Freshest) != 1 || pair.Freshest[0] != delta || pair.Entries["3"].Reason != 1 {
		t.Fatal("the delta must not supply a new address", err)
	}
	if _, err := s.withDelta(t.Context(), f.ca, instant, changes(idp(false, base)), delta); err == nil {
		t.Fatal("IDP does not name the address read")
	}
	fresh.Critical = true
	if _, err := s.withDelta(t.Context(), f.ca, instant, changes(idp(false, delta)), delta); err == nil {
		t.Fatal("critical Freshest CRL in delta")
	}
}

func TestWindowsReadErrors(t *testing.T) {
	f := authority(t)
	der := f.list(t, 5, func(l *x509.RevocationList) { l.SignatureAlgorithm = x509.ECDSAWithSHA1 })
	if _, err := Verify(t.Context(), f.ca, instant, der, nil, Checkpoint{}); err == nil || !strings.Contains(err.Error(), "SHA-1") {
		t.Fatal(err)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/missing":
			w.WriteHeader(404)
		case "/moved":
			http.Redirect(w, r, "/missing", 302)
		case "/large":
			w.Header().Set("Content-Length", "16777217")
			w.WriteHeader(200)
		}
	}))
	defer srv.Close()
	client := srv.Client()
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	for path, want := range map[string]string{"/moved": "302 redirect", "/large": "16 MiB", "/missing": "HTTP 404"} {
		if _, err := download(t.Context(), client, srv.URL+path); err == nil || !strings.Contains(err.Error(), want) {
			t.Fatal(path, err)
		}
	}
}
