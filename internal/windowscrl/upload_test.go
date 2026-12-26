package windowscrl

import (
	"crypto/x509"
	"crypto/x509/pkix"
	"strings"
	"testing"
)

const (
	inCertificate = "http://pki.example.test/CA.crl"
	inList        = "http://pki.example.test/CA+.crl"
	directory     = "ldap:///CN=Example"
)

// A list that names its scope is compared with the addresses in the
// certificate, wherever the file came from.
func TestUploadScope(t *testing.T) {
	f := authority(t)
	src := Source{Key: KeyID(f.ca), Signer: f.ca, Base: "http://own.example.test/typed.crl", Own: true, Points: []string{directory, inCertificate}}
	scope := func(critical bool, address string) pkix.Extension {
		point := pointDER(t, address)
		return pkix.Extension{Id: oidScope, Critical: critical, Value: point[2:]}
	}
	list := func(number int64, ext ...pkix.Extension) []byte {
		return f.list(t, number, func(l *x509.RevocationList) { l.ExtraExtensions = ext })
	}
	fresh := pkix.Extension{Id: oidFreshest, Value: pointDER(t, inList)}
	for _, tc := range []struct {
		name        string
		full, delta []byte
		ok, inDelta bool
	}{
		{"no scope", list(5), nil, true, false},
		{"address in the certificate", list(5, scope(true, inCertificate)), nil, true, false},
		{"directory address in the certificate", list(5, scope(true, directory)), nil, true, false},
		{"typed address", list(5, scope(true, src.Base)), nil, false, false},
		{"another list of the CA", list(5, scope(true, "http://pki.example.test/part2.crl")), nil, false, false},
		{"delta at the signed address", list(5, fresh), list(6, indicator(5), scope(true, inList)), true, false},
		{"delta with another scope", list(5, fresh), list(6, indicator(5), scope(true, "http://pki.example.test/part2+.crl")), false, true},
	} {
		got, snap, err := Upload(t.Context(), []Source{src}, nil, instant, tc.full, tc.delta, "")
		if (err == nil) != tc.ok || tc.ok && (got.Key != src.Key || snap == nil || snap.HasDelta != (tc.delta != nil)) {
			t.Errorf("%s: %v", tc.name, err)
		}
		if file, _ := err.(*FileError); !tc.ok && (file == nil || file.Delta != tc.inDelta) {
			t.Errorf("%s names the wrong file: %v", tc.name, err)
		}
	}
	// A certificate without a readable address leaves no scope to compare with.
	src.Points = nil
	if _, _, err := Upload(t.Context(), []Source{src}, nil, instant, list(5, scope(true, inCertificate)), nil, ""); err == nil {
		t.Error("accepted a scope that nothing confirms")
	}
}

func TestDeltaServer(t *testing.T) {
	s := Source{Base: "http://pki.example.test/CA.crl", BaseReview: "r"}
	for addr, own := range map[string]bool{
		"http://pki.example.test/CA+.crl": true, "http://PKI.example.test:80/CA+.crl": true,
		"http://pki.example.test:8080/CA+.crl": false, "http://cdn.example.test/CA+.crl": false,
	} {
		if got := s.WithDelta([]string{addr}); got.Delta != addr && own || got.NeedsReview() == own {
			t.Errorf("%s: delta %q, needs review %t", addr, got.Delta, got.NeedsReview())
		}
	}
	both := s.WithDelta([]string{"http://cdn.example.test/CA+.crl", "http://pki.example.test/CA+.crl"})
	if both.NeedsReview() || !strings.Contains(both.Delta, "pki.") || len(both.Unread) != 1 {
		t.Error(both)
	}
}
