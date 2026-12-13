package netguard

import (
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"net"
	"net/netip"
	"slices"
	"testing"
	"time"

	"github.com/go-acme/lego/v4/challenge/tlsalpn01"
)

func TestACMEValidationAddressScope(t *testing.T) {
	list, err := ParseAddressList([]string{"10.12.0.0/16", "fd00:ac::/48", "1.1.1.1", "127.0.0.1", "169.254.169.254", "fd00:ec2::254"})
	if err != nil {
		t.Fatal(err)
	}
	policy := ACMEValidationPolicy(list)
	for _, test := range []struct {
		ip      string
		allowed bool
	}{
		{"10.12.2.3", true}, {"fd00:ac::1", true}, {"10.13.2.3", false}, {"1.1.1.1", false},
		{"127.0.0.1", false}, {"169.254.169.254", false}, {"fd00:ec2::254", false},
	} {
		if err := policy.Check("node.example.test", netip.MustParseAddr(test.ip)); (err == nil) != test.allowed {
			t.Errorf("%s allowed = %v, want %v", test.ip, err == nil, test.allowed)
		}
	}
}

func TestACMETLSProofAuthenticatesPeer(t *testing.T) {
	const name = "node.example.test"
	const proof = "token.account-thumbprint"
	cert, err := tlsalpn01.ChallengeCert(name, proof)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	at := leaf.NotBefore.Add(time.Second)
	digest := sha256.Sum256([]byte(proof))
	for _, test := range []struct {
		name   string
		change func(*tls.ConnectionState, *x509.Certificate, *[32]byte, *time.Time)
	}{
		{"valid", nil},
		{"no ALPN", func(s *tls.ConnectionState, _ *x509.Certificate, _ *[32]byte, _ *time.Time) {
			s.NegotiatedProtocol = ""
		}},
		{"no peer", func(s *tls.ConnectionState, _ *x509.Certificate, _ *[32]byte, _ *time.Time) { s.PeerCertificates = nil }},
		{"wrong SAN", func(_ *tls.ConnectionState, l *x509.Certificate, _ *[32]byte, _ *time.Time) {
			l.DNSNames = []string{"other.example.test"}
		}},
		{"additional SAN", func(_ *tls.ConnectionState, l *x509.Certificate, _ *[32]byte, _ *time.Time) {
			encoded, err := asn1.Marshal([]asn1.RawValue{
				{Class: asn1.ClassContextSpecific, Tag: 2, Bytes: []byte(name)},
				{Class: asn1.ClassContextSpecific, Tag: 2, Bytes: []byte("other.example.test")},
			})
			if err != nil {
				t.Fatal(err)
			}
			l.Extensions = slices.DeleteFunc(l.Extensions, func(x pkix.Extension) bool { return x.Id.Equal(subjectAltNameOID) })
			l.Extensions = append(l.Extensions, pkix.Extension{Id: subjectAltNameOID, Value: encoded})
		}},
		{"wrong digest", func(_ *tls.ConnectionState, _ *x509.Certificate, d *[32]byte, _ *time.Time) { d[0] ^= 1 }},
		{"not critical", func(_ *tls.ConnectionState, l *x509.Certificate, _ *[32]byte, _ *time.Time) {
			for i := range l.Extensions {
				if l.Extensions[i].Id.Equal(acmeIdentifierOID) {
					l.Extensions[i].Critical = false
				}
			}
		}},
		{"no digest", func(_ *tls.ConnectionState, l *x509.Certificate, _ *[32]byte, _ *time.Time) {
			l.Extensions = slices.DeleteFunc(l.Extensions, func(x pkix.Extension) bool { return x.Id.Equal(acmeIdentifierOID) })
		}},
		{"expired", func(_ *tls.ConnectionState, l *x509.Certificate, _ *[32]byte, when *time.Time) { *when = l.NotAfter }},
		{"not yet valid", func(_ *tls.ConnectionState, l *x509.Certificate, _ *[32]byte, when *time.Time) {
			*when = l.NotBefore.Add(-time.Second)
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			peer := *leaf
			peer.Extensions = slices.Clone(peer.Extensions)
			state := tls.ConnectionState{NegotiatedProtocol: "acme-tls/1", PeerCertificates: []*x509.Certificate{&peer}}
			hash, when := digest, at
			if test.change != nil {
				test.change(&state, &peer, &hash, &when)
			}
			if err := verifyACMEProof(state, name, hash, when); (err == nil) != (test.change == nil) {
				t.Fatalf("proof result %v", err)
			}
		})
	}
}

func TestACMETLSProofAuthenticatesIPPeer(t *testing.T) {
	const ip = "10.12.2.3"
	const proof = "token.account-thumbprint"
	cert, err := tlsalpn01.ChallengeCert(ip, proof)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	s := tls.ConnectionState{NegotiatedProtocol: "acme-tls/1", PeerCertificates: []*x509.Certificate{leaf}}
	hash, at := sha256.Sum256([]byte(proof)), leaf.NotBefore.Add(time.Second)
	if err := verifyACMEProof(s, ip, hash, at); err != nil {
		t.Fatal(err)
	}
	for _, forged := range [][]net.IP{{net.ParseIP("10.12.2.4")}, {net.ParseIP(ip), net.ParseIP(ip)}} {
		copy := *leaf
		copy.IPAddresses = forged
		s.PeerCertificates[0] = &copy
		if err := verifyACMEProof(s, ip, hash, at); err == nil {
			t.Fatal("accepted the wrong IP SAN list")
		}
	}
}
