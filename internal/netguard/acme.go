package netguard

import (
	"context"
	"crypto/subtle"
	"crypto/tls"
	"encoding/asn1"
	"errors"
	"net"
	"net/netip"
	"strings"
	"time"

	"github.com/miekg/dns"
)

// ACMEValidationPolicy confines challenge destinations to explicitly named
// private networks, with the usual unconditional refusals.
func ACMEValidationPolicy(within AddressList) Policy {
	return Policy{PrivateOnly: true, Within: &within}
}

var (
	acmeIdentifierOID = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 1, 31}
	subjectAltNameOID = asn1.ObjectIdentifier{2, 5, 29, 17}
)

// ValidateACMETLS proves possession via RFC 8737/8738 over a pinned
// connection. Challenge peers present a temporary proof certificate, so this
// handshake uses the ACME proof in VerifyConnection as its authentication.
// There is no application traffic and no unauthenticated success path.
func (d *Dialer) ValidateACMETLS(ctx context.Context, host, port string, digest [32]byte, now time.Time) error {
	raw, err := d.DialContext(ctx, "tcp", net.JoinHostPort(host, port))
	if err != nil {
		return err
	}
	defer raw.Close()
	serverName := host
	if addr, err := netip.ParseAddr(host); err == nil {
		serverName = reverseAddress(addr)
	}
	conn := tls.Client(raw, &tls.Config{
		MinVersion: tls.VersionTLS12, ServerName: serverName, NextProtos: []string{"acme-tls/1"},
		InsecureSkipVerify: true,
		VerifyConnection: func(state tls.ConnectionState) error {
			return verifyACMEProof(state, host, digest, now)
		},
	})
	return conn.HandshakeContext(ctx)
}

func verifyACMEProof(state tls.ConnectionState, host string, digest [32]byte, now time.Time) error {
	if state.NegotiatedProtocol != "acme-tls/1" || len(state.PeerCertificates) == 0 {
		return ErrACMEProof
	}
	leaf := state.PeerCertificates[0]
	if now.Before(leaf.NotBefore) || !now.Before(leaf.NotAfter) {
		return ErrACMEProof
	}
	if addr, err := netip.ParseAddr(host); err == nil {
		if len(leaf.IPAddresses) != 1 || !leaf.IPAddresses[0].Equal(net.IP(addr.AsSlice())) {
			return ErrACMEProof
		}
	} else if len(leaf.DNSNames) != 1 || !strings.EqualFold(leaf.DNSNames[0], host) {
		return ErrACMEProof
	}
	var oneSAN, matched bool
	for _, ext := range leaf.Extensions {
		switch {
		case ext.Id.Equal(subjectAltNameOID):
			// x509 omits GeneralName types it does not recognize. Count the
			// entire SAN sequence so an extra name cannot pass the proof.
			var names []asn1.RawValue
			rest, err := asn1.Unmarshal(ext.Value, &names)
			oneSAN = err == nil && len(rest) == 0 && len(names) == 1
		case ext.Id.Equal(acmeIdentifierOID):
			var value []byte
			rest, err := asn1.Unmarshal(ext.Value, &value)
			matched = err == nil && len(rest) == 0 && ext.Critical && subtle.ConstantTimeCompare(value, digest[:]) == 1
		}
	}
	if !oneSAN || !matched {
		return ErrACMEProof
	}
	return nil
}

// ErrACMEProof means a TLS peer was reached but did not prove the challenge.
var ErrACMEProof = errors.New("TLS-ALPN-01 proof did not match")

func reverseAddress(addr netip.Addr) string {
	// The DNS helper constructs the RFC 8738 SNI name without contacting a resolver.
	name, _ := dns.ReverseAddr(addr.String())
	return strings.TrimSuffix(name, ".")
}
