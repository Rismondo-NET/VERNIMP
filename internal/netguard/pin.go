package netguard

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/pki"
)

// ErrUntrusted is returned when a device's certificate matches neither a pinned
// key nor the supplied chain.
var ErrUntrusted = errors.New("netguard: server certificate is neither pinned nor trusted by the supplied chain")

// DeviceTLS builds the TLS configuration for a device management connection.
// The server is accepted when its leaf public key is one of pins
// (SHA-256 of SubjectPublicKeyInfo), or its chain verifies to rootsPEM for
// serverName at now(). The operating system trust store is never consulted.
// With neither pins nor roots there is no configuration: verification cannot be
// switched off.
func DeviceTLS(serverName string, pins []string, rootsPEM string, now func() time.Time) (*tls.Config, error) {
	var roots *x509.CertPool
	if rootsPEM != "" {
		certs, err := pki.ParseCertificatesPEM([]byte(rootsPEM))
		if err != nil {
			return nil, fmt.Errorf("netguard: trusted roots: %w", err)
		}
		roots = x509.NewCertPool()
		for _, c := range certs {
			roots.AddCert(c)
		}
	}
	if len(pins) == 0 && roots == nil {
		return nil, errors.New("netguard: a device connection needs a pinned key or a trusted chain")
	}
	pins = slices.Clone(pins)
	return &tls.Config{
		ServerName: serverName,
		MinVersion: tls.VersionTLS12,
		Time:       now,
		// The standard verifier is replaced, not removed: VerifyConnection below
		// runs on every handshake and rejects anything not pinned or chained.
		InsecureSkipVerify: true,
		VerifyConnection: func(cs tls.ConnectionState) error {
			if len(cs.PeerCertificates) == 0 {
				return ErrUntrusted
			}
			leaf := cs.PeerCertificates[0]
			if slices.Contains(pins, pki.SPKIFingerprint(leaf)) {
				return nil
			}
			if roots == nil {
				return ErrUntrusted
			}
			inter := x509.NewCertPool()
			for _, c := range cs.PeerCertificates[1:] {
				inter.AddCert(c)
			}
			if _, err := leaf.Verify(x509.VerifyOptions{DNSName: serverName, Roots: roots, Intermediates: inter, CurrentTime: now()}); err != nil {
				return fmt.Errorf("%w: %v", ErrUntrusted, err)
			}
			return nil
		},
	}, nil
}
