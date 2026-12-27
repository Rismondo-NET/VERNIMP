// Package tlsprobe observes what an endpoint actually serves. It dials with the
// configured SNI and records the leaf fingerprint, the chain result and the
// name match as separate facts. Only an explicit SMTP, PostgreSQL, FTP or
// SQL Server probe sends a fixed preface. No application data is exchanged over TLS.
package tlsprobe

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"net"
	"strconv"
	"strings"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/leafnames"
	"github.com/Rismondo-NET/VERNIMP/internal/netguard"
	"github.com/Rismondo-NET/VERNIMP/internal/pki"
)

// Chain results.
const (
	ChainOK          = "trusted"
	ChainIncomplete  = "incomplete"    // verifies only with an intermediate the server did not send
	ChainUntrusted   = "untrusted"     // no path to a trusted root
	ChainExpired     = "expired"       // the leaf has expired
	ChainNotYetValid = "not_yet_valid" // the leaf is not valid yet
	ChainUnreachable = "unreachable"   // no certificate was observed
)

// Request is one endpoint to observe.
type Request struct {
	Protocol string // empty: direct TLS
	Host     string
	Port     int
	SNI      string              // empty: Host
	Expected string              // expected leaf fingerprint
	Roots    *x509.CertPool      // nil: system roots, for the informational chain result only
	Held     []*x509.Certificate // intermediates we hold, to tell incomplete from untrusted
}

// Result is what was observed.
type Result struct {
	Leaf                  *x509.Certificate `json:"-"` // for in-process comparisons only
	SubjectCN             string            `json:"-"`
	IssuerCN              string            `json:"-"`
	ServedLeafFingerprint string
	ServedNames           *leafnames.Names `json:"-"`
	ServedNotAfter        time.Time
	ServedLeafSPKI        string
	FingerprintMatch      bool
	ChainResult           string
	NameMatch             bool
	PresentedCerts        int
	Error                 string
}

// Prober performs observations.
type Prober struct {
	Now     func() time.Time
	Timeout time.Duration
}

// Probe observes one endpoint through d.
func (p *Prober) Probe(ctx context.Context, d *netguard.Dialer, r Request) Result {
	preface, ok := prefaceFor(r.Protocol)
	if !ok {
		return Result{ChainResult: ChainUnreachable, Error: "unsupported TLS probe protocol"}
	}
	timeout := p.Timeout
	if timeout == 0 {
		timeout = 10 * time.Second
	}
	ctx, cancel := clock.WithTimeout(ctx, timeout)
	defer cancel()
	fail := func(err error) Result { return Result{ChainResult: ChainUnreachable, Error: err.Error()} }

	name := r.SNI
	if name == "" {
		name = r.Host
	}
	raw, err := d.DialContext(ctx, "tcp", net.JoinHostPort(r.Host, strconv.Itoa(r.Port)))
	if err != nil {
		return fail(err)
	}
	defer raw.Close()
	if preface.start != nil {
		// Interrupt blocked reads and writes on cancellation, including the
		// shared deadline for dialing, the preface and the TLS handshake.
		stop := context.AfterFunc(ctx, func() { _ = raw.Close() })
		defer stop()
		if err := preface.start(raw); err != nil {
			return fail(err)
		}
	}
	if preface.wrap != nil {
		raw = preface.wrap(raw)
	}
	// Observation only: whatever is served is recorded and judged below.
	config := &tls.Config{ServerName: name, InsecureSkipVerify: true, MinVersion: tls.VersionTLS12, Time: p.Now}
	if strings.HasPrefix(name, "*.") {
		config.ServerName = "" // no server is asked for a wildcard, its certificate is compared with it
	}
	var server identity
	if preface.endsWithoutClient {
		server.watch(config) // its proof needs a key exchange that the server signs
	} else {
		config.CipherSuites = netguard.ObservationCipherSuites()
	}
	conn := tls.Client(raw, config)
	if err := conn.HandshakeContext(ctx); err != nil && !(server.proven(conn.ConnectionState()) && peerEnded(ctx, err)) {
		if preface.start != nil {
			return Result{ChainResult: ChainUnreachable, Error: "TLS handshake failed after " + preface.name}
		}
		if preface.endsWithoutClient && peerEnded(ctx, err) {
			return Result{ChainResult: ChainUnreachable, Error: "The service ended the TLS handshake before it proved its certificate. " +
				"An agent accepts certificates only if TLSAccept lists cert, and Zabbix agent 2 answers only the addresses in its Server setting"}
		}
		return fail(err)
	}
	certs := conn.ConnectionState().PeerCertificates
	if len(certs) == 0 {
		return Result{ChainResult: ChainUnreachable, Error: "no certificate presented"}
	}
	leaf := certs[0]
	res := Result{
		Leaf:                  leaf,
		SubjectCN:             leaf.Subject.CommonName,
		IssuerCN:              leaf.Issuer.CommonName,
		ServedLeafFingerprint: pki.Fingerprint(leaf),
		ServedNames:           leafnames.FromCertificate(leaf),
		ServedNotAfter:        leaf.NotAfter,
		ServedLeafSPKI:        pki.SPKIFingerprint(leaf),
		PresentedCerts:        len(certs),
		NameMatch:             leaf.VerifyHostname(name) == nil,
	}
	res.FingerprintMatch = res.ServedLeafFingerprint == r.Expected
	res.ChainResult = p.chain(certs, r)
	return res
}

func (p *Prober) chain(certs []*x509.Certificate, r Request) string {
	return ClassifyChain(certs, p.Now(), r.Roots, r.Held)
}

// ClassifyChain reports trust using the served certificates first. A path
// that requires a separately held intermediate identifies an incomplete chain.
func ClassifyChain(certs []*x509.Certificate, now time.Time, roots *x509.CertPool, held []*x509.Certificate) string {
	leaf := certs[0]
	if !now.Before(leaf.NotAfter) {
		return ChainExpired
	}
	if now.Before(leaf.NotBefore) {
		return ChainNotYetValid
	}
	verify := func(extra []*x509.Certificate) bool {
		pool := x509.NewCertPool()
		for _, c := range certs[1:] {
			pool.AddCert(c)
		}
		for _, c := range extra {
			pool.AddCert(c)
		}
		_, err := leaf.Verify(x509.VerifyOptions{Roots: roots, Intermediates: pool, CurrentTime: now,
			KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}})
		return err == nil
	}
	switch {
	case verify(nil):
		return ChainOK
	case len(held) > 0 && verify(held):
		return ChainIncomplete
	}
	return ChainUntrusted
}
