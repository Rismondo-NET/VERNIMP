package netguard

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net"
	"net/netip"
	"time"
)

// ScanDialer pins endpoints to the dedicated scan address list. It never uses
// device permissions or a host-name exception. Skip DNS too when scanning has
// not been enabled. tenant limits the list further to the discovery ranges of
// the cell's tenant; nil (the combined cell) leaves the list as it is.
func (g *Guard) ScanDialer(allowed AddressList, tenant *TenantScope) *Dialer {
	d := g.Dialer(Policy{Within: &allowed, Tenant: tenant, Purpose: PurposeDiscovery})
	if len(allowed.Prefixes) == 0 {
		d.resolver = noScanDNS{}
	}
	return d
}

type noScanDNS struct{}

func (noScanDNS) LookupNetIP(context.Context, string, string) ([]netip.Addr, error) {
	return nil, fmt.Errorf("%w: the scan allowlist is empty", ErrRefused)
}

type TLSObservation struct {
	Certificates         []*x509.Certificate
	Version, CipherSuite string
	Weak                 bool
}

// ObserveTLS records the peer's chain and negotiated TLS without returning
// the unverified channel. The caller owns raw and verifies the chain separately.
func ObserveTLS(ctx context.Context, raw net.Conn, name string, now func() time.Time) (TLSObservation, error) {
	var suites []uint16
	legacy := tls.InsecureCipherSuites()
	for _, suite := range append(tls.CipherSuites(), legacy...) {
		suites = append(suites, suite.ID)
	}
	conn := tls.Client(raw, &tls.Config{ServerName: name, MinVersion: tls.VersionTLS10,
		CipherSuites: suites, InsecureSkipVerify: true, Time: now})
	if err := conn.HandshakeContext(ctx); err != nil {
		return TLSObservation{}, err
	}
	state := conn.ConnectionState()
	weak := state.Version < tls.VersionTLS12
	for _, suite := range legacy {
		weak = weak || suite.ID == state.CipherSuite
	}
	return TLSObservation{Certificates: state.PeerCertificates, Version: tls.VersionName(state.Version),
		CipherSuite: tls.CipherSuiteName(state.CipherSuite), Weak: weak}, nil
}
