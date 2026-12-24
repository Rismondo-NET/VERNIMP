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

// MonitorPolicy is the rule for one endpoint that an administrator named for
// monitoring: a public address, or a private one inside the scan address list.
// Unlike a scan, which walks whole ranges, it reaches exactly this host. The
// blocked and special-purpose ranges stay refused, and tenant limits private
// addresses to the discovery ranges of the cell's tenant.
func MonitorPolicy(host string, private AddressList, tenant *TenantScope) Policy {
	p := DestinationPolicy(host, private)
	p.Tenant, p.Purpose = tenant, PurposeDiscovery
	return p
}

// MonitorDialer pins the endpoint like every dialer: one lookup, of which each
// answer must be allowed, and the connection goes to the checked address.
func (g *Guard) MonitorDialer(host string, private AddressList, tenant *TenantScope) *Dialer {
	return g.Dialer(MonitorPolicy(host, private, tenant))
}

// CheckMonitor judges a literal address like MonitorDialer, without a call.
func (g *Guard) CheckMonitor(host string, addr netip.Addr, private AddressList, tenant *TenantScope) error {
	return g.MonitorDialer(host, private, tenant).policy.Check(host, addr)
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

// ObservationCipherSuites are all suites that this program can speak. Go leaves out
// the older ones by default, and some devices offer nothing else, for example a
// key exchange with RSA. They are only for looking at a certificate: nothing is
// sent over such a connection.
func ObservationCipherSuites() []uint16 {
	var suites []uint16
	for _, suite := range append(tls.CipherSuites(), tls.InsecureCipherSuites()...) {
		suites = append(suites, suite.ID)
	}
	return suites
}

// ObserveTLS records the peer's chain and negotiated TLS without returning
// the unverified channel. The caller owns raw and verifies the chain separately.
func ObserveTLS(ctx context.Context, raw net.Conn, name string, now func() time.Time) (TLSObservation, error) {
	conn := tls.Client(raw, &tls.Config{ServerName: name, MinVersion: tls.VersionTLS10,
		CipherSuites: ObservationCipherSuites(), InsecureSkipVerify: true, Time: now})
	if err := conn.HandshakeContext(ctx); err != nil {
		return TLSObservation{}, err
	}
	state := conn.ConnectionState()
	weak := state.Version < tls.VersionTLS12
	for _, suite := range tls.InsecureCipherSuites() {
		weak = weak || suite.ID == state.CipherSuite
	}
	return TLSObservation{Certificates: state.PeerCertificates, Version: tls.VersionName(state.Version),
		CipherSuite: tls.CipherSuiteName(state.CipherSuite), Weak: weak}, nil
}
