package vcenter

import (
	"crypto/rsa"
	"crypto/x509"
	"net"
	"slices"
	"strings"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters"
	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/pki"
	"github.com/Rismondo-NET/VERNIMP/internal/remote"
)

func allowedRSA(cert *x509.Certificate) bool {
	if cert == nil {
		return false
	}
	key, ok := cert.PublicKey.(*rsa.PublicKey)
	return ok && key.N != nil && key.N.BitLen() >= 2048 && key.N.BitLen() <= 8192
}

func checkHostname(leaf *x509.Certificate, host string) error {
	if leaf.VerifyHostname(host) != nil {
		return cause.With(remote.Errorf(remote.Terminal, "the replacement does not cover the vCenter management hostname"),
			cause.VCenterNamesMissing, nil)
	}
	return nil
}

func checkNames(leaf, served *x509.Certificate, host string) error {
	if err := checkHostname(leaf, host); err != nil {
		return err
	}
	if served == nil {
		return remote.Errorf(remote.Retryable, "the served Machine SSL certificate could not be read")
	}
	dns, ips := lostSANs(served, leaf)
	if len(dns) != 0 {
		return cause.With(remote.Errorf(remote.Terminal, "the replacement omits a DNS SAN from the served Machine SSL certificate"),
			cause.VCenterNamesMissing, nil)
	}
	if len(ips) != 0 {
		return cause.With(remote.Errorf(remote.Terminal, "the replacement omits an IP SAN from the served Machine SSL certificate"),
			cause.VCenterNamesMissing, nil)
	}
	return nil
}

func lostSANs(current, next *x509.Certificate) (dns, ips []string) {
	for _, name := range current.DNSNames {
		if !slices.ContainsFunc(next.DNSNames, func(candidate string) bool { return strings.EqualFold(candidate, name) }) {
			dns = append(dns, name)
		}
	}
	for _, ip := range current.IPAddresses {
		if !slices.ContainsFunc(next.IPAddresses, func(candidate net.IP) bool { return candidate.Equal(ip) }) {
			ips = append(ips, ip.String())
		}
	}
	return dns, ips
}

func (*Adapter) RollbackEvidence(current, previous pki.Bundle) map[string]any {
	dns, ips := lostSANs(current.Leaf, previous.Leaf)
	if len(dns)+len(ips) == 0 {
		return nil
	}
	return map[string]any{"removedDnsNames": dns, "removedIPAddresses": ips}
}

func verifiesRSA(leaf *x509.Certificate, opts x509.VerifyOptions) (rsaChain, nonRSAChain bool) {
	chains, err := leaf.Verify(opts)
	if err != nil {
		return false, false
	}
	for _, chain := range chains {
		if !slices.ContainsFunc(chain, func(cert *x509.Certificate) bool { return !allowedRSA(cert) }) {
			return true, false
		}
	}
	return false, len(chains) != 0
}

// CheckPlaceKey refuses a certificate whose own key vCenter does not take.
func (*Adapter) CheckPlaceKey(_ adapters.Binding, key pki.KeyPolicy) error {
	if key == "" || strings.HasPrefix(string(key), "rsa-") {
		return nil
	}
	return unsuitableRSA()
}

// CheckPlaceIssuers refuses an authority that does not sign with RSA.
func (*Adapter) CheckPlaceIssuers(_ adapters.Binding, issuers []*x509.Certificate) error {
	if slices.ContainsFunc(issuers, func(cert *x509.Certificate) bool { return !allowedRSA(cert) }) {
		return unsuitableRSA()
	}
	return nil
}

func unsuitableRSA() error {
	return cause.With(remote.Errorf(remote.Terminal, "the Machine SSL certificate and every issuer must use RSA keys from 2048 to 8192 bits"),
		cause.VCenterCertificateKeyType, nil)
}
