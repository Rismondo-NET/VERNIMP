package discovery

import (
	"bytes"
	"crypto/dsa"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/x509"
	"encoding/asn1"
	"slices"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters/tlsprobe"
	"github.com/Rismondo-NET/VERNIMP/internal/cause"
)

const chainNotObserved = "not_observed"

// Facts describes the leaf and the chain as they were evaluated when observed.
// The expiry finding is recomputed at read time.
type Facts struct {
	Names              []string  `json:"names"`
	Issuer             string    `json:"issuer"`
	Serial             string    `json:"serial,omitempty"`
	Precertificate     bool      `json:"precertificate,omitempty"`
	CTIssueMatch       string    `json:"ctIssueMatch,omitempty"`
	CTIssuanceID       string    `json:"ctIssuanceId,omitempty"`
	CTProblem          string    `json:"ctProblem,omitempty"`
	NotBefore          time.Time `json:"notBefore"`
	NotAfter           time.Time `json:"notAfter"`
	KeyType            string    `json:"keyType"`
	KeyBits            int       `json:"keyBits"`
	Curve              string    `json:"curve,omitempty"`
	SignatureAlgorithm string    `json:"signatureAlgorithm"`
	TLSVersion         string    `json:"tlsVersion,omitempty"`
	TLSCipherSuite     string    `json:"tlsCipherSuite,omitempty"`
	TLSWeak            bool      `json:"tlsWeak,omitempty"`
	ChainResult        string    `json:"chainResult"`
	TrustRoots         []string  `json:"trustRoots,omitempty"`
	Presented          int       `json:"presentedCerts"`
	NameMatches        *bool     `json:"nameMatches"`
	SelfSigned         bool      `json:"selfSigned"`
	// SNI is the TLS server name that was asked for when it differs from the
	// address. A server can present another certificate for each name.
	SNI string `json:"sni,omitempty"`
}

func inspect(certs []*x509.Certificate, host string, now time.Time, roots *x509.CertPool, known []*x509.Certificate) Facts {
	leaf := certs[0]
	f := Facts{
		Names: append([]string{}, leaf.DNSNames...), Issuer: leaf.Issuer.String(),
		Serial: leaf.SerialNumber.Text(16), Precertificate: IsPrecertificate(leaf),
		NotBefore: leaf.NotBefore.UTC(), NotAfter: leaf.NotAfter.UTC(),
		KeyType: leaf.PublicKeyAlgorithm.String(), SignatureAlgorithm: leaf.SignatureAlgorithm.String(),
		ChainResult: chainResult(certs, now, roots, known), Presented: len(certs),
	}
	for _, ip := range leaf.IPAddresses {
		f.Names = append(f.Names, ip.String())
	}
	slices.Sort(f.Names)
	f.Names = slices.Compact(f.Names)
	if host != "" {
		matches := leaf.VerifyHostname(host) == nil
		f.NameMatches = &matches
	}
	switch key := leaf.PublicKey.(type) {
	case *rsa.PublicKey:
		f.KeyBits = key.N.BitLen()
	case *ecdsa.PublicKey:
		f.KeyBits, f.Curve = key.Params().BitSize, key.Params().Name
	case ed25519.PublicKey:
		f.KeyBits = len(key) * 8
	case *dsa.PublicKey:
		f.KeyBits = key.P.BitLen()
	}
	f.SelfSigned = bytes.Equal(leaf.RawIssuer, leaf.RawSubject) &&
		leaf.CheckSignature(leaf.SignatureAlgorithm, leaf.RawTBSCertificate, leaf.Signature) == nil
	return f
}

var ctPoison = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 11129, 2, 4, 3}

func IsPrecertificate(leaf *x509.Certificate) bool {
	for _, ext := range leaf.Extensions {
		if ext.Id.Equal(ctPoison) {
			return true
		}
	}
	return false
}

func chainResult(certs []*x509.Certificate, now time.Time, roots *x509.CertPool, known []*x509.Certificate) string {
	if roots == nil {
		return chainNotObserved
	}
	return tlsprobe.ClassifyChain(certs, now, roots, known)
}

func (f Facts) weakKey() bool {
	switch f.KeyType {
	case x509.RSA.String():
		return f.KeyBits < 2048
	case x509.ECDSA.String():
		return f.Curve != "P-256" && f.Curve != "P-384" && f.Curve != "P-521"
	case x509.Ed25519.String():
		return false
	default:
		return true
	}
}

func (f Facts) weakSignature() bool {
	return slices.Contains([]string{x509.MD2WithRSA.String(), x509.MD5WithRSA.String(),
		x509.SHA1WithRSA.String(), x509.DSAWithSHA1.String(), x509.ECDSAWithSHA1.String()}, f.SignatureAlgorithm)
}

func (f Facts) findings(now time.Time, days int) []cause.Cause {
	out := []cause.Cause{}
	add := func(code string, evidence map[string]any) {
		out = append(out, cause.Cause{Code: code, Evidence: evidence})
	}
	left := f.NotAfter.Sub(now)
	switch {
	case left <= 0:
		add(cause.DiscoveryExpired, map[string]any{"notAfter": f.NotAfter})
	case left <= min(time.Duration(days)*24*time.Hour, f.NotAfter.Sub(f.NotBefore)/3):
		// Others renew a leaf with about a third of its life left. A healthy
		// short-lived one is not flagged from its first day.
		add(cause.DiscoveryExpiring, map[string]any{"notAfter": f.NotAfter, "expiringDays": days})
	}
	if f.weakKey() {
		add(cause.DiscoveryWeakKey, map[string]any{"keyType": f.KeyType, "keyBits": f.KeyBits, "curve": f.Curve})
	}
	if f.weakSignature() {
		add(cause.DiscoveryWeakSignature, map[string]any{"signatureAlgorithm": f.SignatureAlgorithm})
	}
	if f.NameMatches != nil && !*f.NameMatches {
		add(cause.DiscoveryNameMismatch, map[string]any{"names": f.Names})
	}
	switch f.ChainResult {
	case tlsprobe.ChainIncomplete:
		add(cause.DiscoveryChainIncomplete, map[string]any{"presentedCerts": f.Presented, "trustRoots": f.TrustRoots})
	case tlsprobe.ChainUntrusted:
		add(cause.DiscoveryChainUntrusted, map[string]any{"issuer": f.Issuer, "presentedCerts": f.Presented, "trustRoots": f.TrustRoots})
		if f.SelfSigned {
			add(cause.DiscoverySelfSigned, map[string]any{"issuer": f.Issuer, "trustRoots": f.TrustRoots})
		}
	}
	return out
}
