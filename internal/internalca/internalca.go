// Package internalca is the installation's own certificate authority. It exists
// so that the console can serve a certificate that a browser can be taught to
// trust once, and so that workers can authenticate the server and the server
// its workers, without trusting any public CA for either.
//
// It is a narrow signer: IssueServer signs only TLS server leaves for DNS names
// and IP addresses, and IssueWorker signs only TLS client leaves for enrolled
// keys, without names from the CSR. No method accepts a certificate template or
// parent. The key is sealed in the vault and never returned.
package internalca

import (
	"context"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"database/sql"
	"errors"
	"fmt"
	"math/big"
	"net"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/keystore"
	"github.com/Rismondo-NET/VERNIMP/internal/pki"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

// Purpose and object of the CA key in the keystore.
const (
	PurposeKey = "internal-ca-key"
	objectID   = "internal-ca"
)

// CAYears is how long the CA certificate is valid.
const CAYears = 10

// Limits of what the CA signs.
const (
	MaxHosts        = 32
	MaxServerValid  = 398 * 24 * time.Hour
	MinServerValid  = 24 * time.Hour
	backdate        = 5 * time.Minute
	maxDNSNameBytes = 253
)

// ErrNotFound is returned by Load when the installation has no internal CA.
var ErrNotFound = errors.New("internalca: this installation has no internal CA; run `vernimpd init`")

// ErrRequest is returned for a request the CA does not sign.
var ErrRequest = errors.New("internalca: not a certificate this CA issues")

var dnsLabel = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)

// Authority creates and loads the CA of one installation.
type Authority struct {
	DB    *store.DB
	Keys  *keystore.Keystore
	Clock clock.Clock
	Audit *audit.Writer
	// Hosts are the names the console answers to (allowed_hosts) when the CA is
	// made. They decide what the CA may ever sign for, see nameConstraints.
	Hosts []string
}

// unusableDomain keeps the list of permitted DNS names from being empty, which
// would mean "any name". It is a reserved name nobody can hold (RFC 6761).
const unusableDomain = "vernimp.invalid"

// localRanges are the addresses a console on a local network can have.
var localRanges = []string{"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8", "169.254.0.0/16", "fc00::/7", "fe80::/10", "::1/128"}

// nameConstraints says what a CA made for these hosts may sign for, and nothing
// else. Operators are asked to trust this CA in their browsers; without limits,
// whoever gets its key could sign for any site those browsers visit. With them,
// a verifier accepts only the configured console DNS names (and names below
// them), not their parent domains. IP: private, loopback and link-local ranges,
// plus any other address explicitly named by the hosts.
func nameConstraints(hosts []string) (dns []string, ips []*net.IPNet, err error) {
	dns = []string{unusableDomain}
	for _, cidr := range localRanges {
		_, n, perr := net.ParseCIDR(cidr)
		if perr != nil {
			return nil, nil, perr
		}
		ips = append(ips, n)
	}
	for _, h := range hosts {
		h = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(h), "."))
		if h == "" {
			continue
		}
		if ip := net.ParseIP(h); ip != nil {
			if !slices.ContainsFunc(ips, func(n *net.IPNet) bool { return n.Contains(ip) }) {
				bits := 128
				if v4 := ip.To4(); v4 != nil {
					ip, bits = v4, 32
				}
				ips = append(ips, &net.IPNet{IP: ip, Mask: net.CIDRMask(bits, bits)})
			}
			continue
		}
		if !slices.Contains(dns, h) {
			dns = append(dns, h)
		}
	}
	return dns, ips, nil
}

// Ensure returns the installation's CA, creating it first when there is none.
// created says which. The key and the certificate are stored in one transaction.
func (a *Authority) Ensure(ctx context.Context, instanceID string) (ca *CA, created bool, err error) {
	ca, err = a.Load(ctx)
	if err == nil {
		return ca, false, nil
	}
	if !errors.Is(err, ErrNotFound) {
		return nil, false, err
	}
	if instanceID == "" {
		return nil, false, errors.New("internalca: the CA is named after the instance, which has no id yet")
	}
	now := a.Clock.Now()
	key, err := pki.GenerateKey(pki.ECDSAP256)
	if err != nil {
		return nil, false, err
	}
	serial, err := newSerial()
	if err != nil {
		return nil, false, err
	}
	permittedDNS, permittedIPs, err := nameConstraints(a.Hosts)
	if err != nil {
		return nil, false, err
	}
	tpl := &x509.Certificate{
		SerialNumber:                serial,
		PermittedDNSDomainsCritical: true,
		PermittedDNSDomains:         permittedDNS,
		PermittedIPRanges:           permittedIPs,
		ExtKeyUsage:                 []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
		Subject:                     pkix.Name{CommonName: "VERNIMP internal CA " + instanceID, Organization: []string{"VERNIMP"}},
		NotBefore:                   now.Add(-backdate),
		NotAfter:                    now.AddDate(CAYears, 0, 0),
		IsCA:                        true,
		BasicConstraintsValid:       true,
		MaxPathLen:                  0,
		MaxPathLenZero:              true,
		KeyUsage:                    x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, key.Public(), key)
	if err != nil {
		return nil, false, fmt.Errorf("internalca: create certificate: %w", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, false, err
	}
	keyPEM, err := pki.MarshalPKCS8(key)
	if err != nil {
		return nil, false, err
	}
	err = a.DB.Tx(ctx, func(tx *sql.Tx) error {
		sid, err := a.Keys.Put(ctx, tx, objectID, PurposeKey, keyPEM)
		if err != nil {
			return err
		}
		row := store.InternalCA{CertPEM: string(pki.EncodeCertificatesPEM(cert)), Fingerprint: pki.Fingerprint(cert), KeySecretID: sid,
			NotBefore: cert.NotBefore, NotAfter: cert.NotAfter, Created: now}
		if err := store.CreateInternalCA(ctx, tx, row); err != nil {
			return err
		}
		// The audit row names the instance, not the fingerprint: what the
		// operator checks the CA by goes to the terminal and the console only.
		return a.Audit.AppendTx(ctx, tx, audit.Event{Actor: "system", Action: "internal_ca.created", ObjectType: "internal_ca", ObjectID: instanceID})
	})
	if errors.Is(err, store.ErrConflict) {
		// Another process made it first; use that one.
		ca, err = a.Load(ctx)
		return ca, false, err
	}
	if err != nil {
		return nil, false, err
	}
	ca, err = a.Load(ctx)
	return ca, true, err
}

// Load opens the installation's CA: ErrNotFound when it has none.
func (a *Authority) Load(ctx context.Context) (*CA, error) {
	row, err := store.GetInternalCA(ctx, a.DB.SQL())
	if errors.Is(err, store.ErrNotFound) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	certs, err := pki.ParseCertificatesPEM([]byte(row.CertPEM))
	if err != nil || len(certs) != 1 {
		return nil, errors.New("internalca: the stored CA certificate cannot be read")
	}
	secret, err := a.Keys.Get(ctx, a.DB.SQL(), row.KeySecretID, objectID, PurposeKey)
	if err != nil {
		return nil, fmt.Errorf("internalca: open the CA key: %w", err)
	}
	signer, err := pki.ParsePKCS8(secret)
	if err != nil {
		return nil, err
	}
	key, ok := signer.(*ecdsa.PrivateKey)
	if !ok {
		return nil, errors.New("internalca: the CA key is not an ECDSA key")
	}
	if err := pki.KeyMatchesCertificate(key, certs[0]); err != nil {
		return nil, fmt.Errorf("internalca: the CA key does not belong to the CA certificate: %w", err)
	}
	return &CA{cert: certs[0], key: key}, nil
}

// CA is a loaded internal CA. Its key stays inside it.
type CA struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
}

// Certificate is the CA certificate, which is public.
func (c *CA) Certificate() *x509.Certificate { return c.cert }

// CertificatePEM is the CA certificate as PEM.
func (c *CA) CertificatePEM() []byte { return pki.EncodeCertificatesPEM(c.cert) }

// Fingerprint is the lower-case hex SHA-256 of the CA certificate.
func (c *CA) Fingerprint() string { return pki.Fingerprint(c.cert) }

// Issued is a certificate the CA signed with the key it was made for. The key
// is a vault.Secret so that it cannot be logged or serialised by accident.
type Issued struct {
	CertPEM     []byte
	Key         vault.Secret
	Serial      string
	Fingerprint string
	NotBefore   time.Time
	NotAfter    time.Time
}

// IssueServer signs a TLS server certificate for the given hosts, each a DNS
// name or an IP address, valid for the given time from now. A new key is made
// for it. The result has no CA capability, one extended key usage (server
// authentication), and a name for each host as the right kind of subject
// alternative name. It is the only thing this CA signs.
func (c *CA) IssueServer(hosts []string, now time.Time, valid time.Duration) (Issued, error) {
	dns, ips, err := SplitHosts(hosts)
	if err != nil {
		return Issued{}, err
	}
	if valid < MinServerValid || valid > MaxServerValid {
		return Issued{}, fmt.Errorf("%w: validity out of range", ErrRequest)
	}
	if !now.Before(c.cert.NotAfter) || now.Before(c.cert.NotBefore) {
		return Issued{}, errors.New("internalca: the CA certificate is not valid now; configure tls_cert and tls_key or set up a new installation with a new internal CA")
	}
	notAfter := now.Add(valid)
	if notAfter.After(c.cert.NotAfter) {
		notAfter = c.cert.NotAfter
	}
	key, err := pki.GenerateKey(pki.ECDSAP256)
	if err != nil {
		return Issued{}, err
	}
	serial, err := newSerial()
	if err != nil {
		return Issued{}, err
	}
	tpl := &x509.Certificate{
		SerialNumber: serial,
		// CryptoAPI checks the CN against DNS constraints when no DNS SAN is present.
		Subject:               pkix.Name{Organization: []string{"VERNIMP"}},
		NotBefore:             now.Add(-backdate),
		NotAfter:              notAfter,
		DNSNames:              dns,
		IPAddresses:           ips,
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  false,
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, c.cert, key.Public(), c.key)
	if err != nil {
		return Issued{}, fmt.Errorf("internalca: sign: %w", err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		return Issued{}, err
	}
	// What a client would do with it: the CA is limited to the names it was made
	// for, and a certificate outside them would be signed but never accepted.
	roots := x509.NewCertPool()
	roots.AddCert(c.cert)
	if _, err := leaf.Verify(x509.VerifyOptions{Roots: roots, CurrentTime: now, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}); err != nil {
		return Issued{}, fmt.Errorf("%w: the internal CA of this installation may sign only %s, and %s is outside that (%v). That name requires a new internal CA: configure tls_cert and tls_key for it instead, or set up a new installation with that name",
			ErrRequest, c.permitted(), strings.Join(hosts, ", "), err)
	}
	keyPEM, err := pki.MarshalPKCS8(key)
	if err != nil {
		return Issued{}, err
	}
	return Issued{CertPEM: pki.EncodeCertificatesPEM(leaf), Key: keyPEM, Serial: leaf.SerialNumber.Text(16),
		Fingerprint: pki.Fingerprint(leaf), NotBefore: leaf.NotBefore, NotAfter: leaf.NotAfter}, nil
}

// permitted says what the CA may sign for, for a message. The first permitted
// DNS domain is the reserved one of the installation and is not named.
func (c *CA) permitted() string {
	names := c.cert.PermittedDNSDomains[min(1, len(c.cert.PermittedDNSDomains)):]
	if len(names) == 0 {
		return "local addresses (no host name)"
	}
	return "for " + strings.Join(names, ", ") + " and local addresses"
}

// SplitHosts sorts hosts into DNS names and IP addresses and refuses what the
// CA does not sign: nothing, too many, a wildcard, a name that is not a host
// name, a duplicate. DNS names come back lower case.
func SplitHosts(hosts []string) (dns []string, ips []net.IP, err error) {
	if len(hosts) == 0 || len(hosts) > MaxHosts {
		return nil, nil, fmt.Errorf("%w: between 1 and %d hosts", ErrRequest, MaxHosts)
	}
	seen := map[string]bool{}
	for _, h := range hosts {
		h = strings.TrimSpace(h)
		key := strings.ToLower(h)
		if ip := net.ParseIP(strings.Trim(h, "[]")); ip != nil {
			key = ip.String()
			if seen[key] {
				return nil, nil, fmt.Errorf("%w: %q twice", ErrRequest, h)
			}
			seen[key] = true
			ips = append(ips, ip)
			continue
		}
		if seen[key] {
			return nil, nil, fmt.Errorf("%w: %q twice", ErrRequest, h)
		}
		seen[key] = true
		if !ValidDNSName(key) {
			return nil, nil, fmt.Errorf("%w: %q is neither a host name nor an IP address", ErrRequest, h)
		}
		dns = append(dns, key)
	}
	return dns, ips, nil
}

// ValidDNSName reports whether name is a plain host name: labels of letters,
// digits and hyphens, no wildcard, no trailing dot.
func ValidDNSName(name string) bool {
	if name == "" || len(name) > maxDNSNameBytes {
		return false
	}
	for _, l := range strings.Split(name, ".") {
		if !dnsLabel.MatchString(l) {
			return false
		}
	}
	return true
}

func newSerial() (*big.Int, error) {
	limit := new(big.Int).Lsh(big.NewInt(1), 127)
	n, err := rand.Int(rand.Reader, limit)
	if err != nil {
		return nil, err
	}
	return n.Add(n, big.NewInt(1)), nil
}
