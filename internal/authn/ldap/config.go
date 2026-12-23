// Package ldap authenticates console users over verified LDAP connections.
package ldap

import (
	"bytes"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"regexp"
	"slices"
	"strconv"
	"strings"

	protocol "github.com/go-ldap/ldap/v3"

	"github.com/Rismondo-NET/VERNIMP/internal/authn/directory"
	"github.com/Rismondo-NET/VERNIMP/internal/pki"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

const (
	ADUPN      = "ad_upn"
	SearchBind = "search_bind"
	LDAPS      = "ldaps"
	StartTLS   = "starttls"
)

type Config struct {
	Servers        []string          `json:"servers"`
	Transport      string            `json:"transport"`
	CAPEM          string            `json:"caPem"`
	BaseDN         string            `json:"baseDn"`
	Mode           string            `json:"mode"`
	UPNSuffix      string            `json:"upnSuffix"`
	UserAttribute  string            `json:"userAttribute"`
	GroupAttribute string            `json:"groupAttribute"`
	Groups         []store.GroupRole `json:"groups"`
}

var (
	loginPart = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]{0,127}$`)
	attribute = regexp.MustCompile(`^[a-zA-Z][a-zA-Z0-9-]{0,63}$`)
	dnsLabel  = regexp.MustCompile(`^[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$`)
)

func dnsName(s string) bool {
	if len(s) == 0 || len(s) > 253 || net.ParseIP(s) != nil {
		return false
	}
	for label := range strings.SplitSeq(s, ".") {
		if !dnsLabel.MatchString(label) {
			return false
		}
	}
	return true
}

func (c Config) login(username string) string {
	name, suffix, qualified := strings.Cut(strings.TrimSpace(username), "@")
	if !loginPart.MatchString(name) || (qualified && !dnsName(suffix)) {
		return ""
	}
	if c.Mode == ADUPN {
		if !qualified {
			suffix = c.UPNSuffix
		}
		return strings.ToLower(name + "@" + suffix)
	}
	if qualified {
		return name + "@" + suffix
	}
	return name
}

// CanonicalLogin identifies equivalent spellings for failure counting.
func (c Config) CanonicalLogin(username string) string { return c.login(username) }

func parseDN(s string) (*protocol.DN, bool) {
	dn, err := protocol.ParseDN(s)
	return dn, err == nil && len(dn.RDNs) > 0 && len(s) <= 2048 && !strings.ContainsRune(s, 0)
}

func caCertificates(text string) ([]*x509.Certificate, error) {
	if len(text) > 32<<10 {
		return nil, errors.New("LDAP CA PEM exceeds 32 KiB")
	}
	invalid := errors.New("LDAP CA PEM must contain only valid CA certificates")
	var certs []*x509.Certificate
	for rest := bytes.TrimSpace([]byte(text)); len(rest) > 0; {
		block, remaining := pem.Decode(rest)
		// Decode can skip text and malformed blocks. The trust field is
		// readable, so refuse any input beyond one certificate per block.
		if block == nil || block.Type != "CERTIFICATE" || len(block.Headers) != 0 ||
			!bytes.HasPrefix(rest, []byte("-----BEGIN CERTIFICATE-----")) ||
			bytes.Count(rest[:len(rest)-len(remaining)], []byte("-----BEGIN ")) != 1 {
			return nil, invalid
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil || !cert.IsCA {
			return nil, invalid
		}
		certs = append(certs, cert)
		rest = bytes.TrimSpace(remaining)
	}
	return certs, nil
}

func roots(text string) (*x509.CertPool, error) {
	certs, err := requiredCA(text)
	if err != nil {
		return nil, err
	}
	pool := x509.NewCertPool()
	for _, cert := range certs {
		pool.AddCert(cert)
	}
	return pool, nil
}

func requiredCA(text string) ([]*x509.Certificate, error) {
	certs, err := caCertificates(text)
	if err == nil && len(certs) == 0 {
		err = errors.New("upload the LDAP directory's trusted CA certificates")
	}
	return certs, err
}

// CAFingerprints reports the public SHA-256 fingerprints of the configured CAs.
func (c Config) CAFingerprints() ([]string, error) {
	certs, err := caCertificates(c.CAPEM)
	if err != nil {
		return nil, err
	}
	fingerprints := make([]string, 0, len(certs))
	for _, cert := range certs {
		fingerprints = append(fingerprints, pki.Fingerprint(cert))
	}
	return fingerprints, nil
}

// RetainGroupIDs keeps the identity of each mapping that still names the same
// DN, even if its display name, role, or DN formatting changed.
func (c Config) RetainGroupIDs(previous map[string]string) map[string]string {
	kept := make(map[string]string)
	for _, group := range c.Groups {
		dn, _ := parseDN(group.Group)
		for name, id := range previous {
			other, ok := parseDN(name)
			if ok && dn.EqualFold(other) {
				kept[group.Group] = id
				break
			}
		}
	}
	return kept
}

// Pinned reports whether ids holds the object ID of every mapped group.
func (c Config) Pinned(ids map[string]string) bool {
	return len(c.Groups) > 0 && !slices.ContainsFunc(c.Groups, func(g store.GroupRole) bool { return ids[g.Group] == "" })
}

// Normalize validates settings before they can be stored or tested.
func (c Config) Normalize() (Config, error) {
	if c.Transport == "" {
		c.Transport = LDAPS
	}
	if c.Transport != LDAPS && c.Transport != StartTLS {
		return c, errors.New("LDAP transport must be ldaps or starttls")
	}
	if len(c.Servers) == 0 || len(c.Servers) > 4 {
		return c, errors.New("enter one to four LDAP servers in connection order")
	}
	c.Servers = slices.Clone(c.Servers)
	for i, server := range c.Servers {
		host, port, err := net.SplitHostPort(strings.TrimSpace(server))
		n, portErr := strconv.Atoi(port)
		if err != nil || portErr != nil || n < 1 || n > 65535 || !dnsName(host) {
			return c, fmt.Errorf("LDAP server %d needs a DNS name and port", i+1)
		}
		c.Servers[i] = net.JoinHostPort(strings.ToLower(host), strconv.Itoa(n))
		if slices.Contains(c.Servers[:i], c.Servers[i]) {
			return c, fmt.Errorf("LDAP server %d duplicates an earlier server", i+1)
		}
	}
	certs, err := requiredCA(c.CAPEM)
	if err != nil {
		return c, err
	}
	c.CAPEM = string(pki.EncodeCertificatesPEM(certs...))
	if _, ok := parseDN(c.BaseDN); !ok {
		return c, errors.New("enter a valid LDAP base DN")
	}
	if c.Mode == "" {
		c.Mode = ADUPN
	}
	switch c.Mode {
	case ADUPN:
		c.UPNSuffix = strings.ToLower(strings.TrimSpace(c.UPNSuffix))
		if !dnsName(c.UPNSuffix) {
			return c, errors.New("enter the Active Directory UPN suffix")
		}
		c.UserAttribute, c.GroupAttribute = "", ""
	case SearchBind:
		c.UPNSuffix = ""
		if c.UserAttribute == "" {
			c.UserAttribute = "uid"
		}
		if c.GroupAttribute == "" {
			c.GroupAttribute = "memberOf"
		}
		if !attribute.MatchString(c.UserAttribute) {
			return c, errors.New("enter a valid LDAP username attribute")
		}
		if !slices.Contains([]string{"memberOf", "member", "uniqueMember"}, c.GroupAttribute) {
			return c, errors.New("LDAP membership attribute must be memberOf, member or uniqueMember")
		}
	default:
		return c, errors.New("LDAP bind mode must be ad_upn or search_bind")
	}
	if len(c.Groups) == 0 {
		return c, errors.New("add at least one LDAP group mapping")
	}
	if err := directory.Validate(c.Groups); err != nil {
		return c, err
	}
	var seen []*protocol.DN
	c.Groups = slices.Clone(c.Groups)
	for i, group := range c.Groups {
		group.Target = strings.TrimSpace(group.Target)
		c.Groups[i] = group
		dn, ok := parseDN(group.Group)
		if !ok {
			return c, fmt.Errorf("LDAP group mapping %d needs a valid group DN", i+1)
		}
		for j, other := range seen {
			if dn.EqualFold(other) && c.Groups[j].Target == group.Target {
				return c, fmt.Errorf("LDAP group mapping %d duplicates an earlier group", i+1)
			}
		}
		seen = append(seen, dn)
	}
	return c, nil
}

func ValidPassword(p vault.Secret) bool {
	return p.Len() > 0 && p.Len() <= 1024
}

// ServiceCredential combines the complete write-only credential for sealing.
func ServiceCredential(dn, password vault.Secret) (vault.Secret, error) {
	if _, ok := parseDN(string(dn.Reveal())); !ok || !ValidPassword(password) {
		return vault.Secret{}, errors.New("enter both a valid LDAP bind DN and a bind password")
	}
	buf := make([]byte, 0, dn.Len()+1+password.Len())
	buf = append(buf, dn.Reveal()...)
	buf = append(buf, 0)
	buf = append(buf, password.Reveal()...)
	defer clear(buf)
	return vault.NewSecret(buf), nil
}

func splitCredential(secret vault.Secret) (string, vault.Secret, bool) {
	dn, pass, found := bytes.Cut(secret.Reveal(), []byte{0})
	if _, ok := parseDN(string(dn)); !found || !ok || len(pass) == 0 || len(pass) > 1024 {
		return "", vault.Secret{}, false
	}
	return string(dn), vault.NewSecret(pass), true
}
