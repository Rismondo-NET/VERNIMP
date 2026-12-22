package recordapi

import (
	"crypto/x509"
	"errors"
	"net/netip"
	"net/url"
	"strconv"
	"strings"

	"github.com/Rismondo-NET/VERNIMP/internal/dnsprovider"
	"github.com/Rismondo-NET/VERNIMP/internal/internalca"
	"github.com/Rismondo-NET/VERNIMP/internal/namepolicy"
)

// serverFields are the address and trust of an API the operator runs.
func serverFields(example string) []dnsprovider.Field {
	return []dnsprovider.Field{
		{Name: "server", Description: "API address", Required: true,
			Hint: "Enter the HTTPS base URL, for example " + example + ". Staging and production profiles need a public address. Private addresses work in lab profiles only."},
		{Name: "roots_pem", Description: "HTTPS CA certificates (PEM)", Multiline: true,
			Hint: "Leave blank to use system trust. Pasted CA certificates replace system trust for this API only."},
	}
}

func (s *session) readServer() error {
	invalid := errors.New("Enter the API address as an https:// URL without user name, query or fragment")
	u, err := url.Parse(s.cred["server"])
	if err != nil || u.Scheme != "https" || u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || u.Opaque != "" || u.RawPath != "" {
		return invalid
	}
	if port, err := strconv.ParseUint(u.Port(), 10, 16); u.Port() != "" && (err != nil || port == 0) || strings.Contains(u.Host, "%") {
		return invalid
	}
	host := u.Hostname()
	if _, err := netip.ParseAddr(host); err != nil && (!namepolicy.ASCII(host) || !internalca.ValidDNSName(strings.ToLower(host))) {
		return invalid
	}
	for _, segment := range strings.Split(u.Path, "/") {
		if segment == "." || segment == ".." {
			return invalid
		}
	}
	u.Host = strings.ToLower(u.Host)
	u.Path = strings.TrimRight(u.Path, "/")
	s.server = *u
	if pem := s.cred["roots_pem"]; pem != "" {
		s.roots = x509.NewCertPool()
		if !s.roots.AppendCertsFromPEM([]byte(pem)) {
			return errors.New("The HTTPS CA certificates need at least one PEM certificate")
		}
	}
	return nil
}
