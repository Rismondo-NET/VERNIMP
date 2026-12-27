package adcs

import (
	"bytes"
	"crypto/x509"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode"

	"github.com/Rismondo-NET/VERNIMP/internal/pki"
	"github.com/Rismondo-NET/VERNIMP/internal/workerchan"
)

// RootCheck is an advisory comparison of public CA certificates.
type RootCheck struct {
	Agent    string         `json:"agent"`
	ReadAt   time.Time      `json:"readAt"`
	Selected []RootIdentity `json:"selected"`
	Found    []RootIdentity `json:"found"`
}

type RootIdentity struct {
	Name        string `json:"name"`
	Fingerprint string `json:"fingerprint"`
}

func (p RootIdentity) String() string {
	return fmt.Sprintf("%q (SHA-256 %s)", p.Name, p.Fingerprint)
}

// The order history is plain text. A CA name must not supply a second
// fingerprint or its label in that text, even when it came from AD CS.
var fingerprintInName = regexp.MustCompile(`(?i)\(?sha[ -]*256|[[:xdigit:]]{64}|\b(?:[[:xdigit:]]{2}[ :-]){31}[[:xdigit:]]{2}\b`)

func rootIdentity(c *x509.Certificate) RootIdentity {
	name := strings.Map(func(r rune) rune {
		if !unicode.IsPrint(r) {
			return ' '
		}
		return r
	}, c.Subject.CommonName)
	if at := fingerprintInName.FindStringIndex(name); at != nil {
		name = name[:at[0]]
	}
	name = strings.TrimSpace(name)
	if name == "" {
		name = "CA certificate"
	}
	return RootIdentity{Name: fmt.Sprintf("%.100s", name), Fingerprint: pki.Fingerprint(c)}
}

// chainFailure explains a rejection only. Never return a usable chain from
// here. An unrelated certificate in the response proves nothing about the
// issuer, so name a different root only for a complete, verified path.
func chainFailure(leaf *x509.Certificate, returned []*x509.Certificate, opts x509.VerifyOptions, pem string, why error) string {
	var invalid x509.CertificateInvalidError
	if errors.As(why, &invalid) {
		switch invalid.Reason {
		case x509.Expired:
			return "A certificate in the AD CS chain has expired or is not valid yet. Check its dates and the server clock"
		case x509.IncompatibleUsage:
			return "The AD CS chain does not allow the requested certificate use. Check the template and issuing CA"
		case x509.TooManyIntermediates:
			return "The AD CS chain exceeds a CA certificate’s path length limit"
		}
	}
	opts.Roots = x509.NewCertPool()
	for _, cert := range returned {
		if cert.IsCA && cert.CheckSignatureFrom(cert) == nil {
			opts.Roots.AddCert(cert)
		}
	}
	if paths, err := leaf.Verify(opts); err == nil && len(paths[0]) > 1 {
		path := paths[0]
		actual := path[len(path)-1]
		selected, _ := pki.ParseCertificatesPEM([]byte(pem))
		if len(selected) > 0 && !slices.ContainsFunc(selected, actual.Equal) {
			var labels []string
			for _, cert := range selected {
				labels = append(labels, rootIdentity(cert).String())
			}
			return fmt.Sprintf("The AD CS certificate chains to another root, %s. The profile trusts %s", rootIdentity(actual), strings.Join(labels, ", "))
		}
	}
	return "AD CS returned no valid path to a configured root. Check the intermediate certificates and compare the root fingerprints with the CA administrator"
}

// RootMismatch explains only a complete, unambiguous directory report.
// Build paths against configured roots first, just as for an issued leaf.
// A renewed root may have the same subject and key as a selected root.
// The second pool is for the warning only and never authorizes issuance.
func RootMismatch(raw *workerchan.DirectoryResult, config, pem string, now time.Time) *RootCheck {
	if raw == nil || raw.Truncated {
		return nil
	}
	selected, err := pki.ParseCertificatesPEM([]byte(pem))
	if err != nil || len(selected) == 0 {
		return nil
	}
	check := &RootCheck{}
	trusted, reported := x509.NewCertPool(), x509.NewCertPool()
	for _, root := range selected {
		trusted.AddCert(root)
		check.Selected = append(check.Selected, rootIdentity(root))
	}
	pool := directoryPool(*raw)
	opts := x509.VerifyOptions{CurrentTime: now, Intermediates: x509.NewCertPool(), KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageAny}}
	for _, cert := range pool {
		if cert == nil {
			return nil
		}
		opts.Intermediates.AddCert(cert)
		if bytes.Equal(cert.RawIssuer, cert.RawSubject) && cert.CheckSignatureFrom(cert) == nil {
			reported.AddCert(cert)
		}
	}
	for _, ca := range raw.Authorities {
		if !strings.EqualFold(ca.Config, config) {
			continue
		}
		for _, i := range ca.Certificates {
			if i < 0 || i >= len(pool) {
				return nil
			}
			opts.Roots = trusted
			var unknown x509.UnknownAuthorityError
			if _, err := pool[i].Verify(opts); !errors.As(err, &unknown) {
				return nil // matches, or failed for another reason
			}
			opts.Roots = reported
			paths, err := pool[i].Verify(opts)
			if err != nil {
				return nil
			}
			for _, path := range paths {
				root := rootIdentity(path[len(path)-1])
				if !slices.Contains(check.Found, root) {
					check.Found = append(check.Found, root)
				}
			}
		}
	}
	if len(check.Found) == 0 {
		return nil
	}
	return check
}
