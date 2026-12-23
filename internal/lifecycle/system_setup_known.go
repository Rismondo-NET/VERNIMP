package lifecycle

import (
	"context"
	"slices"
	"strings"

	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/pki"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// KnownCertificate is what VERNIMP itself knows of a certificate that a system
// only reports by fingerprint: from its own versions, or from a scan that saw it.
type KnownCertificate struct {
	Names      []string `json:"names"`
	Issuer     string   `json:"issuer"`
	SelfSigned bool     `json:"selfSigned"`
	// CertificateID is set for a version VERNIMP issued or holds.
	CertificateID   string `json:"certificateId,omitempty"`
	CertificateName string `json:"certificateName,omitempty"`
}

// maxKnownFingerprints bounds one question.
const maxKnownFingerprints = 500

// KnownCertificates looks fingerprints up. It reads the database only.
func (a Acting) KnownCertificates(ctx context.Context, fingerprints []string) (map[string]KnownCertificate, error) {
	if err := a.allow(authz.Manage); err != nil {
		return nil, err
	}
	out := map[string]KnownCertificate{}
	var want []string
	for _, f := range fingerprints {
		if f = strings.ToLower(f); f != "" && !slices.Contains(want, f) && len(want) < maxKnownFingerprints {
			want = append(want, f)
		}
	}
	if len(want) == 0 {
		return out, nil
	}
	db := a.s.DB.SQL()
	seen, err := store.KnownLeaves(ctx, db, want)
	if err != nil {
		return nil, err
	}
	for _, leaf := range seen {
		if have, ok := out[leaf.Fingerprint]; ok && (have.CertificateID != "" || leaf.CertificateID == "") {
			continue
		}
		certs, err := pki.ParseCertificatesPEM([]byte(leaf.PEM))
		if err != nil || len(certs) == 0 {
			continue // an old record that cannot be read tells nothing
		}
		c := certs[0]
		issuer := c.Issuer.CommonName
		if issuer == "" && len(c.Issuer.Organization) != 0 {
			issuer = c.Issuer.Organization[0]
		}
		known := KnownCertificate{Names: append([]string{}, c.DNSNames...), Issuer: issuer, SelfSigned: string(c.RawSubject) == string(c.RawIssuer), CertificateID: leaf.CertificateID}
		if leaf.CertificateID != "" {
			cert, err := store.GetCertificate(ctx, db, leaf.CertificateID)
			if err != nil {
				return nil, err
			}
			if cert.Deleted {
				known.CertificateID = ""
			} else {
				known.CertificateName = cert.Name
			}
		}
		out[leaf.Fingerprint] = known
	}
	return out, nil
}
