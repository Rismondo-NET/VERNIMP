package vcenter

import (
	"context"
	"crypto/x509"
	"encoding/base64"
	"strings"

	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/pki"
	"github.com/Rismondo-NET/VERNIMP/internal/remote"
)

func (c *client) deliveryChain(ctx context.Context, bundle pki.Bundle) (string, string, error) {
	var root *x509.Certificate
	intermediates := x509.NewCertPool()
	for i, cert := range bundle.Chain {
		if cert == nil || !cert.IsCA {
			return "", "", remote.Errorf(remote.Terminal, "the vCenter delivery chain contains a non-CA certificate")
		}
		if cert.CheckSignatureFrom(cert) == nil {
			if i != len(bundle.Chain)-1 {
				return "", "", remote.Errorf(remote.Terminal, "the vCenter root must be last in the delivery bundle")
			}
			root = cert
			bundle.Chain = bundle.Chain[:i]
			break
		}
		intermediates.AddCert(cert)
	}
	roots, err := c.trustedRoots(ctx)
	if err != nil {
		return "", "", err
	}
	opts := x509.VerifyOptions{Roots: roots, Intermediates: intermediates, CurrentTime: c.target.Now()}
	ok, unsuitable := verifiesRSA(bundle.Leaf, opts)
	if ok {
		return string(bundle.PEM()), "", nil
	}
	if root != nil {
		opts.Roots = x509.NewCertPool()
		opts.Roots.AddCert(root)
		ok, unsuitableSupplied := verifiesRSA(bundle.Leaf, opts)
		if ok {
			// The PUT installs a newly supplied root and the Machine SSL certificate
			// together, under the same journalled write.
			return string(bundle.PEM()), string(pki.EncodeCertificatesPEM(root)), nil
		}
		unsuitable = unsuitable || unsuitableSupplied
	}
	if unsuitable {
		return "", "", unsuitableRSA()
	}
	return "", "", cause.With(remote.Errorf(remote.Terminal, "no valid vCenter Machine SSL chain reaches a trusted or supplied root"),
		cause.VCenterIssuerUntrusted, nil)
}

func (c *client) trustedRoots(ctx context.Context) (*x509.CertPool, error) {
	var summaries []struct {
		Chain string `json:"chain"`
	}
	if _, err := c.call(ctx, httpGet, rootsPath, nil, &summaries); err != nil {
		return nil, err
	}
	if summaries == nil || len(summaries) > 256 {
		return nil, remote.Errorf(remote.Terminal, "vCenter returned an invalid trusted root inventory")
	}
	roots := x509.NewCertPool()
	for _, row := range summaries {
		if !opaqueID.MatchString(row.Chain) {
			return nil, remote.Errorf(remote.Terminal, "vCenter returned an invalid trusted root identifier")
		}
		var details struct {
			Chain struct {
				Certificates []string `json:"cert_chain"`
			} `json:"cert_chain"`
		}
		if _, err := c.call(ctx, httpGet, rootsPath+"/"+row.Chain, nil, &details); err != nil {
			return nil, err
		}
		if len(details.Chain.Certificates) == 0 {
			return nil, remote.Errorf(remote.Terminal, "vCenter returned an empty trusted root chain")
		}
		for _, raw := range details.Chain.Certificates {
			cert, err := parseTrustedRoot(raw)
			if err != nil || !cert.IsCA {
				return nil, remote.Errorf(remote.Terminal, "vCenter returned an invalid trusted issuer certificate")
			}
			roots.AddCert(cert)
		}
	}
	return roots, nil
}

func parseTrustedRoot(raw string) (*x509.Certificate, error) {
	raw = strings.TrimSpace(raw)
	if strings.HasPrefix(raw, "-----BEGIN CERTIFICATE-----") {
		certs, err := pki.ParseCertificatesPEM([]byte(raw))
		if err != nil || len(certs) != 1 {
			return nil, remote.Errorf(remote.Terminal, "vCenter did not return one PEM certificate per trust entry")
		}
		return certs[0], nil
	}
	der, err := base64.StdEncoding.DecodeString(raw)
	if err != nil {
		return nil, err
	}
	return x509.ParseCertificate(der)
}
