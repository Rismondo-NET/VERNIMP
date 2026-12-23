package pki

import (
	"crypto"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"fmt"
	"net"
)

type SANType string

const (
	SANDNS SANType = "dns"
	SANIP  SANType = "ip"
	// The remaining types only describe certificates enrolled by a device. No
	// managed identity or template uses them.
	SANEmail SANType = "email"
	SANURI   SANType = "uri"
	SANUPN   SANType = "upn"
)

type SAN struct {
	Type  SANType `json:"type"`
	Value string  `json:"value"`
}

type Subject struct {
	Organization       string `json:"organization,omitempty"`
	OrganizationalUnit string `json:"organizationalUnit,omitempty"`
	Country            string `json:"country,omitempty"`
	State              string `json:"state,omitempty"`
	Locality           string `json:"locality,omitempty"`
}

// Identity describes a subject and typed SANs. An empty CommonName is omitted.
type Identity struct {
	CommonName string  `json:"commonName"`
	Subject    Subject `json:"subject"`
	SANs       []SAN   `json:"sans"`
}

// RequestFields supplies the identity fields shared by a CSR and a leaf.
func (i Identity) RequestFields() (x509.CertificateRequest, error) {
	req := x509.CertificateRequest{Subject: pkix.Name{CommonName: i.CommonName}}
	for _, field := range []struct {
		value string
		dst   *[]string
	}{
		{i.Subject.Organization, &req.Subject.Organization},
		{i.Subject.OrganizationalUnit, &req.Subject.OrganizationalUnit},
		{i.Subject.Country, &req.Subject.Country},
		{i.Subject.State, &req.Subject.Province},
		{i.Subject.Locality, &req.Subject.Locality},
	} {
		if field.value != "" {
			*field.dst = []string{field.value}
		}
	}
	for _, san := range i.SANs {
		switch san.Type {
		case SANDNS:
			req.DNSNames = append(req.DNSNames, san.Value)
		case SANIP:
			ip := net.ParseIP(san.Value)
			if ip == nil {
				return req, fmt.Errorf("pki: invalid IP SAN")
			}
			req.IPAddresses = append(req.IPAddresses, ip)
		default:
			return req, fmt.Errorf("pki: unsupported SAN type")
		}
	}
	return req, nil
}

func NewIdentityCSR(key crypto.Signer, i Identity) ([]byte, error) {
	req, err := i.RequestFields()
	if err != nil {
		return nil, err
	}
	return x509.CreateCertificateRequest(rand.Reader, &req, key)
}
