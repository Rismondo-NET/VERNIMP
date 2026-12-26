package scep

import (
	"bytes"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"slices"
	"strings"

	"github.com/Rismondo-NET/VERNIMP/internal/namepolicy"
	"github.com/Rismondo-NET/VERNIMP/internal/pki"
)

func copiedExtension(csr *x509.CertificateRequest, e pkix.Extension) bool {
	return slices.ContainsFunc(csr.Extensions, func(asked pkix.Extension) bool {
		return asked.Id.Equal(e.Id) && bytes.Equal(asked.Value, e.Value)
	})
}

// Some ACME issuers add client authentication to their TLS server
// certificates. Server authentication is still mandatory, including in
// Microsoft application policies when present. The CSR grants no uses.
func (p Profile) allowsIssuedUsages(usages []asn1.ObjectIdentifier) bool {
	if p.Issuer == issuerACME {
		if !slices.ContainsFunc(usages, usageOIDs["server_auth"].Equal) {
			return false
		}
		p.ExtendedUsage = []string{"server_auth", "client_auth"}
	}
	return p.allowsUsages(usages)
}

// checkDeviceLeaf compares what the CA signed with the approved request.
// A critical bit in a CSR neither grants a use nor forbids a CA extension.
func (p Profile) checkDeviceLeaf(row record, csr *x509.CertificateRequest, leaf *x509.Certificate) (issued request, reason string) {
	if digestOf(leaf.RawSubjectPublicKeyInfo) != row.key {
		return issued, "key"
	}
	if leaf.IsCA {
		return issued, "ca"
	}
	if p.Issuer == issuerACME {
		// DNS server profiles leave the choice of TLS key usage to the CA.
		p.KeyUsages = []string{"digital_signature", "key_encipherment"}
	}
	issued.keyType = row.keyType
	var err error
	if issued.identity.Subject, _, err = readSubject(leaf.RawSubject, p.Issuer == issuerACME); err != nil {
		return issued, "names"
	}
	hasKeyUsage := false
	for _, e := range leaf.Extensions {
		switch {
		case e.Id.Equal(oidSAN):
			issued.identity.SANs, err = parseSANs(&x509.CertificateRequest{DNSNames: leaf.DNSNames, EmailAddresses: leaf.EmailAddresses,
				IPAddresses: leaf.IPAddresses, URIs: leaf.URIs}, e.Value)
			if err != nil {
				return issued, "names"
			}
		case e.Id.Equal(oidAccountSID):
			return issued, "account"
		case e.Id.Equal(oidSubjectKeyID):
			// An ACME CA may choose its own key identifier. A device
			// cannot choose a value that maps to another account.
			if (p.Issuer == issuerADCS || copiedExtension(csr, e)) && !identifiesKey(e.Value, leaf.RawSubjectPublicKeyInfo) {
				return issued, "identifier"
			}
		case e.Id.Equal(oidKeyUsage):
			hasKeyUsage = true
		case e.Id.Equal(oidApplications):
			if !p.allowsIssuedUsages(applicationUsages(e.Value)) {
				return issued, "applications"
			}
		}
	}
	if p.checkMark(issued.identity) != nil {
		return issued, "mark"
	}
	if !p.matchesDeviceNames(issued.identity, row.identity) {
		return issued, "names"
	}
	usages := slices.Clone(leaf.UnknownExtKeyUsage)
	for _, u := range leaf.ExtKeyUsage {
		id := asn1.ObjectIdentifier{0}
		switch u {
		case x509.ExtKeyUsageServerAuth:
			id = usageOIDs["server_auth"]
		case x509.ExtKeyUsageClientAuth:
			id = usageOIDs["client_auth"]
		}
		usages = append(usages, id)
	}
	// Neither enrollment path attests the device key.
	for _, policy := range leaf.PolicyIdentifiers {
		if last := len(attested) - 1; len(policy) == len(attested) && policy[:last].Equal(attested[:last]) && policy[last] >= attested[last] && policy[last] <= attested[last]+2 {
			return issued, "attestation"
		}
	}
	if !p.allowsIssuedUsages(usages) {
		return issued, "extended_usage"
	}
	// TLS subscriber certificates can omit keyUsage. A present extension
	// must still name a permitted use. AD CS always requires the extension.
	if !hasKeyUsage && p.Issuer == issuerACME {
		return issued, ""
	}
	if !hasKeyUsage || leaf.KeyUsage&(x509.KeyUsageDigitalSignature|x509.KeyUsageKeyEncipherment|x509.KeyUsageKeyAgreement) == 0 || !p.allowsKeyUsage(leaf.KeyUsage) {
		return issued, "key_usage"
	}
	return issued, ""
}

// ACME authorities can supply their own verified organization and
// jurisdiction. Never ignore a CN, account or other identity field here.
func organizationField(id asn1.ObjectIdentifier) bool {
	switch id.String() {
	case "2.5.4.97": // organizationIdentifier
		return true
	case "2.5.4.5", "2.5.4.6", "2.5.4.7", "2.5.4.8", "2.5.4.9", "2.5.4.10", "2.5.4.11", "2.5.4.15", "2.5.4.17":
		return true // serial number, country, locality, state, street, O, OU, business category, postal code
	case "1.3.6.1.4.1.311.60.2.1.1", "1.3.6.1.4.1.311.60.2.1.2", "1.3.6.1.4.1.311.60.2.1.3":
		return true // jurisdiction of incorporation
	}
	return false
}

// Each remaining field in the subject consumes a distinct requested field. An ACME
// CA may omit the common name or take it from an approved DNS name.
func (p Profile) matchesDeviceNames(issued, requested identity) bool {
	if p.Issuer == issuerADCS && issued.commonName() != requested.commonName() {
		return false
	}
	remaining := make(map[attribute]int, len(requested.Subject))
	for _, field := range requested.Subject {
		remaining[field]++
	}
	for _, field := range issued.Subject {
		if field.Type == "CN" && p.Issuer == issuerACME {
			if !namepolicy.ValidDNSName(field.Value) || !slices.Contains(requested.SANs, pki.SAN{Type: pki.SANDNS, Value: strings.ToLower(field.Value)}) {
				return false
			}
			continue
		}
		if remaining[field] == 0 {
			return false
		}
		remaining[field]--
	}
	issued.Subject, requested.Subject = nil, nil
	return issued.equal(requested)
}
