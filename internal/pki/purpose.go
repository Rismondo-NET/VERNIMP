package pki

import (
	"crypto/x509"
	"encoding/asn1"
	"slices"
)

// Purpose says in one word what a certificate can be used for.
type Purpose string

const (
	PurposeClient     Purpose = "client"     // client authentication and nothing that a server needs
	PurposeServer     Purpose = "server"     // server authentication, alone or with others
	PurposeAny        Purpose = "any"        // the any purpose is listed
	PurposeUnlisted   Purpose = "unlisted"   // no list of purposes, so every one is allowed
	PurposeCA         Purpose = "ca"         // it can issue certificates
	PurposeOther      Purpose = "other"      // neither a client nor a server
	PurposeUnreadable Purpose = "unreadable" // the stored certificate cannot be read
)

// kdcAuthentication is id-pkinit-KPKdc, the purpose of a domain controller.
var kdcAuthentication = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 2, 3, 5}

// PurposeOf reads the purpose from the certificate itself. What could serve a
// connection or issue a certificate always wins over the client purpose.
func PurposeOf(c *x509.Certificate) Purpose {
	has := func(uses ...x509.ExtKeyUsage) bool {
		return slices.ContainsFunc(c.ExtKeyUsage, func(u x509.ExtKeyUsage) bool { return slices.Contains(uses, u) })
	}
	switch {
	case c.IsCA, c.KeyUsage&x509.KeyUsageCertSign != 0:
		return PurposeCA
	case has(x509.ExtKeyUsageAny):
		return PurposeAny
	case len(c.ExtKeyUsage)+len(c.UnknownExtKeyUsage) == 0:
		return PurposeUnlisted
	case has(x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageNetscapeServerGatedCrypto, x509.ExtKeyUsageMicrosoftServerGatedCrypto),
		slices.ContainsFunc(c.UnknownExtKeyUsage, kdcAuthentication.Equal):
		return PurposeServer
	case has(x509.ExtKeyUsageClientAuth):
		return PurposeClient
	}
	return PurposeOther
}

// PurposeOfPEM is PurposeOf for a stored leaf.
func PurposeOfPEM(leaf string) Purpose {
	all, err := ParseCertificatesPEM([]byte(leaf))
	if err != nil {
		return PurposeUnreadable
	}
	return PurposeOf(all[0])
}
