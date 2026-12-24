package pki

import (
	"bytes"
	"crypto/x509"
)

// IsRoot says whether a certificate is a CA certificate signed by its own key.
// A signature that Go refuses to check, such as SHA-1, does not count.
func IsRoot(c *x509.Certificate) bool {
	return c.BasicConstraintsValid && c.IsCA && bytes.Equal(c.RawIssuer, c.RawSubject) && c.CheckSignatureFrom(c) == nil
}
