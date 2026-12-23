package discovery

import (
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/hex"

	"github.com/Rismondo-NET/VERNIMP/internal/pki"
)

var ctSCTList = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 11129, 2, 4, 2}

// CTIdentity is what a transparency log and an issued certificate have in
// common. It is empty when the certificate cannot be read that way.
func CTIdentity(leafPEM string) string {
	certs, err := pki.ParseCertificatesPEM([]byte(leafPEM))
	if err != nil || len(certs) == 0 {
		return ""
	}
	return ctTBS(certs[0])
}

// ctTBS fingerprints the original signed fields, including RawIssuer,
// after dropping the two CT extensions that differ between the records.
// Preserve each remaining DER field and extension byte for byte.
func ctTBS(leaf *x509.Certificate) string {
	raw := leaf.RawTBSCertificate
	for _, extension := range leaf.Extensions {
		if extension.Id.Equal(ctPoison) || extension.Id.Equal(ctSCTList) {
			raw = withoutCTExtensions(raw)
			if raw == nil {
				return "" // Exact leaf matches remain available.
			}
			break
		}
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

func withoutCTExtensions(raw []byte) []byte {
	var fields []asn1.RawValue
	rest, err := asn1.Unmarshal(raw, &fields)
	if err != nil || len(rest) != 0 || len(fields) == 0 {
		return nil
	}
	wrapper := fields[len(fields)-1]
	if wrapper.Class != asn1.ClassContextSpecific || wrapper.Tag != 3 || !wrapper.IsCompound {
		return nil
	}
	var extensions []asn1.RawValue
	rest, err = asn1.Unmarshal(wrapper.Bytes, &extensions)
	if err != nil || len(rest) != 0 {
		return nil
	}
	kept := extensions[:0]
	for _, field := range extensions {
		var extension pkix.Extension
		rest, err := asn1.Unmarshal(field.FullBytes, &extension)
		if err != nil || len(rest) != 0 {
			return nil
		}
		if !extension.Id.Equal(ctPoison) && !extension.Id.Equal(ctSCTList) {
			kept = append(kept, field)
		}
	}
	fields = fields[:len(fields)-1]
	if len(kept) != 0 {
		encoded, err := asn1.Marshal(kept)
		if err != nil {
			return nil
		}
		fields = append(fields, asn1.RawValue{Class: wrapper.Class, Tag: wrapper.Tag, IsCompound: true, Bytes: encoded})
	}
	encoded, err := asn1.Marshal(fields)
	if err != nil {
		return nil
	}
	return encoded
}
