package cause

import (
	"strings"

	"github.com/Rismondo-NET/VERNIMP/internal/namepolicy"
)

// DeviceCertificateReason explains a comparison of the issued certificate
// with the approved request. Only an added DNS name can appear in the text.
func DeviceCertificateReason(reason string) string {
	if name, ok := strings.CutPrefix(reason, "names:"); ok && namepolicy.ValidDNSName(name) {
		return "The CA added the DNS name " + name + " to the certificate."
	}
	switch reason {
	case "key":
		return "The CA issued a certificate for a different key."
	case "ca":
		return "The CA issued a CA certificate to a device."
	case "names":
		return "The certificate names differ from the approved request."
	case "account":
		return "The CA added a Windows account identifier (SID) that can let the device sign in as that account."
	case "identifier":
		return "The certificate uses a subject key identifier from the request that does not match the device key."
	case "applications":
		return "The certificate has application policies outside the enrollment profile."
	case "attestation":
		return "The certificate claims the device key is in a TPM. VERNIMP could not verify that claim."
	case "extended_usage":
		return "The certificate must include server authentication as an extended key usage. Only client authentication may accompany it."
	case "key_usage":
		return "The key usage extension must allow digital signature, key encipherment or key agreement and no other use."
	case "profile":
		return "The enrollment profile changed while the CA was issuing the certificate. It no longer allows the request."
	case "request":
		return "VERNIMP could not match the certificate to the approved request."
	default:
		return "The CA issued a certificate outside the enrollment profile."
	}
}
