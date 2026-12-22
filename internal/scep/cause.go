package scep

import "strings"

// Causes are stored with a refused request and shown in the enrollment history.
// They name what was wrong, never the value that was wrong.
const (
	causeAlgorithm       = "algorithm"
	causeSignature       = "signature"
	causeClock           = "clock"
	causeSignerKey       = "signer_key"
	causeSignerMismatch  = "signer_mismatch"
	causeEnvelope        = "envelope"
	causeCSR             = "request"
	causeKeyType         = "key_type"
	causeCA              = "ca_request"
	causeExtension       = "extension"
	causeSubject         = "subject"
	causeSAN             = "alternative_names"
	causeNoName          = "no_name"
	causeName            = "name"
	causeChallenge       = "challenge"
	causeChallengeUsed   = "challenge_used"
	causeChallengeName   = "challenge_name"
	causeChallengeUnused = "challenge_unexpected"
	causeTransaction     = "transaction"
	causeUnknownSigner   = "unknown_certificate"
	causeRevoked         = "revoked"
	causeExpired         = "expired"
	causeReplaced        = "replaced"
	causeRenewalOff      = "renewal_off"
	causeTooEarly        = "renewal_early"
	causeRenewalName     = "renewal_name"
	causeLimit           = "limit"
	causeQueue           = "queue_full"
	causeGrant           = "grant"
	causeIssuer          = "issuer"
	causeDenied          = "denied"
	causeAbandoned       = "abandoned"
	causeOperation       = "operation"
	causeUnknownRequest  = "unknown_request"
	causeIntune          = "intune"
	causeIntuneError     = "intune_unreachable"
	causeIntuneSetup     = "intune_setup"
	causeIntuneReport    = "intune_report"
	causeOrder           = "acme_order"
)

// causeText is the sentence an operator reads.
func causeText(cause string) string {
	if code, ok := strings.CutPrefix(cause, causeIntune+":"); ok {
		return intuneText(code)
	}
	switch cause {
	case "":
		return ""
	case causeAlgorithm:
		return "The device used an algorithm that is not accepted. Set it to AES and SHA-256."
	case causeSignature:
		return "A signature in the request could not be verified."
	case causeClock:
		return "The signing time in the request lies outside the validity of the certificate that signed it. Check the clock of the device."
	case causeSignerKey:
		return "The device signed with a key other than RSA 2048 to 4096."
	case causeSignerMismatch:
		return "The request was signed with a different key than the one it asks a certificate for."
	case causeEnvelope:
		return "The request could not be decrypted. The device may still use an old registration authority certificate. Let it fetch the CA certificate again."
	case causeCSR:
		return "The certificate request is malformed or too large."
	case causeKeyType:
		return "The key type or size is not allowed by this profile."
	case causeCA:
		return "The device asked for a CA certificate."
	case causeExtension:
		return "The request contains a critical extension that is not supported."
	case causeSubject:
		return "A subject field or its value is not allowed by this profile."
	case causeSAN:
		return "The request contains an alternative name that is malformed, a wildcard or of an unsupported kind."
	case causeNoName:
		return "The request contains no name."
	case causeName:
		return "A requested name is not allowed by this profile."
	case causeChallenge:
		return "The challenge password is missing or wrong."
	case causeChallengeUsed:
		return "The one-time challenge was already used, was revoked or has expired."
	case causeChallengeName:
		return "The one-time challenge was created for other names."
	case causeChallengeUnused:
		return "The request contains a challenge password. It would be sent to the public CA, so remove it on the device."
	case causeTransaction:
		return "The transaction ID already belongs to a request with another key."
	case causeUnknownSigner:
		return "The renewal was not signed with a certificate issued by this profile."
	case causeRevoked:
		return "The certificate or its key was revoked. The device needs a new key and a new enrollment."
	case causeExpired:
		return "The certificate to renew has expired. The device must enroll again."
	case causeReplaced:
		return "The device renewed with a certificate that was already renewed. It has to use the newer one. If the device lost that one, enroll it again like a new device."
	case causeRenewalOff:
		return "This profile does not allow renewal with an existing certificate."
	case causeTooEarly:
		return "The certificate is not yet in its renewal window."
	case causeRenewalName:
		return "The renewal asks for other names than the existing certificate has."
	case causeLimit:
		return "The hourly limit of this profile was reached."
	case causeQueue:
		return "Too many requests already wait for approval."
	case causeGrant:
		return "The production enrollment grant is missing, expired or revoked."
	case causeIssuer:
		return "The CA policy or its name constraints do not allow this certificate."
	case causeDenied:
		return "An administrator denied the request."
	case causeAbandoned:
		return "Nobody decided the request within 7 days."
	case causeOperation:
		return "The device used a SCEP operation that is not supported."
	case causeUnknownRequest:
		return "The device asked for a request or certificate that does not belong to its key."
	case causeIntuneError:
		return "Intune could not be reached to validate the challenge. The device can try again."
	case causeIntuneSetup:
		return "Microsoft refused the app registration of this profile. Choose Check connection on the profile page."
	case causeIntuneReport:
		return "Intune did not accept the report about this certificate, so the device did not receive it. Revoke the certificate."
	case causeOrder:
		return "The public CA did not issue the certificate. Open the certificate for the order details."
	default:
		return "The request was refused."
	}
}

// intuneText explains an answer of Intune. The code is one of intune.Codes.
func intuneText(code string) string {
	switch code {
	case "ChallengeExpired", "ChallengeInvalidTimestamp":
		return "The Intune challenge has expired. Synchronize the device with Intune to get a new one."
	case "SubjectNameMissing", "SubjectNameMismatch", "SubjectAltNameMissing", "SubjectAltNameMismatch":
		return "The names in the request differ from the SCEP profile in Intune (" + code + ")."
	case "KeyUsageMismatch", "KeyLengthMismatch", "EnhancedKeyUsageMissing", "EnhancedKeyUsageMismatch":
		return "The key size or key usage in the request differs from the SCEP profile in Intune (" + code + ")."
	case "ScepProfileNoLongerTargetedToTheClient":
		return "The SCEP profile in Intune is no longer assigned to this device."
	default:
		return "Intune did not accept the challenge (" + code + ")."
	}
}
