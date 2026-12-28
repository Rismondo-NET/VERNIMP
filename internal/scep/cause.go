package scep

import (
	"strings"
	"time"

	causes "github.com/Rismondo-NET/VERNIMP/internal/cause"
)

// Causes are stored with a refused request and shown in the enrollment history.
// The only name kept as detail is a validated DNS name added by an ACME CA.
const (
	causeAlgorithm       = "algorithm"
	causeTripleDES       = "triple_des"
	causeSignature       = "signature"
	causeClock           = "clock"
	causeSignerKey       = "signer_key"
	causeSignerMismatch  = "signer_mismatch"
	causeEnvelope        = "envelope"
	causeCSR             = "request"
	causeKeyType         = "key_type"
	causeCA              = "ca_request"
	causeExtension       = "extension" // only in requests that 0.1.48 and older refused
	causeSubject         = "subject"   // or subject:FIELD for a value that the profile does not allow
	causeSubjectField    = "subject_field"
	causeSAN             = "alternative_names"
	causeNoName          = "no_name"
	causeName            = "name"
	causeServerName      = causeName + ":server"
	causeForm            = "form"
	causeChallenge       = "challenge"
	causeChallengeUsed   = "challenge_used"
	causeChallengeName   = "challenge_name"
	causeChallengeUnused = "challenge_unexpected"
	causeTransaction     = "transaction"
	causeUnknownSigner   = "unknown_certificate"
	causeRevoked         = "revoked"
	causeRevocationOpen  = "revocation_open"
	causeKeyLeaked       = "key_leaked"
	causeExpired         = "expired"
	causeReplaced        = "replaced"
	causeRenewalOff      = "renewal_off"
	causeTooEarly        = "renewal_early" // renewal_early:RFC 3339 time when the renewal window opens
	causeRenewalName     = "renewal_name"
	causeOpenName        = "open_name"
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
	causeIntuneConnect   = "intune_connect"
	causeIntuneReport    = "intune_report"
	causeUnconfirmed     = "intune_unconfirmed"
	causeMark            = "profile_mark"
	causeOrder           = "acme_order"
	causeCertificate     = "acme_certificate"
	causeAccount         = "account_identifier"
	causeContent         = "request_content" // or request_content:OID for a part that AD CS would act on
	causeBinding         = "channel_binding"
)

// causeKind is a cause without the detail after the colon.
func causeKind(cause string) string {
	kind, _, _ := strings.Cut(cause, ":")
	return kind
}

// Keep the name in the operator's message and out of API and audit codes.
func causeCode(cause string) string {
	const names = causeCertificate + ":names"
	if strings.HasPrefix(cause, names+":") {
		return names
	}
	if causeKind(cause) == causeTooEarly {
		return causeTooEarly
	}
	return cause
}

// earlyText names the day the renewal window opens, if the cause has it. A SCEP
// device shows such a refusal as badTime, like a wrong clock. EST answers 403.
func earlyText(cause string, scep bool) string {
	text := "The device asked to renew before the renewal window of this profile"
	at, dated := strings.CutPrefix(cause, causeTooEarly+":")
	opens, err := time.Parse(time.RFC3339, at)
	if dated = dated && err == nil; dated {
		text += ", which opens on " + opens.UTC().Format("2 January 2006 at 15:04 UTC")
	}
	text += ". Nothing was issued."
	if scep {
		text += " The device shows this as badTime, like a wrong clock, but its clock is not the cause."
	} else {
		text += " The device was told only that it was refused."
	}
	if dated {
		text += " It can renew from that day on."
	}
	return text
}

// requestText is the sentence an operator reads about a request of profile p.
func requestText(p Profile, cause string) string {
	if p.Protocol == ProtocolEST && causeKind(cause) == causeTooEarly {
		return earlyText(cause, false)
	}
	return causeText(cause)
}

// causeText is the sentence an operator reads.
func causeText(cause string) string {
	if reason, ok := strings.CutPrefix(cause, causeCertificate+":"); ok {
		return causes.DeviceCertificateReason(reason) + " The device did not receive it."
	}
	if code, ok := strings.CutPrefix(cause, causeIntune+":"); ok {
		return intuneText(code)
	}
	if causeKind(cause) == causeTooEarly {
		return earlyText(cause, true)
	}
	if reason, ok := strings.CutPrefix(cause, causeDeviceID+":"); ok {
		return deviceIDText(reason)
	}
	if field, ok := strings.CutPrefix(cause, causeSubject+":"); ok {
		return "The profile does not allow the value of the subject field " + field + " in the request. Remove the field on the device, or allow the value: edit the profile and add it under Advanced, Other subject fields."
	}
	if id, ok := strings.CutPrefix(cause, causeContent+":"); ok {
		if !knownContent(id) {
			return "VERNIMP refused a part of this request that it did not know (identifier " + id + "). Since version 0.1.49 it passes such a part on. Let the device ask again. If it is refused again, the request contains the part twice."
		}
		return "The request contains a part that could make the CA issue something else than this profile allows (identifier " + id + "). Remove it on the device."
	}
	switch cause {
	case "":
		return ""
	case causeAlgorithm:
		return "The device used an algorithm that is not accepted. Set it to SHA-256, and for SCEP also to AES."
	case causeTripleDES:
		return "The device encrypted the request with 3DES. Set it to AES. If it has no such setting, edit the profile and turn on Accept 3DES from old devices."
	case causeSignature:
		return "A signature in the request could not be verified."
	case causeClock:
		return "The signing time in the request lies outside the validity of the certificate that signed it. The device shows this as badTime. Check the clock of the device."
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
		return "VERNIMP refused a critical extension in this request. Since version 0.1.49 it accepts such a request. Let the device ask again."
	case causeSubject:
		return "A subject field is empty, too long or malformed, or this profile does not allow its value."
	case causeSubjectField:
		return "The request contains a subject field that VERNIMP does not know. A profile can allow " + strings.Join(subjectFields, ", ") + ". Remove any other field on the device."
	case causeSAN:
		return "The request contains an alternative name that is malformed, a wildcard or of an unsupported kind, for example a user principal name without an at sign."
	case causeNoName:
		return "The request contains no name."
	case causeName:
		return "A requested name is not allowed by this profile."
	case causeServerName:
		return "This profile also issues for server authentication. A common name that Intune manages must then be the ID of a device or be on a list of this profile, so that no device gets the name of a server. Add the name to a list, or turn off server authentication."
	case causeForm:
		return "The names in the request are written in a way that programs can read differently: a field given twice, an unusual text encoding, an asterisk or an email address without a domain. This profile leaves names to Intune, so VERNIMP refuses that."
	case causeMark:
		return "The subject has to contain the ID of this profile exactly once, as the field OU. This one does not, so Intune may have made the request for another profile. Set the subject name format in Intune as the profile page shows it, and synchronize the device."
	case causeUnconfirmed:
		return "Intune has not confirmed the names of this request, and this profile leaves names to Intune. Synchronize the device with Intune, so that it creates a new request."
	case causeChallenge:
		return "The challenge or enrollment secret is missing or wrong."
	case causeChallengeUsed:
		return "The challenge or enrollment secret was already used, was revoked or has expired."
	case causeChallengeName:
		return "The challenge or enrollment secret was created for other names."
	case causeChallengeUnused:
		return "The request contains a challenge password. It would be sent to the CA, so remove it on the device."
	case causeTransaction:
		return "The transaction ID already belongs to a request with another key."
	case causeUnknownSigner:
		return "The renewal did not use a certificate issued by this profile."
	case causeRevoked:
		return "The certificate, its key or a certificate it was renewed from was revoked. The device needs a new key and a new enrollment."
	case causeKeyLeaked:
		return "This key, or the one of the certificate to renew, was reported as leaked. The device needs a new key and a new enrollment."
	case causeRevocationOpen:
		return "The public CA has not confirmed yet whether this certificate or one it was renewed from is revoked. The device can renew only if the CA refuses the revocation."
	case causeExpired:
		return "The certificate to renew has expired. The device must enroll again."
	case causeReplaced:
		return "The device renewed with a certificate that was already renewed. It has to use the newer one. If the device lost that one, enroll it again like a new device."
	case causeRenewalOff:
		return "This profile does not allow renewal with an existing certificate."
	case causeRenewalName:
		return "The renewal asks for other names than the existing certificate has."
	case causeOpenName:
		return "The device already waits for a certificate with other names for the same key."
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
	case causeIntuneConnect:
		return "The connection of this profile to Intune was missing, or it was changed while the device asked. The profile page shows it. The device can try again."
	case causeIntuneReport:
		return "Intune did not accept the report about this certificate, so the device did not receive it. Revoke the certificate."
	case causeOrder:
		return "The public CA did not issue the certificate. Open the certificate for the order details. If the device asks again, VERNIMP places the next order after an hour at the earliest, and after each further refusal later, up to a day."
	case causeAccount:
		return "The request names a Windows account by its identifier (SID). VERNIMP does not pass that on, because the certificate could then sign in as that account. Remove the identifier from the request."
	case causeContent:
		return "The request asks the CA for a usage or setting that this profile does not allow. Compare the key usage and the extended key usage on the device with this profile. Version 0.1.47 and older also gave this cause for parts that they did not know."
	case OrderDenied:
		return "The AD CS CA denied the request. The device has to create a new request."
	case OrderUnusable:
		return "AD CS issued a certificate that this profile does not allow, so the device did not receive it. Revoke it at the CA and correct the template or the profile. The device then has to create a new request."
	case OrderProfileChanged:
		return "The profile was changed while the CA worked on this request. Revoke the certificate at the CA. The device can ask again."
	case OrderFailed:
		return "AD CS reported an error or a revoked request. Check the request in the history of the CA. The device has to create a new request."
	case OrderClosed:
		return "An administrator closed the request. The device has to create a new request."
	case OrderNotSent:
		return notSentText("")
	case causeStopped:
		return "This profile sends nothing to the CA, because AD CS issued a certificate that the profile does not allow. The profile page says what to do. The challenge or secret of the device stays valid."
	case OrderRepeated:
		return "The AD CS CA already received this very request, and VERNIMP sends a request only once. The device has to create a new one. A device that keeps its RSA key creates the same request again, so let it create a new key for each renewal."
	case causeBinding:
		return "The challenge password in the request does not belong to this TLS connection. Leave it out, and connect without a proxy that ends TLS."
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
