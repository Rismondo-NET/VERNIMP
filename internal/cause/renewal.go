package cause

import (
	"fmt"
	"strings"
)

const (
	ClockOffset                  = "clock_offset"
	CANameRefused                = "ca_name_refused"
	CANamesNotAllowed            = "ca_names_not_allowed"
	CAAuthorizationRequired      = "ca_authorization_required"
	CACSRRefused                 = "ca_csr_refused"
	CAEABRequired                = "ca_eab_required"
	CAEABRejected                = "ca_eab_rejected"
	CAAForbidden                 = "caa_forbidden"
	CertificateEnvironmentTooLow = "certificate_environment_too_low"
	KeyLeaked                    = "key_leaked"
)

func init() {
	registerFixedSentences(map[string]string{
		CANameRefused:           "The certificate authority refused one or more requested names.",
		CAAuthorizationRequired: "The certificate authority needs fresh validation. This certificate only uses existing authorizations, so VERNIMP made no DNS changes.",
		CACSRRefused:            "The certificate authority refused the certificate signing request.",
		CAEABRequired:           "The CA registers accounts only with External Account Binding and this CA profile has no EAB credential; add the key ID and HMAC key from the CA to the profile.",
		CAEABRejected:           "The CA refused the External Account Binding credential, so no account was registered; nothing calls it again until the key ID and HMAC key are replaced.",
		KeyLeaked:               "This private key was reported as leaked. A new certificate needs a new key and a new request.",
	})
	registerSentences(map[string]func(Cause, bool) string{
		CertificateEnvironmentTooLow: func(c Cause, _ bool) string {
			return fmt.Sprintf("Choose %s or higher for a certificate that uses these profiles.", text(c.Evidence, "minimumEnvironment"))
		},
		CANamesNotAllowed: func(c Cause, _ bool) string {
			names := evidenceNames(c.Evidence)
			return fmt.Sprintf("The certificate authority %s does not allow %s. Change the %s, or have the allowed names of this CA changed.",
				text(c.Evidence, "caName"), strings.Join(names, ", "), map[bool]string{true: "name", false: "names"}[len(names) == 1])
		},
		ClockOffset: func(c Cause, _ bool) string {
			ev := c.Evidence
			return clockSentence(ev)
		},
		CAAForbidden: func(c Cause, _ bool) string {
			ev := c.Evidence
			if text(ev, "name") == "" || text(ev, "record") == "" {
				return "A DNS CAA record prevented this certificate authority from issuing the certificate."
			}
			return fmt.Sprintf("CAA forbids issuance for %s (%s). %s", text(ev, "name"), text(ev, "record"), text(ev, "detail"))
		},
	})
}

// KeyLeakedReason is what everybody hears who asks for a certificate with a key
// that was reported as leaked: its holder, a client, and an administrator who
// renews for the holder.
func KeyLeakedReason() string { return Sentence(Cause{Code: KeyLeaked}, false) }

// clockSentence says why renewal is not following this server's clock, and which
// clocks that rests on.
func clockSentence(ev map[string]any) string {
	var why, until string
	switch text(ev, "reason") {
	case "implausible_time":
		return "The CA's Date header differs from this server's clock by more than 400 days, so neither is trusted and unattended renewal is paused until a plausible Date is heard. Check the time of this server and of the CA."
	case "late_orders":
		why, until = "Certificates followed one another too quickly on a clock that does not agree with the CA's dates", "the clock is checked and a renewal is forced"
	case "repeated_orders":
		why, until = "A certificate was renewed within a sixth of its lifetime of the one before, on a clock that does not agree with the CA's dates", "the clock is checked and a renewal is forced"
	case "order_limit":
		if text(ev, "limit") == "names" {
			return "Certificates for exactly these names were ordered four times in the last seven days on this server, and public CAs allow five; unattended renewal is paused until fewer are that recent, or a renewal is forced."
		}
		why, until = "This certificate was ordered twice within half its lifetime", "the older of those orders is half a lifetime old, or a renewal is forced"
	default:
		by := ""
		if d := text(ev, "difference"); d != "" {
			by = " by about " + d
		}
		return "This server's clock differs from the CA's" + by + "; renewal runs on the CA's time until the clock is corrected."
	}
	clocks := ""
	if at, from := text(ev, "serverOrderedAt"), text(ev, "certificateNotBefore"); at != "" && from != "" {
		header := map[string]string{
			"agrees":    "agrees with this server",
			"ahead":     "says this server is ahead by about " + text(ev, "difference"),
			"behind":    "says this server is behind by about " + text(ev, "difference"),
			"old":       "has not been heard recently",
			"not_used":  "is not used, because the CA's own certificate dates contradict it",
			"not_heard": "has not been heard",
		}[text(ev, "dateHeader")]
		clocks = " This server's clock read " + at + " when it last ordered, the CA dated that certificate from " + from
		if header != "" {
			clocks += ", and the CA's Date header " + header
		}
		clocks += "."
	}
	return why + "; unattended renewal is paused until " + until + "." + clocks
}
