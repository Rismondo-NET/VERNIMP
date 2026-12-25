package cause

import (
	"strconv"
	"strings"
)

// UnmanagedExpiring: a service on a host uses a certificate that VERNIMP does
// not manage, and it ends soon or has ended.
const UnmanagedExpiring = "unmanaged_expiring"

// UnmanagedSentence says which services on a computer use the certificate and
// when it ends. name is empty if the certificate has none a person can use.
func UnmanagedSentence(services, computer, name, end string, ended bool) string {
	verb := "uses"
	if strings.Contains(services, ", ") {
		verb = "use"
	}
	what := "a certificate that"
	if name != "" {
		what = "the certificate " + name + ", which"
	}
	ends := "ends"
	if ended {
		ends = "ended"
	}
	return services + " on " + computer + " " + verb + " " + what + " " + ends + " on " + end + ". VERNIMP does not manage it."
}

// RenewalUnseen: a service renews its certificate by itself, the agent cannot
// tell which one it uses now, and the last one it saw ends soon or has ended.
const RenewalUnseen = "renewal_unseen"

// RenewalUnseenSentence says what is not known, never that the renewal failed.
func RenewalUnseenSentence(service, computer, end string, ended bool) string {
	ends := "ends"
	if ended {
		ends = "ended"
	}
	return "VERNIMP cannot see whether the " + service + " on " + computer + " renewed its certificate. The last one it saw " + ends + " on " + end + "."
}

// FoundExpiring: places on the network served a certificate at their last check
// that VERNIMP does not manage, and it ends soon or has ended.
const FoundExpiring = "found_expiring"

// FoundSentence says where a certificate was served at the last check, never
// that it is served now. places names some of the count places. others is how
// many more certificates like it have no alert of their own.
func FoundSentence(name, end string, ended bool, checked, places string, count, others int) string {
	ends, last := "ends", "At the last check on "
	if ended {
		ends = "ended"
	}
	if count > 1 {
		last = "At the last checks, up to "
	}
	text := "The certificate " + name + " " + ends + " on " + end + ". " + last + checked + ", it was served at " + places + ". VERNIMP does not manage it."
	if others > 0 {
		text += " More like it without an alert of their own: " + strconv.Itoa(others) + ". Discovery lists them all."
	}
	return text
}
