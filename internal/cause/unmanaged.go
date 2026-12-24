package cause

import "strings"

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
