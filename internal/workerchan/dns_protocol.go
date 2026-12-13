package workerchan

import (
	"regexp"
	"strings"

	"github.com/Rismondo-NET/VERNIMP/internal/dnsprovider"
)

const (
	DNSChallenge = "dns_challenge"
	DNSPresent   = "present"
	DNSRemove    = "remove"
)

var challengeValue = regexp.MustCompile(`^[A-Za-z0-9_-]{43}$`)

// DNSRecord limits a worker operation to one TXT value at a challenge owner.
// Name is relative to Zone. The TXT value is public challenge data.
type DNSRecord struct {
	Zone   string `json:"zone"`
	Name   string `json:"name"`
	Value  string `json:"value"`
	Action string `json:"action"`
}

func (d DNSRecord) fqdn() string { return d.Name + "." + d.Zone + "." }

func (d DNSRecord) valid() bool {
	name, ok := dnsprovider.ChallengeRelative(d.fqdn(), d.Zone)
	return ok && name == d.Name && strings.ToLower(d.Zone) == d.Zone && !strings.HasSuffix(d.Zone, ".") &&
		challengeValue.MatchString(d.Value) && (d.Action == DNSPresent || d.Action == DNSRemove)
}
