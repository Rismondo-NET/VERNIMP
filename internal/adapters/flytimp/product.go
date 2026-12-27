package flytimp

import (
	"regexp"
	"strings"
)

// product is one console that takes its certificate through this API. The
// contract is the same for all of them. Address, token and wording differ.
type product struct {
	kind  string // adapter type, and the prefix of its cause codes
	name  string
	path  string // of the certificate API
	port  int
	token string // prefix of its tokens
	keeps string // what a change of the certificate does not interrupt
	setup []string
}

// TypeSTYRIMP is the adapter type of a STYRIMP console.
const TypeSTYRIMP = "styrimp"

func flytimp() product {
	return product{
		kind: Type, name: "FLYTIMP", path: "/api/automation/v1/platform-certificate", port: 8443, token: "pfa_",
		keeps: "sessions and running jobs continue",
		setup: []string{
			"In FLYTIMP 0.57.0 or later, open Automation → API access & reviews → Create credential. Select only platform-certificate:read and platform-certificate:write.",
			"Copy the token. FLYTIMP shows it once, and it expires after 366 days at most.",
			"Enter the address of FLYTIMP itself, not of a proxy in front of it.",
		},
	}
}

func styrimp() product {
	return product{
		kind: TypeSTYRIMP, name: "STYRIMP", path: "/api/v1/platform-certificate", port: 443, token: "stycert_",
		keeps: "sessions continue",
		setup: []string{
			"In STYRIMP 0.2.0 or later, open Settings → Certificate as Partner.Admin and create a credential with Read and Replace.",
			"Copy the token. STYRIMP shows it once, and it expires after one year at most.",
			"Enter the internal host name of the STYRIMP console. It does not answer to an IP address, and the external address of an application proxy does not work.",
		},
	}
}

// cause returns the product's own code for a FLYTIMP cause.
func (p product) cause(code string) string {
	return p.kind + strings.TrimPrefix(code, Type)
}

var tokenText = regexp.MustCompile(`^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}\.[A-Za-z0-9_-]{20,256}$`)

func (p product) validToken(token []byte) bool {
	id, ok := strings.CutPrefix(string(token), p.token)
	return ok && tokenText.MatchString(id)
}
