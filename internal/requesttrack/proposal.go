package requesttrack

import (
	"crypto/sha256"
	"encoding/hex"
	"regexp"
	"strings"
)

// Proposal is a hint, never a selector for work. Scope commits to one host
// and observation. Neither the service label nor the leaf leaves the picker.
type Proposal struct {
	Purpose   string `json:"purpose"`
	Selection string `json:"selection"`
}

var (
	digest     = regexp.MustCompile(`^[0-9a-f]{64}$`)
	placeLabel = regexp.MustCompile(`^[a-zA-Z0-9 ._:\[\]*()-]{1,320}$`)
	localTLS   = regexp.MustCompile(`^Local TLS [a-zA-Z0-9][a-zA-Z0-9.-]{0,252}:(636|3269)$`)
)

func Digest(s string) bool { return digest.MatchString(s) }

func (p Proposal) Valid(destination string) bool {
	switch destination {
	case "iis", "rdgw", "rdp_listener", "winrm_https", "sstp", "rds_role", "windows_ldaps":
		return (p.Purpose == "renewal" || p.Purpose == "adoption") && Digest(p.Selection)
	}
	return false
}

func hash(parts ...string) string {
	h := sha256.Sum256([]byte(strings.Join(parts, "\x00")))
	return hex.EncodeToString(h[:])
}

func Scope(host, operation string) string {
	return hash("vernimp/inventory/v1", host, operation)
}

func Selection(scope, destination, fingerprint, place string) string {
	return hash("vernimp/selection/v1", scope, destination, fingerprint, place)
}

type Use struct {
	Provider, Place, Fingerprint string
	Shared                       bool
}

// Candidates applies the same ambiguity and coverage rules to the local
// inspection and to the authenticated host's accepted inventory.
func Candidates(leaves []string, coverage map[string]string, uses []Use, add func(int, Use, string)) {
	if coverage["personal_store"] != "read" {
		return
	}
	indices := map[string]int{}
	for i, fp := range leaves {
		if _, found := indices[fp]; found {
			indices[fp] = 0
		} else if Digest(fp) {
			indices[fp] = i + 1
		}
	}
	type location struct{ provider, place string }
	key := func(u Use) location { return location{u.Provider, strings.ToLower(strings.TrimSpace(u.Place))} }
	counts := map[location]int{}
	for _, u := range uses {
		counts[key(u)]++
	}
	for _, u := range uses {
		n := indices[u.Fingerprint]
		if n == 0 || u.Shared || strings.TrimSpace(u.Place) == "" || !placeLabel.MatchString(u.Place) || counts[key(u)] != 1 {
			continue
		}
		dest := u.Provider
		status := coverage[dest]
		switch dest {
		case "iis", "rdgw", "rdp_listener", "winrm_https", "sstp", "rds_role":
			if status != "read" {
				continue
			}
		case "ldaps":
			if (status != "read" && status != "partial") || !localTLS.MatchString(u.Place) {
				continue
			}
			dest = "windows_ldaps"
		default:
			continue
		}
		add(n, u, dest)
	}
}
