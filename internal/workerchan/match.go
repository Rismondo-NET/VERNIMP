package workerchan

import (
	"net/netip"
	"strings"

	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// MatchCode is the short, grouped form of a key fingerprint that the agent and
// the console both show, so an administrator can compare them at a glance:
// the first 64 bits of the SHA-256 in four groups of four hexadecimal digits.
// It is a display aid only. Every decision uses the complete fingerprint.
func MatchCode(fingerprint string) string {
	if len(fingerprint) != 64 {
		return ""
	}
	var b strings.Builder
	for i := 0; i < 16; i += 4 {
		if i > 0 {
			b.WriteByte(' ')
		}
		b.WriteString(strings.ToUpper(fingerprint[i : i+4]))
	}
	return b.String()
}

// An unassigned request takes a pending slot only if an administrator could
// review this exact address in at least one environment. The choice and the
// approval still happen later, with another check against the current policy.
func (c *Channel) unassignedSource(address string) bool {
	addr, err := netip.ParseAddr(address)
	if err != nil || addr.Zone() != "" || addr.Is4In6() || addr.String() != address || c.CheckSource == nil {
		return false
	}
	for _, env := range []string{store.EnvLab, store.EnvStaging, store.EnvProduction} {
		// The lab's local listener exception is for explicitly configured
		// addresses. It cannot identify an unsolicited remote machine.
		if env == store.EnvLab && addr.IsLoopback() {
			continue
		}
		if c.CheckSource(env, address, address) == nil {
			return true
		}
	}
	return false
}
