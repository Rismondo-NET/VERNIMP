package authz

import (
	"fmt"
	"net/netip"
	"net/url"
	"strconv"
	"strings"

	"github.com/Rismondo-NET/VERNIMP/internal/cacatalogue"
	"github.com/Rismondo-NET/VERNIMP/internal/netguard"
)

func (p Environments) validatePrivateACME() error {
	catalogue := cacatalogue.Default()
	for raw, ip := range p.PrivateACMEDirectories {
		u, err := url.Parse(raw)
		if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil ||
			u.Path == "" || u.RawQuery != "" || u.ForceQuery || strings.ContainsAny(raw, "#\\") ||
			strings.HasSuffix(u.Host, ":") || p.stagingDirectory(raw) {
			return fmt.Errorf("private_acme_directories requires a dedicated HTTPS directory URL without credentials, query or fragment")
		}
		if _, known := catalogue.ByDirectory(raw); known {
			return fmt.Errorf("private_acme_directories cannot replace a public CA directory")
		}
		if u.Port() != "" {
			if port, err := strconv.ParseUint(u.Port(), 10, 16); err != nil || port == 0 {
				return fmt.Errorf("private_acme_directories requires a valid TLS port")
			}
		}
		a, err := netip.ParseAddr(ip)
		policy, _ := p.PrivateACMEPolicy(raw)
		if err != nil || a.Zone() != "" || !a.IsPrivate() || a.Is4In6() || policy.Check(u.Hostname(), a) != nil ||
			p.LabDevices.Allows("", a) || p.StagingDevices.Allows("", a) {
			return fmt.Errorf("private_acme_directories requires a single private IP outside lab and staging networks")
		}
		if literal, err := netip.ParseAddr(u.Hostname()); err == nil && literal != a {
			return fmt.Errorf("private_acme_directories address must match the directory IP")
		}
	}
	return nil
}

// PrivateACMEPolicy is separate from the DNS provider and device allowlists.
// The directory is matched literally, including the port, path and final slash.
func (p Environments) PrivateACMEPolicy(directory string) (netguard.Policy, bool) {
	ip, ok := p.PrivateACMEDirectories[directory]
	if !ok {
		return netguard.Policy{}, false
	}
	a, err := netip.ParseAddr(ip)
	u, parseErr := url.Parse(directory)
	if err != nil || parseErr != nil || !a.IsPrivate() {
		return netguard.Policy{Within: &netguard.AddressList{}}, true
	}
	return netguard.Policy{ExactIP: a, PrivateOnly: true, Hosts: []string{u.Hostname()}}, true
}
