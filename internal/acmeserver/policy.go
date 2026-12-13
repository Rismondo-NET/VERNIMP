package acmeserver

import (
	"crypto/x509"
	"errors"
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/netguard"
	"github.com/Rismondo-NET/VERNIMP/internal/pki"
)

const (
	maxIdentifiers = 100
	orderLifetime  = 7 * 24 * time.Hour
)

const (
	http01    = "http-01"
	dns01     = "dns-01"
	tlsALPN01 = "tls-alpn-01"
)

type Profile struct {
	ID                     string   `json:"id,omitempty"`
	Name                   string   `json:"name"`
	CAID                   string   `json:"caId"`
	Environment            string   `json:"environment,omitempty"`
	Directory              string   `json:"directory,omitempty"`
	ActivationPending      bool     `json:"activationPending,omitempty"`
	Identifiers            []string `json:"identifiers"`
	AllowIP                bool     `json:"allowIp"`
	ValidityDays           int      `json:"validityDays"`
	KeyTypes               []string `json:"keyTypes"`
	Challenges             []string `json:"challenges"`
	ValidationNetworks     []string `json:"validationNetworks"`
	AccountOrdersPerHour   int      `json:"accountOrdersPerHour"`
	ProfileOrdersPerHour   int      `json:"profileOrdersPerHour"`
	AccountFailuresPerHour int      `json:"accountFailuresPerHour"`
	ProfileFailuresPerHour int      `json:"profileFailuresPerHour"`
}

type identifier struct {
	Type  string `json:"type"`
	Value string `json:"value"`
}

var labelPattern = regexp.MustCompile("^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")

func normalizeIdentifier(id identifier) (identifier, bool) {
	switch id.Type {
	case "ip":
		addr, err := netip.ParseAddr(id.Value)
		if err != nil || addr.Zone() != "" || addr.Is4In6() {
			return id, false
		}
		id.Value = addr.String()
		return id, true
	case "dns":
		id.Value = strings.ToLower(id.Value)
		name := strings.TrimPrefix(id.Value, "*.")
		if len(name) > 253 || !strings.Contains(name, ".") {
			return id, false
		}
		if _, err := netip.ParseAddr(name); err == nil {
			return id, false
		}
		for _, label := range strings.Split(name, ".") {
			if !labelPattern.MatchString(label) {
				return id, false
			}
		}
		return id, true
	default:
		return id, false
	}
}

func normalizeIdentifiers(ids []identifier) ([]identifier, bool) {
	if len(ids) == 0 || len(ids) > maxIdentifiers {
		return nil, false
	}
	out := make([]identifier, 0, len(ids))
	for _, id := range ids {
		canonical, ok := normalizeIdentifier(id)
		if !ok || slices.Contains(out, canonical) {
			return nil, false
		}
		out = append(out, canonical)
	}
	return out, true
}

func (p Profile) allows(id identifier) bool {
	id, ok := normalizeIdentifier(id)
	if !ok {
		return false
	}
	if id.Type == "ip" {
		return p.AllowIP && slices.Contains(p.Identifiers, id.Value)
	}
	if id.Type != "dns" {
		return false
	}
	_, base, dotted := strings.Cut(id.Value, ".")
	return slices.Contains(p.Identifiers, id.Value) ||
		(dotted && slices.Contains(p.Identifiers, "*."+base))
}

func (p *Profile) validate() error {
	p.Name = strings.TrimSpace(p.Name)
	if p.Name == "" || len(p.Name) > 120 || p.CAID == "" {
		return errors.New("enter a profile name and choose an issuing CA")
	}
	if len(p.Identifiers) == 0 || len(p.Identifiers) > maxIdentifiers || p.ValidityDays < 1 || p.ValidityDays > 10950 {
		return errors.New("choose allowed identifiers and a validity between 1 and 10950 days")
	}
	for i, value := range p.Identifiers {
		id := identifier{"dns", strings.TrimSpace(value)}
		if _, err := netip.ParseAddr(id.Value); err == nil {
			id.Type = "ip"
		}
		canonical, ok := normalizeIdentifier(id)
		if !ok || (canonical.Type == "ip" && !p.AllowIP) || slices.Contains(p.Identifiers[:i], canonical.Value) {
			return errors.New("choose unique, valid identifier patterns and explicitly enable IP literals")
		}
		p.Identifiers[i] = canonical.Value
	}
	if !validChoices(p.KeyTypes, []string{"ecdsa-p256", "ecdsa-p384", "rsa-3072", "rsa-4096"}) ||
		!validChoices(p.Challenges, []string{http01, dns01, tlsALPN01}) {
		return errors.New("choose supported key and challenge types")
	}
	if slices.ContainsFunc(p.Identifiers, func(s string) bool { return strings.HasPrefix(s, "*.") }) && !slices.Contains(p.Challenges, dns01) {
		return errors.New("wildcard patterns require DNS-01")
	}
	if p.AllowIP && !slices.Contains(p.Challenges, http01) && !slices.Contains(p.Challenges, tlsALPN01) {
		return errors.New("IP identifiers require HTTP-01 or TLS-ALPN-01")
	}
	if len(p.ValidationNetworks) > 100 || ((slices.Contains(p.Challenges, http01) || slices.Contains(p.Challenges, tlsALPN01)) && len(p.ValidationNetworks) == 0) {
		return errors.New("HTTP-01 and TLS-ALPN-01 require an explicit address allowlist")
	}
	for i, raw := range p.ValidationNetworks {
		raw = strings.TrimSpace(raw)
		if addr, err := netip.ParseAddr(raw); err == nil && addr.Zone() == "" {
			raw = netip.PrefixFrom(addr.Unmap(), addr.Unmap().BitLen()).String()
		}
		if _, err := netip.ParsePrefix(raw); err != nil {
			return errors.New("validation networks must be IP addresses or CIDRs")
		}
		p.ValidationNetworks[i] = raw
	}
	if _, err := netguard.ParseAddressList(p.ValidationNetworks); err != nil {
		return errors.New("validation networks must be IP addresses or CIDRs")
	}
	for _, limit := range []int{p.AccountOrdersPerHour, p.ProfileOrdersPerHour, p.AccountFailuresPerHour, p.ProfileFailuresPerHour} {
		if limit < 1 || limit > 10000 {
			return errors.New("set each hourly limit between 1 and 10000")
		}
	}
	return nil
}

func validChoices(values, supported []string) bool {
	if len(values) == 0 || len(values) > len(supported) {
		return false
	}
	for i, value := range values {
		if !slices.Contains(supported, value) || slices.Contains(values[:i], value) {
			return false
		}
	}
	return true
}

func offeredChallenges(p Profile, id identifier) []string {
	var types []string
	for _, kind := range p.Challenges {
		if (id.Type == "ip" && kind == dns01) || (strings.HasPrefix(id.Value, "*.") && kind != dns01) {
			continue
		}
		types = append(types, kind)
	}
	return types
}

type parsedCSR struct {
	Request *x509.CertificateRequest
	IDs     []identifier
	KeyType string
}

func parseCSR(der []byte) (parsedCSR, error) {
	var out parsedCSR
	r, keyType, err := pki.ValidateEnrollmentCSR(der)
	if err != nil {
		return out, err
	}
	var ids []identifier
	for _, name := range r.DNSNames {
		ids = append(ids, identifier{"dns", name})
	}
	for _, ip := range r.IPAddresses {
		ids = append(ids, identifier{"ip", ip.String()})
	}
	ids, ok := normalizeIdentifiers(ids)
	if !ok {
		return out, errors.New("the CSR must contain unique DNS or IP subject alternative names")
	}
	return parsedCSR{r, ids, keyType}, nil
}

func checkCSR(der []byte, expected []identifier, keyTypes []string) (parsedCSR, error) {
	csr, err := parseCSR(der)
	if err != nil {
		return csr, err
	}
	if !slices.Contains(keyTypes, csr.KeyType) {
		return csr, errors.New("the CSR public key is outside the profile's key policy")
	}
	if len(csr.IDs) != len(expected) || slices.ContainsFunc(csr.IDs, func(id identifier) bool { return !slices.Contains(expected, id) }) {
		return csr, errors.New("the CSR identifiers must exactly match the order")
	}
	return csr, nil
}
