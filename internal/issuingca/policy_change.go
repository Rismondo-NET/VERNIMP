package issuingca

import (
	"context"
	"crypto/x509"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/namepolicy"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// PolicyChange is all of a policy that an active CA can change. The rest is
// part of its certificate.
type PolicyChange struct {
	EKUTemplate         string   `json:"ekuTemplate"`
	KeyUsages           []string `json:"keyUsages"`
	AllowedNamePatterns []string `json:"allowedNamePatterns"`
	LeafValidityDays    int      `json:"leafValidityDays"`
	CRLValidityDays     int      `json:"crlValidityDays"`
	ExpiryNoticeDays    int      `json:"expiryNoticeDays"`
	AllowKerberosLogon  bool     `json:"allowKerberosLogon"`
}

// To returns p with the change.
func (c PolicyChange) To(p Policy) Policy {
	p.EKUTemplate, p.LeafValidityDays, p.CRLValidityDays, p.ExpiryNoticeDays = c.EKUTemplate, c.LeafValidityDays, c.CRLValidityDays, c.ExpiryNoticeDays
	p.AllowKerberosLogon = c.AllowKerberosLogon
	p.KeyUsages, p.AllowedNamePatterns = nil, nil
	for _, usage := range slices.Sorted(slices.Values(c.KeyUsages)) {
		if !slices.Contains(p.KeyUsages, usage) {
			p.KeyUsages = append(p.KeyUsages, usage)
		}
	}
	for _, name := range c.AllowedNamePatterns {
		if name = strings.ToLower(strings.TrimSpace(name)); !slices.Contains(p.AllowedNamePatterns, name) {
			p.AllowedNamePatterns = append(p.AllowedNamePatterns, name)
		}
	}
	return p
}

// ChainCertificate is one certificate of the active chain. The first is the one
// of the CA itself.
type ChainCertificate struct {
	Name string `json:"name"`
	Own  bool   `json:"own"`
}

func (c ChainCertificate) String() string {
	if c.Own {
		return "The certificate of this CA"
	}
	return fmt.Sprintf("The certificate of the parent CA %q", c.Name)
}

// UseLimit says whether the chain allows a use, and what forbids it.
type UseLimit struct {
	Allowed     bool              `json:"allowed"`
	ForbiddenBy *ChainCertificate `json:"forbiddenBy,omitempty"`
}

type NameLimit struct {
	Certificate ChainCertificate `json:"certificate"`
	Permitted   []string         `json:"permitted"`
	Excluded    []string         `json:"excluded"`
}

// Limits is what the signed certificate of a CA and those above it fix. No
// policy goes beyond it.
type Limits struct {
	ServerAuth UseLimit         `json:"serverAuth"`
	ClientAuth UseLimit         `json:"clientAuth"`
	Days       int              `json:"days"` // whole days until the first certificate of the chain ends
	EndsAt     time.Time        `json:"endsAt"`
	EndsFirst  ChainCertificate `json:"endsFirst"`
	PathLength *int             `json:"pathLength,omitempty"` // of its own certificate, nil without a limit
	Names      []NameLimit      `json:"names"`
	chain      []*x509.Certificate
}

func chainCertificate(chain []*x509.Certificate, i int) ChainCertificate {
	name := chain[i].Subject.CommonName
	if name == "" {
		name = chain[i].Subject.String()
	}
	return ChainCertificate{name, i == 0}
}

// Limits reads the active certificate. A CA without one is not found.
func (a *Authority) Limits(ctx context.Context, q store.Querier, caID string) (Limits, error) {
	g, err := store.ActiveIssuingCAGeneration(ctx, q, caID)
	if err != nil {
		return Limits{}, err
	}
	chain, err := leafChain(g)
	if err != nil {
		return Limits{}, err
	}
	out := Limits{Names: []NameLimit{}, EndsAt: chainExpiry(chain), chain: chain}
	out.Days = max(0, int(out.EndsAt.Sub(a.Clock.Now())/day))
	if own := chain[0]; own.MaxPathLen > 0 || own.MaxPathLenZero {
		out.PathLength = &own.MaxPathLen
	}
	use := func(u x509.ExtKeyUsage) UseLimit {
		for i, c := range chain {
			if !issuerAllows(c, []x509.ExtKeyUsage{u}, nil) {
				by := chainCertificate(chain, i)
				return UseLimit{ForbiddenBy: &by}
			}
		}
		return UseLimit{Allowed: true}
	}
	out.ServerAuth, out.ClientAuth = use(x509.ExtKeyUsageServerAuth), use(x509.ExtKeyUsageClientAuth)
	for i, c := range chain {
		if c.NotAfter.Equal(out.EndsAt) && out.EndsFirst.Name == "" {
			out.EndsFirst = chainCertificate(chain, i)
		}
		if len(c.PermittedDNSDomains)+len(c.ExcludedDNSDomains) > 0 {
			out.Names = append(out.Names, NameLimit{chainCertificate(chain, i), append([]string{}, c.PermittedDNSDomains...), append([]string{}, c.ExcludedDNSDomains...)})
		}
	}
	return out, nil
}

// Refused is a policy that the CA certificate or the program does not allow.
// Field is the one of PolicyChange that has to be another.
type Refused struct{ Field, Message string }

func (r *Refused) Error() string { return r.Message }

// Check says why the CA cannot take next over from current.
func (l Limits) Check(current, next Policy) error {
	refused := func(field, format string, args ...any) error { return &Refused{field, fmt.Sprintf(format, args...)} }
	if next.EKUTemplate != "tls_server" && next.EKUTemplate != "tls_client" && next.EKUTemplate != "tls_both" {
		return refused("ekuTemplate", "Choose server certificates, client certificates or both.")
	}
	for _, usage := range next.extendedKeyUsages() {
		limit, name := l.ServerAuth, "server"
		if usage == x509.ExtKeyUsageClientAuth {
			limit, name = l.ClientAuth, "client"
		}
		if !limit.Allowed {
			return refused("ekuTemplate", "%s does not allow %s certificates. Create another CA for them.", limit.ForbiddenBy, name)
		}
	}
	if next.AllowKerberosLogon && !current.AllowKerberosLogon {
		return refused("allowKerberosLogon", "Allow the sign-in to Windows in the certificate templates of the CA.")
	}
	if next.LeafValidityDays > l.Days && next.LeafValidityDays > current.LeafValidityDays {
		return refused("leafValidityDays", "%s ends in %d days. No certificate can be valid for longer.", l.EndsFirst, l.Days)
	}
	for _, name := range next.AllowedNamePatterns {
		if !namepolicy.ValidDNSName(strings.TrimPrefix(name, "*.")) {
			return refused("allowedNamePatterns", "%q is not a DNS name. Enter a name such as app.example.test or *.example.test.", name)
		}
		if slices.Contains(current.AllowedNamePatterns, name) {
			continue
		}
		for i := range l.chain {
			if !nameReachable(l.chain[i:i+1], name) {
				return refused("allowedNamePatterns", "%s does not allow the name %s.", chainCertificate(l.chain, i), name)
			}
		}
	}
	if err := next.Validate(); err != nil {
		return refused("", "%s", err)
	}
	return nil
}

// nameReachable says whether a name that the pattern stands for can be valid
// under the chain.
func nameReachable(chain []*x509.Certificate, pattern string) bool {
	return slices.ContainsFunc(namesOf(pattern, chain), func(item expandedName) bool { return allowedNames(Policy{}, chain, []string{item.name}) == nil })
}
