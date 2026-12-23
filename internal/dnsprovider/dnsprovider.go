// Package dnsprovider is the registry that maps a sealed credential to a DNS
// provider implementation. Credentials are handed to the implementation as a
// value; they are never read from or written to the environment.
//
// Adding a provider (for example a cloud DNS service) is a new Definition whose
// New function parses the credential and builds its API client through
// Env.Client, so the outbound guard applies to it as well.
package dnsprovider

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/dnscheck"
	"github.com/Rismondo-NET/VERNIMP/internal/internalca"
	"github.com/Rismondo-NET/VERNIMP/internal/namepolicy"
	"github.com/Rismondo-NET/VERNIMP/internal/netguard"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

// Provider writes challenge TXT records. Every method is safe to repeat.
type Provider interface {
	// Present makes sure fqdn has a TXT record with exactly value.
	Present(ctx context.Context, fqdn, value string) error
	// CleanUp removes the TXT record (fqdn, value). Absent records are not an error.
	CleanUp(ctx context.Context, fqdn, value string) error
	// PropagationDelay is how long to wait after Present before validation.
	PropagationDelay() time.Duration
	// Hosts lists the host:port pairs the provider calls, for rate-limit pauses.
	Hosts() []string
}

// AgentBacked identifies the agent and platform needed by the provider.
// Both the profile editor and the worker channel validate the selection.
type AgentBacked interface {
	RequiredAgent() (hostID, platform string)
}

// FixedProfile identifies a destination that must survive credential rotation.
// The identity is local comparison data and must never be logged or returned.
type FixedProfile interface {
	ProfileIdentity() string
}

// MarkedTest providers publish a public ownership marker alongside each
// challenge or profile test. When publication is uncertain or still pending,
// CleanUpUnconfirmed must not treat a single empty read as proof of removal.
type MarkedTest interface {
	TestMarker(fqdn, value string) string
	CleanUpUnconfirmed(ctx context.Context, fqdn, value string) error
}

// ErrCleanupUnconfirmed concerns one challenge, not the whole profile.
// An empty read is inconclusive while a publication may still be pending.
var ErrCleanupUnconfirmed = errors.New("publication not observed yet")

// Authoritative is implemented by a provider that knows which servers serve
// the zones it writes, so that the record can be looked for there.
type Authoritative interface {
	Nameservers() []dnscheck.Server
}

// Delegating is implemented by a provider that answers a challenge only when
// the challenge name is a CNAME to a name of the provider's own (acme-dns). The
// plan and the profile test use it to say which CNAME record has to exist.
type Delegating interface {
	// DelegationTarget is the name the CNAME at challenge (an _acme-challenge
	// name) has to point to for this provider to answer it; false when the
	// provider has nothing for that name.
	DelegationTarget(challenge string) (target string, ok bool)
	// TestChallenge is the challenge name inside zone that a profile test uses.
	TestChallenge(zone string) (challenge string, ok bool)
}

// Retaining is implemented by a provider that cannot take back a value it
// wrote. Retains says in one sentence what happens to it instead, so that the
// service does not claim a removal that did not happen.
type Retaining interface {
	Retains() string
}

// The ACME challenge types a provider can answer other than dns-01.
const (
	HTTP01    = "http-01"
	TLSALPN01 = "tls-alpn-01"
)

// Listening is implemented by a provider that answers for a name on a listener
// of this server instead of writing a TXT record (Definition.Challenge). Its
// Present and CleanUp take the name itself and the full key authorization.
type Listening interface {
	Provider
	// Hold takes the names of an order together, before the first of them is
	// presented and again before each look at them. Where a name has one answer
	// at a time and another order has it, or has waited longer for it, the order
	// gets none of its names and an engine.Wait that is not counted, until it has
	// waited too long and gets an engine.Parked. order names the waiting order
	// and stays the same when it asks again. The answers are the names of every
	// profile of this challenge type.
	Hold(ctx context.Context, order string, answers map[string]string) error
	// Reach asks for a presented value through the public name, the way a CA
	// does, and says in plain words what answered instead.
	Reach(ctx context.Context, name, value string) error
	// Ready says, without asking anyone, why the names cannot be answered for:
	// the listener is off, or this tenant may not use it. Without names it
	// looks at those of the profile.
	Ready(ctx context.Context, names ...string) error
}

// Env is what a provider may use to reach the network.
type Env struct {
	Guard  *netguard.Guard
	Policy netguard.Policy // restrictions of the DNS profile
	Now    func() time.Time
	// Sleep waits between read-backs of a change that a service applies with a
	// delay. Nil means that a provider reads once and leaves the wait to its caller.
	Sleep func(context.Context, time.Duration) error
	// Zones are the zones of the DNS profile; a provider writes nothing outside.
	Zones []string
	// OutstandingChallenges finds other values written by VERNIMP for this
	// owner and profile, using the value being cleaned up to locate its journal.
	OutstandingChallenges func(ctx context.Context, owner, removing string) ([]string, error)
}

// With returns the policy extended by the exact hosts the provider declares.
func (e Env) With(hosts ...string) netguard.Policy {
	p := e.Policy
	p.Hosts = append(append([]string(nil), p.Hosts...), hosts...)
	return p
}

// Client returns a guarded HTTP client for the given host names.
func (e Env) Client(hosts ...string) *http.Client {
	return e.Guard.Client(e.With(hosts...), netguard.Options{DisableKeepAlives: true})
}

// Field is one member of a provider's credential, so that a console can draw
// the form from data.
type Field struct {
	Name string
	// Description is the label, a noun. What to enter is said in Hint, and an
	// example of it is the Placeholder.
	Description string
	Placeholder string
	// Secret fields are never shown again once stored.
	Secret    bool
	Required  bool
	Multiline bool
	Choices   func(context.Context) ([]Choice, error)
	Default   string
	Hint      string
	EmptyHint string
	Number    *NumberRange
	ShowWhen  *FieldCondition
	// PlatformIdentityValues (requires_platform_identity) are the values of
	// this field that make the provider act with the server's own identity,
	// such as a managed identity. A profile that selects one is usable in the
	// default tenant only.
	PlatformIdentityValues []string
}

type NumberRange struct {
	Min int `json:"min"`
	Max int `json:"max"`
}

type FieldCondition struct {
	Field string `json:"field"`
	Value string `json:"value"`
}

// Choice is one selectable credential field value advertised to the console.
type Choice struct {
	Value string `json:"value"`
	Label string `json:"label"`
}

func FixedChoices(choices ...Choice) func(context.Context) ([]Choice, error) {
	return func(context.Context) ([]Choice, error) { return slices.Clone(choices), nil }
}

// EqualDNSName compares ASCII DNS names without folding unrelated Unicode
// characters onto an owner. Callers handle relative or absolute names.
func EqualDNSName(a, b string) bool {
	return namepolicy.ASCII(a) && namepolicy.ASCII(b) && strings.EqualFold(a, b)
}

// ChallengeRelative returns the owner relative to zone for a DNS-01 challenge
// name. Providers with permissions to modify a zone use this to limit their
// writes to a first label of exactly _acme-challenge.
func ChallengeRelative(fqdn, zone string) (string, bool) {
	if !namepolicy.ASCII(fqdn) || !namepolicy.ASCII(zone) {
		return "", false
	}
	fqdn = strings.ToLower(strings.TrimSuffix(fqdn, "."))
	zone = strings.ToLower(strings.TrimSuffix(zone, "."))
	domain, prefixed := strings.CutPrefix(fqdn, "_acme-challenge.")
	name, inZone := strings.CutSuffix(fqdn, "."+zone)
	return name, prefixed && inZone && internalca.ValidDNSName(domain) && internalca.ValidDNSName(zone) && len(fqdn) <= 253
}

// Definition describes one provider.
type Definition struct {
	ID            string
	DisplayName   string
	SingleZone    bool // profiles for this provider accept exactly one zone
	LabOnly       bool // may only be used by profiles in the lab environment
	JournaledOnly bool // writes need an issuance job and cannot run in an inline test
	Delegated     bool // previous releases may have journaled the alias of a limited account
	// Challenge is the ACME challenge type of a Listening provider, whose zones
	// are the names it answers for. Empty is dns-01, the only type for wildcards.
	Challenge string
	// Problem says why no profile can be made for the provider now, for example
	// because its listener is off. Empty when nothing is in the way.
	Problem string
	// Help is one plain sentence for the setup form on what VERNIMP does with
	// this provider's challenge records. Empty means the form's generic text.
	Help string
	// Tested is historical test evidence shown beside Help. It states no
	// capability, policy or current service state.
	Tested string
	// Rank puts a widely used service at the top of the console's provider
	// list, lowest first. Services without a rank follow by name.
	Rank int
	// RequiresPlatformIdentity (requires_platform_identity): every profile of
	// this provider acts with the server's own identity. Default tenant only.
	RequiresPlatformIdentity bool
	// tenantScoped marks a copy made by Registry.ForTenant for a tenant other
	// than the default: credentials that select the server's identity are refused.
	tenantScoped bool
	// CheckRecord checks the resolved owner locally, including CNAME targets.
	CheckRecord func(fqdn, zone string) error
	// Fields are the members of the credential object. Empty means the
	// credential is not a field list and is only handed to New.
	Fields []Field
	New    func(credential vault.Secret, env Env) (Provider, error)
}

// ErrPlatformIdentity refuses, outside the default tenant, a profile that would
// act with the server's own identity.
var ErrPlatformIdentity = errors.New("This authentication uses the server's own identity and is available only to the provider. Choose another authentication")

// UsesPlatformIdentity reports whether a profile with this credential acts with
// the server's own identity. It reads only the members of fields that declare
// PlatformIdentityValues. An unreadable credential counts as using it.
func (d Definition) UsesPlatformIdentity(credential vault.Secret) bool {
	if d.RequiresPlatformIdentity {
		return true
	}
	var members map[string]json.RawMessage
	for _, f := range d.Fields {
		if len(f.PlatformIdentityValues) == 0 {
			continue
		}
		if members == nil && json.Unmarshal(credential.Reveal(), &members) != nil {
			return true
		}
		// encoding/json matches member names without regard to case, so
		// every spelling of the field is judged, and the default when none is set.
		values := []string{f.Default}
		for name, raw := range members {
			if !strings.EqualFold(name, f.Name) || string(raw) == "null" {
				continue
			}
			var s string
			if json.Unmarshal(raw, &s) != nil {
				return true
			}
			values = append(values, s)
		}
		if slices.ContainsFunc(values, func(v string) bool { return slices.Contains(f.PlatformIdentityValues, v) }) {
			return true
		}
	}
	return false
}

// CheckFields reports a credential object that names a field the provider does
// not have or lacks a required one. It reads the credential only to look at
// the names of its members, never their values, except for the fields that
// select the server's own identity in a tenant other than the default.
func (d Definition) CheckFields(credential vault.Secret) error {
	if d.tenantScoped && d.UsesPlatformIdentity(credential) {
		return ErrPlatformIdentity
	}
	if len(d.Fields) == 0 {
		return nil
	}
	var members map[string]json.RawMessage
	if err := json.Unmarshal(credential.Reveal(), &members); err != nil {
		return fmt.Errorf("the credential for %s is a JSON object with the fields %s", d.ID, d.fieldNames())
	}
	for name := range members {
		if !slices.ContainsFunc(d.Fields, func(f Field) bool { return f.Name == name }) {
			return fmt.Errorf("%s has no credential field %q (fields: %s)", d.ID, name, d.fieldNames())
		}
	}
	for _, f := range d.Fields {
		if raw, has := members[f.Name]; f.Required && (!has || string(raw) == `""` || string(raw) == "null") {
			return fmt.Errorf("the credential field %q of %s is required", f.Name, d.ID)
		}
	}
	return nil
}

func (d Definition) fieldNames() string {
	var out []string
	for _, f := range d.Fields {
		name := f.Name
		if f.Required {
			name += " (required)"
		}
		out = append(out, name)
	}
	return strings.Join(out, ", ")
}

// Registry holds the known providers.
type Registry struct{ defs map[string]Definition }

// NewRegistry builds a registry.
func NewRegistry(defs ...Definition) *Registry {
	r := &Registry{defs: map[string]Definition{}}
	for _, d := range defs {
		r.defs[d.ID] = d
	}
	return r
}

// Lookup returns the definition of a provider id.
func (r *Registry) Lookup(id string) (Definition, error) {
	var d Definition
	ok := false
	if r != nil {
		d, ok = r.defs[id]
	}
	if !ok {
		return Definition{}, fmt.Errorf("dnsprovider: unknown provider %q", id)
	}
	return d, nil
}

// With returns a copy of the registry with more providers.
func (r *Registry) With(defs ...Definition) *Registry {
	if r == nil || len(defs) == 0 {
		return r
	}
	return NewRegistry(append(r.Definitions(), defs...)...)
}

// Definitions lists the registered providers by id.
func (r *Registry) Definitions() []Definition {
	out := make([]Definition, 0, len(r.defs))
	for _, id := range r.IDs() {
		out = append(out, r.defs[id])
	}
	return out
}

// SimulatedOnly is the Tested text of a provider without a recorded use of the
// real service.
const SimulatedOnly = "Tested against a simulated service only. No use of the real service is recorded."

// ListOrder compares two definitions for a list that people read: widely used
// services first, the others by name, lab servers last.
func ListOrder(a, b Definition) int {
	place := func(d Definition) int {
		switch {
		case d.LabOnly:
			return 2
		case d.Rank == 0:
			return 1
		}
		return 0
	}
	return cmp.Or(place(a)-place(b), a.Rank-b.Rank,
		strings.Compare(strings.ToLower(a.DisplayName), strings.ToLower(b.DisplayName)), strings.Compare(a.ID, b.ID))
}

// IDs lists the registered providers.
func (r *Registry) IDs() []string {
	out := make([]string, 0, len(r.defs))
	for id := range r.defs {
		out = append(out, id)
	}
	sort.Strings(out)
	return out
}

// ForTenant returns the providers a tenant's cell may use. The default tenant
// (and the combined installation) gets r itself. Every other tenant gets a copy
// without providers that always use the server's identity; in the others, the
// values that select it are not offered, and CheckFields and New refuse them.
func (r *Registry) ForTenant(defaultTenant bool) *Registry {
	if defaultTenant || r == nil {
		return r
	}
	out := &Registry{defs: map[string]Definition{}}
	for id, d := range r.defs {
		if d.RequiresPlatformIdentity {
			continue
		}
		scoped := false
		fields := slices.Clone(d.Fields)
		for i, f := range fields {
			if len(f.PlatformIdentityValues) == 0 {
				continue
			}
			scoped = true
			if choices, refused := f.Choices, f.PlatformIdentityValues; choices != nil {
				fields[i].Choices = func(ctx context.Context) ([]Choice, error) {
					all, err := choices(ctx)
					return slices.DeleteFunc(all, func(c Choice) bool { return slices.Contains(refused, c.Value) }), err
				}
			}
		}
		if scoped {
			d.Fields, d.tenantScoped = fields, true
			if build := d.New; build != nil {
				check := d
				d.New = func(credential vault.Secret, env Env) (Provider, error) {
					if check.UsesPlatformIdentity(credential) {
						return nil, ErrPlatformIdentity
					}
					return build(credential, env)
				}
			}
		}
		out.defs[id] = d
	}
	return out
}

// DelegationOf returns the delegation function of a provider that answers
// challenges only through a CNAME of its own, nil for any other provider.
func DelegationOf(p Provider) func(challenge string) (string, bool) {
	if d, ok := p.(Delegating); ok {
		return d.DelegationTarget
	}
	return nil
}
