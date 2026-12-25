package issuingca

import (
	"context"
	"crypto/x509"
	"errors"
	"slices"
	"strconv"
	"strings"

	"github.com/Rismondo-NET/VERNIMP/internal/namepolicy"
	"github.com/Rismondo-NET/VERNIMP/internal/remote"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// PolicyReview compares what an active CA signs under its policy with what it
// would sign under another one.
type PolicyReview struct {
	Outlook
	Current, Next Policy
}

// Prospect is something whose orders the CA will be asked to sign.
type Prospect struct {
	Kind, ID, ItemID, Name string
	// Asks are concrete orders it can make. A profile instead sets Patterns and
	// OrderFor so the review expands names once all policies, approval versions
	// and chain limits are known.
	Asks     []Ask
	Patterns []string
	OrderFor func(name string) (Order, error)
	// Versions are the policies that its approvals were given under. It is empty
	// if it has none.
	Versions []string
}

type Ask struct {
	Name, Wildcard string
	Order
}

// Title is the name for a person.
func (a Ask) Title() string {
	if a.Wildcard != "" {
		return a.Wildcard
	}
	return a.Name
}

func (a *Authority) ReviewPolicy(ctx context.Context, q store.Querier, caID string, next Policy) (PolicyReview, error) {
	outlook, err := a.Outlook(ctx, q, caID)
	if err != nil {
		return PolicyReview{}, err
	}
	current, err := loadPolicy(ctx, q, caID)
	return PolicyReview{outlook, current, next}, err
}

// Asks returns every order u can ask the CA to sign, expanding its DNS
// patterns once both policies, every approval version of u and the chain are
// known.
func (r PolicyReview) Asks(ctx context.Context, q store.Querier, u Prospect) ([]Ask, error) {
	out := slices.Clone(u.Asks)
	if len(u.Patterns) == 0 || u.OrderFor == nil {
		return out, nil
	}
	policies := []Policy{r.Current, r.Next}
	for _, version := range u.Versions {
		approved, err := policyOfVersion(ctx, q, r.caID, version)
		if errors.Is(err, errNotApproved) {
			continue
		}
		if err != nil {
			return nil, err
		}
		policies = append(policies, *approved)
	}
	for _, item := range expandPatterns(u.Patterns, r.chain, policies...) {
		order, err := u.OrderFor(item.name)
		if err != nil {
			return nil, err
		}
		out = append(out, Ask{Name: item.name, Wildcard: item.wildcard, Order: order})
	}
	return out, nil
}

type expandedName struct{ name, wildcard string }

func expandPatterns(patterns []string, chain []*x509.Certificate, policies ...Policy) []expandedName {
	var out []expandedName
	seen := map[string]bool{}
	for _, pattern := range patterns {
		for _, item := range namesOf(pattern, chain, policies...) {
			if !seen[item.name] {
				seen[item.name] = true
				out = append(out, item)
			}
		}
	}
	return out
}

func namesOf(pattern string, chain []*x509.Certificate, policies ...Policy) []expandedName {
	pattern = strings.ToLower(pattern)
	base, wildcard := strings.CutPrefix(pattern, "*.")
	if !wildcard {
		return []expandedName{{name: pattern}}
	}
	var exact []string
	add := func(list []string) {
		for _, name := range list {
			name = strings.ToLower(strings.TrimPrefix(name, "."))
			if name != pattern && namepolicy.MatchesDNSPattern(name, pattern) && !slices.Contains(exact, name) {
				exact = append(exact, name)
			}
		}
	}
	for _, c := range chain {
		add(c.PermittedDNSDomains)
		add(c.ExcludedDNSDomains)
	}
	for _, p := range policies {
		add(p.AllowedNamePatterns)
	}
	out := []expandedName{{name: pattern}}
	// One name stands for all that no limit names. Its label is short, because a
	// long name has room for little more.
	for i := range len(exact) + 1 {
		if name := strconv.FormatInt(int64(i), 36) + "." + base; !slices.Contains(exact, name) {
			if namepolicy.ValidDNSName(name) {
				out = append(out, expandedName{name: name, wildcard: pattern})
			}
			break
		}
	}
	for _, name := range exact {
		out = append(out, expandedName{name: name})
	}
	return out
}

// ProfileOrder is an order of a profile whose clients choose their key. An RSA
// key gets every key usage that the CA gives.
func ProfileOrder(keyTypes []string, leaf CSRLeaf) (Order, error) {
	fields, err := leafIdentity(store.Certificate{}, &leaf)
	if err != nil {
		return Order{}, remote.New(remote.Terminal, "invalid certificate identity", err)
	}
	rsa := slices.ContainsFunc(keyTypes, func(k string) bool { return strings.HasPrefix(k, "rsa-") })
	return Order{fields: fields, rsa: rsa, csr: &leaf}, nil
}
