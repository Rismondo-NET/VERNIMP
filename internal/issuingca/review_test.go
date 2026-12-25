package issuingca

import (
	"crypto/x509"
	"math/rand/v2"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/namepolicy"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// TestPolicyReviewNamesMatchExhaustiveSign proves that PolicyReview.Asks finds
// every distinct outcome of Sign across a profile's DNS patterns, both CA
// policies, every approval policy version, and the chain's permitted and
// excluded DNS constraints.
func TestPolicyReviewNamesMatchExhaustiveSign(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	db, err := store.Open(ctx, t.TempDir()+"/review.db")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	now := time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC)
	if _, err := db.SQL().ExecContext(ctx, `INSERT INTO ca_profiles(id,name,directory_url,environment,created_ms,source) VALUES('ca1','Lab CA','','production',1,'vernimp')`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.SQL().ExecContext(ctx, `INSERT INTO issuing_ca_profiles(ca_profile_id,kind,policy) VALUES('ca1','root','{}')`); err != nil {
		t.Fatal(err)
	}

	// Small fixed universe. four.example.test and b.other.test never appear in
	// any constraint so they stand for arbitrary other labels below each wildcard.
	universe := []string{
		"*.example.test", "one.example.test", "two.example.test", "three.example.test", "four.example.test",
		"*.other.test", "a.other.test", "b.other.test",
	}
	policyChoices := []string{
		"*.example.test", "one.example.test", "two.example.test", "three.example.test",
		"*.other.test", "a.other.test",
	}
	chainChoices := []string{
		"example.test", ".example.test", "one.example.test", "two.example.test", "three.example.test",
		"other.test", ".other.test", "a.other.test",
	}
	patternChoices := []string{
		"*.example.test", "one.example.test", "two.example.test", "*.other.test", "a.other.test",
	}

	type outcome struct {
		lost, still, changed, kept bool
	}
	evaluate := func(r PolicyReview, asks []Ask, versions []string) outcome {
		t.Helper()
		if len(versions) == 0 {
			versions = []string{""}
		}
		var out outcome
		for _, ask := range asks {
			for _, version := range versions {
				was, err := r.Sign(ctx, db.SQL(), r.Current, version, ask.Order)
				var refusal *Refusal
				if err != nil {
					if !asRefusal(err, &refusal) {
						t.Fatal(err)
					}
					if version != "" {
						_, wasCA := r.Sign(ctx, db.SQL(), r.Current, "", ask.Order)
						_, isCA := r.Sign(ctx, db.SQL(), r.Next, "", ask.Order)
						_, isGrant := r.Sign(ctx, db.SQL(), r.Next, version, ask.Order)
						var gRef *Refusal
						if wasCA != nil && isCA == nil && asRefusal(isGrant, &gRef) && gRef.Approval {
							out.kept = true
						}
					}
					continue
				}
				is, err := r.Sign(ctx, db.SQL(), r.Next, version, ask.Order)
				if err != nil {
					if !asRefusal(err, &refusal) {
						t.Fatal(err)
					}
					out.lost = true
					continue
				}
				out.still = true
				u1, k1 := was.Uses()
				u2, k2 := is.Uses()
				if !slices.Equal(u1, u2) || !slices.Equal(k1, k2) || was.NotAfter.Sub(was.NotBefore) != is.NotAfter.Sub(is.NotBefore) {
					out.changed = true
				} else if version != "" {
					w0, e1 := r.Sign(ctx, db.SQL(), r.Current, "", ask.Order)
					i0, e2 := r.Sign(ctx, db.SQL(), r.Next, "", ask.Order)
					if e1 == nil && e2 == nil {
						wu, wk := w0.Uses()
						iu, ik := i0.Uses()
						if !slices.Equal(wu, iu) || !slices.Equal(wk, ik) || w0.NotAfter.Sub(w0.NotBefore) != i0.NotAfter.Sub(i0.NotBefore) {
							out.kept = true
						}
					}
				}
			}
		}
		return out
	}
	classify := func(o outcome) string {
		if o.lost {
			if !o.still {
				return "refused"
			}
			return "partly"
		}
		if o.changed {
			return "changed"
		}
		if o.kept {
			return "kept"
		}
		return ""
	}
	orderFor := func(name string) (Order, error) {
		return ProfileOrder([]string{"ecdsa-p256"}, CSRLeaf{DNSNames: []string{name}, ValidityDays: 30})
	}
	setVersions := func(policies []Policy) []string {
		t.Helper()
		if _, err := db.SQL().ExecContext(ctx, `DELETE FROM issuing_ca_policy_versions WHERE ca_profile_id='ca1'`); err != nil {
			t.Fatal(err)
		}
		var ids []string
		for i, p := range policies {
			id := "ca1:" + string(rune('1'+i))
			if _, err := db.SQL().ExecContext(ctx, `INSERT INTO issuing_ca_policy_versions(id,ca_profile_id,revision,policy,created_ms) VALUES(?,?,?,?,1)`,
				id, "ca1", i+1, store.JSONString(p)); err != nil {
				t.Fatal(err)
			}
			ids = append(ids, id)
		}
		return ids
	}

	// Four labels of 60 characters leave room for one more of up to four.
	longBase := strings.Repeat(strings.Repeat("l", 60)+".", 4) + "test"
	universe = append(universe, "*."+longBase, "x."+longBase, "y."+longBase, "0."+longBase, "z."+longBase)

	check := func(label string, patterns []string, current, next Policy, approved []Policy, permitted, excluded []string) {
		t.Helper()
		versions := setVersions(approved)
		chain := []*x509.Certificate{{
			NotBefore:           now.Add(-24 * time.Hour),
			NotAfter:            now.Add(365 * 24 * time.Hour),
			PermittedDNSDomains: permitted,
			ExcludedDNSDomains:  excluded,
		}}
		r := PolicyReview{Outlook: Outlook{caID: "ca1", chain: chain, now: now}, Current: current, Next: next}
		u := Prospect{Kind: "acme", ID: "p1", Name: "Profile", Patterns: patterns, OrderFor: orderFor, Versions: versions}
		expanded, err := r.Asks(ctx, db.SQL(), u)
		if err != nil {
			t.Fatalf("%s: Asks: %v", label, err)
		}
		var exhaustive []Ask
		for _, name := range universe {
			if slices.ContainsFunc(patterns, func(pat string) bool { return namepolicy.MatchesDNSPattern(name, pat) }) {
				o, err := orderFor(name)
				if err != nil {
					t.Fatal(err)
				}
				exhaustive = append(exhaustive, Ask{Name: name, Order: o})
			}
		}
		// Every name has the outcome of the one that stands for it.
		for _, one := range exhaustive {
			i := slices.IndexFunc(expanded, func(a Ask) bool { return a.Wildcard == "" && a.Name == one.Name })
			if i < 0 {
				i = slices.IndexFunc(expanded, func(a Ask) bool { return a.Wildcard != "" && namepolicy.MatchesDNSPattern(one.Name, a.Wildcard) })
			}
			if i < 0 {
				t.Fatalf("%s: nothing stands for %s", label, one.Name)
			}
			if got, want := evaluate(r, expanded[i:i+1], versions), evaluate(r, []Ask{one}, versions); got != want {
				t.Fatalf("%s: %s is %+v, but %s stands for it with %+v\npatterns=%v\ncurrent=%+v\nnext=%+v\napproved=%+v\npermitted=%v excluded=%v",
					label, one.Name, want, expanded[i].Name, got, patterns, current, next, approved, permitted, excluded)
			}
		}
		got := classify(evaluate(r, expanded, versions))
		want := classify(evaluate(r, exhaustive, versions))
		if got != want {
			t.Fatalf("%s: review=%q, exhaustive=%q\npatterns=%v\ncurrent=%+v\nnext=%+v\napproved=%+v\npermitted=%v excluded=%v",
				label, got, want, patterns, current, next, approved, permitted, excluded)
		}
	}

	basePolicy := func(eku string, days int, names []string) Policy {
		return Policy{EKUTemplate: eku, KeyUsages: []string{"digital_signature"}, LeafValidityDays: days, AllowedNamePatterns: names}
	}

	// Deterministic H1 case: wildcard profile with a grant limited to one exact name,
	// CA widened to wildcard, then narrowed to another exact name. The last working
	// name must be detected as refused.
	check("H1 last working name lost",
		[]string{"*.example.test"},
		basePolicy("tls_server", 30, []string{"*.example.test"}),
		basePolicy("tls_server", 30, []string{"two.example.test"}),
		[]Policy{basePolicy("tls_server", 30, []string{"one.example.test"})},
		nil, nil,
	)
	// Two grants: one loses its name while the other survives -> partly.
	check("H1 two grants partial loss",
		[]string{"*.example.test"},
		basePolicy("tls_server", 30, []string{"*.example.test"}),
		basePolicy("tls_server", 30, []string{"two.example.test"}),
		[]Policy{
			basePolicy("tls_server", 30, []string{"one.example.test"}),
			basePolicy("tls_server", 30, []string{"two.example.test"}),
		},
		nil, nil,
	)

	check("long base with an excluded name",
		[]string{"*." + longBase},
		basePolicy("tls_server", 30, []string{"*." + longBase}),
		basePolicy("tls_server", 30, []string{"one.example.test"}),
		nil, nil, []string{"x." + longBase, "0." + longBase},
	)

	// Randomized proof over 400 combinations with a fixed seed.
	rng := rand.New(rand.NewPCG(96, 20261225))
	pick := func(from []string, maxN int) []string {
		n := rng.IntN(maxN + 1)
		var out []string
		for range n {
			v := from[rng.IntN(len(from))]
			if !slices.Contains(out, v) {
				out = append(out, v)
			}
		}
		return out
	}
	ekus := []string{"tls_server", "tls_client", "tls_both"}
	days := []int{10, 20, 30}
	randPolicy := func() Policy {
		return basePolicy(ekus[rng.IntN(len(ekus))], days[rng.IntN(len(days))], pick(policyChoices, 3))
	}
	for i := range 400 {
		patterns := pick(patternChoices, 2)
		if len(patterns) == 0 {
			patterns = []string{patternChoices[rng.IntN(len(patternChoices))]}
		}
		var approved []Policy
		for range rng.IntN(3) {
			approved = append(approved, randPolicy())
		}
		check("random", patterns, randPolicy(), randPolicy(), approved, pick(chainChoices, 2), pick(chainChoices, 2))
		_ = i
	}
}

func asRefusal(err error, target **Refusal) bool {
	if r, ok := err.(*Refusal); ok {
		*target = r
		return true
	}
	return false
}
