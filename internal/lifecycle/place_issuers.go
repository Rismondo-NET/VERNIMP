package lifecycle

import (
	"cmp"
	"context"
	"strings"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters"
	causes "github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/pki"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// checkPlaceIssuers refuses a certificate or an authority that a place does not
// take, before anything is ordered. version is the one to deliver, empty if it
// is still to be ordered. What the authority signed for other certificates
// proves nothing about the next one, so then only its own roots count.
func checkPlaceIssuers(ctx context.Context, q store.Querier, adapter adapters.Adapter, place adapters.Binding, cert store.Certificate, version store.Version) error {
	checker, ok := adapter.(adapters.PlaceIssuerCheck)
	if !ok || cert.CAProfileID == "" {
		return nil
	}
	ca, err := store.GetCAProfile(ctx, q, cmp.Or(version.CAProfileID, cert.CAProfileID))
	if err != nil {
		return err
	}
	var refused error
	if strings.TrimSpace(version.ChainPEM) != "" {
		chain, err := pki.ParseCertificatesPEM([]byte(version.ChainPEM))
		if err != nil {
			return err
		}
		refused = checker.CheckPlaceIssuers(place, chain)
	}
	if refused == nil && strings.TrimSpace(ca.IssuerRootsPEM) != "" {
		// Any of these roots can be the one above the chain. One that suits is enough.
		roots, err := pki.ParseCertificatesPEM([]byte(ca.IssuerRootsPEM))
		if err != nil {
			return err
		}
		for i := range roots {
			if refused = checker.CheckPlaceIssuers(place, roots[i:i+1]); refused == nil {
				break
			}
		}
	}
	if refused == nil {
		return nil
	}
	facts := map[string]any{"ca": ca.Name, "reason": causes.Sentence(causes.Of(refused), false)}
	if cert.ID != "" {
		facts["certificate"] = cert.Name
	}
	return refusal(invalid, causes.SetupIssuerUnsuitable, facts)
}

// checkKeptKey refuses another key than the one that is there, where the place
// takes no other: of the version to deliver, then of the ones that follow it.
func checkKeptKey(n *setupNow, p setupPlace) error {
	if p.keeps == "" {
		return nil
	}
	policy := pki.KeyPolicy(n.cert.KeyPolicy)
	key := policy
	if n.valid {
		leaf, err := pki.ParseCertificatesPEM([]byte(n.version.LeafPEM))
		if err != nil {
			return err
		}
		key = pki.KeyPolicyOf(leaf[0].PublicKey)
	}
	if p.keeps == key && p.keeps == policy {
		return nil
	}
	facts := map[string]any{"reason": p.kind.KeepsKey, "current": p.keeps.Words(), "key": key.Words()}
	if n.cert.ID != "" {
		facts["certificate"] = n.cert.Name
	}
	if p.keeps == key {
		facts["renewals"] = policy.Words()
	}
	return refusal(invalid, causes.SetupKeyDiffers, facts)
}
