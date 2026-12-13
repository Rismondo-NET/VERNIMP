package authz

import (
	"context"

	"github.com/Rismondo-NET/VERNIMP/internal/pki"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// ManualVersionEnvironment reclassifies the retained root using today's
// anchors. An omitted root carries production safeguards.
func (p Environments) ManualVersionEnvironment(ctx context.Context, q store.Querier, v store.Version) (string, error) {
	if v.ChainPEM == "" {
		return store.EnvProduction, nil
	}
	chain, err := pki.ParseCertificatesPEM([]byte(v.ChainPEM))
	if err != nil {
		return "", err
	}
	return p.IssuingCAEnvironment(ctx, q, string(pki.EncodeCertificatesPEM(chain[len(chain)-1])))
}
