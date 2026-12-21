package authn

import (
	"context"
	"database/sql"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// SAMLRevocationWork pairs one immutable audit observation with the current
// registry evidence for precisely its historical platform, tenant and generation.
type SAMLRevocationWork struct {
	Intent SAMLRevocationIntent
	Target SAMLRevocationTarget
}

// SAMLRevocationWorkTx reads the caller's pinned platform snapshot against
// the independently trusted exact head required by ReadSAMLRevocationIntentsTx.
// Each intent stays open in audit order, even for repeated keys. Neither the
// result nor an empty list proves freshness, completion or authority to act.
func SAMLRevocationWorkTx(ctx context.Context, tx *sql.Tx, platformInstanceID string, expectedHead audit.Head) ([]SAMLRevocationWork, error) {
	intents, err := ReadSAMLRevocationIntentsTx(ctx, tx, platformInstanceID, expectedHead)
	if err != nil {
		return nil, err
	}
	current, err := samlTargetRegistryTx(ctx, tx, platformInstanceID)
	if err != nil {
		return nil, err
	}
	out := make([]SAMLRevocationWork, len(intents))
	for i, intent := range intents {
		key := intent.SAMLCellGeneration
		if !key.validFor(platformInstanceID) {
			return nil, store.ErrConflict
		}
		out[i] = SAMLRevocationWork{Intent: intent, Target: current.resolve(key)}
	}
	if ctx.Err() != nil {
		return nil, store.ErrConflict
	}
	return out, nil
}
