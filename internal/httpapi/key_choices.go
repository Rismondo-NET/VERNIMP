package httpapi

import (
	"context"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters"
	"github.com/Rismondo-NET/VERNIMP/internal/adcs"
	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/pki"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/workerchan"
)

type leafKeyChoice struct {
	Value pki.KeyPolicy `json:"value"`
	Label string        `json:"label"`
}

func leafKeys() []leafKeyChoice {
	var out []leafKeyChoice
	for _, k := range pki.LeafKeyPolicies() {
		out = append(out, leafKeyChoice{k, k.Words()})
	}
	return out
}

type directoryKeyHint struct {
	ReadAt      time.Time       `json:"readAt"`
	KeyPolicies []pki.KeyPolicy `json:"keyPolicies"`
}

// Only the form uses the newest matching report. Issuance never needs one.
func (s *Server) directoryKeyHint(ctx context.Context, p store.ADCSProfile) (*directoryKeyHint, error) {
	var hint *directoryKeyHint
	for _, host := range p.HostIDs {
		_, at, raw, err := workerchan.Directory(ctx, s.db(), host)
		if err != nil {
			return nil, err
		}
		if raw == nil || hint != nil && !at.After(hint.ReadAt) {
			continue
		}
		if keys := adcs.SuggestedKeys(raw, p.CAConfig, p.Template); keys != nil {
			hint = &directoryKeyHint{ReadAt: at.UTC(), KeyPolicies: keys}
		}
	}
	return hint, nil
}

func placeKeyRefusals(adapter adapters.Adapter, place adapters.Binding) map[string]string {
	check, ok := adapter.(adapters.PlaceKeyCheck)
	if !ok {
		return nil
	}
	out := map[string]string{}
	for _, k := range pki.LeafKeyPolicies() {
		if err := check.CheckPlaceKey(place, k); err != nil {
			if why := cause.Sentence(cause.Of(err), false); why != "" {
				out[string(k)] = why
			}
		}
	}
	return out
}
