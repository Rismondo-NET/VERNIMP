package netscaler

import (
	"context"
	"encoding/json"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters"
)

var _ adapters.ApplyEvidenceAdapter = (*Adapter)(nil)

type rollbackEvidence struct {
	Planned   []string `json:"plannedReferences"`
	Current   []string `json:"currentReferences"`
	Added     []string `json:"addedReferences"`
	Removed   []string `json:"removedReferences"`
	Truncated bool     `json:"truncated,omitempty"`
}

// CaptureApply records the plan snapshot and observed references before saving.
// Older selection tokens have no named plan snapshot.
func (a *Adapter) CaptureApply(ctx context.Context, t adapters.Target, b adapters.Binding, change adapters.Change) (json.RawMessage, error) {
	token := change.To
	if objectName.MatchString(token) {
		token = change.From
		if objectName.MatchString(token) {
			return nil, nil
		}
	}
	previous, err := priorSelection(token)
	if err != nil {
		return nil, err
	}
	refsByBinding := make(map[string]referenceSet, 1)
	if _, err := a.forSave(ctx, t, b, change, refsByBinding); err != nil {
		return nil, err
	}
	refs := refsByBinding[b.Key()]
	evidence := rollbackEvidence{Planned: previous.References, Current: refs.names}
	if previous.References != nil {
		evidence.Added = referenceDifference(refs.names, previous.References)
		evidence.Removed = referenceDifference(previous.References, refs.names)
	}
	return evidence.json(), nil
}

func referenceDifference(a, b []string) []string {
	set := make(map[string]bool, len(b))
	for _, name := range b {
		set[name] = true
	}
	diff := []string{}
	for _, name := range a {
		if !set[name] {
			diff = append(diff, name)
		}
	}
	return diff
}

func (e rollbackEvidence) json() json.RawMessage {
	const journalLimit = 4096
	raw, _ := json.Marshal(e)
	if len(raw) <= journalLimit {
		return raw
	}
	// Preserve a sample of each set within the existing journal limit.
	e.Truncated = true
	for _, group := range []*[]string{&e.Planned, &e.Current, &e.Added, &e.Removed} {
		names := *group
		size := 0
		for i, name := range names {
			encoded, _ := json.Marshal(name)
			size += len(encoded) + 1
			if size > (journalLimit-256)/4 {
				*group = names[:i]
				break
			}
		}
	}
	raw, _ = json.Marshal(e)
	return raw
}
