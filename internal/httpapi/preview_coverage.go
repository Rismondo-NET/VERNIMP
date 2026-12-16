package httpapi

import (
	"fmt"
	"maps"
	"slices"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters"
	"github.com/Rismondo-NET/VERNIMP/internal/deploy"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

type coverageView struct {
	Objects          []objectUses `json:"objects"`
	ReportLimit      int          `json:"reportLimit"`
	PartialSelectors bool         `json:"partialSelectors"`
	Truncated        bool         `json:"truncated"`
}

type objectUses struct {
	Object   string                `json:"object"`
	Replaced bool                  `json:"replaced"`
	Report   adapters.ReportStatus `json:"report"`
	Bindings []string              `json:"bindings,omitempty"`
	Uses     []coverageUse         `json:"uses,omitempty"`
	Other    []string              `json:"other,omitempty"`
}

type coverageUse struct {
	Key        string `json:"key"`
	State      string `json:"state"`
	ConsumerID string `json:"consumerId,omitempty"`
	BindingID  string `json:"bindingId,omitempty"`
	Multiple   bool   `json:"multiple,omitempty"`
}

// A consumer is only one possible owner on a shared connection. Recheck
// the whole delivery scope after the device reads before offering a draft.
func coverageOwners(anchor store.Binding, bindings []store.Binding, planned map[string]adapters.Place) (map[string]store.Binding, bool) {
	owners := make(map[string]store.Binding)
	found, matched := false, 0
	for _, b := range bindings {
		if b.ConnectionProfileID != anchor.ConnectionProfileID {
			continue
		}
		key := adapters.Binding{Kind: b.Kind, Params: b.Params}.Key()
		if _, duplicate := owners[key]; duplicate {
			return nil, false
		}
		owners[key] = b
		if b.ConsumerID == anchor.ConsumerID && b.CertificateID == anchor.CertificateID {
			if _, ok := planned[key]; !ok {
				return nil, false
			}
			matched++
			found = found || b.ID == anchor.ID
		}
	}
	return owners, found && matched == len(planned)
}

func referenceNote(ref adapters.Reference) string {
	return fmt.Sprintf("Not managed here and left as it is: %s %q field %s still uses %s.", ref.Path, ref.Entry, ref.Field, ref.Object)
}

// Compare the plan with the independent selector inventory. A selector may
// hold several objects. Only the exact replacement in that place goes away.
// Neither a matching report count nor an empty list proves absence of use.
func previewCoverage(p deploy.Preview, anchor store.Binding, bindings []store.Binding) *coverageView {
	review := p.Inventory.Review
	if review == nil {
		return nil
	}
	out := &coverageView{ReportLimit: review.Limit, PartialSelectors: review.PartialSelectors}
	objects := map[string]*objectUses{}
	for _, name := range p.OtherVersionObjects {
		objects[name] = &objectUses{Object: name}
	}
	planned := map[string]adapters.Place{}
	for _, place := range p.Plan.Places {
		planned[place.Key] = place
		if place.Replaces != "" && place.Replaces != p.Plan.ObjectName {
			objects[place.Replaces] = &objectUses{Object: place.Replaces, Replaced: true}
		}
	}
	if len(objects) == 0 {
		return nil
	}
	owners, current := coverageOwners(anchor, bindings, planned)
	selections := maps.Clone(p.Inventory.Bindings)
	if selections == nil {
		selections = make(map[string][]string)
	}
	changed := map[string]bool{}
	for key, place := range planned {
		if names, ok := selections[key]; !ok || !slices.Equal(names, place.Current) {
			out.PartialSelectors = true
			changed[key] = true
			// Preserve both observations without claiming either one won.
			selections[key] = append(slices.Clone(names), place.Current...)
		}
	}
	for _, key := range slices.Sorted(maps.Keys(selections)) {
		seen := map[string]bool{}
		for _, name := range selections[key] {
			u := objects[name]
			if u == nil || seen[name] {
				continue
			}
			seen[name] = true
			if review.UnsupportedKeys[key] {
				u.Other = append(u.Other, "Check this selection on the device. VERNIMP cannot safely address "+key+".")
				continue
			}
			place, included := planned[key]
			owner, paired := owners[key]
			use := coverageUse{Key: key, Multiple: len(p.Inventory.Bindings[key]) > 1}
			switch {
			case changed[key] || !current:
				use.State = "uncertain"
			case included && place.Replaces == name:
				use.State = "replaced"
			case included:
				use.State = "retained"
			case paired:
				use.State = "paired"
			default:
				use.State = "unpaired"
			}
			if current && paired {
				use.ConsumerID, use.BindingID = owner.ConsumerID, owner.ID
			}
			u.Uses = append(u.Uses, use)
		}
	}
	for _, ref := range p.Inventory.Unmanaged {
		if u := objects[ref.Object]; u != nil {
			u.Other = append(u.Other, referenceNote(ref))
		}
	}
	// Keep many unused versions from crowding out the live references.
	// Within each group, preserve a deterministic object and selector order.
	var groups [3][]*objectUses
	for _, name := range slices.Sorted(maps.Keys(objects)) {
		u := objects[name]
		u.Report = review.Reports[name]
		if u.Report == "" {
			u.Report = adapters.ReportUnavailable
		}
		switch {
		case u.Replaced:
			groups[0] = append(groups[0], u)
		case len(u.Other)+len(u.Uses) > 0:
			groups[1] = append(groups[1], u)
		default:
			groups[2] = append(groups[2], u)
		}
	}
	remaining := 128
	for _, group := range groups {
		for _, u := range group {
			if remaining == 0 {
				out.Truncated = true
				return out
			}
			remaining--
			if len(u.Other)+len(u.Uses) > remaining {
				out.Truncated = true
				u.Other = u.Other[:min(len(u.Other), remaining)]
				u.Uses = u.Uses[:remaining-len(u.Other)]
			}
			remaining -= len(u.Other) + len(u.Uses)
			// Keep the previous remaining-selector view for older clients.
			for _, use := range u.Uses {
				if use.State != "replaced" && use.State != "uncertain" {
					u.Bindings = append(u.Bindings, use.Key)
				}
			}
			out.Objects = append(out.Objects, *u)
		}
	}
	return out
}
