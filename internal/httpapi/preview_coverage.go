package httpapi

import (
	"fmt"
	"maps"
	"slices"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters"
	"github.com/Rismondo-NET/VERNIMP/internal/deploy"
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
	Other    []string              `json:"other,omitempty"`
}

func referenceNote(ref adapters.Reference) string {
	return fmt.Sprintf("Not managed here and left as it is: %s %q field %s still uses %s.", ref.Path, ref.Entry, ref.Field, ref.Object)
}

// Compare the plan with the independent selector inventory. A selector may
// hold several objects. Only the exact replacement in that place goes away.
// Neither a matching report count nor an empty list proves absence of use.
func previewCoverage(p deploy.Preview) *coverageView {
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
		if !slices.Equal(p.Inventory.Bindings[place.Key], place.Current) {
			out.PartialSelectors = true
		}
		if place.Replaces != "" && place.Replaces != p.Plan.ObjectName {
			objects[place.Replaces] = &objectUses{Object: place.Replaces, Replaced: true}
		}
	}
	if len(objects) == 0 {
		return nil
	}
	for _, key := range slices.Sorted(maps.Keys(p.Inventory.Bindings)) {
		seen := map[string]bool{}
		for _, name := range p.Inventory.Bindings[key] {
			u := objects[name]
			if u == nil || seen[name] {
				continue
			}
			seen[name] = true
			if place, found := planned[key]; found && (place.Replaces == name || !slices.Contains(place.Current, name)) {
				continue
			}
			if review.UnsupportedKeys[key] {
				u.Other = append(u.Other, "Check this selection on the device. VERNIMP cannot safely address "+key+".")
			} else {
				u.Bindings = append(u.Bindings, key)
			}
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
		case len(u.Other)+len(u.Bindings) > 0:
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
			if len(u.Other)+len(u.Bindings) > remaining {
				out.Truncated = true
				u.Other = u.Other[:min(len(u.Other), remaining)]
				u.Bindings = u.Bindings[:remaining-len(u.Other)]
			}
			remaining -= len(u.Other) + len(u.Bindings)
			out.Objects = append(out.Objects, *u)
		}
	}
	return out
}
