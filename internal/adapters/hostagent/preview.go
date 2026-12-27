package hostagent

import (
	"context"
	"encoding/json"
	"slices"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters"
	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/remote"
	"github.com/Rismondo-NET/VERNIMP/internal/workerchan"
)

type inspectionTransport interface {
	OutboundHost(context.Context, string) (workerchan.Host, error)
	Observations(context.Context, string) (workerchan.InspectionView, error)
}

func (a *Adapter) PreviewFromInspection(ctx context.Context, t adapters.Target, req adapters.Request, bindings []adapters.Binding) (adapters.Plan, adapters.Inventory, time.Time, error) {
	var plan adapters.Plan
	var inv adapters.Inventory
	var at time.Time
	c, ok := t.External.(inspectionTransport)
	if !ok || t.ConnectionID == "" {
		return plan, inv, at, remote.Errorf(remote.Terminal, "the worker inspection transport is not configured")
	}
	h, err := c.OutboundHost(ctx, t.ConnectionID)
	if err != nil {
		return plan, inv, at, err
	}
	view, err := c.Observations(ctx, h.ID)
	if err != nil {
		return plan, inv, at, err
	}
	if view.Inventory == nil {
		return plan, inv, at, adapters.ErrPreviewNeedsInspection
	}
	var result workerchan.InventoryResult
	if json.Unmarshal(view.Inventory.Result, &result) != nil || result.Certificates == nil {
		return plan, inv, at, remote.Errorf(remote.Terminal, "the stored worker inventory is invalid")
	}
	// Inventory and every binding reading must come from the same inspection.
	// A newer inspection can stop before it reads some of its bindings.
	observed := make(map[string]workerchan.Observation, len(view.Bindings))
	for _, o := range view.Bindings {
		if o.Binding != nil && o.JobID == view.Inventory.JobID {
			key := adapters.Binding{Kind: o.Binding.Kind, Params: o.Binding.Params}.Key()
			observed[key] = o
		}
	}
	result.Bindings = nil
	for _, b := range bindings {
		if err := checkServiceScope(h, b); err != nil {
			return plan, inv, at, err
		}
		if err := a.CheckPlaceNames(b, h.Hostname, adapters.LeafNames(req.Bundle.Leaf)); err != nil {
			return plan, inv, at, err
		}
		if storePlace(b) {
			continue // planned from the inventory below
		}
		o, ok := observed[b.Key()]
		if i := slices.IndexFunc(view.Held, func(s workerchan.Selection) bool {
			return adapters.Binding{Kind: s.Binding.Kind, Params: s.Binding.Params}.Key() == b.Key()
		}); i >= 0 {
			result.Bindings = append(result.Bindings, workerchan.Selection{Binding: selection(b), Held: view.Held[i].Held})
			continue
		}
		if !ok {
			return plan, inv, at, adapters.ErrPreviewNeedsInspection
		}
		var read workerchan.ReadResult
		if json.Unmarshal(o.Result, &read) != nil || read.Fingerprint == nil {
			return plan, inv, at, remote.Errorf(remote.Terminal, "the stored worker binding reading is invalid")
		}
		result.Bindings = append(result.Bindings, workerchan.Selection{Binding: selection(b), Fingerprint: *read.Fingerprint, Shared: read.Shared})
	}
	inv, err = inventory(result)
	if err != nil {
		return plan, inv, at, err
	}
	shown, err := readable(bindings, inv)
	if err != nil {
		return plan, inv, at, err
	}
	// The inspection inventory lists every leaf with a key, not only the
	// agent's imports, so a store place is planned as a change.
	plan, err = planPlaces(req, shown, inv, false)
	if err == nil {
		seen := workerchan.ServiceInspection{Hostname: h.Hostname, ObservedAt: view.Inventory.ObservedAt}
		if result.Discovery != nil {
			seen.Services = result.Discovery.Services
		}
		now := seen.ObservedAt
		if t.Now != nil {
			now = t.Now()
		}
		names := adapters.LeafNames(req.Bundle.Leaf)
		if leaf := req.Bundle.Leaf; leaf != nil && leaf.Subject.CommonName != "" {
			// Exchange considers the simple name even beside DNS SANs.
			names = append(names, leaf.Subject.CommonName)
		}
		// What else runs on the computer is not the business of a team.
		services := authz.VisibleOwner(ctx, "")
		for _, b := range shown {
			if note := a.DeliveryNotice(b.Kind, names, req.Supersedes, req.AlsoHere, seen, now, services); note != "" && slices.Contains(plan.Changes, b.Key()) {
				plan.Changes = append(plan.Changes, note)
				break // one import for the whole delivery
			}
		}
		err = nameServiceEffects(ctx, c, &plan, h, req.Bundle.Leaf, bindings)
	}
	return plan, inv, view.Inventory.ObservedAt, err
}
