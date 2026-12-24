package opnsense

import (
	"cmp"
	"context"
	"errors"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters"
	"github.com/Rismondo-NET/VERNIMP/internal/cause"
)

func (*Adapter) Inventory(ctx context.Context, target adapters.Target) (adapters.Inventory, error) {
	out := adapters.Inventory{Objects: []adapters.Object{}, Bindings: make(map[string][]string), Unmanaged: []adapters.Reference{}}
	objects := make(map[string]*certificate)
	for _, kind := range bindingKinds {
		rows, err := grid(ctx, target, kind.search)
		if errors.Is(err, errMissingEndpoint) && (kind.kind == KindHAProxy || kind.kind == KindCaddy) {
			continue
		}
		if err != nil {
			return adapters.Inventory{}, err
		}
		for _, row := range rows {
			out.Places = append(out.Places, inventoryPlace(ctx, target, kind, row, objects, &out))
		}
	}
	return out, nil
}

func inventoryPlace(ctx context.Context, target adapters.Target, kind bindingKind, row row, objects map[string]*certificate, out *adapters.Inventory) adapters.InventoryPlace {
	pl := adapters.InventoryPlace{Binding: kind.kind, Name: kind.kind}
	uuid := row.UUID
	if !isUUID(uuid) {
		pl.Cause = &adapters.InventoryIssue{Code: "opnsense_binding_id_unreadable", Summary: "OPNsense did not report a valid binding UUID.", Severity: "warning"}
		return pl
	}
	b := adapters.Binding{Kind: kind.kind, Params: map[string]string{ParamUUID: uuid}}
	pl.Binding, pl.Name = b.Key(), string(cmp.Or(row.Domain, row.Name, row.Description, text(uuid)))
	ref, err := kind.selection(ctx, target, uuid)
	if err != nil {
		pl.Cause = &adapters.InventoryIssue{Code: cause.Of(err).Code, Summary: "OPNsense did not return this binding's certificate selection.", Severity: "warning"}
		return pl
	}
	out.Bindings[pl.Binding] = []string{ref}
	cert, seen := objects[ref]
	if !seen {
		cert, _ = leafStore.lookup(ctx, target, ref)
		objects[ref] = cert
		if cert != nil && cert.Fingerprint != "" {
			out.Objects = append(out.Objects, cert.Object)
		}
	}
	if cert == nil || cert.Fingerprint == "" {
		pl.Cause = &adapters.InventoryIssue{Code: "opnsense_certificate_unreadable", Summary: "OPNsense did not return the selected certificate.", Severity: "warning"}
		return pl
	}
	pl.Thumbprint, pl.Subject, pl.NotAfter = cert.Fingerprint, cert.subject, cert.NotAfter
	return pl
}
