package recordapi

import (
	"context"
	"net/http"

	"github.com/Rismondo-NET/VERNIMP/internal/dnsprovider"
)

// Simply uses version 3 of the Simply.com API.
//
// https://www.simply.com/en/docs/api/ (https://api.simply.com/3/doc.json)
func Simply() dnsprovider.Definition { return simply().definition() }

func simply() service {
	return service{
		id: "simply-com", name: "Simply.com", hosts: []string{"api.simply.com"},
		fields: []dnsprovider.Field{{Name: "api_key", Description: "Simply.com API key", Secret: true, Required: true,
			Hint: "Use the key of an account that holds the validation domains only."}},
		help: "VERNIMP creates one TXT record per challenge and deletes only that record.",
		connect: func(s *session) (zoneAPI, error) {
			return &simplyAPI{s.bearer("/3/products", "api_key")}, nil
		},
	}
}

type simplyAPI struct{ *conn }

func (a *simplyAPI) find(ctx context.Context, candidates []string) (hosted, bool, error) {
	var out struct {
		Products *[]struct {
			Handle    string
			Cancelled bool
			Domain    struct {
				Name string `json:"name_idn"` // the ASCII form
			}
		}
	}
	if _, err := a.do(ctx, call{slash: true, out: &out}); err != nil {
		return hosted{}, false, err
	}
	if out.Products == nil {
		return hosted{}, false, a.invalid()
	}
	var zones []hosted
	for _, p := range *out.Products {
		if !p.Cancelled && p.Handle != "" {
			zones = append(zones, hosted{name: p.Domain.Name, id: p.Handle})
		}
	}
	z, ok := closest(candidates, zones)
	return z, ok, nil
}

func (a *simplyAPI) list(ctx context.Context, o owner) ([]entry, error) {
	var out struct {
		Records *[]struct {
			ID               identifier `json:"record_id"`
			Name, Type, Data string
		}
	}
	if _, err := a.do(ctx, call{path: []string{o.zone.id, "dns", "records"}, slash: true, out: &out}); err != nil {
		return nil, err
	}
	if out.Records == nil {
		return nil, a.invalid()
	}
	l := listing{conn: a.conn}
	for _, r := range *out.Records {
		if r.Type == "TXT" && o.relative(r.Name) {
			l.add(r.ID, r.Data)
		}
	}
	return l.result(nil)
}

func (a *simplyAPI) add(ctx context.Context, o owner, value string, _ []entry) error {
	// The documentation names no lowest TTL, so the zone's default applies.
	_, err := a.do(ctx, call{method: http.MethodPost, path: []string{o.zone.id, "dns", "records"}, slash: true,
		body: map[string]any{"name": o.name, "type": "TXT", "data": value}})
	return err
}

func (a *simplyAPI) remove(ctx context.Context, o owner, e entry, _ []entry) error {
	return gone(a.do(ctx, call{method: http.MethodDelete, path: []string{o.zone.id, "dns", "records", e.id}, slash: true}))
}
