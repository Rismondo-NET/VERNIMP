package recordapi

import (
	"context"
	"net/http"
	"strconv"

	"github.com/Rismondo-NET/VERNIMP/internal/dnsprovider"
)

// Scaleway changes records with a list of operations in one PATCH.
//
// https://www.scaleway.com/en/developers/api/domains-and-dns/
// https://github.com/scaleway/scaleway-sdk-go/blob/master/api/domain/v2beta1/domain_sdk.go
func Scaleway() dnsprovider.Definition { return scaleway().definition() }

func scaleway() service {
	return service{
		id: "scaleway", name: "Scaleway", hosts: []string{"api.scaleway.com"},
		fields: []dnsprovider.Field{{Name: "secret_key", Description: "Scaleway API secret key", Secret: true, Required: true,
			Hint: "Create an IAM application with the permission set DomainsDNSFullAccess for the project that holds the validation zones only, and an API key for it."}},
		help: "VERNIMP creates one TXT record per challenge and deletes only that record.",
		connect: func(s *session) (zoneAPI, error) {
			c := s.open(s.service.hosts[0], "/domain/v2beta1/dns-zones")
			c.headers.Set("X-Auth-Token", s.cred["secret_key"])
			return &scalewayAPI{c}, nil
		},
	}
}

type scalewayAPI struct{ *conn }

func (a *scalewayAPI) find(ctx context.Context, candidates []string) (hosted, bool, error) {
	var zones []hosted
	t := tally{conn: a.conn}
	err := a.pages(func(page int) (bool, error) {
		var out struct {
			Zones []struct{ Domain, Subdomain string } `json:"dns_zones"`
			Total int                                  `json:"total_count"`
		}
		if _, err := a.do(ctx, call{query: values("page", strconv.Itoa(page), "page_size", "100"), out: &out}); err != nil {
			return false, err
		}
		if out.Zones == nil {
			return false, a.invalid()
		}
		for _, z := range out.Zones {
			name := z.Domain
			if z.Subdomain != "" {
				name = z.Subdomain + "." + z.Domain
			}
			zones = append(zones, hosted{name: name, id: name})
		}
		return t.last(page, len(out.Zones), out.Total)
	})
	z, ok := closest(candidates, zones)
	return z, ok && err == nil, err
}

func (a *scalewayAPI) list(ctx context.Context, o owner) ([]entry, error) {
	l, t := listing{conn: a.conn}, tally{conn: a.conn}
	return l.result(a.pages(func(page int) (bool, error) {
		var out struct {
			Records []struct {
				ID               identifier
				Name, Type, Data string
			}
			Total int `json:"total_count"`
		}
		if _, err := a.do(ctx, call{path: []string{o.zone.id, "records"}, query: values("type", "TXT", "page", strconv.Itoa(page), "page_size", "100"), out: &out}); err != nil {
			return false, err
		}
		if out.Records == nil {
			return false, a.invalid()
		}
		for _, r := range out.Records {
			if r.Type == "TXT" && o.relative(r.Name) {
				l.add(r.ID, r.Data)
			}
		}
		return t.last(page, len(out.Records), out.Total)
	}))
}

func (a *scalewayAPI) change(ctx context.Context, o owner, operation map[string]any) (int, error) {
	return a.do(ctx, call{method: http.MethodPatch, path: []string{o.zone.id, "records"},
		body: map[string]any{"changes": []any{operation}, "return_all_records": false, "disallow_new_zone_creation": true}})
}

func (a *scalewayAPI) add(ctx context.Context, o owner, value string, _ []entry) error {
	_, err := a.change(ctx, o, map[string]any{"add": map[string]any{"records": []any{
		map[string]any{"name": o.name, "type": "TXT", "data": quote(value), "ttl": 60}}}})
	return err
}

func (a *scalewayAPI) remove(ctx context.Context, o owner, e entry, _ []entry) error {
	return gone(a.change(ctx, o, map[string]any{"delete": map[string]any{"id": e.id}}))
}
