package recordapi

import (
	"context"
	"net/http"
	"strconv"

	"github.com/Rismondo-NET/VERNIMP/internal/dnsprovider"
)

// GoDaddy uses version 3 of the Domains API, which addresses single records.
// The older version can only replace all values of a name.
//
// https://developer.godaddy.com/doc/endpoint/domains (openapi/domains-v3.json)
func GoDaddy() dnsprovider.Definition { return godaddy().definition() }

func godaddy() service {
	return service{
		id: "godaddy", name: "GoDaddy", hosts: []string{"api.godaddy.com"}, rank: 100,
		fields: []dnsprovider.Field{{Name: "api_token", Description: "GoDaddy personal access token", Secret: true, Required: true,
			Hint: "Create a token with the scopes domains.domain:read and domains.dns:update. The older API key and secret pair does not work here. GoDaddy grants API access to some accounts only."}},
		help: "VERNIMP creates one TXT record per challenge and deletes only that record.",
		connect: func(s *session) (zoneAPI, error) {
			return &godaddyAPI{s.bearer("/v3/domains", "api_token")}, nil
		},
	}
}

type godaddyAPI struct{ *conn }

type godaddyRecord struct {
	ID   identifier `json:"recordId,omitempty"`
	Name string     `json:"name"`
	Type string     `json:"type"`
	Data string     `json:"data"`
	TTL  int        `json:"ttl"`
}

type godaddyPage struct {
	Items *[]godaddyRecord
	Total int `json:"totalItems"`
}

func (a *godaddyAPI) find(ctx context.Context, candidates []string) (hosted, bool, error) {
	// There is no call for a zone alone. An unknown zone has no record listing.
	return a.probe(candidates, func(name string) (hosted, int, error) {
		var out godaddyPage
		status, err := a.do(ctx, call{path: []string{"zones", name, "dns-records"}, query: values("pageSize", "1"), out: &out})
		if err == nil && out.Items == nil {
			err = a.invalid()
		}
		return hosted{name: name, id: name}, status, err
	})
}

func (a *godaddyAPI) list(ctx context.Context, o owner) ([]entry, error) {
	l, t := listing{conn: a.conn}, tally{conn: a.conn}
	return l.result(a.pages(func(page int) (bool, error) {
		var out godaddyPage
		_, err := a.do(ctx, call{path: []string{"zones", o.zone.id, "dns-records"}, out: &out,
			query: values("type", "TXT", "name", o.name, "page", strconv.Itoa(page), "pageSize", "100", "totalRequired", "true")})
		if err != nil {
			return false, err
		}
		if out.Items == nil {
			return false, a.invalid()
		}
		for _, r := range *out.Items {
			if r.Type == "TXT" && o.relative(r.Name) {
				l.add(r.ID, r.Data)
			}
		}
		// The total is missing only for an empty result.
		return t.last(page, len(*out.Items), out.Total)
	}))
}

func (a *godaddyAPI) add(ctx context.Context, o owner, value string, _ []entry) error {
	_, err := a.do(ctx, call{method: http.MethodPost, path: []string{"zones", o.zone.id, "dns-records"},
		body: godaddyRecord{Name: o.name, Type: "TXT", Data: value, TTL: 600}})
	return err
}

func (a *godaddyAPI) remove(ctx context.Context, o owner, e entry, _ []entry) error {
	return gone(a.do(ctx, call{method: http.MethodDelete, path: []string{"zones", o.zone.id, "dns-records", e.id}}))
}
