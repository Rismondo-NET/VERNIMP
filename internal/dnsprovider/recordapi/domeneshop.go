package recordapi

import (
	"context"
	"net/http"

	"github.com/Rismondo-NET/VERNIMP/internal/dnsprovider"
)

// Domeneshop is also known as Domainnameshop.
//
// https://api.domeneshop.no/docs/
func Domeneshop() dnsprovider.Definition { return domeneshop().definition() }

func domeneshop() service {
	return service{
		id: "domeneshop", name: "Domeneshop", hosts: []string{"api.domeneshop.no"},
		fields: []dnsprovider.Field{
			{Name: "api_token", Description: "Domeneshop API token", Required: true},
			{Name: "api_secret", Description: "Domeneshop API secret", Secret: true, Required: true,
				Hint: "The credential can manage every domain of the account."},
		},
		help: "VERNIMP creates one TXT record per challenge and deletes only that record.",
		connect: func(s *session) (zoneAPI, error) {
			c := s.open(s.service.hosts[0], "/v0/domains")
			c.authorize = func(_ context.Context, req *http.Request, _ []byte) error {
				req.SetBasicAuth(s.cred["api_token"], s.cred["api_secret"])
				return nil
			}
			return &domeneshopAPI{c}, nil
		},
	}
}

type domeneshopAPI struct{ *conn }

func (a *domeneshopAPI) find(ctx context.Context, candidates []string) (hosted, bool, error) {
	var out []struct {
		ID       identifier
		Domain   string
		Services struct{ DNS bool }
	}
	if _, err := a.do(ctx, call{out: &out}); err != nil {
		return hosted{}, false, err
	}
	var zones []hosted
	for _, d := range out {
		if d.Services.DNS && d.ID != "" {
			zones = append(zones, hosted{name: d.Domain, id: string(d.ID)})
		}
	}
	z, ok := closest(candidates, zones)
	return z, ok, nil
}

func (a *domeneshopAPI) list(ctx context.Context, o owner) ([]entry, error) {
	var out *[]struct {
		ID               identifier
		Host, Type, Data string
	}
	if _, err := a.do(ctx, call{path: []string{o.zone.id, "dns"}, query: values("host", o.name, "type", "TXT"), out: &out}); err != nil {
		return nil, err
	}
	if out == nil {
		return nil, a.invalid()
	}
	l := listing{conn: a.conn}
	for _, r := range *out {
		if r.Type == "TXT" && o.relative(r.Host) {
			l.add(r.ID, r.Data)
		}
	}
	return l.result(nil)
}

func (a *domeneshopAPI) add(ctx context.Context, o owner, value string, _ []entry) error {
	_, err := a.do(ctx, call{method: http.MethodPost, path: []string{o.zone.id, "dns"},
		body: map[string]any{"host": o.name, "type": "TXT", "data": value, "ttl": 60}})
	return err
}

func (a *domeneshopAPI) remove(ctx context.Context, o owner, e entry, _ []entry) error {
	return gone(a.do(ctx, call{method: http.MethodDelete, path: []string{o.zone.id, "dns", e.id}}))
}
