package recordapi

import (
	"context"
	"net/http"

	"github.com/Rismondo-NET/VERNIMP/internal/dnsprovider"
)

// IONOS uses the DNS API of IONOS hosting. IONOS Cloud DNS is another product.
//
// https://developer.hosting.ionos.com/docs/dns
func IONOS() dnsprovider.Definition { return ionos().definition() }

func ionos() service {
	return service{
		id: "ionos", name: "IONOS", hosts: []string{"api.hosting.ionos.com"}, rank: 80,
		fields: []dnsprovider.Field{{Name: "api_key", Description: "IONOS API key", Secret: true, Required: true,
			Hint: "Enter the public prefix and the secret, joined by a dot. The key can change every zone of the contract, so use a contract that holds validation zones only if possible."}},
		help: "VERNIMP creates one TXT record per challenge and deletes only that record.",
		connect: func(s *session) (zoneAPI, error) {
			c := s.open(s.service.hosts[0], "/dns/v1")
			c.headers.Set("X-API-Key", s.cred["api_key"])
			return &ionosAPI{c}, nil
		},
	}
}

type ionosAPI struct{ *conn }

type ionosRecord struct {
	ID       string `json:"id,omitempty"`
	Name     string `json:"name"`
	Type     string `json:"type"`
	Content  string `json:"content"`
	TTL      int    `json:"ttl"`
	Disabled bool   `json:"disabled"`
}

func (a *ionosAPI) find(ctx context.Context, candidates []string) (hosted, bool, error) {
	var out []struct{ ID, Name, Type string }
	if _, err := a.do(ctx, call{path: []string{"zones"}, out: &out}); err != nil {
		return hosted{}, false, err
	}
	var zones []hosted
	for _, z := range out {
		if z.Type == "NATIVE" && recordID.MatchString(z.ID) {
			zones = append(zones, hosted{name: z.Name, id: z.ID})
		}
	}
	z, ok := closest(candidates, zones)
	return z, ok, nil
}

func (a *ionosAPI) list(ctx context.Context, o owner) ([]entry, error) {
	var out struct {
		ID      string
		Records []ionosRecord
	}
	if _, err := a.do(ctx, call{path: []string{"zones", o.zone.id}, query: values("recordName", o.fqdn, "recordType", "TXT"), out: &out}); err != nil {
		return nil, err
	}
	if out.ID != o.zone.id {
		return nil, a.invalid()
	}
	var entries []entry
	for _, r := range out.Records {
		if r.Type != "TXT" || !o.full(r.Name) || r.Disabled {
			continue
		}
		if !recordID.MatchString(r.ID) {
			return nil, a.invalid()
		}
		entries = append(entries, entry{id: r.ID, value: unquote(r.Content), raw: r.Content})
	}
	return entries, nil
}

func (a *ionosAPI) add(ctx context.Context, o owner, value string, _ []entry) error {
	_, err := a.do(ctx, call{method: http.MethodPost, path: []string{"zones", o.zone.id, "records"},
		body: []ionosRecord{{Name: o.fqdn, Type: "TXT", Content: value, TTL: 300}}})
	return err
}

func (a *ionosAPI) remove(ctx context.Context, o owner, e entry, _ []entry) error {
	return gone(a.do(ctx, call{method: http.MethodDelete, path: []string{"zones", o.zone.id, "records", e.id}}))
}
