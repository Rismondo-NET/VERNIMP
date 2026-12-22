package recordapi

import (
	"context"
	"net/http"
	"strconv"

	"github.com/Rismondo-NET/VERNIMP/internal/dnsprovider"
)

// Linode is the DNS Manager of Akamai Cloud. Akamai Edge DNS is another product.
//
// https://techdocs.akamai.com/linode-api/reference/get-domain-records
func Linode() dnsprovider.Definition { return linode().definition() }

func linode() service {
	return service{
		id: "linode", name: "Linode (Akamai Cloud)", hosts: []string{"api.linode.com"},
		fields: []dnsprovider.Field{{Name: "api_token", Description: "Linode personal access token", Secret: true, Required: true,
			Hint: "Create the token with Domains set to Read/Write and every other scope set to No Access. Use a restricted user that has access to the validation domains only."}},
		help: "VERNIMP creates one TXT record per challenge and deletes only that record.",
		connect: func(s *session) (zoneAPI, error) {
			return &linodeAPI{s.bearer("/v4/domains", "api_token")}, nil
		},
	}
}

type linodeAPI struct{ *conn }

func (a *linodeAPI) find(ctx context.Context, candidates []string) (hosted, bool, error) {
	var zones []hosted
	t := tally{conn: a.conn}
	err := a.pages(func(page int) (bool, error) {
		var out struct {
			Data []struct {
				ID           identifier
				Domain, Type string
			}
			Results int
		}
		if _, err := a.do(ctx, call{query: values("page", strconv.Itoa(page), "page_size", "100"), out: &out}); err != nil {
			return false, err
		}
		if out.Data == nil {
			return false, a.invalid()
		}
		for _, z := range out.Data {
			if z.Type == "master" && z.ID != "" {
				zones = append(zones, hosted{name: z.Domain, id: string(z.ID)})
			}
		}
		return t.last(page, len(out.Data), out.Results)
	})
	z, ok := closest(candidates, zones)
	return z, ok && err == nil, err
}

func (a *linodeAPI) list(ctx context.Context, o owner) ([]entry, error) {
	l, t := listing{conn: a.conn}, tally{conn: a.conn}
	return l.result(a.pages(func(page int) (bool, error) {
		var out struct {
			Data []struct {
				ID                 identifier
				Name, Type, Target string
			}
			Results int
		}
		if _, err := a.do(ctx, call{path: []string{o.zone.id, "records"}, query: values("page", strconv.Itoa(page), "page_size", "100"), out: &out}); err != nil {
			return false, err
		}
		if out.Data == nil {
			return false, a.invalid()
		}
		for _, r := range out.Data {
			if r.Type == "TXT" && o.relative(r.Name) {
				l.add(r.ID, r.Target)
			}
		}
		return t.last(page, len(out.Data), out.Results)
	}))
}

func (a *linodeAPI) add(ctx context.Context, o owner, value string, _ []entry) error {
	_, err := a.do(ctx, call{method: http.MethodPost, path: []string{o.zone.id, "records"},
		body: map[string]any{"type": "TXT", "name": o.name, "target": value, "ttl_sec": 300}})
	return err
}

func (a *linodeAPI) remove(ctx context.Context, o owner, e entry, _ []entry) error {
	return gone(a.do(ctx, call{method: http.MethodDelete, path: []string{o.zone.id, "records", e.id}}))
}
