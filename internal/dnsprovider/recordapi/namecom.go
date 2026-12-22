package recordapi

import (
	"context"
	"net/http"
	"strconv"

	"github.com/Rismondo-NET/VERNIMP/internal/dnsprovider"
)

// NameCom uses the Core API of name.com.
//
// https://docs.name.com/api/v1/reference/dns/list-records
func NameCom() dnsprovider.Definition { return nameCom().definition() }

func nameCom() service {
	return service{
		id: "name-com", name: "name.com", hosts: []string{"api.name.com"},
		fields: []dnsprovider.Field{
			{Name: "username", Description: "User name", Required: true},
			{Name: "api_token", Description: "name.com API token", Secret: true, Required: true,
				Hint: "The token can manage every domain of the account. Accounts with two-factor sign-in must allow API access in the security settings."},
		},
		help:  "VERNIMP creates one TXT record per challenge and deletes only that record.",
		reset: quotaReset{header: "X-RateLimit-Reset"},
		connect: func(s *session) (zoneAPI, error) {
			c := s.open(s.service.hosts[0], "/core/v1/domains")
			c.authorize = func(_ context.Context, req *http.Request, _ []byte) error {
				req.SetBasicAuth(s.cred["username"], s.cred["api_token"])
				return nil
			}
			return &nameComAPI{c}, nil
		},
	}
}

type nameComAPI struct{ *conn }

type nameComPage struct {
	Total   *int `json:"totalCount"`
	Records []struct {
		ID                 identifier
		Host, Type, Answer string
	}
}

func (a *nameComAPI) find(ctx context.Context, candidates []string) (hosted, bool, error) {
	return a.probe(candidates, func(name string) (hosted, int, error) {
		status, err := a.do(ctx, call{path: []string{name, "records"}, query: values("perPage", "1"), out: &nameComPage{}})
		return hosted{name: name, id: name}, status, err
	})
}

func (a *nameComAPI) list(ctx context.Context, o owner) ([]entry, error) {
	l, t := listing{conn: a.conn}, tally{conn: a.conn}
	return l.result(a.pages(func(page int) (bool, error) {
		var out nameComPage
		if _, err := a.do(ctx, call{path: []string{o.zone.id, "records"}, query: values("page", strconv.Itoa(page), "perPage", "1000"), out: &out}); err != nil {
			return false, err
		}
		if out.Total == nil {
			return false, a.invalid()
		}
		for _, r := range out.Records {
			if r.Type == "TXT" && o.relative(r.Host) {
				l.add(r.ID, r.Answer)
			}
		}
		return t.last(page, len(out.Records), *out.Total)
	}))
}

func (a *nameComAPI) add(ctx context.Context, o owner, value string, _ []entry) error {
	_, err := a.do(ctx, call{method: http.MethodPost, path: []string{o.zone.id, "records"},
		body: map[string]any{"host": o.name, "type": "TXT", "answer": value, "ttl": 300}})
	return err
}

func (a *nameComAPI) remove(ctx context.Context, o owner, e entry, _ []entry) error {
	return gone(a.do(ctx, call{method: http.MethodDelete, path: []string{o.zone.id, "records", e.id}}))
}
