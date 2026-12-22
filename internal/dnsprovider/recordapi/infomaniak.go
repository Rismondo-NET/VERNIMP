package recordapi

import (
	"context"
	"net/http"
	"strconv"

	"github.com/Rismondo-NET/VERNIMP/internal/dnsprovider"
)

// Infomaniak answers with an envelope around the data.
//
// https://developer.infomaniak.com/docs/api/get/2/zones/%7Bzone%7D/records
func Infomaniak() dnsprovider.Definition { return infomaniak().definition() }

func infomaniak() service {
	return service{
		id: "infomaniak", name: "Infomaniak", hosts: []string{"api.infomaniak.com"},
		fields: []dnsprovider.Field{{Name: "api_token", Description: "Infomaniak API token", Secret: true, Required: true,
			Hint: "Create the token with the scopes dns:read and dns:write only. It can change every zone of the account."}},
		help: "VERNIMP creates one TXT record per challenge and deletes only that record.",
		connect: func(s *session) (zoneAPI, error) {
			return &infomaniakAPI{s.bearer("/2/zones", "api_token")}, nil
		},
	}
}

type infomaniakAPI struct{ *conn }

func (a *infomaniakAPI) find(ctx context.Context, candidates []string) (hosted, bool, error) {
	return a.probe(candidates, func(name string) (hosted, int, error) {
		var out struct {
			Data struct{ FQDN string }
		}
		status, err := a.do(ctx, call{path: []string{name}, out: &out})
		return hosted{name: out.Data.FQDN, id: out.Data.FQDN}, status, err
	})
}

func (a *infomaniakAPI) list(ctx context.Context, o owner) ([]entry, error) {
	l, t := listing{conn: a.conn}, tally{conn: a.conn}
	return l.result(a.pages(func(page int) (bool, error) {
		var out struct {
			Result string
			Total  int
			Data   []struct {
				ID                   identifier
				Source, Type, Target string
			}
		}
		_, err := a.do(ctx, call{path: []string{o.zone.id, "records"}, query: values("page", strconv.Itoa(page), "per_page", "100"), out: &out})
		if err != nil {
			return false, err
		}
		if out.Result != "success" || out.Data == nil {
			return false, a.invalid()
		}
		for _, r := range out.Data {
			if r.Type == "TXT" && o.relative(r.Source) {
				l.add(r.ID, r.Target)
			}
		}
		return t.last(page, len(out.Data), out.Total)
	}))
}

func (a *infomaniakAPI) add(ctx context.Context, o owner, value string, _ []entry) error {
	_, err := a.do(ctx, call{method: http.MethodPost, path: []string{o.zone.id, "records"},
		body: map[string]any{"source": o.name, "type": "TXT", "target": value, "ttl": 60}})
	return err
}

func (a *infomaniakAPI) remove(ctx context.Context, o owner, e entry, _ []entry) error {
	return gone(a.do(ctx, call{method: http.MethodDelete, path: []string{o.zone.id, "records", e.id}}))
}
