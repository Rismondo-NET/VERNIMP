package recordapi

import (
	"context"
	"net/http"

	"github.com/Rismondo-NET/VERNIMP/internal/dnsprovider"
)

// DeSEC replaces the value list of the challenge name as a whole. The service
// has no condition for that, so VERNIMP serialises its own writes to a name.
//
// https://desec.readthedocs.io/en/latest/dns/rrsets.html
// https://desec.readthedocs.io/en/latest/rate-limits.html
func DeSEC() dnsprovider.Definition { return desec().definition() }

func desec() service {
	return service{
		id: "desec", name: "deSEC", hosts: []string{"desec.io"},
		fields: []dnsprovider.Field{{Name: "api_token", Description: "deSEC API token", Secret: true, Required: true,
			Hint: "Create a token without management permissions. Add token policies that allow writing TXT records at the _acme-challenge names only."}},
		help: "VERNIMP rewrites the TXT record set of the challenge name and keeps the other values in it. deSEC cannot detect that another program changes the same name at the same moment.",
		connect: func(s *session) (zoneAPI, error) {
			c := s.open(s.service.hosts[0], "/api/v1/domains")
			c.headers.Set("Authorization", "Token "+s.cred["api_token"])
			return &desecAPI{c}, nil
		},
	}
}

type desecAPI struct{ *conn }

type desecSet struct {
	Name    string   `json:"subname"`
	Type    string   `json:"type"`
	TTL     int      `json:"ttl"`
	Records []string `json:"records"`
}

func (a *desecAPI) find(ctx context.Context, candidates []string) (hosted, bool, error) {
	return a.probe(candidates, func(name string) (hosted, int, error) {
		var out struct {
			Name string
			TTL  int `json:"minimum_ttl"`
		}
		status, err := a.do(ctx, call{path: []string{name}, slash: true, out: &out})
		return hosted{name: out.Name, id: out.Name, ttl: max(out.TTL, 60)}, status, err
	})
}

func (a *desecAPI) list(ctx context.Context, o owner) ([]entry, error) {
	var out desecSet
	status, err := a.do(ctx, call{path: []string{o.zone.id, "rrsets", o.name, "TXT"}, slash: true, out: &out})
	if status == http.StatusNotFound {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if out.Type != "TXT" || !o.relative(out.Name) {
		return nil, a.invalid()
	}
	var entries []entry
	for _, v := range out.Records {
		entries = append(entries, entry{value: unquote(v), raw: v})
	}
	return entries, nil
}

func (a *desecAPI) add(ctx context.Context, o owner, value string, current []entry) error {
	if len(current) == 0 {
		// Creating fails if another writer has created the set in the meantime.
		_, err := a.do(ctx, call{method: http.MethodPost, path: []string{o.zone.id, "rrsets"}, slash: true,
			body: desecSet{o.name, "TXT", o.zone.ttl, []string{quote(value)}}})
		return err
	}
	return a.replace(ctx, o, append(raws(current), quote(value)))
}

func (a *desecAPI) remove(ctx context.Context, o owner, e entry, current []entry) error {
	return a.replace(ctx, o, without(raws(current), e.raw))
}

func (a *desecAPI) replace(ctx context.Context, o owner, records []string) error {
	status, err := a.do(ctx, call{method: http.MethodPatch, path: []string{o.zone.id, "rrsets", o.name, "TXT"}, slash: true,
		body: map[string][]string{"records": records}})
	return a.conflict(status, err, http.StatusNotFound)
}
