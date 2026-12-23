package recordapi

import (
	"context"
	"net/http"

	"github.com/Rismondo-NET/VERNIMP/internal/dnsprovider"
)

// Hostinger adds and deletes single values of a record set.
//
// https://developers.hostinger.com/
func Hostinger() dnsprovider.Definition { return hostinger().definition() }

func hostinger() service {
	return service{
		id: "hostinger", name: "Hostinger", hosts: []string{"developers.hostinger.com"},
		fields: []dnsprovider.Field{{Name: "api_token", Description: "Hostinger API token", Secret: true, Required: true,
			Hint: "The token has the rights of the user who creates it. Use a separate user that can manage the validation domains only."}},
		help: "VERNIMP adds and removes single values in the TXT record set of the challenge name.",
		connect: func(s *session) (zoneAPI, error) {
			return &hostingerAPI{s.bearer("/api/dns/v1/zones", "api_token")}, nil
		},
	}
}

type hostingerAPI struct{ *conn }

type hostingerSet struct {
	Name, Type string
	Records    []struct {
		Content  string
		Disabled bool `json:"is_disabled"`
	}
}

func (a *hostingerAPI) find(ctx context.Context, candidates []string) (hosted, bool, error) {
	return a.probe(candidates, func(name string) (hosted, int, error) {
		var out []hostingerSet
		status, err := a.do(ctx, call{path: []string{name}, out: &out})
		if status == http.StatusUnprocessableEntity || err == nil && len(out) == 0 {
			// Not a domain of the account, or one without a zone.
			return hosted{}, status, nil
		}
		return hosted{name: name, id: name}, status, err
	})
}

func (a *hostingerAPI) list(ctx context.Context, o owner) ([]entry, error) {
	var out *[]hostingerSet
	if _, err := a.do(ctx, call{path: []string{o.zone.id}, out: &out}); err != nil {
		return nil, err
	}
	if out == nil {
		return nil, a.invalid()
	}
	var entries []entry
	for _, set := range *out {
		if set.Type != "TXT" || !o.relative(set.Name) {
			continue
		}
		for _, r := range set.Records {
			if !r.Disabled {
				entries = append(entries, entry{value: unquote(r.Content), raw: r.Content})
			}
		}
	}
	return entries, nil
}

func (a *hostingerAPI) add(ctx context.Context, o owner, value string, _ []entry) error {
	// Without a TTL the one of an existing set stays.
	_, err := a.do(ctx, call{method: http.MethodPost, path: []string{o.zone.id, "records"}, body: map[string]any{"name": o.name, "type": "TXT", "content": value}})
	return err
}

func (a *hostingerAPI) remove(ctx context.Context, o owner, e entry, _ []entry) error {
	if e.raw == "" {
		return a.invalid() // a filter without content would delete the whole set
	}
	return gone(a.do(ctx, call{method: http.MethodDelete, path: []string{o.zone.id},
		body: map[string]any{"filters": []any{map[string]any{"name": o.name, "type": "TXT", "content": e.raw}}}}))
}
