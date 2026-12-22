package recordapi

import (
	"context"
	"net/http"

	"github.com/Rismondo-NET/VERNIMP/internal/dnsprovider"
)

// Hetzner uses the zones of the Hetzner Cloud API. The separate API of the old
// DNS console was switched off in May 2026, and its tokens do not work here.
//
// https://docs.hetzner.cloud/reference/cloud#zones
// https://docs.hetzner.cloud/reference/cloud#zone-rrset-actions
func Hetzner() dnsprovider.Definition { return hetzner().definition() }

func hetzner() service {
	return service{
		id: "hetzner", name: "Hetzner DNS", hosts: []string{"api.hetzner.cloud"}, rank: 70,
		fields: []dnsprovider.Field{{Name: "api_token", Description: "Hetzner Cloud API token", Secret: true, Required: true,
			Hint: "Create a Read & Write token in the Cloud project that holds the zones. A token covers its whole project, so keep validation zones in a project of their own. Tokens of the former DNS Console do not work."}},
		help:  "VERNIMP adds and removes single values in the TXT record set of the challenge name.",
		reset: quotaReset{header: "RateLimit-Reset"},
		connect: func(s *session) (zoneAPI, error) {
			return &hetznerAPI{s.bearer("/v1", "api_token")}, nil
		},
	}
}

type hetznerAPI struct{ *conn }

type hetznerRecord struct {
	Value string `json:"value"`
}

func (a *hetznerAPI) find(ctx context.Context, candidates []string) (hosted, bool, error) {
	return a.probe(candidates, func(name string) (hosted, int, error) {
		var out struct {
			Zone struct{ Name, Mode string }
		}
		status, err := a.do(ctx, call{path: []string{"zones", name}, out: &out})
		if err == nil && out.Zone.Mode != "primary" {
			err = a.refused("the zone is a secondary zone and cannot be changed")
		}
		return hosted{name: out.Zone.Name, id: out.Zone.Name}, status, err
	})
}

func (a *hetznerAPI) set(o owner) []string {
	return []string{"zones", o.zone.id, "rrsets", o.name, "TXT"}
}

func (a *hetznerAPI) list(ctx context.Context, o owner) ([]entry, error) {
	var out struct {
		RRSet *struct {
			Type    string
			Records []hetznerRecord
		}
	}
	status, err := a.do(ctx, call{path: a.set(o), out: &out})
	if status == http.StatusNotFound {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if out.RRSet == nil || out.RRSet.Type != "TXT" {
		return nil, a.invalid()
	}
	var entries []entry
	for _, r := range out.RRSet.Records {
		entries = append(entries, entry{value: unquote(r.Value), raw: r.Value})
	}
	return entries, nil
}

func (a *hetznerAPI) act(ctx context.Context, o owner, action string, body map[string]any) (int, error) {
	var out struct {
		Action struct{ Status string }
	}
	status, err := a.do(ctx, call{method: http.MethodPost, path: append(a.set(o), "actions", action), body: body, out: &out})
	if err == nil && out.Action.Status == "error" {
		err = a.refused("the change failed at the service")
	}
	return status, err
}

func (a *hetznerAPI) add(ctx context.Context, o owner, value string, current []entry) error {
	body := map[string]any{"records": []hetznerRecord{{quote(value)}}}
	if len(current) == 0 {
		// A set keeps one TTL. Sending another one for an existing set fails.
		body["ttl"] = 60
	}
	_, err := a.act(ctx, o, "add_records", body)
	return err
}

func (a *hetznerAPI) remove(ctx context.Context, o owner, e entry, _ []entry) error {
	return gone(a.act(ctx, o, "remove_records", map[string]any{"records": []hetznerRecord{{e.raw}}}))
}
